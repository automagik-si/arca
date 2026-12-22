//! Merge OCI changesets as tar metadata and file offsets, without host extraction.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::tar::{self, Entry, OwnerNames, invalid};
use super::{Cancel, ImageFormat, Watched};

const MAX_TAR_BYTES: u64 = 4 << 30;
const MAX_ENTRIES: usize = 250_000;
const MAX_METADATA_BYTES: usize = 64 << 20;
const MAX_PATH: usize = 4096;

/// What an image may make its builder read, write and hold in memory. The bytes are those of its unpacked layers, and
/// again those of the merged archive; a build has both on disk, with the image it makes from them.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub bytes: u64,
    pub entries: usize,
    pub metadata: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            bytes: MAX_TAR_BYTES,
            entries: MAX_ENTRIES,
            metadata: MAX_METADATA_BYTES,
        }
    }
}

struct Node {
    entry: Entry,
    layer: usize,
}

type Tree = BTreeMap<Vec<u8>, Rc<Node>>;

fn path(raw: &[u8]) -> io::Result<Vec<u8>> {
    if raw.is_empty() || raw.len() > MAX_PATH || raw.starts_with(b"/") || raw.contains(&0) {
        return Err(invalid("invalid OCI archive path"));
    }
    let mut canonical = Vec::with_capacity(raw.len());
    for part in raw
        .split(|&b| b == b'/')
        .filter(|part| !matches!(*part, b"" | b"."))
    {
        if part == b".." {
            return Err(invalid("invalid OCI archive path"));
        }
        if !canonical.is_empty() {
            canonical.push(b'/');
        }
        canonical.extend_from_slice(part);
    }
    Ok(canonical)
}

fn parent(name: &[u8]) -> (&[u8], &[u8]) {
    name.iter()
        .rposition(|&b| b == b'/')
        .map_or((&[], name), |index| (&name[..index], &name[index + 1..]))
}

fn is_whiteout(name: &[u8]) -> bool {
    name.starts_with(b".wh.")
}

fn normalize(entry: &mut Entry) -> io::Result<()> {
    entry.name = path(&entry.name)?;
    if entry.name.is_empty() && entry.kind != b'5' {
        return Err(invalid("OCI archive root is not a directory"));
    }
    if parent(&entry.name).0.split(|&b| b == b'/').any(is_whiteout) {
        return Err(invalid("OCI whiteout cannot be an intermediate directory"));
    }
    if entry.kind == b'1' {
        entry.link = path(&entry.link)?;
    }
    if entry.kind == b'2'
        && (entry.link.is_empty() || entry.link.len() > MAX_PATH || entry.link.contains(&0))
    {
        return Err(invalid("invalid OCI symlink target"));
    }
    Ok(())
}

fn remove(tree: &mut Tree, name: &[u8], children_only: bool) {
    if name.is_empty() {
        tree.retain(|path, _| path.is_empty());
        return;
    }
    if !children_only {
        tree.remove(name);
    }
    let mut prefix = name.to_vec();
    prefix.push(b'/');
    let children: Vec<_> = tree
        .range(prefix.clone()..)
        .take_while(|(entry, _)| entry.starts_with(&prefix))
        .map(|(entry, _)| entry.clone())
        .collect();
    for child in children {
        tree.remove(&child);
    }
}

fn charge_metadata(remaining: &mut usize, size: usize) -> io::Result<()> {
    *remaining = remaining
        .checked_sub(size)
        .ok_or(invalid("OCI tar metadata exceeds byte limit"))?;
    Ok(())
}

fn ancestors(name: &[u8]) -> impl Iterator<Item = &[u8]> {
    name.iter()
        .enumerate()
        .filter_map(|(index, &byte)| (byte == b'/').then_some(&name[..index]))
}

fn ensure_parents(tree: &mut Tree, name: &[u8], remaining: &mut Limits) -> io::Result<()> {
    for ancestor in ancestors(name) {
        match tree.get(ancestor) {
            Some(node) if node.entry.kind == b'5' => {}
            Some(_) => return Err(invalid("OCI layer traverses a non-directory parent")),
            None => {
                remaining.entries = remaining
                    .entries
                    .checked_sub(1)
                    .ok_or(invalid("OCI tar exceeds entry limit"))?;
                charge_metadata(&mut remaining.metadata, ancestor.len())?;
                tree.insert(
                    ancestor.to_vec(),
                    Rc::new(Node {
                        entry: Entry::directory(),
                        layer: 0,
                    }),
                );
            }
        }
    }
    Ok(())
}

fn apply_layer(
    tree: &mut Tree,
    input: File,
    size: u64,
    layer: usize,
    budget: &mut Limits,
) -> io::Result<()> {
    let mut entries = Vec::new();
    let mut markers = Vec::new();
    let mut reader = tar::Reader::new(BufReader::new(input), size);
    while let Some(mut entry) = reader.next(&mut budget.entries)? {
        budget.entries = budget
            .entries
            .checked_sub(1)
            .ok_or(invalid("OCI tar exceeds entry limit"))?;
        // Charge expanded metadata on every member, including inherited PAX
        // data and the second copy of the path kept as the tree key.
        charge_metadata(
            &mut budget.metadata,
            entry.metadata_size() + entry.name.len(),
        )?;
        normalize(&mut entry)?;
        let (_, leaf) = parent(&entry.name);
        if is_whiteout(leaf) {
            let target = &leaf[4..];
            if entry.kind != b'0' || entry.size != 0 || matches!(target, b"" | b"." | b"..") {
                return Err(invalid("invalid OCI whiteout"));
            }
            markers.push(entry.name);
        } else {
            entries.push(entry);
        }
    }

    // Whiteouts affect lower layers only, regardless of where they appear in
    // the tar. Keep file data by inode (Rc), even if its old name disappears.
    for marker in &markers {
        let (directory, leaf) = parent(marker);
        if leaf == b".wh..wh..opq" {
            remove(tree, directory, true);
        } else {
            let target = &leaf[4..];
            let mut name = marker[..marker.len() - leaf.len()].to_vec();
            name.extend_from_slice(target);
            remove(tree, &name, false);
        }
    }

    for entry in entries {
        let name = entry.name.clone();
        ensure_parents(tree, &name, budget)?;
        let node = if entry.kind == b'1' {
            let target = tree
                .get(&entry.link)
                .filter(|node| node.entry.kind == b'0')
                .ok_or(invalid("OCI hardlink target is not a regular file"))?;
            Rc::clone(target)
        } else {
            Rc::new(Node { entry, layer })
        };
        if node.entry.kind != b'5' && tree.get(&name).is_some_and(|old| old.entry.kind == b'5') {
            remove(tree, &name, false);
        }
        tree.insert(name, node);
    }

    if markers.iter().any(|marker| {
        ancestors(marker).any(|ancestor| {
            tree.get(ancestor)
                .is_some_and(|node| node.entry.kind != b'5')
        })
    }) {
        return Err(invalid("OCI whiteout traverses a non-directory parent"));
    }
    Ok(())
}

struct Bounded<W> {
    output: W,
    remaining: u64,
}

impl<W: Write> Write for Bounded<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(invalid("merged OCI tar exceeds byte limit"));
        }
        let count = self.output.write(bytes)?;
        self.remaining -= count as u64;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

fn write_tree(
    tree: &Tree,
    layers: &[PathBuf],
    output: &mut impl Write,
    format: ImageFormat,
) -> io::Result<()> {
    let owner_names = match format {
        ImageFormat::Erofs => OwnerNames::Preserve,
        ImageFormat::Squashfs => OwnerNames::Omit,
    };
    let mut seen = HashMap::new();
    let mut archive = None;
    let mut active_layer = usize::MAX;
    for (name, node) in tree {
        // SquashFS 4.6.1 rejects the explicit "." entry. Its root metadata
        // is set through command-line options.
        if format == ImageFormat::Squashfs && name.is_empty() {
            continue;
        }
        let name = if name.is_empty() {
            b".".as_slice()
        } else {
            name.as_slice()
        };
        let hardlink = if node.entry.kind == b'0' {
            match seen.entry(Rc::as_ptr(node)) {
                std::collections::hash_map::Entry::Occupied(first) => Some(*first.get()),
                std::collections::hash_map::Entry::Vacant(first) => {
                    first.insert(name);
                    None
                }
            }
        } else {
            None
        };
        let size = tar::write_header(output, name, &node.entry, hardlink, owner_names)?;
        if size > 0 {
            if active_layer != node.layer {
                archive = Some(File::open(&layers[node.layer])?);
                active_layer = node.layer;
            }
            let input = archive.as_mut().expect("archive for regular file");
            input.seek(SeekFrom::Start(node.entry.offset))?;
            if io::copy(&mut input.take(size), output)? != size {
                return Err(invalid("truncated OCI tar member"));
            }
            tar::pad(output, size)?;
        }
    }
    tar::finish(output)?;
    output.flush()
}

pub(super) struct Archive<'a> {
    tree: Tree,
    layers: &'a [PathBuf],
    max_bytes: u64,
}

impl<'a> Archive<'a> {
    pub fn with_limits(layers: &'a [PathBuf], limits: Limits) -> io::Result<Self> {
        let mut tree = Tree::from([(
            Vec::new(),
            Rc::new(Node {
                entry: Entry::directory(),
                layer: 0,
            }),
        )]);
        let mut remaining = limits;
        for (layer, path) in layers.iter().enumerate() {
            let input = File::open(path)?;
            let size = input.metadata()?.len();
            remaining.bytes = remaining
                .bytes
                .checked_sub(size)
                .ok_or(invalid("uncompressed OCI layers exceed byte limit"))?;
            apply_layer(&mut tree, input, size, layer, &mut remaining)?;
        }
        Ok(Self {
            tree,
            layers,
            max_bytes: limits.bytes,
        })
    }

    pub fn write_tar(&self, path: &Path, format: ImageFormat, cancel: &Cancel) -> io::Result<()> {
        let output = Watched(File::create(path)?, cancel.clone());
        self.write(BufWriter::new(output), format)
    }

    fn write(&self, output: impl Write, format: ImageFormat) -> io::Result<()> {
        let mut output = Bounded {
            output,
            remaining: self.max_bytes,
        };
        write_tree(&self.tree, self.layers, &mut output, format)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Cursor;

    use super::tar::fixture::{member, pax};
    use super::*;

    fn archive(entries: &[(u8, &[u8], &[u8])]) -> Vec<u8> {
        let mut tar = Vec::new();
        for &(kind, name, value) in entries {
            if matches!(kind, b'1' | b'2') {
                member(&mut tar, kind, name, value, b"");
            } else {
                member(&mut tar, kind, name, b"", value);
            }
        }
        tar::finish(&mut tar).unwrap();
        tar
    }

    fn merge(layers: &[Vec<u8>], limits: Limits) -> io::Result<Vec<u8>> {
        let directory =
            std::env::temp_dir().join(format!("arca-tar-{:016x}", getrandom::u64().unwrap()));
        fs::create_dir(&directory).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let paths = layers
            .iter()
            .enumerate()
            .map(|(index, layer)| {
                let path = directory.join(index.to_string());
                fs::write(&path, layer).unwrap();
                path
            })
            .collect::<Vec<_>>();
        let mut output = Vec::new();
        Archive::with_limits(&paths, limits)?.write(&mut output, ImageFormat::Erofs)?;
        Ok(output)
    }

    fn list(bytes: &[u8]) -> Vec<Entry> {
        let mut reader = tar::Reader::new(Cursor::new(bytes), bytes.len() as u64);
        let mut entries = Vec::new();
        let mut remaining = MAX_ENTRIES;
        while let Some(entry) = reader.next(&mut remaining).unwrap() {
            entries.push(entry);
        }
        entries
    }

    fn assert_invalid(layers: &[Vec<u8>], message: &str) {
        let error = merge(layers, Limits::default()).expect_err("archive should be rejected");
        assert!(error.to_string().contains(message), "{error}");
    }

    #[test]
    fn rejects_invalid_archive_paths_and_hardlinks() {
        for name in [b"../x".as_slice(), b"/abs", b"", b"a\0b"] {
            let error = merge(&[archive(&[(b'0', name, b"")])], Limits::default());
            assert!(error.is_err(), "{name:?}");
        }
        for target in [b"../x".as_slice(), b"/abs", b"missing", b"dir"] {
            let error = merge(
                &[archive(&[(b'5', b"dir", b""), (b'1', b"link", target)])],
                Limits::default(),
            );
            assert!(error.is_err(), "{target:?}");
        }
    }

    #[test]
    fn rejects_layer_members_beneath_non_directories_and_malformed_whiteouts() {
        let symlink = (b'2', b"parent".as_slice(), b"/outside".as_slice());
        let regular = (b'0', b"parent".as_slice(), b"outside".as_slice());
        let child = (b'0', b"parent/nested".as_slice(), b"".as_slice());
        for parent in [symlink, regular] {
            assert_invalid(&[archive(&[parent, child])], "non-directory parent");
            assert_invalid(
                &[archive(&[parent]), archive(&[child])],
                "non-directory parent",
            );
            assert_invalid(
                &[
                    archive(&[parent]),
                    archive(&[(b'0', b"parent/.wh.nested", b"")]),
                ],
                "non-directory parent",
            );
        }
        for (kind, name, contents) in [
            (b'0', b".wh.".as_slice(), b"".as_slice()),
            (b'0', b".wh..", b""),
            (b'0', b".wh...", b""),
            (b'0', b".wh.file", b"nonempty"),
            (b'5', b".wh.dir", b""),
            (b'0', b".wh.a/b", b""),
        ] {
            assert_invalid(&[archive(&[(kind, name, contents)])], "whiteout");
        }
    }

    #[test]
    fn root_opacity_keeps_current_entries_and_a_file_can_replace_a_directory() {
        let lower = archive(&[(b'0', b"dir/old", b"gone"), (b'0', b"old", b"gone")]);
        let upper = archive(&[(b'0', b"keep", b"new"), (b'0', b".wh..wh..opq", b"")]);
        let result = merge(&[lower.clone(), upper], Limits::default()).unwrap();
        let paths: Vec<_> = list(&result).into_iter().map(|entry| entry.name).collect();
        assert_eq!(paths, [b".".to_vec(), b"keep".to_vec()]);

        let result = merge(
            &[lower, archive(&[(b'0', b"dir", b"replacement")])],
            Limits::default(),
        )
        .unwrap();
        let entries = list(&result);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[1].name, b"dir");
        assert_eq!(entries[1].kind, b'0');
        assert_eq!(&result[entries[1].offset as usize..][..11], b"replacement");
    }

    #[test]
    fn hardlinks_keep_old_file_contents_when_the_original_is_hidden() {
        let lower = archive(&[
            (b'0', b"original", b"shared inode"),
            (b'1', b"z-link", b"original"),
            (b'1', b"a-link", b"z-link"),
        ]);
        let upper = archive(&[(b'0', b".wh.original", b"")]);
        let output = merge(&[lower, upper], Limits::default()).unwrap();
        let entries = list(&output);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[1].name, b"a-link");
        assert_eq!(entries[1].kind, b'0');
        assert_eq!(&output[entries[1].offset as usize..][..12], b"shared inode");
        assert_eq!(entries[2].name, b"z-link");
        assert_eq!(entries[2].kind, b'1');
        assert_eq!(entries[2].link, b"a-link");
    }

    #[test]
    fn drops_global_pax_comments_and_preserves_allowlisted_xattrs() {
        let comment = vec![b'x'; 64 << 10];
        let mut layer = Vec::new();
        pax(&mut layer, b'g', &[(b"comment", &comment)]);
        pax(&mut layer, b'x', &[(b"SCHILY.xattr.user.test", b"kept")]);
        for index in 0..1000 {
            member(
                &mut layer,
                b'0',
                format!("file-{index:04}").as_bytes(),
                b"",
                b"",
            );
        }
        tar::finish(&mut layer).unwrap();
        let output = merge(&[layer], Limits::default()).unwrap();
        assert_eq!(list(&output).len(), 1001);
        assert!(
            output.len() < 520_000,
            "canonical tar grew to {} bytes",
            output.len()
        );
        assert!(
            !output
                .windows(b"comment=".len())
                .any(|window| window == b"comment=")
        );
        let xattr = b"SCHILY.xattr.user.test=kept\n";
        assert!(output.windows(xattr.len()).any(|window| window == xattr));
    }

    #[test]
    fn understands_gnu_long_names_and_uses_pax_for_paths_and_links() {
        let name = vec![b'n'; 150];
        let mut nul_name = name.clone();
        nul_name.push(0);
        let mut layer = Vec::new();
        member(&mut layer, b'L', b"././@LongLink", b"", &nul_name);
        member(&mut layer, b'0', &name[..100], b"", b"file");
        member(&mut layer, b'K', b"././@LongLink", b"", &nul_name);
        member(&mut layer, b'2', b"symlink", &name[..100], b"");
        tar::finish(&mut layer).unwrap();
        let output = merge(&[layer], Limits::default()).unwrap();
        let entries = list(&output);
        assert_eq!(entries[1].name, name);
        assert_eq!(entries[2].link, name);
        assert!(output.windows(9).any(|bytes| bytes == b"linkpath="));
    }

    #[test]
    fn charges_inherited_global_xattrs_to_every_member() {
        // Leave room for the key and PAX framing inside the 1 MiB extension.
        let value = vec![b'x'; (1 << 20) - 128];
        let mut layer = Vec::new();
        pax(&mut layer, b'g', &[(b"SCHILY.xattr.user.test", &value)]);
        for index in 0..100 {
            member(
                &mut layer,
                b'0',
                format!("file-{index}").as_bytes(),
                b"",
                b"",
            );
        }
        tar::finish(&mut layer).unwrap();
        let Err(error) = merge(&[layer], Limits::default()) else {
            panic!("expanded global xattrs must exceed the byte limit");
        };
        assert!(
            error.to_string().contains("metadata exceeds byte limit"),
            "{error}"
        );
    }

    #[test]
    fn checks_input_entry_metadata_and_canonical_tar_budgets() {
        let layer = archive(&[(b'0', b"parents/child", b"payload")]);
        for (limits, message) in [
            (
                Limits {
                    bytes: (layer.len() - 1) as u64,
                    ..Limits::default()
                },
                "layers exceed byte limit",
            ),
            (
                Limits {
                    entries: 1,
                    ..Limits::default()
                },
                "entry limit",
            ),
            (
                Limits {
                    metadata: 1,
                    ..Limits::default()
                },
                "metadata exceeds byte limit",
            ),
            (
                Limits {
                    bytes: layer.len() as u64,
                    ..Limits::default()
                },
                "merged OCI tar exceeds byte limit",
            ),
        ] {
            let error = merge(std::slice::from_ref(&layer), limits).unwrap_err();
            assert!(error.to_string().contains(message), "{error}");
        }
    }
}
