use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use arca_fc_helper::{WorkloadImage, WorkloadImageFormat};
use arca_mvm_engine::LaunchError;
use arca_mvm_engine::image::{
    Cancel, FilesystemBuilder, ImageBuilder, ImageFormat, LayerSource, Platform,
};
use serde_json::json;
use sha2::{Digest, Sha256};

const PLATFORM: Platform<'static> = Platform {
    os: "linux",
    architecture: "amd64",
    variant: None,
};

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        let folder =
            std::env::temp_dir().join(format!("arca-oci-test-{:016x}", getrandom::u64().unwrap()));
        fs::create_dir(&folder).unwrap();
        Self(folder)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[derive(Default)]
struct Source {
    manifests: BTreeMap<String, Vec<u8>>,
    blobs: BTreeMap<String, Vec<u8>>,
}

impl LayerSource for Source {
    fn manifest(&self, digest: &str) -> Result<Box<dyn Read + '_>, LaunchError> {
        Ok(Box::new(Cursor::new(self.manifests.get(digest).unwrap())))
    }
    fn blob(&self, digest: &str) -> Result<Box<dyn Read + '_>, LaunchError> {
        Ok(Box::new(Cursor::new(self.blobs.get(digest).unwrap())))
    }
}

fn digest(bytes: &[u8]) -> String {
    let hex = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("sha256:{hex}")
}

fn archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = Vec::new();
    for (name, body) in entries {
        let mut header = [0_u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0001750\0");
        header[116..124].copy_from_slice(b"0001751\0");
        header[124..136].copy_from_slice(format!("{:011o}\0", body.len()).as_bytes());
        header[136..148].copy_from_slice(b"12345670000\0");
        header[148..156].fill(b' ');
        header[156] = b'0';
        header[257..265].copy_from_slice(b"ustar\x0000");
        header[265..269].copy_from_slice(b"root");
        header[297..301].copy_from_slice(b"root");
        let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        tar.extend(header);
        tar.extend_from_slice(body);
        tar.resize(tar.len().next_multiple_of(512), 0);
    }
    tar.resize(tar.len() + 1024, 0);
    tar
}

fn fixture() -> (Source, String, String) {
    let mut source = Source::default();
    let base = archive(&[
        ("keep", b"keep"),
        ("unaligned-small", &[42; 300]),
        ("unaligned-large", &[42; 10_000]),
        ("block-aligned", &[42; 8192]),
        ("gone", b"delete me"),
        ("replace", b"old"),
        ("opaque/old/leaf", b"gone"),
    ]);
    let upper = archive(&[
        ("opaque/current", b"new"),
        ("replace", b"replacement"),
        (".wh.gone", b""),
        (".wh.replace", b""),
        ("opaque/.wh..wh..opq", b""),
    ]);
    let base_digest = digest(&base);
    let upper_digest = digest(&upper);
    let manifest = json!({
        "schemaVersion": 2,
        "layers": [
            { "mediaType": "application/vnd.docker.image.rootfs.diff.tar", "size": base.len(), "digest": base_digest },
            { "mediaType": "application/vnd.oci.image.layer.v1.tar", "size": upper.len(), "digest": upper_digest },
        ],
    }).to_string().into_bytes();
    let manifest_digest = digest(&manifest);
    source.manifests.insert(manifest_digest.clone(), manifest);
    source.blobs.insert(base_digest, base);
    source.blobs.insert(upper_digest.clone(), upper);
    (source, manifest_digest, upper_digest)
}

fn mock_erofs(temp: &Temp) -> PathBuf {
    let bin = temp.0.join("mkfs.erofs");
    fs::write(
        &bin,
        r#"#!/bin/sh
set -eu
test "$#" -eq 8
test "$1 $2 $3 $4 $5 $6" = '--tar=f -Enoinline_data -T 0 -U 7ec5d735-cd00-4bb7-b76b-8fe37f3ede97'
cp -- "$8" "$7"
"#,
    )
    .unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
    bin
}

fn two_builds(
    temp: &Temp,
    builder: &FilesystemBuilder,
    format: ImageFormat,
    source: &Source,
    manifest: &str,
) -> (PathBuf, Vec<u8>) {
    let one = builder
        .build(source, manifest, &PLATFORM, &temp.0.join("first"))
        .unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    let two = builder
        .build(source, manifest, &PLATFORM, &temp.0.join("second"))
        .unwrap();
    assert_eq!(one.format, format);
    assert_eq!(two.format, format);
    assert_eq!(
        one.path.file_name(),
        Some(format!("{}.v1.{}", &manifest[7..], format.extension()).as_ref())
    );
    let helper = WorkloadImage::parse(one.path.file_name().unwrap().to_str().unwrap()).unwrap();
    assert_eq!(
        helper.format(),
        match format {
            ImageFormat::Erofs => WorkloadImageFormat::Erofs,
            ImageFormat::Squashfs => WorkloadImageFormat::Squashfs,
        }
    );
    let bytes = fs::read(&one.path).unwrap();
    let hash = digest(&bytes);
    assert_eq!(hash, digest(&fs::read(two.path).unwrap()));
    eprintln!("{format:?} fixture produced {hash} in both builds");
    (one.path, bytes)
}

fn check_listing(listing: &str, root: &str) {
    for entry in ["keep", "opaque/current", "replace"] {
        assert!(
            listing
                .lines()
                .any(|line| line.trim_end_matches('/') == format!("{root}{entry}")),
            "{listing}"
        );
    }
    for entry in ["gone", "opaque/old", ".wh."] {
        assert!(!listing.contains(entry), "{listing}");
    }
}

fn output(tool: &str, args: &[&str], path: &Path) -> String {
    let run = Command::new(tool).args(args).arg(path).output().unwrap();
    assert!(
        run.status.success(),
        "{tool}: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    String::from_utf8(run.stdout).unwrap()
}

#[test]
fn recording_erofs_argv_and_merged_whiteouts_are_reproducible() {
    let temp = Temp::new();
    let (mut source, manifest, _) = fixture();
    let builder = FilesystemBuilder {
        mkfs_erofs: mock_erofs(&temp),
        ..FilesystemBuilder::default()
    };
    let index = json!({
        "schemaVersion": 2,
        "manifests": [{
            "digest": manifest, "size": source.manifests[&manifest].len(),
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "platform": { "os": "linux", "architecture": "amd64" },
        }],
    })
    .to_string()
    .into_bytes();
    let pinned = digest(&index);
    source.manifests.insert(pinned.clone(), index);
    let (path, bytes) = two_builds(&temp, &builder, ImageFormat::Erofs, &source, &manifest);
    let indexed = builder
        .build(&source, &pinned, &PLATFORM, &temp.0.join("first"))
        .unwrap();
    assert_eq!(indexed.path, path);
    assert_eq!(fs::read(&indexed.path).unwrap(), bytes);
    check_listing(&output("tar", &["-tf"], &path), "");
    let result = Command::new("tar")
        .arg("-xOf")
        .arg(path)
        .arg("replace")
        .output()
        .unwrap();
    assert!(result.status.success());
    assert_eq!(result.stdout, b"replacement");
}

#[test]
fn an_existing_versioned_image_keeps_its_inode_and_requires_exact_mode() {
    let temp = Temp::new();
    let (source, manifest, _) = fixture();
    let builder = FilesystemBuilder {
        mkfs_erofs: mock_erofs(&temp),
        ..FilesystemBuilder::default()
    };
    let images = temp.0.join("images");
    let build = || builder.build(&source, &manifest, &PLATFORM, &images);
    let path = images.join(format!("{}.v1.erofs", &manifest[7..]));
    let first = build().unwrap();
    assert_eq!(first.path, path);
    let original = fs::metadata(&path).unwrap();
    assert_eq!(original.mode() & 0o7777, 0o444);
    assert_eq!(build().unwrap().path, path);
    let reused = fs::metadata(&path).unwrap();
    assert_eq!(reused.ino(), original.ino());
    assert_eq!(reused.mode() & 0o7777, 0o444);

    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&path, b"tampered").unwrap();
    let error = build().unwrap_err();
    assert!(
        error
            .0
            .contains("existing OCI image is not an immutable regular file")
    );
    assert_eq!(fs::read(&path).unwrap(), b"tampered");
    assert_eq!(fs::metadata(path).unwrap().ino(), original.ino());
    assert_eq!(fs::read_dir(images).unwrap().count(), 1);
}

#[test]
fn a_tampered_layer_cannot_publish_an_image() {
    let temp = Temp::new();
    let (mut source, manifest, upper) = fixture();
    source.blobs.get_mut(&upper).unwrap()[512] ^= 1;
    let builder = FilesystemBuilder {
        mkfs_erofs: mock_erofs(&temp),
        ..FilesystemBuilder::default()
    };
    let images = temp.0.join("images");
    let error = builder
        .build(&source, &manifest, &PLATFORM, &images)
        .unwrap_err();
    assert!(
        error
            .0
            .contains(&format!("OCI digest mismatch for {upper}")),
        "{error}"
    );
    assert!(fs::read_dir(&images).unwrap().next().is_none());

    source.manifests.get_mut(&manifest).unwrap().push(b' ');
    let error = builder
        .build(&source, &manifest, &PLATFORM, &images)
        .unwrap_err();
    assert!(
        error
            .0
            .contains(&format!("OCI digest mismatch for {manifest}")),
        "{error}"
    );
    assert!(fs::read_dir(images).unwrap().next().is_none());
}

#[test]
fn an_image_that_cannot_fit_is_refused_before_its_first_layer() {
    let temp = Temp::new();
    let (mut source, manifest, _) = fixture();
    let packed: u64 = source.blobs.values().map(|blob| blob.len() as u64).sum();
    let mut builder = FilesystemBuilder {
        mkfs_erofs: mock_erofs(&temp),
        ..FilesystemBuilder::default()
    };
    let images = temp.0.join("images");
    // A layer that is asked for now is a panic.
    let layers = std::mem::take(&mut source.blobs);
    builder.limits.bytes = packed - 1;
    let refused = builder
        .build(&source, &manifest, &PLATFORM, &images)
        .unwrap_err();
    assert!(refused.0.contains("exceed the byte limit"), "{refused}");
    assert!(fs::read_dir(&images).unwrap().next().is_none());
    source.blobs = layers;
    builder.limits.bytes = packed;
    builder
        .build(&source, &manifest, &PLATFORM, &images)
        .unwrap();
}

/// A source that cancels the build with the last byte of its only layer.
struct Cancelling {
    manifest: Vec<u8>,
    layer: Vec<u8>,
    cancel: Cancel,
}

impl LayerSource for Cancelling {
    fn manifest(&self, _: &str) -> Result<Box<dyn Read + '_>, LaunchError> {
        Ok(Box::new(Cursor::new(&self.manifest)))
    }

    fn blob(&self, _: &str) -> Result<Box<dyn Read + '_>, LaunchError> {
        self.cancel.cancel();
        Ok(Box::new(Cursor::new(&self.layer)))
    }
}

#[test]
fn a_cancelled_build_ends_wherever_it_is_and_leaves_nothing() {
    let temp = Temp::new();
    let images = temp.0.join("images");
    // Unpacking what is no archive has an error of its own, if it is begun.
    let tar = archive(&[("keep", b"keep")]);
    for (kind, layer) in [
        ("tar", tar),
        ("tar+gzip", vec![1; 64]),
        ("tar+zstd", vec![1; 64]),
    ] {
        let manifest = json!({"schemaVersion": 2, "layers": [{
            "mediaType": format!("application/vnd.oci.image.layer.v1.{kind}"),
            "size": layer.len(), "digest": digest(&layer),
        }]})
        .to_string()
        .into_bytes();
        let builder = FilesystemBuilder {
            mkfs_erofs: temp.0.join("not-reached"),
            mksquashfs: temp.0.join("not-reached"),
            ..FilesystemBuilder::default()
        };
        let pinned = digest(&manifest);
        let source = Cancelling {
            manifest,
            layer,
            cancel: builder.cancel.clone(),
        };
        let refused = builder
            .build(&source, &pinned, &PLATFORM, &images)
            .unwrap_err();
        assert!(refused.0.contains("was cancelled"), "{kind}: {refused}");
        assert!(fs::read_dir(&images).unwrap().next().is_none(), "{kind}");
    }

    // An image tool that would go on for an hour.
    let (source, manifest, _) = fixture();
    let tool = temp.0.join("slow-mkfs");
    let begun = temp.0.join("begun");
    let script = format!(
        "#!/bin/sh\necho $$ > {}\nexec sleep 3600\n",
        begun.display()
    );
    fs::write(&tool, script).unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();
    let builder = FilesystemBuilder {
        mkfs_erofs: tool,
        ..FilesystemBuilder::default()
    };
    let cancel = builder.cancel.clone();
    let process = std::thread::scope(|scope| {
        let build = scope.spawn(|| builder.build(&source, &manifest, &PLATFORM, &images));
        let process = loop {
            let text = fs::read_to_string(&begun).unwrap_or_default();
            if text.ends_with('\n') {
                break text.trim().to_string();
            }
            assert!(!build.is_finished(), "it ended before its tool ran");
            std::thread::yield_now();
        };
        cancel.cancel();
        let refused = build.join().unwrap().unwrap_err();
        assert!(refused.0.contains("was cancelled"), "{refused}");
        process
    });
    assert!(
        !Path::new("/proc").join(process).exists(),
        "the tool goes on"
    );
    assert!(fs::read_dir(&images).unwrap().next().is_none());
}

#[test]
fn live_squashfs_fallback_is_reproducible_and_applies_both_whiteouts() {
    let temp = Temp::new();
    let (source, manifest, _) = fixture();
    let mksquashfs = Command::new("mksquashfs").arg("-version").output();
    let Ok(version) = mksquashfs else {
        assert!(
            std::env::var_os("ARCA_REQUIRE_SQUASHFS_TEST").is_none(),
            "mksquashfs is required"
        );
        eprintln!("skipping live SquashFS test: mksquashfs is unavailable");
        return;
    };
    assert!(version.status.success());
    eprintln!(
        "{}",
        String::from_utf8_lossy(&version.stdout)
            .lines()
            .next()
            .unwrap()
    );
    let builder = FilesystemBuilder {
        mkfs_erofs: temp.0.join("missing-mkfs.erofs"),
        ..FilesystemBuilder::default()
    };
    let (path, bytes) = two_builds(&temp, &builder, ImageFormat::Squashfs, &source, &manifest);
    assert_eq!(&bytes[..4], b"hsqs");
    check_listing(&output("unsquashfs", &["-ls"], &path), "squashfs-root/");
    let listing = output("unsquashfs", &["-lln"], &path);
    assert!(
        listing.lines().any(|line| {
            let mut fields = line.split_whitespace();
            fields.next() == Some("drwxr-xr-x")
                && fields.next() == Some("0/0")
                && fields.last() == Some("squashfs-root")
        }),
        "{listing}"
    );
    assert!(
        listing.lines().any(|line| {
            let mut fields = line.split_whitespace();
            fields.next() == Some("-rw-r--r--")
                && fields.next() == Some("1000/1001")
                && fields.last() == Some("squashfs-root/keep")
        }),
        "{listing}"
    );
    let result = Command::new("unsquashfs")
        .arg("-cat")
        .arg(path)
        .arg("replace")
        .output()
        .unwrap();
    assert!(result.status.success());
    assert_eq!(result.stdout, b"replacement");
}

#[test]
fn live_erofs_is_reproducible_when_installed() {
    for tool in ["mkfs.erofs", "dump.erofs"] {
        match Command::new(tool).arg("-V").output() {
            Ok(version) => assert!(version.status.success(), "{tool} -V failed"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                assert!(
                    std::env::var_os("ARCA_REQUIRE_EROFS_TEST").is_none(),
                    "{tool} is required"
                );
                eprintln!("skipping live EROFS test: {tool} is unavailable");
                return;
            }
            Err(error) => panic!("{tool}: {error}"),
        }
    }
    let temp = Temp::new();
    let (source, manifest, _) = fixture();
    let (path, bytes) = two_builds(
        &temp,
        &FilesystemBuilder::default(),
        ImageFormat::Erofs,
        &source,
        &manifest,
    );
    assert_eq!(&bytes[1024..1028], &[0xe2, 0xe1, 0xf5, 0xe0]);
    for (name, size) in [
        ("unaligned-small", 300),
        ("unaligned-large", 10_000),
        ("block-aligned", 8192),
    ] {
        let inode = output("dump.erofs", &[&format!("--path=/{name}")], &path);
        assert_eq!(
            inode
                .split_once("Layout:")
                .and_then(|(_, value)| value.split_whitespace().next()),
            Some("0"),
            "{inode}"
        );
        assert_eq!(
            inode
                .split_once("Size:")
                .and_then(|(_, value)| value.split_whitespace().next())
                .and_then(|size| size.parse().ok()),
            Some(size),
            "{inode}"
        );
        eprintln!("EROFS {name}: size {size}, layout 0");
    }
}
