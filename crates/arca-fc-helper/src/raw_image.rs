//! Framing and streaming for raw ext4 transfers. All store operations run as the helper.
use rustix::fs::{self, AtFlags, Mode, OFlags};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Component, Path};

pub const MAX_BYTES: u64 = 512 << 30;
pub const MAX_FRAME: usize = 4096;
pub const CHUNK: usize = 128 << 10;
const PRIVATE: Mode = Mode::from_raw_mode(0o600);
const DIRECTORY: OFlags = OFlags::DIRECTORY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
fn invalid(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hash_prefix(reader: &mut impl Read, hash: &mut Sha256) -> io::Result<u64> {
    let mut count = 0;
    let mut buffer = vec![0; CHUNK];
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            return Ok(count);
        }
        count += n as u64;
        hash.update(&buffer[..n]);
    }
}

/// Content references occupy a namespace longer than any legacy operator-chosen stem.
fn named_digest(name: &str) -> Option<&str> {
    name.strip_prefix("sha256-")?
        .strip_suffix(".ext4")
        .filter(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

pub(crate) fn verify_content(file: &mut File, name: &str) -> io::Result<()> {
    if let Some(expected) = named_digest(name) {
        let checked = header(file, name.to_owned(), true)?;
        if checked.sha256 != expected {
            return Err(invalid("published image content has changed"));
        }
        file.rewind()?;
    }
    Ok(())
}

pub fn name_ok(name: &str) -> bool {
    named_digest(name).is_some()
        || name.strip_suffix(".ext4").is_some_and(|stem| {
            (1..=64).contains(&stem.len())
                && !name.contains("..")
                && stem.as_bytes()[0].is_ascii_alphanumeric()
                && stem
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        })
}

pub fn read_frame<T: DeserializeOwned>(reader: &mut impl Read) -> io::Result<T> {
    let mut length = [0; 4];
    reader.read_exact(&mut length)?;
    let len = u32::from_be_bytes(length) as usize;
    if len > MAX_FRAME {
        return Err(invalid("image frame too large"));
    }
    let mut body = vec![0; len];
    reader.read_exact(&mut body)?;
    Ok(serde_json::from_slice(&body)?)
}

pub fn write_frame(writer: &mut impl Write, value: &impl Serialize) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_FRAME {
        return Err(invalid("image frame too large"));
    }
    writer.write_all(&(bytes.len() as u32).to_be_bytes())?;
    writer.write_all(&bytes)?;
    writer.flush()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
    pub resume: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportRequest {
    pub id: String,
    pub offset: u64,
    pub prefix_sha256: Option<String>,
}

pub fn export(
    mut file: &File,
    id: &str,
    reader: &mut impl Read,
    writer: &mut impl Write,
) -> io::Result<()> {
    let mut hash = Sha256::new();
    let admit = (|| {
        let request: ExportRequest = read_frame(reader)?;
        let bytes = validate(file)?;
        if request.id != id || request.offset > bytes {
            return Err(invalid("invalid workspace export request"));
        }
        file.rewind()?;
        let offset = request.offset;
        if offset > 0
            && (hash_prefix(&mut file.take(offset), &mut hash)? != offset
                || request.prefix_sha256.as_deref() != Some(&hex(&hash.clone().finalize())))
        {
            return Err(invalid("workspace export prefix checksum mismatch"));
        }
        Ok((bytes, offset))
    })();
    let (bytes, offset) = match admit {
        Ok(admission) => admission,
        Err(error) => return write_frame(writer, &json!({"ok":false,"error":error.to_string()})),
    };
    write_frame(
        writer,
        &json!({"ok":true,"id":id,"bytes":bytes,"offset":offset}),
    )?;
    let mut remaining = bytes - offset;
    let mut buffer = vec![0; CHUNK];
    while remaining > 0 {
        let chunk = &mut buffer[..remaining.min(CHUNK as u64) as usize];
        file.read_exact(chunk)?;
        hash.update(&*chunk);
        writer.write_all(chunk)?;
        remaining -= chunk.len() as u64;
    }
    if file.read(&mut [0])? != 0 || file.metadata()?.len() != bytes {
        return Err(invalid("workspace disk size changed during export"));
    }
    write_frame(
        writer,
        &json!({"ok":true,"id":id,"bytes":bytes,"sha256":hex(&hash.finalize())}),
    )
}

pub(crate) fn directory(store: &Path, leaf: &str) -> io::Result<File> {
    if !store.is_absolute() {
        return Err(invalid("store needs an absolute path"));
    }
    let mut dir = File::from(fs::open("/", DIRECTORY, Mode::empty())?);
    for component in store.components() {
        match component {
            Component::RootDir => (),
            Component::Normal(name) => {
                dir = fs::openat(&dir, name, DIRECTORY, Mode::empty())?.into()
            }
            _ => return Err(invalid("invalid store component")),
        }
    }
    match fs::mkdirat(&dir, leaf, Mode::from_raw_mode(0o700)) {
        Ok(()) => dir.sync_all()?,
        Err(rustix::io::Errno::EXIST) => (),
        Err(error) => return Err(error.into()),
    }
    let sub = File::from(fs::openat(&dir, leaf, DIRECTORY, Mode::empty())?);
    let meta = sub.metadata()?;
    if meta.mode() & 0o7777 != 0o700 || meta.uid() != rustix::process::geteuid().as_raw() {
        return Err(invalid("unsafe private image directory"));
    }
    Ok(sub)
}

pub fn validate(file: &File) -> io::Result<u64> {
    let meta = file.metadata()?;
    if !meta.is_file() || !(2048..=MAX_BYTES).contains(&meta.len()) {
        return Err(invalid("invalid raw disk file or size"));
    }
    let mut magic = [0; 2];
    file.read_exact_at(&mut magic, 1080)?;
    if magic != [0x53, 0xef] {
        return Err(invalid("invalid ext4 superblock"));
    }
    Ok(meta.len())
}

pub(crate) fn source(dir: &File, name: &str) -> io::Result<File> {
    if !name_ok(name) {
        return Err(invalid("invalid ext4 basename"));
    }
    let file = File::from(fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    validate(&file)?;
    Ok(file)
}

fn names(dir: &File) -> io::Result<Vec<String>> {
    let mut entries = Vec::new();
    for entry in fs::Dir::read_from(dir)? {
        let entry = entry?;
        if let Ok(name) = entry.file_name().to_str() {
            entries.push(name.to_owned());
        }
    }
    Ok(entries)
}

pub fn list(store: &Path) -> io::Result<Value> {
    let dir = directory(store, ".vm-imports")?;
    let mut result = Vec::new();
    for name in names(&dir)?.into_iter().filter(|name| name_ok(name)) {
        let file = match source(&dir, &name) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        result.push((name, file.metadata()?.len()));
    }
    result.sort();
    Ok(json!(
        result
            .into_iter()
            .map(|(name, bytes)| json!({ "name":name, "bytes":bytes }))
            .collect::<Vec<_>>()
    ))
}

pub fn remove(store: &Path, name: &str) -> io::Result<()> {
    let dir = directory(store, ".vm-imports")?;
    let _lock = lock_name(&dir, name)?;
    source(&dir, name)?;
    fs::unlinkat(&dir, name, AtFlags::empty())?;
    dir.sync_all()
}

fn lock_name(dir: &File, name: &str) -> io::Result<crate::FileLock> {
    if !name_ok(name) {
        return Err(invalid("invalid ext4 basename"));
    }
    let shard = Sha256::digest(name.as_bytes())[0];
    let file = File::from(fs::openat(
        dir,
        format!(".lock-{shard:02x}"),
        OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        PRIVATE,
    )?);
    file.try_lock().map_err(|_| invalid("image import busy"))?;
    Ok(crate::FileLock(file))
}

pub fn receive(
    store: &Path,
    reader: &mut impl Read,
    writer: &mut impl Write,
    cap: u64,
) -> io::Result<()> {
    match ingest(store, reader, writer, cap) {
        Ok(value) => write_frame(writer, &value),
        Err(error) => write_frame(writer, &json!({"ok":false,"error":error.to_string()})),
    }
}

fn ingest(
    store: &Path,
    reader: &mut impl Read,
    writer: &mut impl Write,
    cap: u64,
) -> io::Result<Value> {
    let h: Header = read_frame(reader)?;
    if !name_ok(&h.name)
        || !(2048..=cap.min(MAX_BYTES)).contains(&h.bytes)
        || h.sha256.len() != 64
        || !h.sha256.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err(invalid("invalid image header"));
    }
    let digest = h.sha256.to_ascii_lowercase();
    if named_digest(&h.name).is_some_and(|expected| expected != digest) {
        return Err(invalid("image content reference does not match header"));
    }
    let dir = directory(store, ".vm-imports")?;
    let _lock = lock_name(&dir, &h.name)?;
    // Hash the name so one basename can never be a staging prefix for another.
    let prefix = format!(".{}-", hex(&Sha256::digest(h.name.as_bytes())));
    let part = format!("{prefix}{}-{digest}.part", h.bytes);
    let exists = match fs::statat(&dir, &h.name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => true,
        Err(rustix::io::Errno::NOENT) => false,
        Err(e) => return Err(e.into()),
    };
    for entry in names(&dir)? {
        if entry.starts_with(&prefix) && (exists || !h.resume || entry != part) {
            fs::unlinkat(&dir, entry, AtFlags::empty())?;
        }
    }
    if exists {
        if h.resume && named_digest(&h.name).is_some() {
            let mut current = source(&dir, &h.name)?;
            if current.metadata()?.len() != h.bytes {
                return Err(invalid("published image size changed"));
            }
            verify_content(&mut current, &h.name)?;
            write_frame(writer, &json!({"ok":true,"offset":h.bytes}))?;
            return Ok(json!({"ok":true,"name":h.name,"bytes":h.bytes,"sha256":digest}));
        }
        return Err(invalid("image already exists"));
    }
    let mut file = File::from(fs::openat(
        &dir,
        &part,
        OFlags::RDWR | OFlags::CREATE | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        PRIVATE,
    )?);
    let meta = file.metadata()?;
    if !meta.is_file() || meta.mode() & 0o7777 != 0o600 || meta.nlink() != 1 {
        return Err(invalid("unsafe image staging file"));
    }
    let mut interrupted = false;
    let result = (|| {
        if meta.len() >= h.bytes {
            file.set_len(0)?;
        }
        let offset = file.metadata()?.len();
        let space = fs::fstatvfs(&dir)?;
        if h.bytes - offset > space.f_bavail.saturating_mul(space.f_frsize) {
            return Err(invalid("insufficient image store space"));
        }
        let mut hash = Sha256::new();
        hash_prefix(&mut file, &mut hash)?;
        if let Err(error) = write_frame(writer, &json!({"ok":true,"offset":offset})) {
            interrupted = true;
            return Err(error);
        }
        let mut total = offset;
        let mut buf = vec![0; CHUNK];
        loop {
            let count = match reader.read(&mut buf) {
                Ok(0) if total == h.bytes => break,
                Ok(0) => {
                    interrupted = true;
                    return Err(invalid("incomplete image"));
                }
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    interrupted = true;
                    return Err(e);
                }
            };
            total += count as u64;
            if total > h.bytes {
                return Err(invalid("image exceeds declared size"));
            }
            file.write_all(&buf[..count])?;
            hash.update(&buf[..count]);
        }
        if hex(&hash.finalize()) != digest {
            return Err(invalid("image checksum mismatch"));
        }
        validate(&file)?;
        file.sync_all()?;
        fs::linkat(&dir, &part, &dir, &h.name, AtFlags::empty())?;
        Ok(json!({"ok":true,"name":h.name,"bytes":total,"sha256":digest}))
    })();
    if interrupted && h.resume {
        file.sync_all()?;
    } else {
        fs::unlinkat(&dir, &part, AtFlags::empty())?;
    }
    dir.sync_all()?;
    result
}

pub fn header(file: &mut File, name: String, resume: bool) -> io::Result<Header> {
    if !name_ok(&name) {
        return Err(invalid("invalid ext4 basename"));
    }
    let bytes = validate(file)?;
    file.seek(SeekFrom::Start(0))?;
    let mut hash = Sha256::new();
    if hash_prefix(&mut file.take(bytes + 1), &mut hash)? != bytes {
        return Err(invalid("local disk size changed while hashing"));
    }
    Ok(Header {
        name,
        bytes,
        sha256: hex(&hash.finalize()),
        resume,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::os::unix::fs::symlink;

    fn request(dir: &Path, h: &Header, body: &[u8]) -> Vec<Value> {
        let mut input = Vec::new();
        write_frame(&mut input, h).unwrap();
        input.extend_from_slice(body);
        let mut output = Vec::new();
        receive(dir, &mut input.as_slice(), &mut output, MAX_BYTES).unwrap();
        let mut reader = Cursor::new(output.as_slice());
        let mut frames = Vec::new();
        while reader.position() < output.len() as u64 {
            frames.push(read_frame(&mut reader).unwrap());
        }
        frames
    }

    #[test]
    fn content_references_survive_lost_receipts_and_refuse_replacement() {
        let dir = std::env::temp_dir().join(format!("arca-bound-image-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let mut bytes = vec![0; 4096];
        bytes[1080..1082].copy_from_slice(&[0x53, 0xef]);
        let digest = hex(&Sha256::digest(&bytes));
        let h = Header {
            name: format!("sha256-{digest}.ext4"),
            bytes: 4096,
            sha256: digest,
            resume: true,
        };
        let first = request(&dir, &h, &bytes);
        assert_eq!(first[1]["sha256"], h.sha256);
        let replay = request(&dir, &h, &[]);
        assert_eq!(replay[0]["offset"], 4096);
        assert_eq!(replay[1], first[1]);
        remove(&dir, &h.name).unwrap();
        assert_eq!(request(&dir, &h, &bytes)[1], first[1]);
        bytes[4095] = 1;
        let path = dir.join(".vm-imports").join(&h.name);
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(request(&dir, &h, &[])[0]["ok"], false);
        assert!(verify_content(&mut File::open(path).unwrap(), &h.name).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn resume_uses_only_the_matching_prefix_and_publishes_once() {
        let dir = std::env::temp_dir().join(format!("arca-ext4-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let mut bytes = vec![42; CHUNK * 2 + 9];
        bytes[1080..1082].copy_from_slice(&[0x53, 0xef]);
        let mut h = Header {
            name: "linux.ext4".into(),
            bytes: bytes.len() as u64,
            sha256: hex(&Sha256::digest(&bytes)),
            resume: true,
        };
        for bad in [
            "../linux.ext4",
            ".a.ext4",
            "A.ext4",
            "a..b.ext4",
            "a/b.ext4",
            "a\0.ext4",
            "résumé.ext4",
            "a",
        ] {
            assert!(!name_ok(bad));
        }
        let at = CHUNK + 7;
        assert_eq!(request(&dir, &h, &bytes[..at])[1]["ok"], false);
        let staged = dir.join(".vm-imports");
        let part = || {
            std::fs::read_dir(&staged)
                .unwrap()
                .flatten()
                .map(|e| e.path())
                .find(|p| p.extension().is_some_and(|s| s == "part"))
        };
        assert_eq!(std::fs::metadata(part().unwrap()).unwrap().len(), at as u64);
        assert_eq!(std::fs::metadata(&staged).unwrap().mode() & 0o777, 0o700);
        assert_eq!(
            std::fs::metadata(part().unwrap()).unwrap().mode() & 0o777,
            0o600
        );
        let done = request(&dir, &h, &bytes[at..]);
        assert_eq!(done[0]["offset"], at);
        assert_eq!(done[1]["sha256"], h.sha256);
        assert_eq!(std::fs::read(staged.join(&h.name)).unwrap(), bytes);
        assert_eq!(request(&dir, &h, &[])[0]["ok"], false);
        assert!(part().is_none());
        assert_eq!(list(&dir).unwrap()[0]["name"], h.name);
        remove(&dir, &h.name).unwrap();
        request(&dir, &h, &bytes[..at]);
        h.sha256 = "0".repeat(64);
        let bad = request(&dir, &h, &bytes);
        assert_eq!(bad[0]["offset"], 0, "bad={bad:?}");
        assert_eq!(bad[1]["ok"], false);
        assert!(part().is_none());
        h.resume = false;
        request(&dir, &h, &bytes[..at]);
        assert!(part().is_none());
        bytes[1080] = 0;
        h.sha256 = hex(&Sha256::digest(&bytes));
        assert_eq!(request(&dir, &h, &bytes)[1]["ok"], false);
        assert!(part().is_none());
        assert_eq!(request(&dir, &h, &vec![0; bytes.len() + 1])[1]["ok"], false);
        symlink(&dir, dir.join("alias")).unwrap();
        assert!(directory(&dir.join("alias"), ".vm-imports").is_err());
        symlink(dir.join("target"), staged.join(&h.name)).unwrap();
        assert_eq!(request(&dir, &h, &bytes)[0]["ok"], false);
        assert!(!dir.join("target").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
