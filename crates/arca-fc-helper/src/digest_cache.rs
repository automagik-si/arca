//! Best-effort memoization of the content digests used in a snapshot key.

use std::fs::{File, Metadata};
use std::io::{self, Read as _, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustix::fs::{AtFlags, Mode, OFlags, fchmod, open, openat, renameat, unlinkat};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

const CACHE: &str = ".snapshot-digests-v1";
const MAX_ENTRIES: usize = 64;
const MAX_BYTES: usize = 1024 * 1024;
const RACY_WINDOW: Duration = Duration::from_secs(2);
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

impl FileStamp {
    fn of(meta: &Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    }

    fn old_enough_at(&self, at: SystemTime) -> bool {
        let Some(cutoff) = at
            .checked_sub(RACY_WINDOW)
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        else {
            return false;
        };
        let ctime = i128::from(self.ctime_sec) * 1_000_000_000 + i128::from(self.ctime_nsec);
        ctime < cutoff.as_nanos() as i128
    }
}

#[derive(Serialize, Deserialize)]
struct Entry {
    path: Vec<u8>,
    stamp: FileStamp,
    cached_at: SystemTime,
    digest: [u8; 32],
}

pub(super) struct DigestCache {
    store: Option<File>,
    entries: Vec<Entry>,
    changed: bool,
}

impl DigestCache {
    pub(super) fn open(store: &Path) -> Self {
        let uid = rustix::process::geteuid().as_raw();
        let store = open(
            store,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()
        .map(File::from)
        .filter(|dir| {
            dir.metadata()
                .is_ok_and(|meta| meta.uid() == uid && meta.mode() & 0o022 == 0)
        });
        let entries = store
            .as_ref()
            .and_then(|dir| Self::read(dir, uid))
            .unwrap_or_default();
        Self {
            store,
            entries,
            changed: false,
        }
    }

    fn read(store: &File, uid: u32) -> Option<Vec<Entry>> {
        let file = File::from(
            openat(
                store,
                CACHE,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()?,
        );
        let meta = file.metadata().ok()?;
        if !meta.is_file()
            || meta.uid() != uid
            || meta.mode() & 0o7777 != 0o600
            || meta.len() > MAX_BYTES as u64
        {
            return None;
        }
        let mut bytes = Vec::new();
        file.take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let (checksum, payload) = bytes.split_at_checked(32)?;
        if checksum != &Sha256::digest(payload)[..] {
            return None;
        }
        let entries: Vec<Entry> = serde_json::from_slice(payload).ok()?;
        (entries.len() <= MAX_ENTRIES).then_some(entries)
    }

    pub(super) fn stamp(&mut self, path: &Path) -> Result<String, String> {
        let digest = self
            .digest(path, SystemTime::now, hash_file)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
    }

    fn digest(
        &mut self,
        path: &Path,
        now: impl FnOnce() -> SystemTime,
        hash: impl FnOnce(&mut File) -> io::Result<[u8; 32]>,
    ) -> io::Result<[u8; 32]> {
        let mut file = File::open(path)?;
        let Some(stamp) = self.store.as_ref().and_then(|_| file_stamp(&file)) else {
            return hash(&mut file);
        };
        let now = now();
        // A same-tick rewrite can leave every stat field unchanged. The ctime
        // must predate both this lookup and the start of the cached hash.
        if !stamp.old_enough_at(now) {
            return hash(&mut file);
        }
        let path = path.as_os_str().as_bytes();
        if let Some(entry) = self.entries.iter().find(|entry| {
            entry.path == path && entry.stamp == stamp && stamp.old_enough_at(entry.cached_at)
        }) {
            return Ok(entry.digest);
        }
        let digest = hash(&mut file)?;
        if file_stamp(&file).as_ref() == Some(&stamp) {
            self.entries.retain(|entry| entry.path != path);
            if self.entries.len() == MAX_ENTRIES {
                self.entries.remove(0);
            }
            self.entries.push(Entry {
                path: path.to_vec(),
                stamp,
                cached_at: now,
                digest,
            });
            self.changed = true;
        }
        Ok(digest)
    }

    pub(super) fn save(&self) {
        let Some(store) = self.store.as_ref().filter(|_| self.changed) else {
            return;
        };
        let Ok(payload) = serde_json::to_vec(&self.entries) else {
            return;
        };
        let checksum = Sha256::digest(&payload);
        if checksum.len() + payload.len() > MAX_BYTES {
            return;
        }
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temp = format!("{CACHE}.{}.{}", std::process::id(), sequence);
        let Ok(file) = openat(
            store,
            &temp,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        ) else {
            return;
        };
        let mut file = File::from(file);
        if fchmod(&file, Mode::from_raw_mode(0o600)).is_err()
            || file.write_all(&checksum).is_err()
            || file.write_all(&payload).is_err()
            || renameat(store, &temp, store, CACHE).is_err()
        {
            let _ = unlinkat(store, &temp, AtFlags::empty());
        }
    }
}

fn file_stamp(file: &File) -> Option<FileStamp> {
    let meta = file.metadata().ok()?;
    meta.is_file().then(|| FileStamp::of(&meta))
}

fn hash_file(file: &mut File) -> io::Result<[u8; 32]> {
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => hash.update(&buffer[..count]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(hash.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, DirBuilder};
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _, symlink};
    use std::path::PathBuf;

    struct Lab(PathBuf);

    impl Lab {
        fn new() -> Self {
            loop {
                let id = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir()
                    .join(format!("arca-digest-cache-{}-{id}", std::process::id()));
                match DirBuilder::new().mode(0o700).create(&path) {
                    Ok(()) => return Self(path),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("{error}"),
                }
            }
        }
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn ctime(path: &Path) -> SystemTime {
        let meta = fs::metadata(path).unwrap();
        UNIX_EPOCH
            + Duration::new(
                meta.ctime().try_into().unwrap(),
                meta.ctime_nsec().try_into().unwrap(),
            )
    }

    #[test]
    fn unchanged_image_uses_the_persisted_digest_without_hashing_again() {
        let lab = Lab::new();
        let image = lab.0.join("image");
        fs::write(&image, b"image bytes").unwrap();
        let now = ctime(&image) + RACY_WINDOW + Duration::from_nanos(1);
        let mut cache = DigestCache::open(&lab.0);
        let expected: [u8; 32] = Sha256::digest(b"image bytes").into();
        assert_eq!(cache.digest(&image, || now, hash_file).unwrap(), expected);
        cache.save();
        let meta = fs::metadata(lab.0.join(CACHE)).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o600);
        assert_eq!(meta.uid(), rustix::process::geteuid().as_raw());

        let mut cache = DigestCache::open(&lab.0);
        let hit = cache.digest(&image, || now, |_| panic!("a cache hit must skip hashing"));
        assert_eq!(hit.unwrap(), expected);
        assert!(!cache.changed);
    }

    #[test]
    fn every_stamp_field_and_the_path_must_match() {
        let lab = Lab::new();
        let image = lab.0.join("image");
        fs::write(&image, b"image bytes").unwrap();
        let now = ctime(&image) + Duration::from_secs(3);
        let mut cache = DigestCache::open(&lab.0);
        let changes: [fn(&mut Entry); 8] = [
            |entry| entry.path.push(b'x'),
            |entry| entry.stamp.dev ^= 1,
            |entry| entry.stamp.ino ^= 1,
            |entry| entry.stamp.size ^= 1,
            |entry| entry.stamp.mtime_sec ^= 1,
            |entry| entry.stamp.mtime_nsec ^= 1,
            |entry| entry.stamp.ctime_sec ^= 1,
            |entry| entry.stamp.ctime_nsec ^= 1,
        ];
        let expected: [u8; 32] = Sha256::digest(b"image bytes").into();
        for change in changes {
            let mut entry = Entry {
                path: image.as_os_str().as_bytes().to_vec(),
                stamp: FileStamp::of(&fs::metadata(&image).unwrap()),
                cached_at: now,
                digest: [0; 32],
            };
            change(&mut entry);
            cache.entries = vec![entry];
            assert_eq!(cache.digest(&image, || now, hash_file).unwrap(), expected);
        }
    }

    #[test]
    fn both_ctime_windows_are_strict_to_the_nanosecond() {
        let lab = Lab::new();
        let image = lab.0.join("image");
        fs::write(&image, b"image bytes").unwrap();
        let boundary = ctime(&image) + RACY_WINDOW;
        let old_enough = boundary + Duration::from_nanos(1);
        let expected: [u8; 32] = Sha256::digest(b"image bytes").into();
        for (now, cached_at) in [
            (boundary, old_enough),
            (old_enough, boundary),
            (UNIX_EPOCH, old_enough),
        ] {
            let mut cache = DigestCache::open(&lab.0);
            cache.entries.push(Entry {
                path: image.as_os_str().as_bytes().to_vec(),
                stamp: FileStamp::of(&fs::metadata(&image).unwrap()),
                cached_at,
                digest: [0; 32],
            });
            assert_eq!(cache.digest(&image, || now, hash_file).unwrap(), expected);
        }
    }

    #[test]
    fn a_file_changed_during_hashing_is_not_cached() {
        let lab = Lab::new();
        let image = lab.0.join("image");
        fs::write(&image, b"image bytes").unwrap();
        let now = ctime(&image) + Duration::from_secs(3);
        let mut cache = DigestCache::open(&lab.0);
        cache
            .digest(
                &image,
                || now,
                |file| {
                    let digest = hash_file(file)?;
                    fs::write(&image, b"changed")?;
                    Ok(digest)
                },
            )
            .unwrap();
        assert!(!cache.changed);
    }

    #[test]
    fn cache_reads_require_a_regular_private_file_owned_by_the_helper() {
        let lab = Lab::new();
        let image = lab.0.join("image");
        fs::write(&image, b"image bytes").unwrap();
        let now = ctime(&image) + Duration::from_secs(3);
        let mut cache = DigestCache::open(&lab.0);
        cache.digest(&image, || now, hash_file).unwrap();
        cache.save();
        let path = lab.0.join(CACHE);
        let store = cache.store.as_ref().unwrap();
        let uid = rustix::process::geteuid().as_raw();
        assert!(DigestCache::read(store, uid).is_some());
        assert!(DigestCache::read(store, uid.wrapping_add(1)).is_none());

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(DigestCache::read(store, uid).is_none());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let target = lab.0.join("saved-cache");
        fs::rename(&path, &target).unwrap();
        symlink(target, &path).unwrap();
        assert!(DigestCache::read(store, uid).is_none());

        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(DigestCache::read(store, uid).is_none());
    }
}
