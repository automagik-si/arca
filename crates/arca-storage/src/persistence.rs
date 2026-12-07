use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
use serde::{Serialize, de::DeserializeOwned};

use crate::StorageError;

const MAX_STATE_BYTES: u64 = 16 * 1024 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// All participants use the same stable lock inode, separate from the JSON file.
pub(crate) struct DurableFile {
    path: PathBuf,
    lock_path: PathBuf,
    mutex: Mutex<()>,
}

pub(crate) struct LockedFile<'a>(&'a Path);

impl DurableFile {
    pub(crate) fn open<T: Serialize + DeserializeOwned + Default>(
        directory: &Path,
        name: &str,
    ) -> Result<Self, StorageError> {
        fs::create_dir_all(directory)?;
        let file = Self {
            path: directory.join(name),
            lock_path: directory.join(format!(".{name}.lock")),
            mutex: Mutex::new(()),
        };
        file.with_lock_inner(|state, lock| {
            match state.read::<T>() {
                Ok(_) => {}
                Err(StorageError::Io(err))
                    if err.kind() == std::io::ErrorKind::NotFound
                        && lock.metadata()?.len() == 0 =>
                {
                    state.write(&T::default())?;
                }
                Err(error) => return Err(error),
            }
            if lock.metadata()?.len() == 0 {
                (&*lock).write_all(b"1")?;
                lock.sync_all()?;
            }
            File::open(directory)?.sync_all()?;
            Ok(())
        })?;
        Ok(file)
    }

    pub(crate) fn with_lock<T>(
        &self,
        operation: impl FnOnce(&LockedFile<'_>) -> Result<T, StorageError>,
    ) -> Result<T, StorageError> {
        self.with_lock_inner(|state, _| operation(state))
    }

    fn with_lock_inner<T>(
        &self,
        operation: impl FnOnce(&LockedFile<'_>, &File) -> Result<T, StorageError>,
    ) -> Result<T, StorageError> {
        let _guard = self
            .mutex
            .lock()
            .map_err(|_| StorageError::Persistence("state lock poisoned"))?;
        let lock = File::from(open(
            &self.lock_path,
            OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?);
        flock(&lock, FlockOperation::LockExclusive)?;
        operation(&LockedFile(&self.path), &lock)
    }
}

impl LockedFile<'_> {
    pub(crate) fn read<T: DeserializeOwned>(&self) -> Result<T, StorageError> {
        let file = open(
            self.0,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)?;
        let file = File::from(file);
        if !file.metadata()?.is_file() {
            return Err(StorageError::Persistence("state is not a regular file"));
        }
        let mut bytes = Vec::new();
        file.take(MAX_STATE_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(StorageError::Persistence("state file exceeds size limit"));
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub(crate) fn write<T: Serialize>(&self, data: &T) -> Result<(), StorageError> {
        let bytes = serde_json::to_vec(data)?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(StorageError::Persistence("state file exceeds size limit"));
        }
        atomic_write(self.0, &bytes, None)
    }
}

/// A no-replace install keeps unrelated DRBD resources intact.
pub(crate) fn atomic_write(
    path: &Path,
    bytes: &[u8],
    created: Option<&mut bool>,
) -> Result<(), StorageError> {
    let directory = path
        .parent()
        .ok_or(StorageError::Persistence("missing parent directory"))?;
    let parent = File::open(directory)?;
    let mut temp = None;
    // A previous process might have crashed and left a temp file with a reused PID.
    for _ in 0..128 {
        let seq = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let candidate = directory.join(format!(".arca-storage-{}-{seq}.tmp", std::process::id()));
        match open(
            &candidate,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        ) {
            Ok(fd) => {
                temp = Some((candidate, File::from(fd)));
                break;
            }
            Err(rustix::io::Errno::EXIST) => continue,
            Err(error) => return Err(error.into()),
        }
    }
    let (temp, mut file) =
        temp.ok_or(StorageError::Persistence("temporary filenames exhausted"))?;
    let result = (|| {
        rustix::fs::fchmod(&file, Mode::RUSR | Mode::WUSR)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        if let Some(created) = created {
            // The link either installs our exact inode or fails if the target exists.
            fs::hard_link(&temp, path)?;
            *created = true;
            fs::remove_file(&temp)?;
        } else {
            fs::rename(&temp, path)?;
        }
        parent.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}
