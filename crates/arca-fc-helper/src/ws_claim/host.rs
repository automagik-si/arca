//! The state folder and the host lock: walked one folder at a time, checked before anything is made or changed, made
//! only where missing, synced on every call, then locked.

use std::ffi::OsStr;
use std::fmt::Display;
use std::fs;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use rustix::fs::{FileType, FlockOperation, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

use super::{CLAIMS, Volumes, WS_LOCK, WsHost};

/// The largest claim or lock file the helper reads.
pub(crate) const STATE_MAX: usize = 4096;

pub(crate) const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
pub(crate) const READ: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
pub(crate) const CREATE: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// The claims' folder, opened, and the host lock, held until this is dropped; and who syncs the folder.
pub struct Held<'a> {
    pub(crate) claims: OwnedFd,
    pub(crate) claims_path: PathBuf,
    pub(crate) lock: OwnedFd,
    pub(crate) volumes: &'a dyn Volumes,
}

impl Held<'_> {
    /// The host lock's handle: a map's `rbd` keeps it as its standard input.
    pub fn lock(&self) -> BorrowedFd<'_> {
        self.lock.as_fd()
    }

    /// Syncs the claims' folder.
    pub(crate) fn sync_claims(&self) -> Result<(), String> {
        self.volumes
            .sync_folder(self.claims.as_fd(), &self.claims_path)
    }
}

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Folder `name` in `parent`, opened without following a link at it or anywhere (`openat2` where the kernel has it).
fn open_folder(parent: &OwnedFd, name: &OsStr) -> Result<OwnedFd, Errno> {
    let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    match rustix::fs::openat2(parent, name, DIRECTORY, Mode::empty(), resolve) {
        Err(Errno::NOSYS) => rustix::fs::openat(parent, name, DIRECTORY, Mode::empty()),
        other => other,
    }
}

/// A folder above the state folder: root's (or the helper's own user's) and closed to writes by others, a root-owned
/// sticky folder such as `/tmp` aside.
fn above_ok(stat: &rustix::fs::Stat) -> bool {
    let sticky = stat.st_mode & 0o1000 != 0 && stat.st_uid == 0;
    FileType::from_raw_mode(stat.st_mode) == FileType::Directory
        && (stat.st_uid == 0 || stat.st_uid == me())
        && (stat.st_mode & 0o022 == 0 || sticky)
}

/// The state folder or the claims' folder: the helper's own and closed to everyone else.
fn own_ok(stat: &rustix::fs::Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::Directory
        && stat.st_uid == me()
        && stat.st_mode & 0o077 == 0
}

/// A claim, lock or stage file: a plain file of the helper's own, closed to others, with one name, and small.
pub(crate) fn file_ok(stat: &rustix::fs::Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
        && stat.st_uid == me()
        && stat.st_mode & 0o077 == 0
        && stat.st_nlink == 1
        && usize::try_from(stat.st_size).is_ok_and(|size| size <= STATE_MAX)
}

/// The helper's own folder `name` in `parent`: made 0700 when missing (its parent then synced), opened without following
/// a link, and refused unless it is the helper's own and closed to others. Never chmodded.
fn own_folder(
    volumes: &dyn Volumes,
    parent: &OwnedFd,
    parent_path: &Path,
    name: &OsStr,
    path: &Path,
) -> Result<OwnedFd, String> {
    let failed = |why: &dyn Display| format!("{}: {why}", path.display());
    let folder = match open_folder(parent, name) {
        Ok(folder) => folder,
        Err(Errno::NOENT) => {
            match rustix::fs::mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(error) => return Err(failed(&error)),
            }
            volumes.sync_folder(parent.as_fd(), parent_path)?;
            open_folder(parent, name).map_err(|error| failed(&error))?
        }
        Err(error) => return Err(failed(&error)),
    };
    let stat = rustix::fs::fstat(&folder).map_err(|error| failed(&error))?;
    if !own_ok(&stat) {
        return Err(failed(
            &"not a folder of the helper's own, closed to others: refused, nothing changed",
        ));
    }
    Ok(folder)
}

/// The host lock file in `state`, made when missing (the state folder then synced), checked before it is locked,
/// then locked.
fn host_lock(volumes: &dyn Volumes, state: &OwnedFd, state_path: &Path) -> Result<OwnedFd, String> {
    let path = state_path.join(WS_LOCK);
    let failed = |why: &dyn Display| format!("{}: {why}", path.display());
    let lock = match rustix::fs::openat(state, WS_LOCK, READ, Mode::empty()) {
        Ok(lock) => lock,
        Err(Errno::NOENT) => {
            match rustix::fs::openat(state, WS_LOCK, CREATE, Mode::from_raw_mode(0o600)) {
                Ok(_) | Err(Errno::EXIST) => {}
                Err(error) => return Err(failed(&error)),
            }
            volumes.sync_folder(state.as_fd(), state_path)?;
            rustix::fs::openat(state, WS_LOCK, READ, Mode::empty())
                .map_err(|error| failed(&error))?
        }
        Err(error) => return Err(failed(&error)),
    };
    let stat = rustix::fs::fstat(&lock).map_err(|error| failed(&error))?;
    if !file_ok(&stat) {
        return Err(failed(&"not a plain file of the helper's own: refused"));
    }
    rustix::fs::flock(&lock, FlockOperation::LockExclusive).map_err(|error| failed(&error))?;
    Ok(lock)
}

impl WsHost<'_> {
    /// Walks to the claims' folder one folder at a time from [`WsHost::root`], each opened without following a link and
    /// checked before anything is made or changed in it; makes only a missing state or claims folder; takes the host
    /// lock, waiting for it; then syncs the state folder's parent, the state folder and the claims' folder (every call,
    /// so a retry after a crash or a failed sync syncs what was left). Every command holds what this returns throughout.
    pub fn hold(&self) -> Result<Held<'_>, String> {
        let below = self.state.strip_prefix(&self.root).map_err(|_| {
            format!(
                "{} is not below {}",
                self.state.display(),
                self.root.display()
            )
        })?;
        let mut names = Vec::new();
        for part in below.components() {
            match part {
                Component::Normal(name) => names.push(name),
                _ => return Err(format!("{}: not a plain path", self.state.display())),
            }
        }
        let Some((last, above)) = names.split_last() else {
            return Err(format!("{}: no state folder", self.state.display()));
        };
        let mut path = self.root.clone();
        let mut folder = rustix::fs::open(&self.root, DIRECTORY, Mode::empty())
            .map_err(|error| format!("{}: {error}", path.display()))?;
        let check_above = |folder: &OwnedFd, path: &Path| -> Result<(), String> {
            let stat = rustix::fs::fstat(folder)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            if above_ok(&stat) {
                Ok(())
            } else {
                Err(format!(
                    "{}: others may write it, or it is nobody's the helper trusts: refused, nothing changed",
                    path.display()
                ))
            }
        };
        check_above(&folder, &path)?;
        for name in above {
            path.push(name);
            folder = open_folder(&folder, name)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            check_above(&folder, &path)?;
        }
        let parent = folder;
        let state = own_folder(self.volumes, &parent, &path, last, &self.state)?;
        let claims_path = self.state.join(CLAIMS);
        let claims = own_folder(
            self.volumes,
            &state,
            &self.state,
            OsStr::new(CLAIMS),
            &claims_path,
        )?;
        let lock = host_lock(self.volumes, &state, &self.state)?;
        // Under the lock: whatever an earlier command renamed into place and could not sync is made durable before
        // anything is read.
        for (folder, at) in [
            (&parent, path.as_path()),
            (&state, self.state.as_path()),
            (&claims, claims_path.as_path()),
        ] {
            self.volumes.sync_folder(folder.as_fd(), at)?;
        }
        Ok(Held {
            claims,
            claims_path,
            lock,
            volumes: self.volumes,
        })
    }
}

/// This boot's id, as the kernel names it.
pub(crate) fn boot_ok(boot: &str) -> bool {
    !boot.is_empty()
        && boot.len() <= 64
        && boot
            .bytes()
            .all(|byte| byte == b'-' || byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn boot(host: &WsHost<'_>) -> Result<String, String> {
    let text = fs::read_to_string(&host.boot)
        .map_err(|error| format!("{}: {error}", host.boot.display()))?;
    let boot = text.trim();
    if boot_ok(boot) {
        Ok(boot.to_string())
    } else {
        Err(format!(
            "{}: {boot:?} is not a boot id",
            host.boot.display()
        ))
    }
}
