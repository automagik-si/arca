//! The state folder and the host lock. Skeleton: [`WsHost::hold`] opens the walk's starting folder and checks, makes,
//! syncs and locks nothing, until its tests come.

use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::PathBuf;

use rustix::fs::{Mode, OFlags};

use super::{CLAIMS, Volumes, WsHost};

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
}

impl WsHost<'_> {
    pub fn hold(&self) -> Result<Held<'_>, String> {
        let open = || {
            rustix::fs::open(
                &self.root,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|error| format!("{}: {error}", self.root.display()))
        };
        Ok(Held {
            claims: open()?,
            claims_path: self.state.join(CLAIMS),
            lock: open()?,
            volumes: self.volumes,
        })
    }
}
