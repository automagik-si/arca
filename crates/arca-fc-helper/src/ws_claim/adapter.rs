//! The real [`Volumes`]. Skeleton: it runs nothing and touches nothing; each answer is a typed stand-in until its tests
//! come.

use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};

use super::{BLOCKS, Drained, ImageInfo, Pin, RBD_DEVICES, RBD_REMOVE, Refusal, Volumes, Watch};

/// What a path is, following links: the device number of a block device, `None` for anything else.
pub type BlockOf = fn(&Path) -> std::io::Result<Option<u64>>;

pub fn block_of(_path: &Path) -> std::io::Result<Option<u64>> {
    Ok(None)
}

/// The real [`Volumes`].
pub struct RbdTool {
    pub program: PathBuf,
    pub devices: PathBuf,
    pub blocks: PathBuf,
    pub dev: PathBuf,
    pub proc: PathBuf,
    pub remove: PathBuf,
    /// What an open file is, for the holder scan.
    pub block_of: BlockOf,
}

pub fn scan_processes(_proc: &Path, _device: u64, _block_of: BlockOf) -> Result<Vec<u32>, String> {
    Ok(Vec::new())
}

impl RbdTool {
    pub fn host() -> Self {
        Self {
            program: PathBuf::from("rbd"),
            devices: PathBuf::from(RBD_DEVICES),
            blocks: PathBuf::from(BLOCKS),
            dev: PathBuf::from("/dev"),
            proc: PathBuf::from("/proc"),
            remove: PathBuf::from(RBD_REMOVE),
            block_of,
        }
    }

    pub fn holders(&self, _id: u32) -> Result<Vec<u32>, String> {
        Ok(Vec::new())
    }
}

/// A listener that hears nothing.
struct Quiet;

impl Watch for Quiet {
    fn drain(&mut self) -> Result<Drained, String> {
        Ok(Drained::default())
    }
}

impl Volumes for RbdTool {
    fn info(&self, _image: &str) -> Result<ImageInfo, String> {
        Ok(ImageInfo {
            id: String::new(),
            features: Vec::new(),
        })
    }

    fn enable_exclusive_lock(&self, _image: &str) -> Result<(), String> {
        Ok(())
    }

    fn map(&self, _image: &str, _token: &str, _lock: BorrowedFd<'_>) -> Result<(), String> {
        Ok(())
    }

    fn pin(&self, id: u32) -> Result<Pin, String> {
        Err(format!("/dev/rbd{id}: no such device"))
    }

    fn watch(&self) -> Result<Box<dyn Watch + '_>, String> {
        Ok(Box::new(Quiet))
    }

    fn remove(&self, _id: u32) -> Result<(), Refusal> {
        Ok(())
    }

    fn busy_report(&self, _id: u32) -> String {
        String::new()
    }
}
