//! A workspace's data volume on this host: the helper's claim on its krbd mapping (`ws-map`, `ws-unmap`, `ws-sweep`).
//! Not built yet: every step refuses.

use std::os::fd::{BorrowedFd, OwnedFd};
use std::path::PathBuf;

/// The longest, in seconds, the kernel waits in a map for the image's exclusive lock.
pub const LOCK_WAIT: u32 = 100;

const NOT_BUILT: &str = "the workspace volume steps are not built yet";

/// What `rbd info` says of an image.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct ImageInfo {
    pub id: String,
    pub features: Vec<String>,
}

/// An open handle on a mapping's block device.
pub struct Pin(pub OwnedFd);

/// The host's RBD steps.
pub trait Volumes: Sync {
    fn info(&self, image: &str) -> Result<ImageInfo, String>;
    fn enable_exclusive_lock(&self, image: &str) -> Result<(), String>;
    fn map(&self, image: &str, lock: BorrowedFd<'_>, out: OwnedFd) -> Result<(), String>;
    fn pin(&self, id: u32) -> Result<Pin, String>;
    fn holders(&self, id: u32) -> Result<Vec<u32>, String>;
    fn remove(&self, id: u32, pin: &Pin) -> Result<(), String>;
}

/// The real [`Volumes`].
pub struct RbdTool {
    pub program: PathBuf,
    pub devices: PathBuf,
    pub dev: PathBuf,
    pub proc: PathBuf,
    pub remove: PathBuf,
}

impl RbdTool {
    pub fn host() -> Self {
        Self {
            program: PathBuf::new(),
            devices: PathBuf::new(),
            dev: PathBuf::new(),
            proc: PathBuf::new(),
            remove: PathBuf::new(),
        }
    }
}

impl Volumes for RbdTool {
    fn info(&self, _image: &str) -> Result<ImageInfo, String> {
        Err(NOT_BUILT.to_string())
    }
    fn enable_exclusive_lock(&self, _image: &str) -> Result<(), String> {
        Err(NOT_BUILT.to_string())
    }
    fn map(&self, _image: &str, _lock: BorrowedFd<'_>, _out: OwnedFd) -> Result<(), String> {
        Err(NOT_BUILT.to_string())
    }
    fn pin(&self, _id: u32) -> Result<Pin, String> {
        Err(NOT_BUILT.to_string())
    }
    fn holders(&self, _id: u32) -> Result<Vec<u32>, String> {
        Err(NOT_BUILT.to_string())
    }
    fn remove(&self, _id: u32, _pin: &Pin) -> Result<(), String> {
        Err(NOT_BUILT.to_string())
    }
}

/// Where the state, the mappings and the boot id are, and who does the RBD steps.
pub struct WsHost<'a> {
    pub state: PathBuf,
    pub devices: PathBuf,
    pub blocks: PathBuf,
    pub boot: PathBuf,
    pub volumes: &'a dyn Volumes,
}

impl<'a> WsHost<'a> {
    pub fn new(volumes: &'a dyn Volumes) -> Self {
        Self {
            state: PathBuf::new(),
            devices: PathBuf::new(),
            blocks: PathBuf::new(),
            boot: PathBuf::new(),
            volumes,
        }
    }
}

pub fn ws_map(
    _host: &WsHost<'_>,
    _svc: &str,
    _generation: u64,
    _image: &str,
) -> Result<String, String> {
    Err(NOT_BUILT.to_string())
}

pub fn ws_unmap(_host: &WsHost<'_>, _svc: &str) -> Result<String, String> {
    Err(NOT_BUILT.to_string())
}

pub fn ws_sweep(_host: &WsHost<'_>) -> Result<String, String> {
    Err(NOT_BUILT.to_string())
}
