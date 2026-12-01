//! A workspace's data volume on this host: the helper's claim on its mapped RBD image (`ws-map`, `ws-unmap`,
//! `ws-sweep`).

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// The helper's workspace state, root's alone (0700).
pub const WS_STATE: &str = "/var/lib/arca-ws";
/// In [`WS_STATE`]: the claims, one `<svc>.json` per mapped (or being mapped) workspace volume.
pub const CLAIMS: &str = "run";
/// In [`WS_STATE`]: the lock every map, unmap and sweep holds throughout.
pub const WS_LOCK: &str = "ws.lock";
/// Where the host's kernel lists its krbd mappings.
pub const RBD_DEVICES: &str = "/sys/bus/rbd/devices";
/// The tool that maps and unmaps.
pub const RBD: &str = "rbd";
/// The Ceph pool a workspace volume is in, and the Ceph client the helper maps as.
pub const WS_POOL: &str = "incus";
pub const CEPH_ID: &str = "incus";
/// The longest one `rbd` call may take.
pub const RBD_WAIT: Duration = Duration::from_secs(120);

/// A workspace's id as the helper takes it: 32 lowercase hex digits.
pub fn svc_ok(svc: &str) -> Result<String, String> {
    Err(format!("{svc:?}: not built yet"))
}

/// The image of workspace `svc`'s volume: `custom_arcak-t-<tenant>_ws-<svc>.block`, nothing else.
pub fn image_ok(svc: &str, image: &str) -> Result<String, String> {
    Err(format!("{svc} {image}: not built yet"))
}

/// What `rbd info` says of an image.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ImageInfo {
    pub id: String,
    pub features: Vec<String>,
}

/// The host's RBD steps: [`RbdTool`] runs `rbd`; the tests give a fake one.
pub trait Volumes: Sync {
    fn info(&self, image: &str) -> Result<ImageInfo, String>;
    fn enable_exclusive_lock(&self, image: &str) -> Result<(), String>;
    /// Maps `incus/<image>` exclusively; the device path `rbd` printed.
    fn map(&self, image: &str) -> Result<String, String>;
    /// Unmaps `target`, an image spec or a device path.
    fn unmap(&self, target: &str) -> Result<(), String>;
    /// The processes that hold the mapping `id` (its number in [`RBD_DEVICES`]) open.
    fn holders(&self, id: &str) -> Result<Vec<u32>, String>;
}

/// The real [`Volumes`]: `rbd` as the Ceph client [`CEPH_ID`], the kernel's mapping list and `/proc`.
pub struct RbdTool {
    pub program: PathBuf,
    pub devices: PathBuf,
    pub proc: PathBuf,
}

impl RbdTool {
    pub fn host() -> Self {
        Self {
            program: PathBuf::from(RBD),
            devices: PathBuf::from(RBD_DEVICES),
            proc: PathBuf::from("/proc"),
        }
    }
}

impl Volumes for RbdTool {
    fn info(&self, _image: &str) -> Result<ImageInfo, String> {
        Err("not built yet".to_string())
    }
    fn enable_exclusive_lock(&self, _image: &str) -> Result<(), String> {
        Err("not built yet".to_string())
    }
    fn map(&self, _image: &str) -> Result<String, String> {
        Err("not built yet".to_string())
    }
    fn unmap(&self, _target: &str) -> Result<(), String> {
        Err("not built yet".to_string())
    }
    fn holders(&self, _id: &str) -> Result<Vec<u32>, String> {
        Err("not built yet".to_string())
    }
}

/// Where the claims and mappings are, and who does the RBD steps.
pub struct WsHost<'a> {
    pub state: PathBuf,
    pub devices: PathBuf,
    pub volumes: &'a dyn Volumes,
}

/// A workspace's claim on its volume's mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Claim {
    pub svc: String,
    pub generation: u64,
    pub pool: String,
    pub image: String,
    pub image_id: String,
    pub device: Option<String>,
}

/// A claim as read from its file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimRead {
    Absent,
    Claim(Claim),
    Unreadable(String),
}

pub fn read_claim(_claims: &Path, _svc: &str) -> ClaimRead {
    ClaimRead::Absent
}

pub fn ws_map(
    _host: &WsHost<'_>,
    _svc: &str,
    _generation: u64,
    _image: &str,
) -> Result<String, String> {
    Err("not built yet".to_string())
}

pub fn ws_unmap(_host: &WsHost<'_>, _svc: &str) -> Result<String, String> {
    Err("not built yet".to_string())
}

pub fn ws_sweep(_host: &WsHost<'_>) -> Result<String, String> {
    Err("not built yet".to_string())
}
