//! A workspace's data volume on this host: the helper's claim on its krbd mapping. Six commands: `ws-map`,
//! `ws-unmap`, `ws-sweep`, `ws-release`, `ws-state` and `ws-forget`. Their interface only: each refuses until it is
//! built.

use std::os::fd::{BorrowedFd, OwnedFd};
use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;

const NOT_BUILT: &str = "the workspace volume commands are not built yet";

/// The helper's workspace state, a folder of root's alone; its claims are in [`CLAIMS`] in it.
pub const WS_STATE: &str = "/var/lib/arca-ws";
/// In [`WS_STATE`]: the claims' folder.
pub const CLAIMS: &str = "run";
/// In [`WS_STATE`]: the lock every command but `ws-state` holds throughout.
pub const WS_LOCK: &str = "ws.lock";
/// Where the kernel lists its krbd mappings, by number.
pub const RBD_DEVICES: &str = "/sys/bus/rbd/devices";
/// Where the kernel removes a krbd mapping by its number.
pub const RBD_REMOVE: &str = "/sys/bus/rbd/remove_single_major";
/// Where the kernel lists its disks by name, each with its disk sequence number (`diskseq`) and `ro`.
pub const BLOCKS: &str = "/sys/block";
/// This boot's id.
pub const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";
/// The Ceph pool a workspace volume is in, and the Ceph client the helper maps as.
pub const WS_POOL: &str = "incus";
pub const CEPH_ID: &str = "incus";
/// The longest one `rbd` run may take.
pub const RBD_WAIT: Duration = Duration::from_secs(120);
/// The longest, in seconds, the kernel waits in a map for the image's exclusive lock (Ceph breaks a dead client's lock
/// first): below [`RBD_WAIT`], and the bound on a map that outlives its helper while it keeps the host lock.
pub const LOCK_WAIT: u32 = 100;
/// The map option that carries a map token: the kernel keeps it in the mapping's `config_info` and uses a CRUSH
/// location only for reads from a replica, which a krbd map never asks for unless told to.
pub const TOKEN_OPTION: &str = "crush_location=arcaws:";
/// The kernel event socket's receive buffer.
pub const UEVENT_BUFFER: usize = 8 << 20;
fn lower_hex(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A workspace's id as the helper takes it: 32 lowercase hex digits.
pub fn svc_ok(svc: &str) -> Result<String, String> {
    if svc.len() == 32 && lower_hex(svc) {
        Ok(svc.to_string())
    } else {
        Err(format!("{svc:?} is not a workspace id"))
    }
}

/// A fence token as the helper takes it: 32 lowercase hex digits.
pub fn token_ok(token: &str) -> Result<String, String> {
    if token.len() == 32 && lower_hex(token) {
        Ok(token.to_string())
    } else {
        Err("that is not a fence token".to_string())
    }
}

/// The image of workspace `svc`'s volume, `custom_arcak-t-<tenant>_ws-<svc>.block` with a tenant id of 8 characters of
/// lowercase base32, and nothing else: no other image of the pool can be named.
pub fn image_ok(svc: &str, image: &str) -> Result<String, String> {
    let tenant = image
        .strip_prefix("custom_arcak-t-")
        .and_then(|rest| rest.strip_suffix(&format!("_ws-{svc}.block")));
    let tenant_ok = tenant.is_some_and(|id| {
        id.len() == 8
            && id
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
    });
    if tenant_ok && svc_ok(svc).is_ok() {
        Ok(image.to_string())
    } else {
        Err(format!("{image:?} is not workspace {svc}'s volume image"))
    }
}

/// What `rbd info` says of an image.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ImageInfo {
    pub id: String,
    pub features: Vec<String>,
}

/// An open handle on a mapping's block device and the disk sequence number the kernel gives for that handle. The
/// kernel refuses a plain removal of an open rbd device and keeps its number taken until the last handle is closed, so
/// while a pin is held its number names that one lifetime and no later one.
pub struct Pin {
    pub handle: OwnedFd,
    pub diskseq: u64,
}

/// Why the kernel did not remove a mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// `EBUSY`: something holds the device open.
    Busy,
    /// `ENOENT`: no mapping has that number any more.
    Gone,
    /// `EINPROGRESS`: a removal of it is already under way.
    InProgress,
    /// Anything else, with what it was.
    Failed(String),
}

/// The kernel's block disk `remove` events seen since a [`Watch`] began: each the mapping number and the disk sequence
/// number it carried (none when it carried none), and whether the socket lost events (`ENOBUFS`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Drained {
    pub removes: Vec<(u32, Option<u64>)>,
    pub overflow: bool,
}

/// A listener on the kernel's device events, opened before a removal.
pub trait Watch {
    /// Every event queued so far: everything the kernel sent before this call is in the queue.
    fn drain(&mut self) -> Result<Drained, String>;
}

/// The host's RBD steps: [`RbdTool`] is the real one; the tests give a fake one.
pub trait Volumes: Sync {
    fn info(&self, image: &str) -> Result<ImageInfo, String>;
    fn enable_exclusive_lock(&self, image: &str) -> Result<(), String>;
    /// Maps `incus/<image>` exclusively with map token `token`. The map keeps `lock`, the host lock, until it ends.
    /// What `rbd` prints is not used.
    fn map(&self, image: &str, token: &str, lock: BorrowedFd<'_>) -> Result<(), String>;
    /// Opens mapping `id`'s block device; refused unless the handle is that mapping's device.
    fn pin(&self, id: u32) -> Result<Pin, String>;
    /// Starts listening to the kernel's block disk events.
    fn watch(&self) -> Result<Box<dyn Watch + '_>, String>;
    /// Asks the kernel to remove mapping `id` (no `force`).
    fn remove(&self, id: u32) -> Result<(), Refusal>;
    /// Who seems to hold mapping `id`'s device: advice for a person, never a decision.
    fn busy_report(&self, id: u32) -> String;
}

/// The real [`Volumes`]: `rbd` as the Ceph client [`CEPH_ID`], the kernel's mapping list, `/dev` and `/proc`.
pub struct RbdTool {
    pub program: PathBuf,
    pub devices: PathBuf,
    pub blocks: PathBuf,
    pub dev: PathBuf,
    pub proc: PathBuf,
    pub remove: PathBuf,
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
        }
    }

    /// The processes, the helper aside, that hold mapping `id`'s block device open.
    pub fn holders(&self, _id: u32) -> Result<Vec<u32>, String> {
        Err(NOT_BUILT.to_string())
    }
}

impl Volumes for RbdTool {
    fn info(&self, _image: &str) -> Result<ImageInfo, String> {
        Err(NOT_BUILT.to_string())
    }

    fn enable_exclusive_lock(&self, _image: &str) -> Result<(), String> {
        Err(NOT_BUILT.to_string())
    }

    fn map(&self, _image: &str, _token: &str, _lock: BorrowedFd<'_>) -> Result<(), String> {
        Err(NOT_BUILT.to_string())
    }

    fn pin(&self, _id: u32) -> Result<Pin, String> {
        Err(NOT_BUILT.to_string())
    }

    fn watch(&self) -> Result<Box<dyn Watch + '_>, String> {
        Err(NOT_BUILT.to_string())
    }

    fn remove(&self, _id: u32) -> Result<(), Refusal> {
        Err(Refusal::Failed(NOT_BUILT.to_string()))
    }

    fn busy_report(&self, _id: u32) -> String {
        String::new()
    }
}

/// One kernel event, if it is a block disk `rbd<N>`'s `remove`: its number and disk sequence number.
pub fn parse_uevent(_message: &[u8]) -> Option<(u32, Option<u64>)> {
    None
}

/// The map tokens in a mapping's option string.
pub fn map_tokens(_config: &str) -> Vec<String> {
    Vec::new()
}

/// Where the state, the mappings and the boot id are, and who does the RBD steps.
pub struct WsHost<'a> {
    /// The folder the state folder's walk starts from, `/` on a host: it and every folder below it are checked.
    pub root: PathBuf,
    pub state: PathBuf,
    pub devices: PathBuf,
    pub blocks: PathBuf,
    pub boot: PathBuf,
    pub volumes: &'a dyn Volumes,
}

impl<'a> WsHost<'a> {
    pub fn new(volumes: &'a dyn Volumes) -> Self {
        Self {
            root: PathBuf::from("/"),
            state: PathBuf::from(WS_STATE),
            devices: PathBuf::from(RBD_DEVICES),
            blocks: PathBuf::from(BLOCKS),
            boot: PathBuf::from(BOOT_ID),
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

pub fn ws_release(
    _host: &WsHost<'_>,
    _svc: &str,
    _generation: u64,
    _token: &str,
) -> Result<String, String> {
    Err(NOT_BUILT.to_string())
}

pub fn ws_forget(_host: &WsHost<'_>, _svc: &str, _token: &str) -> Result<String, String> {
    Err(NOT_BUILT.to_string())
}

pub fn ws_sweep(_host: &WsHost<'_>) -> Result<String, String> {
    Err(NOT_BUILT.to_string())
}

pub fn ws_state(_host: &WsHost<'_>, _svc: &str) -> Result<String, String> {
    Err(NOT_BUILT.to_string())
}
