//! A workspace's data volume on this host: the helper's claim on its krbd mapping. Six commands: `ws-map`,
//! `ws-unmap`, `ws-sweep`, `ws-release`, `ws-state` and `ws-forget`.
//!
//! **Names.** A workspace volume is the RBD image `custom_arcak-t-<tenant>_ws-<svc>-<incarnation>.block` in pool
//! `incus` with no namespace: the tenant id is 8 lowercase base32 characters, the service id 32 lowercase hex, the
//! incarnation 16 random bytes as 26 lowercase unpadded base32 characters, decoded and encoded again to the same text
//! ([`target_ok`]). `ws-map` and `ws-state` take the service id, the pool and that image: a **target**. The volume's
//! **family** is every image of the pool named `custom_<project>_ws-<svc>-<anything>.block` or
//! `custom_<project>_ws-<svc>.block`, any project: every incarnation of the service, whoever named it. The image id is
//! never an input.
//!
//! **One mapping lifetime.** The helper is the only mapper of these images on the host. It maps one with krbd
//! `--exclusive` after enabling the image's exclusive lock. Each map attempt draws a fresh 128-bit map token T and
//! passes it to the kernel as the map option `crush_location=arcaws:<T>`; the kernel keeps a mapping's option string
//! (`config_info`) from before its disk appears until the mapping is freed, so only the map that holds T made a mapping
//! holding T. A mapping's number N says where to act (the kernel reuses it at once); its disk sequence number D, never
//! repeated in a boot, says which lifetime is at N. The helper never takes N from `rbd`'s output: it finds the one
//! mapping holding T, holds its device open, and checks it under that handle before it records it.
//!
//! **The claim**, `<svc>.json` in the helper's own folder, is published (a new file, fsynced, renamed, the folder
//! synced) before the map, with T and no mapping (pending); then with the proven lifetime (bound); then with a
//! `removing` mark right before a removal. One claim per service: a claim of another incarnation of the service is that
//! service's claim all the same. A claim that cannot be read refuses every command of its service.
//!
//! **Every command holds the host lock** (`ws.lock`) throughout, `ws-state` included, and takes it before it reads
//! anything; the map's own `rbd` keeps the lock until it ends, even past the helper. Taking the lock makes the state
//! folder when it is missing and syncs it, so **`ws-state` is not read-only**: it also records a mapping it sees that
//! is not the claim's (below).
//!
//! **Fences.** What the helper cannot prove is recorded in the claim as one of three fences, each with a fresh 128-bit
//! fence token: `in_use` (the kernel refused a removal because the device is open: `ws-unmap` retries),
//! `crash_orphan` (a map interrupted, or failed after the kernel added its mapping, so the mapping holding T is the
//! map's own but was never bound: only `ws-release` with the claim's boot, generation and fence token repairs it, once
//! the caller knows no guest uses it) and `hard_anomaly` (anything the claim does not explain: every command refuses,
//! and only an operator's `ws-forget` with the fence token, once nothing of the workspace is mapped, withdraws it).
//!
//! **A removal that may not have been confirmed** (its kernel event lost or not seen, the event socket overflowed, or
//! the removal cut short by a crash, in this boot or before a reboot) is always a `hard_anomaly` with the reason
//! `removal_unconfirmed`, and every `ws-sweep` and `ws-state` answer carries its alert, "possible wrong removal", until
//! the operator forgets it: the idle mapping the kernel removed at N may not have been the workspace's own.
//!
//! **One complete, reconciled inventory** of the host's mappings governs every decision: every `rbd<N>` disk the
//! kernel lists must be listed as mapping N on the rbd bus and read whole, and the reverse; a view that is partial,
//! empty beside a listed disk, unreadable or still changing after three reads is an error, never "nothing mapped". The
//! one exception is krbd shown not loaded: no rbd bus, other buses listed, and no `rbd<N>` disk.
//!
//! **Removal** is the kernel's plain removal by number, never `force`: the kernel refuses it while anything holds the
//! device open (a process, a mount in any namespace, a device-mapper holder, the helper's own handle) and from then on
//! refuses new opens. The helper checks the one mapping right before, with the device held open, closes it, writes N,
//! and then needs the mapping gone and the kernel's own `remove` event for that lifetime.
//!
//! **What the kernel leaves open.** The removal names a number, not a lifetime. Once the helper closes its handle,
//! another root process may remove the helper's idle mapping and have the kernel give N to a new mapping before the
//! helper's write lands; the kernel then removes that one instead, if it is idle (an open one refuses). It may be
//! another image's, another tenant's. Only the end of that other map has to fit in the gap: its earlier steps (the
//! client, the pool, the image header) may already be done before N is freed, so the gap between the close and the
//! write (microseconds) bounds the kernel's step from taking the number to listing the mapping, not a whole map. The
//! helper cannot undo such a removal; it sees it only through the kernel's events (another lifetime's `remove` at N is
//! a `hard_anomaly`), and the kernel may drop events before they are sent, so it may not see it at all.
//!
//! # Transitions
//!
//! What `ws-sweep` does with a claim, by the claim on disk, its boot against this boot, the one inventory, and a
//! folder sync that fails. "T as claimed": the claim's map token held by exactly one mapping, at the claim's lifetime
//! (bound, removing or the fence's seen lifetime; any for a pending claim), of the claim's image and image id, no
//! snapshot, writable. "Not as claimed": T at another lifetime, twice, read-only or on a snapshot. "Untagged": a
//! mapping of the family or of the claim's image id without T. Hard reasons are in backquotes.
//!
//! | Claim | Boot | Nothing of the workspace | T as claimed | T not as claimed | Untagged | Unreadable inventory | Sync fails |
//! |---|---|---|---|---|---|---|---|
//! | pending | this | withdrawn | `crash_orphan` (`map_interrupted`) | hard (`token_twice`, `bad_attributes`) | hard `foreign_mapping` | error, kept | error where it writes |
//! | bound | this | hard `token_missing` | kept | hard (`wrong_lifetime`, ...) | hard `foreign_mapping` | error, kept | error where it writes |
//! | in_use | this | hard `token_missing` | kept, `ws-unmap` retries | hard (`wrong_lifetime`, ...) | hard `foreign_mapping` | error, kept | error where it writes |
//! | removing | this | hard `removal_unconfirmed`, alert | removal resumed | hard (`wrong_lifetime`, ...) | hard `foreign_mapping` | error, kept | error where it writes |
//! | crash_orphan | this | kept, `ws-release` withdraws | kept, `ws-release` removes | hard `wrong_lifetime` | hard `foreign_mapping` | error, kept | error where it writes |
//! | crash_orphan, removing | this | hard `removal_unconfirmed`, alert | kept, `ws-release` resumes | hard (`wrong_lifetime`, ...) | hard `foreign_mapping` | error, kept | error where it writes |
//! | pending, bound, in_use, crash_orphan | other | withdrawn | hard `other_boot_mapping` | hard `other_boot_mapping` | hard `other_boot_mapping` | error, kept | error where it writes |
//! | removing, crash_orphan with removing | other | hard `removal_unconfirmed`, alert | the same | the same | the same | error, kept | error where it writes |
//! | hard_anomaly | any | kept, listed (with the alert if `removal_unconfirmed`) | the same | the same | the same | the same | kept |
//! | unreadable | any | listed with its handle | the same | the same | the same | the same | kept |
//!
//! `ws-state` changes no claim but by one rule: an untagged mapping beside a claim that is not `hard_anomaly`, or a
//! mapping of the family with no claim, is recorded as a `hard_anomaly` (`foreign_mapping`, `claimless_mapping`). Its
//! `state` is `absent` only with no claim file for the service (any incarnation), the inventory read whole, and no
//! mapping of the target, the family or the claim's token; `unreadable` for a claim it cannot read; `anomaly` for a
//! `hard_anomaly` (or one just recorded); `fenced` for any other fence; `claimed` for every other claim, whatever its
//! boot. An unreadable inventory is an error.
//!
//! **Sync failures** (the last column). Every command syncs the state folder's parent, the state folder and the
//! claims' folder when it takes the lock, and the claims' folder after each claim it renames into place or withdraws
//! ([`Volumes::sync_folder`]). A sync that fails when the lock is taken is an error in every row. A sync that fails
//! later, in a cell that withdraws, fences or removes, is an error answer too: never a normal answer, never a fence
//! reported as recorded; a cell that keeps the claim writes nothing. The claim stays as the failed step left it (a
//! renamed claim is visible; the next command's sync on taking the lock makes it durable before it is read).

mod adapter;
mod answer;
mod claim;
mod host;
mod inventory;
mod map;
mod names;
mod settle;
mod sweep;
mod unmap;

use std::os::fd::{BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

pub use adapter::{BlockOf, RbdTool, block_of, scan_processes};
pub use answer::{ws_forget, ws_state};
pub use host::Held;
pub use inventory::{Mapping, inventory};
pub use map::ws_map;
pub use names::{
    Target, image_ok, in_family, map_tokens, parse_uevent, svc_ok, target_ok, token_ok,
};
pub use sweep::{ws_release, ws_sweep};
pub use unmap::ws_unmap;

/// The helper's workspace state, a folder of root's alone; its claims are in [`CLAIMS`] in it.
pub const WS_STATE: &str = "/var/lib/arca-ws";
/// In [`WS_STATE`]: the claims' folder.
pub const CLAIMS: &str = "run";
/// In [`WS_STATE`]: the lock every command holds throughout.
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
    /// Syncs `folder` (at `path`): the state folder's parent, the state folder or the claims' folder. Every folder sync
    /// of the claim goes through here.
    fn sync_folder(&self, folder: BorrowedFd<'_>, path: &Path) -> Result<(), String> {
        rustix::fs::fsync(folder).map_err(|error| format!("{}: {error}", path.display()))
    }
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
