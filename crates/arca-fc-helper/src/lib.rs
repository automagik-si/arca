//! The root helper's command set: the only things the Firecracker launcher needs root for.
//!
//! [`Command`] is the whole set. [`Command::parse`] reads one from the helper's arguments and refuses anything else
//! before any action: an unknown command, a missing or extra argument, or an argument of the wrong shape (a machine
//! name that does not start with the pool's name, a key that is not 16 hex digits, a file name with a `/`, a subnet
//! outside the private ranges, a slot the subnet does not hold). [`Command::args`] is its inverse, which the launcher
//! uses. The helper's paths and the jail's user come from its own root-owned settings file ([`Settings`]), never from
//! its arguments. [`execute`] does the work as root. The binary answers `store` before checking the jail and store
//! directories so the sampler can still locate a store that has vanished. The helper is a
//! crate of its own so the program that runs as root is small and builds static.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write as _};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

mod digest_cache;
pub mod gpu;
#[allow(unsafe_code)]
mod loop_status;
#[allow(unsafe_code)]
mod packet_socket;
pub mod raw_image;
mod shipped;
#[allow(unsafe_code)]
mod tsc;
mod workload;
pub mod workspace;
pub use workload::{WORKLOAD_DATA_DISK, WorkloadData, WorkloadImage, WorkloadImageFormat};
pub use workspace::{
    DATA_DISK, WORKSPACE_GATEWAY, WorkspaceCommand, WorkspaceNetwork, WorkspaceRule,
    shutdown_timeout, workspace_tap,
};

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use shipped::shipped;

/// Where the helper's settings are.
pub const SETTINGS_PATH: &str = "/etc/arca/firecracker.json";

/// Resolves the helper settings for its effective privilege. A root helper, including one launched via sudo,
/// always uses the system file. A directly launched unprivileged helper can select a private settings file.
pub fn settings_path(privileged: bool, override_path: Option<OsString>) -> PathBuf {
    if !privileged && let Some(path) = override_path {
        return PathBuf::from(path);
    }
    PathBuf::from(SETTINGS_PATH)
}

/// The settings override shared by the unprivileged helper and the metrics sampler.
pub fn settings_override() -> Option<OsString> {
    std::env::var_os("ARCA_FC_HELPER_SETTINGS")
}

/// The `store` reply shared by the helper and the metrics sampler.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(
    tag = "status",
    content = "store",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum HelperStore {
    Store(PathBuf),
    MissingSystemSettings,
    Unavailable,
}

impl HelperStore {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        match serde_json::from_slice(raw).ok()? {
            Self::Store(store) if !store.is_absolute() => None,
            reply => Some(reply),
        }
    }

    /// Reads just the configured store from settings, even if that directory has vanished.
    pub fn from_settings(path: &Path, contents: io::Result<Vec<u8>>) -> Self {
        match contents {
            Ok(raw) => match serde_json::from_slice::<Settings>(&raw) {
                Ok(settings) => Self::configured(settings.store),
                Err(_) => Self::Unavailable,
            },
            Err(error)
                if path == Path::new(SETTINGS_PATH) && error.kind() == io::ErrorKind::NotFound =>
            {
                Self::MissingSystemSettings
            }
            Err(_) => Self::Unavailable,
        }
    }

    fn configured(store: PathBuf) -> Self {
        if store.is_absolute() {
            Self::Store(store)
        } else {
            Self::Unavailable
        }
    }
}
/// Where the host's cgroup v2 hierarchy is mounted.
pub const CGROUPS: &str = "/sys/fs/cgroup";
/// Where the host's kernel lists its network devices, a tap among them.
pub const NET_DEVICES: &str = "/sys/class/net";
/// The tool `end` deletes a jail's tap with; a test supplies a stub of its own, as it supplies the device list.
pub const IP: &str = "ip";
/// The cgroup every jail is placed under.
pub const PARENT_CGROUP: &str = "arca-fc";
/// The most job machines one pool's subnet may hold: four hex digits in a tap's name.
pub const MAX_SLOTS: u32 = 0x1_0000;
/// Inside a jail: Firecracker's API socket, the vsock socket, the root disk, the kernel and the snapshot's files.
pub use arca_fc_api::API_SOCKET;
pub const VSOCK_SOCKET: &str = "v.sock";
pub const ROOT_DISK: &str = "rootfs.ext4";
pub const KERNEL: &str = "vmlinux";
pub const SNAPSHOT_STATE: &str = "snap.state";
pub const SNAPSHOT_MEMORY: &str = "snap.mem";
/// Beside a class's snapshot files in the store: its key and each file's size ([`class_snapshot_present`]).
pub const SNAPSHOT_MANIFEST: &str = "snapshot.json";
/// The most bytes of [`SNAPSHOT_MANIFEST`] that are read: a larger one is none of the helper's.
const MANIFEST_MAX: u64 = 64 * 1024;
/// The files a class's snapshot is made of.
pub const SNAPSHOT_FILES: [&str; 3] = [ROOT_DISK, SNAPSHOT_STATE, SNAPSHOT_MEMORY];

/// Inside a jail: Firecracker's log, a FIFO whose pipe holds at most 64 KiB and drops what does not fit (Firecracker
/// writes it without blocking), so a guest that makes Firecracker log without end fills nothing.
pub use arca_fc_api::FIRECRACKER_LOG;
/// The most of the jailer's own errors a failure message quotes.
pub const JAILER_ERRORS_MAX: usize = 64 * 1024;
/// The guest's card's MAC: every restore keeps the snapshot's. Each machine is alone on its tap, so none collide, and a
/// frame from a tap with another source is dropped.
pub const GUEST_MAC: &str = "06:00:0a:d9:00:02";
/// How many pools' jail UID ranges the helper keeps apart.
pub const POOLS: u32 = 256;
/// The jail users of one pool: one per slot of the largest subnet, a `/16`.
pub const POOL_USERS: u32 = 1 << 14;
/// How many runner jail users the helper hands out from `uidBase`.
pub const JAIL_USERS: u32 = POOLS * POOL_USERS;
/// Keep the original workspace UID reserved, then allow one UID per address in the managed /24.
const WORKSPACE_USERS: u32 = 1 << 8;
/// Where Firecracker's standard output and error go (the guest's serial console among them): nowhere on disk.
pub const JAILER_OUTPUT: &str = "/dev/null";
/// The umask the helper sets before anything else: a mode it makes is its own, never its caller's (a service manager's
/// `UMask=0077`, which sudo keeps, made the jailer's folder 0700 and closed the jails to the launcher). The jailer
/// alone runs under [`JAIL_UMASK`].
pub const HELPER_UMASK: u32 = 0o022;
/// The umask the jailer and its Firecracker run under: the sockets they make are the jail user's and the group's.
pub const JAIL_UMASK: u32 = 0o007;
/// The mode of every folder the helper makes outside a jail: the jailer's folder, the store's pool and class
/// folders, the jails' cgroups.
pub const FOLDER_MODE: u32 = 0o755;
/// A jail's folder and its `root`: root's, with the jails' group.
pub const JAIL_MODE: u32 = 0o750;
/// In the jails' folder: the file a start locks while it makes a jail's folder and takes its lock ([`new_jail`]).
pub const START_LOCK: &str = "arca-fc-start.lock";

/// Sets [`HELPER_UMASK`]: the helper's first step, before it reads or makes anything.
pub fn set_umask() {
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(HELPER_UMASK));
}

/// Makes `path` and the folders above it that are missing, and gives `path` `mode` whatever the umask.
fn folder(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt as _;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|error| format!("{}: {error}", path.display()))
}

/// Backing storage for workspace data disks managed by the helper.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkspaceStorage {
    #[default]
    Rbd,
    Local,
}

/// The helper's settings, from its root-owned file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    /// The pinned Firecracker binary.
    pub firecracker: PathBuf,
    /// The jailer of the same release.
    pub jailer: PathBuf,
    /// The jails' base folder (the jailer's `--chroot-base-dir`).
    pub jails: PathBuf,
    /// The class snapshots, `<store>/<pool>/<key>/`. On the same file system as `jails`: a job's root is a
    /// copy-on-write copy of a snapshot's and its memory file a hard link.
    pub store: PathBuf,
    /// The kernels and root files a pool names, which must be root's ([`shipped`]), and the app images Arca stores.
    pub images: PathBuf,
    #[serde(default)]
    pub workspace_storage: WorkspaceStorage,
    /// Maximum bytes accepted in one raw disk import, up to 512 GiB.
    #[serde(default)]
    pub vm_import_max_bytes: Option<u64>,
    /// Whether this machine may run GPU services: without it the helper starts none, and ends those that run.
    #[serde(default)]
    pub gpu_services: bool,
    /// The first jail user. Reserve `uidBase` through `uidBase + JAIL_USERS + WORKSPACE_USERS`
    /// for the helper, including the original workspace UID at `uidBase + JAIL_USERS`.
    pub uid_base: u32,
    pub gid: u32,
}

impl Settings {
    /// The jail, store and image folders and every folder above them: owned by root or by the helper's own user,
    /// and closed to writes by anyone else (a root-owned sticky folder such as `/tmp` aside), as the jailer's guide
    /// asks; and a jail user range clear of root and system users.
    pub fn check(&self) -> Result<(), String> {
        if self
            .vm_import_max_bytes
            .is_some_and(|bytes| !(2048..=raw_image::MAX_BYTES).contains(&bytes))
        {
            return Err("vmImportMaxBytes must be between 2048 bytes and 512 GiB".into());
        }
        let jail_users = JAIL_USERS + 1 + WORKSPACE_USERS;
        if self.uid_base < 1000
            || self
                .uid_base
                .checked_add(jail_users - 1)
                .is_none_or(|end| end > i32::MAX as u32)
        {
            return Err(format!(
                "uidBase {} leaves no room for {jail_users} jail users above the system's",
                self.uid_base
            ));
        }
        let me = rustix::process::geteuid().as_raw();
        // The jailer's own folder under `jails` holds every jail: checked too once it is there.
        let exec = self.jails.join(self.exec_name());
        let mut folders = vec![self.jails.as_path(), &self.store, &self.images];
        if fs::symlink_metadata(&exec).is_ok() {
            folders.push(&exec);
        }
        for folder in folders {
            for at in folder.ancestors() {
                only_roots(at, at != folder, me)?;
            }
        }
        Ok(())
    }

    pub fn read(path: &Path) -> Result<Self, String> {
        let text =
            fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
        serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))
    }

    /// The folder the jailer makes a jail in: `<jails>/<firecracker's file name>/<name>`; its `root` is the chroot.
    pub fn jail(&self, name: &str) -> PathBuf {
        self.jails.join(self.exec_name()).join(name)
    }

    fn exec_name(&self) -> String {
        self.firecracker
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
}

/// Refuses `folder` unless it is root's or `me`'s and closed to writes by anyone else. One that is only on the way to
/// what matters may also be a root-owned sticky folder, such as /tmp.
fn only_roots(folder: &Path, on_the_way: bool, me: u32) -> Result<(), String> {
    let meta = fs::metadata(folder).map_err(|error| format!("{}: {error}", folder.display()))?;
    if !meta.is_dir() {
        return Err(format!("{} is not a folder", folder.display()));
    }
    let (open, sticky) = (meta.mode() & 0o022 != 0, meta.mode() & 0o1000 != 0);
    if on_the_way && sticky && meta.uid() == 0 {
        return Ok(());
    }
    if open && sticky {
        let folder = folder.display();
        return Err(format!(
            "{folder} is shared with others: use another folder"
        ));
    }
    if (meta.uid() != 0 && meta.uid() != me) || open {
        let why = not_only_roots(folder);
        return Err(format!("{why}, or use another folder"));
    }
    Ok(())
}

/// Says that `path` must be root's alone, and how to make it so.
fn not_only_roots(path: &Path) -> String {
    let path = path.display();
    format!(
        "{path} must be root's (or the helper's user's), and nobody else may write it; to fix it: \
         sudo chown root:root {path} && sudo chmod go-w {path}"
    )
}

/// A pool's subnet: a private IPv4 range of `/16` to `/28`, one `/30` per job machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subnet {
    pub base: Ipv4Addr,
    pub prefix: u8,
}

impl Subnet {
    pub fn parse(text: &str) -> Result<Self, String> {
        let (ip, prefix) = text
            .split_once('/')
            .ok_or_else(|| format!("{text} is not a subnet"))?;
        let ip: Ipv4Addr = ip.parse().map_err(|_| format!("{text} is not IPv4"))?;
        let prefix: u8 = prefix
            .parse()
            .ok()
            .filter(|prefix| (16..=28).contains(prefix))
            .ok_or_else(|| format!("{text}: a pool's subnet is a /16 to a /28"))?;
        let mask = u32::MAX << (32 - u32::from(prefix));
        if u32::from(ip) & !mask != 0 {
            return Err(format!("{text} is not the start of its range"));
        }
        let private = [("10.0.0.0", 8), ("172.16.0.0", 12), ("192.168.0.0", 16)]
            .iter()
            .any(|(range, bits)| {
                let range = u32::from(range.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED));
                let range_mask = u32::MAX << (32 - bits);
                u32::from(ip) & range_mask == range && prefix >= *bits
            });
        if !private {
            return Err(format!("{text} is not inside a private range"));
        }
        Ok(Self { base: ip, prefix })
    }

    /// How many `/30`s it holds.
    pub fn slots(&self) -> u32 {
        (1u32 << (32 - u32::from(self.prefix)) >> 2).min(MAX_SLOTS)
    }

    /// The host's side of a slot's `/30`: the job machine's gateway.
    pub fn gateway(&self, slot: u32) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.base) + slot * 4 + 1)
    }

    /// The job machine's address in its slot's `/30`.
    pub fn guest(&self, slot: u32) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.base) + slot * 4 + 2)
    }
}

impl std::fmt::Display for Subnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.base, self.prefix)
    }
}

/// Maximum number of host IPv4 TCP destinations a workload pool may allow.
pub const MAX_HOST_DESTINATIONS: usize = 16;

/// One host IPv4 TCP endpoint a Firecracker workload pool may reach.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostDestination {
    pub address: Ipv4Addr,
    pub port: u16,
}

/// Returns why `destination` cannot be opened as a host destination, or `None` when it is valid.
pub fn host_destination_refusal(destination: HostDestination) -> Option<&'static str> {
    if destination.port == 0 {
        return Some("each host destination port must be a TCP port from 1 to 65535");
    }
    let octets = destination.address.octets();
    if matches!(octets, [100, 100, 100, 100 | 200]) {
        return Some("100.100.100.100 and 100.100.100.200 are never opened as host destinations");
    }
    if !matches!(
        octets,
        [10, ..] | [172, 16..=31, ..] | [192, 168, ..] | [100, 64..=127, ..]
    ) {
        return Some("each host destination address must be inside RFC 1918 or 100.64.0.0/10");
    }
    None
}

fn check_host_destinations(destinations: &[HostDestination]) -> Result<(), String> {
    if destinations.len() > MAX_HOST_DESTINATIONS {
        return Err(format!(
            "at most {MAX_HOST_DESTINATIONS} host destinations may be configured"
        ));
    }
    let mut seen = BTreeSet::new();
    for destination in destinations {
        if let Some(reason) = host_destination_refusal(*destination) {
            return Err(reason.into());
        }
        if !seen.insert(*destination) {
            return Err("duplicate host destination".into());
        }
    }
    Ok(())
}

fn parse_host_destinations(words: &[&str]) -> Result<Vec<HostDestination>, String> {
    if !words.len().is_multiple_of(2) {
        return Err("each --host flag requires an <ipv4>:<port> destination".into());
    }
    let count = words.len() / 2;
    if count > MAX_HOST_DESTINATIONS {
        return Err(format!(
            "at most {MAX_HOST_DESTINATIONS} host destinations may be configured"
        ));
    }
    let mut destinations = Vec::with_capacity(count);
    for pair in words.as_chunks::<2>().0 {
        if pair[0] != "--host" {
            return Err(format!("unexpected host destination flag {:?}", pair[0]));
        }
        let addr: SocketAddrV4 = pair[1]
            .parse()
            .map_err(|_| format!("invalid host destination {:?}", pair[1]))?;
        destinations.push(HostDestination {
            address: *addr.ip(),
            port: addr.port(),
        });
    }
    check_host_destinations(&destinations)?;
    Ok(destinations)
}

/// Seven hex digits of a pool's name hashed: its taps' and its nftables table's names carry them.
pub fn pool_tag(pool: &str) -> String {
    let digest = Sha256::digest(pool.as_bytes());
    let mut tag: String = digest
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    tag.truncate(7);
    tag
}

/// The tap of a pool's slot: `fc`, the pool's tag, the slot in four hex digits (13 characters; Linux allows 15).
pub fn tap_name(pool: &str, slot: u32) -> String {
    format!("fc{}{slot:04x}", pool_tag(pool))
}

/// The pool's nftables table.
pub fn table_name(pool: &str) -> String {
    format!("arca_fc_{}", pool_tag(pool))
}

/// Where this program is, for a start of itself. When its file was replaced while it runs, the kernel names the old one,
/// `<path> (deleted)`: the new one at that path is meant.
fn own_program() -> io::Result<PathBuf> {
    std::env::current_exe().map(in_place_of_replaced)
}

fn in_place_of_replaced(path: PathBuf) -> PathBuf {
    if path.exists() {
        return path;
    }
    match path
        .to_str()
        .and_then(|path| path.strip_suffix(" (deleted)"))
    {
        Some(replaced) => replaced.into(),
        None => path,
    }
}

/// The last word of `jail-boot` and `jail-restore` for a class whose root file must never be copied in full.
const REQUIRE_REFLINKS: &str = "--require-reflinks";

fn reflinks_ok(words: &[&str]) -> Result<bool, String> {
    match words {
        [] => Ok(false),
        [word] if *word == REQUIRE_REFLINKS => Ok(true),
        _ => Err(format!(
            "only {REQUIRE_REFLINKS} may follow a jail's UID range, not {words:?}"
        )),
    }
}

/// One command of the helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Reports the configured store without inspecting the store or the jails.
    Store,
    Workspace(WorkspaceCommand),
    /// A container with NVIDIA cards.
    Gpu(gpu::GpuCommand),
    /// The pool's nftables table and IPv4 forwarding.
    NetUp {
        pool: String,
        subnet: Subnet,
        users: u32,
    },
    /// An app pool with public DNS and HTTPS egress and replies to host connections.
    AppNetUp {
        pool: String,
        subnet: Subnet,
        users: u32,
        host_destinations: Vec<HostDestination>,
    },
    /// A CX pool may forward to its configured IPv4 destinations only.
    CxNetUp {
        pool: String,
        subnet: Subnet,
        users: u32,
        egress: Vec<Ipv4Addr>,
        dns_only: bool,
        host_destinations: Vec<HostDestination>,
    },
    /// Deletes the pool's table.
    NetDown {
        pool: String,
    },
    /// Ends jails and releases UID ranges for pools no longer configured.
    Reconcile {
        pools: Vec<String>,
    },
    /// The key of a class's snapshot, and whether the store has it.
    Key {
        pool: String,
        kernel: String,
        rootfs: String,
        cpus: u32,
        mib: u64,
        /// 16 hex digits of the launcher's own boot settings (boot arguments, machine and device settings).
        boot: String,
    },
    /// A jail booting the kernel from a copy of the root file: the boot a class's snapshot is taken from.
    JailBoot {
        pool: String,
        name: String,
        key: String,
        kernel: String,
        rootfs: String,
        subnet: Subnet,
        slot: u32,
        /// The pool's reserved jail UID range number.
        users: u32,
        /// Refuse the boot unless the class's restores can have reflinks ([`check_reflinks`]). For a class whose
        /// machines write to their root file; one that is only read may be copied in full.
        require_reflinks: bool,
    },
    /// A jail for one machine: its own copy of the class's frozen root and the snapshot's files.
    JailRestore {
        pool: String,
        name: String,
        key: String,
        subnet: Subnet,
        slot: u32,
        users: u32,
        /// Fail where the root file cannot be reflinked, and copy nothing in full.
        require_reflinks: bool,
    },
    /// Copies one unprivileged OCI build from stdin into the protected image store.
    PublishWorkloadImage(WorkloadImage),
    /// Provisions an ext4 volume under the protected pool directory.
    WorkloadVolume {
        pool: String,
        name: String,
        bytes: u64,
    },
    WorkloadVolumeRemove {
        pool: String,
        name: String,
    },
    /// Stages the OCI image and data disk before boot or snapshot load.
    JailImage {
        pool: String,
        name: String,
        image: WorkloadImage,
        data: WorkloadData,
    },
    /// Moves a snapshot jail's root file and snapshot files into the store as the class's snapshot.
    Keep {
        pool: String,
        name: String,
        key: String,
    },
    /// Deletes the pool's snapshots whose key is not one of `keys`.
    Prune {
        pool: String,
        keys: Vec<String>,
    },
    /// Kills a jail's processes, deletes its tap and its folder.
    End {
        pool: String,
        name: String,
    },
    /// The pool's jails.
    List {
        pool: String,
    },
}

fn plain(text: &str, max: usize) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !text.starts_with('-')
}

fn pool_ok(pool: &str) -> Result<String, String> {
    if plain(pool, 52) {
        Ok(pool.to_string())
    } else {
        Err(format!("{pool:?} is not a pool's name"))
    }
}

fn name_ok(pool: &str, name: &str) -> Result<String, String> {
    if plain(name, 63) && name.len() > pool.len() + 1 && name.starts_with(&format!("{pool}-")) {
        Ok(name.to_string())
    } else {
        Err(format!("{name:?} is not a machine of pool {pool}"))
    }
}

/// Validates a snapshot key for use as a single path component.
pub fn key_ok(key: &str) -> Result<String, String> {
    if key.len() == 16
        && key
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        Ok(key.to_string())
    } else {
        Err(format!("{key:?} is not a snapshot key"))
    }
}

/// The name of a file that the host's owner puts in the image folder, or of a volume: never an app image's.
fn file_ok(file: &str) -> Result<String, String> {
    if shipped::is_app_image(file) {
        return Err(format!("{file} is an app image"));
    }
    let ok = !file.is_empty()
        && file.len() <= 128
        && !file.starts_with('.')
        && file
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'));
    if ok {
        Ok(file.to_string())
    } else {
        Err(format!("{file:?} is not a file name of the image folder"))
    }
}

fn volume_ok(name: &str) -> Result<String, String> {
    file_ok(name)
        .ok()
        .filter(|name| name.ends_with(".ext4"))
        .ok_or_else(|| "invalid workload volume name".into())
}

fn volume_size(text: &str) -> Result<u64, String> {
    let bytes = number::<u64>(text, "volume size")?;
    if (16 << 20..=1 << 40).contains(&bytes) && bytes % 4096 == 0 {
        Ok(bytes)
    } else {
        Err("invalid workload volume size".into())
    }
}

fn number<T: std::str::FromStr>(text: &str, what: &str) -> Result<T, String> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("{text:?} is not a {what}"));
    }
    text.parse()
        .map_err(|_| format!("{text:?} is not a {what}"))
}

fn users_ok(text: &str) -> Result<u32, String> {
    let users: u32 = number(text, "pool UID range")?;
    if users < POOLS {
        Ok(users)
    } else {
        Err(format!("pool UID range {users} is not below {POOLS}"))
    }
}

fn slot_ok(text: &str, subnet: &Subnet) -> Result<u32, String> {
    let slot: u32 = number(text, "slot")?;
    if slot < subnet.slots() {
        Ok(slot)
    } else {
        Err(format!("slot {slot} is outside {subnet}"))
    }
}

impl Command {
    /// The command the helper's arguments name, or why they name none. Nothing is done before this answers.
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let words: Vec<&str> = args.iter().map(String::as_str).collect();
        let command = match words.as_slice() {
            ["store"] => Self::Store,
            ["gpu", rest @ ..] => Self::Gpu(gpu::GpuCommand::parse(rest)?),
            ["net-up", pool, subnet] => Self::NetUp {
                pool: pool_ok(pool)?,
                subnet: Subnet::parse(subnet)?,
                users: 0,
            },
            ["net-up", pool, subnet, users] => Self::NetUp {
                pool: pool_ok(pool)?,
                subnet: Subnet::parse(subnet)?,
                users: users_ok(users)?,
            },
            ["app-net-up", pool, subnet, users, rest @ ..] => Self::AppNetUp {
                pool: pool_ok(pool)?,
                subnet: Subnet::parse(subnet)?,
                users: users_ok(users)?,
                host_destinations: parse_host_destinations(rest)?,
            },
            [
                mode @ ("cx-net-up" | "function-net-up"),
                pool,
                subnet,
                users,
                rest @ ..,
            ] => {
                let (egress_words, host_words) = match rest.iter().position(|w| *w == "--host") {
                    Some(i) => rest.split_at(i),
                    None => (rest, &[][..]),
                };
                if egress_words.len() > 64 {
                    return Err("at most 64 CX IPv4 destinations may be configured".into());
                }
                let host_destinations = parse_host_destinations(host_words)?;
                let dns_only = *mode == "function-net-up";
                if dns_only && !host_destinations.is_empty() {
                    return Err("function pools cannot configure host destinations".into());
                }
                Self::CxNetUp {
                    pool: pool_ok(pool)?,
                    subnet: Subnet::parse(subnet)?,
                    users: users_ok(users)?,
                    dns_only,
                    egress: egress_words
                        .iter()
                        .map(|ip| ip.parse().map_err(|_| "invalid CX IPv4 destination"))
                        .collect::<Result<_, _>>()?,
                    host_destinations,
                }
            }
            ["net-down", pool] => Self::NetDown {
                pool: pool_ok(pool)?,
            },
            ["reconcile", pools @ ..] => Self::Reconcile {
                pools: pools
                    .iter()
                    .map(|pool| pool_ok(pool))
                    .collect::<Result<_, _>>()?,
            },
            ["key", pool, kernel, rootfs, cpus, mib, boot] => {
                let cpus: u32 = number(cpus, "CPU count")?;
                let mib: u64 = number(mib, "memory size")?;
                if cpus == 0 || cpus > 32 || (cpus > 1 && cpus % 2 == 1) || mib < 128 {
                    return Err(
                        "a class has 1 or an even number of CPUs up to 32, and 128 MiB or more"
                            .to_string(),
                    );
                }
                Self::Key {
                    pool: pool_ok(pool)?,
                    kernel: file_ok(kernel)?,
                    rootfs: file_ok(rootfs)?,
                    cpus,
                    mib,
                    boot: key_ok(boot)?,
                }
            }
            [
                "jail-boot",
                pool,
                name,
                key,
                kernel,
                rootfs,
                subnet,
                slot,
                users,
                rest @ ..,
            ] => {
                let subnet = Subnet::parse(subnet)?;
                Self::JailBoot {
                    pool: pool_ok(pool)?,
                    name: name_ok(pool, name)?,
                    key: key_ok(key)?,
                    kernel: file_ok(kernel)?,
                    rootfs: file_ok(rootfs)?,
                    slot: slot_ok(slot, &subnet)?,
                    users: users_ok(users)?,
                    subnet,
                    require_reflinks: reflinks_ok(rest)?,
                }
            }
            [
                "jail-restore",
                pool,
                name,
                key,
                subnet,
                slot,
                users,
                rest @ ..,
            ] => {
                let subnet = Subnet::parse(subnet)?;
                Self::JailRestore {
                    pool: pool_ok(pool)?,
                    name: name_ok(pool, name)?,
                    key: key_ok(key)?,
                    slot: slot_ok(slot, &subnet)?,
                    users: users_ok(users)?,
                    subnet,
                    require_reflinks: reflinks_ok(rest)?,
                }
            }
            ["publish-workload-image", image] => {
                Self::PublishWorkloadImage(WorkloadImage::parse(image)?)
            }
            ["workload-volume", pool, name, bytes] => Self::WorkloadVolume {
                pool: pool_ok(pool)?,
                name: volume_ok(name)?,
                bytes: volume_size(bytes)?,
            },
            ["workload-volume-remove", pool, name] => Self::WorkloadVolumeRemove {
                pool: pool_ok(pool)?,
                name: volume_ok(name)?,
            },
            ["jail-image", pool, name, image, data_kind, data_name] => Self::JailImage {
                pool: pool_ok(pool)?,
                name: name_ok(pool, name)?,
                image: WorkloadImage::parse(image)?,
                data: WorkloadData::parse(data_kind, data_name)?,
            },
            ["keep", pool, name, key] => Self::Keep {
                pool: pool_ok(pool)?,
                name: name_ok(pool, name)?,
                key: key_ok(key)?,
            },
            ["prune", pool, keys @ ..] => Self::Prune {
                pool: pool_ok(pool)?,
                keys: keys
                    .iter()
                    .map(|key| key_ok(key))
                    .collect::<Result<_, _>>()?,
            },
            ["end", pool, name] => Self::End {
                pool: pool_ok(pool)?,
                name: name_ok(pool, name)?,
            },
            ["list", pool] => Self::List {
                pool: pool_ok(pool)?,
            },
            ["workspace", rest @ ..] => Self::Workspace(WorkspaceCommand::parse(rest)?),
            [] => return Err("no command".to_string()),
            [word, ..] => {
                return Err(format!(
                    "{word:?} with {} argument(s) is not a command of the helper",
                    words.len() - 1
                ));
            }
        };
        Ok(command)
    }

    /// The helper's arguments for this command: `parse` reads them back to the same command.
    pub fn args(&self) -> Vec<String> {
        let words: Vec<String> = match self {
            Self::Store => vec!["store".into()],
            Self::Gpu(command) => command.args(),
            Self::Workspace(command) => {
                let mut words = vec!["workspace".into()];
                words.extend(command.args());
                words
            }
            Self::NetUp {
                pool,
                subnet,
                users,
            } => {
                let mut words = vec!["net-up".into(), pool.clone(), subnet.to_string()];
                if *users != 0 {
                    words.push(users.to_string());
                }
                words
            }
            Self::AppNetUp {
                pool,
                subnet,
                users,
                host_destinations,
            } => {
                let mut words = vec![
                    "app-net-up".into(),
                    pool.clone(),
                    subnet.to_string(),
                    users.to_string(),
                ];
                for dest in host_destinations {
                    words.push("--host".into());
                    words.push(format!("{}:{}", dest.address, dest.port));
                }
                words
            }
            Self::CxNetUp {
                pool,
                subnet,
                users,
                egress,
                dns_only,
                host_destinations,
            } => {
                let mode = if *dns_only {
                    "function-net-up"
                } else {
                    "cx-net-up"
                };
                let mut words = vec![
                    mode.into(),
                    pool.clone(),
                    subnet.to_string(),
                    users.to_string(),
                ];
                words.extend(egress.iter().map(ToString::to_string));
                for dest in host_destinations {
                    words.push("--host".into());
                    words.push(format!("{}:{}", dest.address, dest.port));
                }
                words
            }
            Self::NetDown { pool } => vec!["net-down".into(), pool.clone()],
            Self::Reconcile { pools } => {
                let mut words = vec!["reconcile".into()];
                words.extend(pools.iter().cloned());
                words
            }
            Self::Key {
                pool,
                kernel,
                rootfs,
                cpus,
                mib,
                boot,
            } => vec![
                "key".into(),
                pool.clone(),
                kernel.clone(),
                rootfs.clone(),
                cpus.to_string(),
                mib.to_string(),
                boot.clone(),
            ],
            Self::JailBoot {
                pool,
                name,
                key,
                kernel,
                rootfs,
                subnet,
                slot,
                users,
                require_reflinks,
            } => {
                let mut words = vec![
                    "jail-boot".into(),
                    pool.clone(),
                    name.clone(),
                    key.clone(),
                    kernel.clone(),
                    rootfs.clone(),
                    subnet.to_string(),
                    slot.to_string(),
                    users.to_string(),
                ];
                words.extend(require_reflinks.then(|| REQUIRE_REFLINKS.into()));
                words
            }
            Self::JailRestore {
                pool,
                name,
                key,
                subnet,
                slot,
                users,
                require_reflinks,
            } => {
                let mut words = vec![
                    "jail-restore".into(),
                    pool.clone(),
                    name.clone(),
                    key.clone(),
                    subnet.to_string(),
                    slot.to_string(),
                    users.to_string(),
                ];
                words.extend(require_reflinks.then(|| REQUIRE_REFLINKS.into()));
                words
            }
            Self::PublishWorkloadImage(image) => {
                vec!["publish-workload-image".into(), image.name().into()]
            }
            Self::WorkloadVolume { pool, name, bytes } => vec![
                "workload-volume".into(),
                pool.clone(),
                name.clone(),
                bytes.to_string(),
            ],
            Self::WorkloadVolumeRemove { pool, name } => {
                vec!["workload-volume-remove".into(), pool.clone(), name.clone()]
            }
            Self::JailImage {
                pool,
                name,
                image,
                data,
            } => {
                let (kind, disk) = data.words();
                vec![
                    "jail-image".into(),
                    pool.clone(),
                    name.clone(),
                    image.name().into(),
                    kind.into(),
                    disk.into(),
                ]
            }
            Self::Keep { pool, name, key } => {
                vec!["keep".into(), pool.clone(), name.clone(), key.clone()]
            }
            Self::Prune { pool, keys } => {
                let mut words = vec!["prune".into(), pool.clone()];
                words.extend(keys.iter().cloned());
                words
            }
            Self::End { pool, name } => vec!["end".into(), pool.clone(), name.clone()],
            Self::List { pool } => vec!["list".into(), pool.clone()],
        };
        words
    }
}

/// The nftables rules of a pool: the job machines' egress-only rules (`docs/RUNNERS.md`). A packet from a tap whose
/// source MAC or address is not the one its machine was given, or any IPv6, is dropped before anything else sees it.
pub fn nft_rules(pool: &str, subnet: &Subnet) -> String {
    pool_rules(pool, subnet, PoolNetwork::Runner)
}

enum PoolNetwork<'a> {
    Runner,
    App {
        host_destinations: &'a [HostDestination],
    },
    Cx {
        egress: &'a [Ipv4Addr],
        dns_only: bool,
        host_destinations: &'a [HostDestination],
    },
}

fn pool_rules(pool: &str, subnet: &Subnet, network: PoolNetwork<'_>) -> String {
    const BLOCKED_DESTINATIONS: &str = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, \
        169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4";
    // The remaining special-use ranges excluded by the workload pool's public DNS check.
    const APP_BLOCKED_DESTINATIONS: &str = "192.0.0.0-192.0.0.8, 192.0.0.11-192.0.0.255, \
        192.0.2.0/24, 192.88.99.0/24, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24";
    let table = table_name(pool);
    let taps = format!("fc{}*", pool_tag(pool));
    let given = (0..subnet.slots())
        .map(|slot| format!("\"{}\" . {}", tap_name(pool, slot), subnet.guest(slot)))
        .collect::<Vec<_>>()
        .join(", ");
    let (forward, host_destinations) = match network {
        PoolNetwork::Runner => (
            format!(
                "\x20   iifname \"{taps}\" ip daddr {{ {BLOCKED_DESTINATIONS} }} drop\n\
             \x20   iifname \"{taps}\" accept\n\
"
            ),
            &[][..],
        ),
        PoolNetwork::App { host_destinations } => (
            format!(
                "\x20   iifname \"{taps}\" ip daddr {{ {BLOCKED_DESTINATIONS}, {APP_BLOCKED_DESTINATIONS} }} drop\n\
             \x20   iifname \"{taps}\" meta l4proto {{ udp, tcp }} th dport 53 accept\n\
             \x20   iifname \"{taps}\" tcp dport 443 accept\n\
             \x20   iifname \"{taps}\" drop\n\
"
            ),
            host_destinations,
        ),
        PoolNetwork::Cx {
            egress,
            dns_only,
            host_destinations,
        } => {
            let mut rules = String::new();
            if !egress.is_empty() {
                let ips = egress
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                let ports = if dns_only {
                    " meta l4proto { udp, tcp } th dport 53"
                } else {
                    ""
                };
                rules.push_str(&format!(
                    "  iifname \"{taps}\" ip daddr {{ {ips} }}{ports} accept\n"
                ));
            }
            rules.push_str(&format!("  iifname \"{taps}\" drop\n"));
            let host_destinations = if dns_only { &[][..] } else { host_destinations };
            (rules, host_destinations)
        }
    };
    let host_reply = if matches!(network, PoolNetwork::Runner) {
        String::new()
    } else {
        format!("  iifname \"{taps}\" ct state established,related accept\n")
    };
    let mut host_allow = String::new();
    let sorted: BTreeSet<HostDestination> = host_destinations.iter().copied().collect();
    for dest in sorted {
        host_allow.push_str(&format!(
            "    iifname \"{taps}\" ip daddr {} tcp dport {} accept\n",
            dest.address, dest.port
        ));
    }
    format!(
        "table inet {table} {{}}\n\
         delete table inet {table}\n\
         table inet {table} {{\n\
         \x20 chain guard {{ type filter hook prerouting priority -300; policy accept;\n\
         \x20   iifname \"{taps}\" meta nfproto ipv6 drop\n\
         \x20   iifname \"{taps}\" ether saddr != {GUEST_MAC} drop\n\
         \x20   iifname \"{taps}\" iifname . ip saddr != {{ {given} }} drop\n\
         \x20 }}\n\
         \x20 chain input {{ type filter hook input priority -10; policy accept;\n\
         {host_reply}\
         {host_allow}\
         \x20   iifname \"{taps}\" drop\n\
         \x20 }}\n\
         \x20 chain forward {{ type filter hook forward priority -10; policy accept;\n\
         \x20   iifname \"{taps}\" meta nfproto ipv6 drop\n\
         {forward}\
         \x20   oifname \"{taps}\" ct state established,related accept\n\
         \x20   oifname \"{taps}\" drop\n\
         \x20 }}\n\
         \x20 chain postrouting {{ type nat hook postrouting priority 100; policy accept;\n\
         \x20   ip saddr {subnet} oifname != \"{taps}\" masquerade\n\
         \x20 }}\n\
         }}\n"
    )
}

fn sh(program: &str, args: &[&str]) -> Result<(), String> {
    let output = std::process::Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("{program}: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn capture(program: &str, args: &[&str]) -> Result<String, String> {
    let output = std::process::Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("{program}: {error}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn with_input(program: &str, args: &[&str], input: &str) -> Result<(), String> {
    use std::io::Write as _;
    let mut child = std::process::Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{program}: {error}"))?;
    child
        .stdin
        .take()
        .ok_or("no stdin")?
        .write_all(input.as_bytes())
        .map_err(|error| format!("{program}: {error}"))?;
    let output = child
        .wait_with_output()
        .map_err(|error| format!("{program}: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{program}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

/// What a class's snapshot is made from and restored on: a change to any of it makes a new snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInputs {
    /// The SHA-256 digests of the Firecracker binary, the kernel file and the root file.
    pub firecracker: String,
    pub kernel: String,
    pub rootfs: String,
    pub cpus: u32,
    pub mib: u64,
    /// The host kernel's release.
    pub host_kernel: String,
    /// The host CPU as Firecracker's snapshots depend on it: vendor, family, model, stepping, microcode, flags.
    pub cpu: String,
    /// The launcher's own boot settings, as it hashed them.
    pub boot: String,
}

/// The full content digest of the inputs to a Firecracker snapshot.
pub fn key_digest(inputs: &KeyInputs) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"arca-fc-snapshot/2\n");
    hash.update(format!("{} {}\n", inputs.cpus, inputs.mib).as_bytes());
    for line in [
        &inputs.firecracker,
        &inputs.kernel,
        &inputs.rootfs,
        &inputs.host_kernel,
        &inputs.cpu,
        &inputs.boot,
    ] {
        hash.update(line.len().to_string().as_bytes());
        hash.update(b":");
        hash.update(line.as_bytes());
        hash.update(b"\n");
    }
    hash.finalize().into()
}

/// The key of a class's snapshot in the helper's existing 16-hex-digit protocol.
pub fn key_of(inputs: &KeyInputs) -> String {
    key_digest(inputs)
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The host CPU's lines that matter to a snapshot, from `/proc/cpuinfo`'s first processor.
pub fn host_cpu(cpuinfo: &str) -> String {
    const KEPT: [&str; 7] = [
        "vendor_id",
        "cpu family",
        "model",
        "model name",
        "stepping",
        "microcode",
        "flags",
    ];
    let first = cpuinfo.split("\n\n").next().unwrap_or_default();
    first
        .lines()
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            let name = name.trim();
            KEPT.contains(&name).then(|| {
                format!(
                    "{name}: {}",
                    value.split_whitespace().collect::<Vec<_>>().join(" ")
                )
            })
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The key inputs of a class on this host.
pub fn key_inputs(
    settings: &Settings,
    kernel: &str,
    rootfs: &str,
    cpus: u32,
    mib: u64,
    boot: &str,
) -> Result<KeyInputs, String> {
    let mut cache = digest_cache::DigestCache::open(&settings.store);
    let firecracker = cache.stamp(&settings.firecracker)?;
    let kernel = cache.stamp(&shipped(settings, kernel)?)?;
    let rootfs = cache.stamp(&shipped(settings, rootfs)?)?;
    cache.save();
    Ok(KeyInputs {
        firecracker,
        kernel,
        rootfs,
        cpus,
        mib,
        host_kernel: fs::read_to_string("/proc/sys/kernel/osrelease")
            .map_err(|error| format!("the host kernel's release: {error}"))?
            .trim()
            .to_string(),
        cpu: host_cpu(
            &fs::read_to_string("/proc/cpuinfo")
                .map_err(|error| format!("the host CPU: {error}"))?,
        ),
        boot: boot.to_string(),
    })
}

/// What on this host would drop the packets the pool's taps forward, from `nft -j list chains`: a forward chain of
/// another table whose policy is drop, and firewalld's own. Empty when nothing would.
pub fn forward_blockers(chains: &str, own_table: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(chains) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    let mut firewalld = false;
    for item in value["nftables"].as_array().into_iter().flatten() {
        let chain = &item["chain"];
        let (Some(family), Some(table), Some(name)) = (
            chain["family"].as_str(),
            chain["table"].as_str(),
            chain["name"].as_str(),
        ) else {
            continue;
        };
        if table == own_table || chain["hook"].as_str() != Some("forward") {
            continue;
        }
        if table == "firewalld" {
            if !firewalld {
                firewalld = true;
                found.push(format!(
                    "firewalld filters forwarding (table {family} {table}, chain {name})"
                ));
            }
        } else if chain["policy"].as_str() == Some("drop") {
            found.push(format!(
                "table {family} {table}, chain {name}, drops forwarded packets by default"
            ));
        }
    }
    found
}

/// The user a jail runs as: `uidBase`, plus the pool's range number times [`POOL_USERS`], plus the slot, so no two job
/// machines on the host share one whatever their pools' subnets.
pub fn jail_uid(settings: &Settings, users: u32, slot: u32) -> u32 {
    settings.uid_base + users * POOL_USERS + slot
}

/// Copies `from` to `to` copy-on-write when the file system can (a reflink: no block is copied), else in full, and
/// gives the copy `mode` once it is complete. `true` when it was a reflink. Until then it is 0600, its owner's alone,
/// so no one opens it partly filled or with more than its final mode; a copy that fails is removed.
pub fn clone_file(from: &Path, to: &Path, mode: u32) -> Result<bool, String> {
    copy_file(from, to, mode, true)
}

/// As [`clone_file`], but only as a reflink: where the file system makes none this fails and copies nothing. A job's
/// root file can be 100 GiB, and a full copy of it for every job would fill the disk and stall the host.
pub fn reflink_file(from: &Path, to: &Path, mode: u32) -> Result<(), String> {
    copy_file(from, to, mode, false).map(|_| ())
}

fn copy_file(from: &Path, to: &Path, mode: u32, in_full: bool) -> Result<bool, String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let source = fs::File::open(from).map_err(|error| format!("{}: {error}", from.display()))?;
    let target = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(to)
        .map_err(|error| format!("{}: {error}", to.display()))?;
    let cloned = rustix::fs::ioctl_ficlone(&target, &source);
    let reflink = cloned.is_ok();
    // In full, into the same file, when it was no reflink; then the mode, whatever the umask and never the source's.
    let filled = match cloned {
        Ok(()) => Ok(0),
        Err(_) if in_full => std::io::copy(&mut &source, &mut &target),
        Err(error) => Err(io::Error::other(format!(
            "no copy-on-write copy of {} could be made ({error}), and it is not copied in full: the jails and the \
             snapshot store must be on one file system with reflinks (XFS or btrfs)",
            from.display()
        ))),
    }
    .and_then(|_| target.set_permissions(fs::Permissions::from_mode(mode)));
    if let Err(error) = filled {
        let why = format!("{}: {error}", to.display());
        return Err(match fs::remove_file(to) {
            Ok(()) => why,
            Err(error) => format!("{why}; removing it: {error}"),
        });
    }
    Ok(reflink)
}

fn link_or_clone(from: &Path, to: &Path) -> Result<(), String> {
    if fs::hard_link(from, to).is_ok() {
        return Ok(());
    }
    clone_file(from, to, 0o644).map(|_| ())
}

/// Gives a jail a class's snapshot files: its own copy of the root file, and the state and memory files, which every
/// machine of the class shares. `true` when the root file is a reflink. With `require_reflinks` nothing is ever copied
/// in full; without it, what the file system cannot reflink or link is.
fn install_snapshot(class: &Path, root: &Path, require_reflinks: bool) -> Result<bool, String> {
    let (image, disk) = (class.join(ROOT_DISK), root.join(ROOT_DISK));
    let reflink = if require_reflinks {
        reflink_file(&image, &disk, 0o600).map(|()| true)
    } else {
        clone_file(&image, &disk, 0o600)
    }?;
    for file in [SNAPSHOT_STATE, SNAPSHOT_MEMORY] {
        let (from, to) = (class.join(file), root.join(file));
        if !require_reflinks {
            link_or_clone(&from, &to)?;
        } else if fs::hard_link(&from, &to).is_err() {
            reflink_file(&from, &to, 0o644)?;
        }
    }
    Ok(reflink)
}

/// Fails unless a restore can reflink a snapshot of `store` into a jail of `jails`: the two are on one file system,
/// and it makes reflinks, tried on a small file in `jails`. A class whose machines could not be restored is refused
/// before a jail is made for it, its root file copied and its memory written.
fn check_reflinks(store: &Path, jails: &Path) -> Result<(), String> {
    let device = |folder: &Path| {
        fs::metadata(folder)
            .map(|meta| meta.dev())
            .map_err(|error| format!("{}: {error}", folder.display()))
    };
    one_file_system((store, device(store)?), (jails, device(jails)?))?;
    probe_reflinks(jails)
}

/// Fails unless the snapshot store and the jails' folder, each with its device number, are on one file system.
fn one_file_system(store: (&Path, u64), jails: (&Path, u64)) -> Result<(), String> {
    if store.1 == jails.1 {
        return Ok(());
    }
    Err(format!(
        "the snapshot store (`store`, {}) and the jails (`jails`, {}) are on different file systems: they must be on \
         one file system with reflinks (XFS or btrfs)",
        store.0.display(),
        jails.0.display()
    ))
}

/// Fails unless a file in `folder` can be reflinked. The two files it tries that on are named for this process, and
/// are gone when it returns.
fn probe_reflinks(folder: &Path) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let probe = folder.join(format!("arca-fc-reflink-{}", std::process::id()));
    let copy = probe.with_extension("copy");
    let clear = || {
        [&copy, &probe]
            .into_iter()
            .try_for_each(|made| match fs::remove_file(made) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    Err(format!("{}: {error}", made.display()))
                }
                _ => Ok(()),
            })
    };
    // A helper killed here before it cleared its files had this process's number, and is gone.
    clear()?;
    let checked = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&probe)
        .and_then(|mut file| file.write_all(&[1; 4096]))
        .map_err(|error| format!("{}: {error}", probe.display()))
        .and_then(|()| reflink_file(&probe, &copy, 0o600));
    match (checked, clear()) {
        (Err(why), Err(left)) => Err(format!("{why}; removing the files of the check: {left}")),
        (checked, cleared) => checked.and(cleared),
    }
}

fn sync(path: &Path) -> Result<(), String> {
    fs::File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(|error| format!("syncing {}: {error}", path.display()))
}

fn chown(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
    std::os::unix::fs::chown(path, Some(uid), Some(gid))
        .map_err(|error| format!("{}: {error}", path.display()))
}

fn cgroup(cgroups: &Path, name: &str) -> PathBuf {
    cgroups.join(PARENT_CGROUP).join(name)
}

/// Makes the tap of a new jail with the tool `ip` ([`IP`]).
fn make_tap(ip: &str, jail: &NewJail<'_>, uid: u32, gid: u32) -> Result<(), String> {
    let tap = tap_name(jail.pool, jail.slot);
    let _ = sh(ip, &["link", "del", &tap]);
    add_tap(ip, &tap, uid, gid)?;
    sh(
        ip,
        &[
            "addr",
            "add",
            &format!("{}/30", jail.subnet.gateway(jail.slot)),
            "dev",
            &tap,
        ],
    )?;
    sh(ip, &["link", "set", &tap, "up"])
}

fn add_tap(ip: &str, tap: &str, uid: u32, gid: u32) -> Result<(), String> {
    let (uid, gid) = (uid.to_string(), gid.to_string());
    sh(
        ip,
        &[
            "tuntap", "add", "dev", tap, "mode", "tap", "user", &uid, "group", &gid,
        ],
    )?;
    let _ = fs::write(format!("/proc/sys/net/ipv6/conf/{tap}/disable_ipv6"), "1");
    Ok(())
}

/// The jailer's command for a jail whose files are in place.
pub fn jailer_command(
    settings: &Settings,
    name: &str,
    uid: u32,
) -> Result<std::process::Command, String> {
    jailer_output(settings, name, uid, None)
}

fn jailer_output(
    settings: &Settings,
    name: &str,
    uid: u32,
    console: Option<Stdio>,
) -> Result<std::process::Command, String> {
    // The jailer's own errors go to the helper (`run_jailer`, capped). With `--daemonize` the jailer gives Firecracker
    // /dev/null for all three, so a serial console the guest turned on is written nowhere; Firecracker's log goes to
    // the jail's FIFO, which holds at most a pipe's 64 KiB.
    let output = fs::OpenOptions::new()
        .write(true)
        .open(JAILER_OUTPUT)
        .map_err(|error| format!("{JAILER_OUTPUT}: {error}"))?;
    let mut jailer = std::process::Command::new(&settings.jailer);
    jailer
        .args(["--id", name])
        .arg("--exec-file")
        .arg(&settings.firecracker)
        .args([
            "--uid",
            &uid.to_string(),
            "--gid",
            &settings.gid.to_string(),
        ])
        .arg("--chroot-base-dir")
        .arg(&settings.jails)
        .args([
            "--cgroup-version",
            "2",
            // jailer v1.18, cgroup v2 and no `--cgroup`: it writes its own pid into `<parent-cgroup>/cgroup.procs`
            // when that folder exists (src/jailer/src/env.rs, `Env::new`), so the parent named is the jail's own
            // cgroup, which `start_jail` makes. `arca-fc` alone put every jail's Firecracker in `arca-fc` itself.
            "--parent-cgroup",
            &format!("{PARENT_CGROUP}/{name}"),
            "--new-pid-ns",
        ]);
    if console.is_none() {
        jailer.arg("--daemonize");
    }
    jailer
        .args([
            "--",
            "--api-sock",
            &format!("/{API_SOCKET}"),
            "--log-path",
            &format!("/{FIRECRACKER_LOG}"),
            "--level",
            "Warning",
        ])
        .stdin(Stdio::null())
        .stdout(console.unwrap_or_else(|| Stdio::from(output)))
        .stderr(Stdio::piped())
        .process_group(0);
    Ok(jailer)
}

/// Starts the jailer on a jail whose files are in place, in the jail's own cgroup `arca-fc/<name>`, made first: the
/// jailer joins it only when it is there. Its caller made the jail for `pool` and holds its lock ([`lock_jail`]). The
/// placement is verified:
/// once the jailer has exited, the cgroup must hold the jail's Firecracker. From the jailer's spawn on, any failure (the
/// jailer's own, a cgroup that holds nothing or cannot be read, a root that cannot be given its mode) ends the jail
/// under that lock, as `end` does, and the start fails naming it, and the end's failure too when there is one.
pub fn start_jail(
    settings: &Settings,
    cgroups: &Path,
    net: &Path,
    ip: &str,
    pool: &str,
    name: &str,
    uid: u32,
) -> Result<(), String> {
    start_jail_with_console(settings, cgroups, net, ip, pool, name, uid, None)
}

#[allow(clippy::too_many_arguments)]
fn start_jail_with_console(
    settings: &Settings,
    cgroups: &Path,
    net: &Path,
    ip: &str,
    pool: &str,
    name: &str,
    uid: u32,
    imported: Option<(&str, u64)>,
) -> Result<(), String> {
    folder(&cgroups.join(PARENT_CGROUP), FOLDER_MODE)?;
    let group = cgroup(cgroups, name);
    if pool == workspace::MARK {
        workspace::enable_memory(cgroups)?;
    }
    folder(&group, FOLDER_MODE)?;
    if pool == workspace::MARK {
        fs::write(
            group.join("memory.max"),
            ((imported.map_or(4096, |(_, mib)| mib) + 1024) << 20).to_string(),
        )
        .map_err(|error| format!("workspace cgroup memory limit: {error}"))?;
    }
    let left = procs(&group)?;
    if !left.is_empty() {
        return Err(format!(
            "the cgroup {} holds processes already: {}",
            group.display(),
            pids(&left)
        ));
    }
    let command = match imported {
        Some((id, _)) => jailer_output(
            settings,
            name,
            uid,
            Some(workspace::serial::output(settings, id, uid)?),
        )?,
        None => jailer_command(settings, name, uid)?,
    };
    // The jail's sockets are made by Firecracker under this mask: its user and the jails' group only. The jailer
    // inherits it when it is spawned; the helper's own mask is put back once it has run, on every path.
    let previous = rustix::process::umask(rustix::fs::Mode::from_raw_mode(JAIL_UMASK));
    let started = run_jailer(command);
    rustix::process::umask(previous);
    let placed = started.and_then(|()| {
        if procs(&group)?.is_empty() {
            return Err(format!(
                "the jailer left the jail {name}'s cgroup empty: {}{}",
                group.join("cgroup.procs").display(),
                jailer_pid(settings, name)
            ));
        }
        open_root(&settings.jail(name).join("root"))
    });
    let Err(why) = placed else {
        return Ok(());
    };
    // The start made this jail for `pool` and holds its lock: the rollback needs no second read of its mark.
    Err(match end_locked(settings, cgroups, net, ip, pool, name) {
        Ok(()) => format!(
            "{why}; the jail's cgroup, tap and folder are removed, not a process the jailer placed outside that cgroup"
        ),
        Err(error) => format!("{why}; ending it: {error}"),
    })
}

/// What a start whose cgroup holds nothing quotes for its caller's log: the pid jailer v1.18's daemon writes in the
/// jail's root, `<exec file>.pid` (`save_exec_file_pid`, env.rs), after the process the helper waits for has exited, so
/// it may not be there yet. Read without following a link or waiting, and quoted only as a number; empty otherwise.
fn jailer_pid(settings: &Settings, name: &str) -> String {
    use rustix::fs::{Mode, OFlags};
    let path = settings
        .jail(name)
        .join("root")
        .join(format!("{}.pid", settings.exec_name()));
    let mut text = [0_u8; 16];
    rustix::fs::open(
        &path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .and_then(|file| rustix::io::read(&file, &mut text))
    .ok()
    .and_then(|read| {
        std::str::from_utf8(&text[..read])
            .ok()?
            .trim()
            .parse::<u32>()
            .ok()
    })
    .map(|pid| format!("; the jailer's pid file {} reads {pid}", path.display()))
    .unwrap_or_default()
}

/// Gives a started jail's root its mode [`JAIL_MODE`] again. jailer v1.18 makes the chroot root `0700`, owned by the
/// jail's user (`setup_jailed_folder` on "/" after its `chroot`, env.rs), before the process the helper waits for
/// exits; Firecracker binds its sockets there under [`JAIL_UMASK`], to its user and the jails' group, and the
/// launcher, in that group only, passes through the root to them and to the log. Only the mode changes: the owner
/// stays the jail's user. The folder is opened without following a link; its parent, root's and the group's
/// read-only, cannot be written by the jail's user.
fn open_root(root: &Path) -> Result<(), String> {
    use rustix::fs::{Mode, OFlags};
    let failed = |error: rustix::io::Errno| format!("{}: {error}", root.display());
    let folder = rustix::fs::open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(failed)?;
    rustix::fs::fchmod(&folder, Mode::from_raw_mode(JAIL_MODE)).map_err(failed)
}

/// Runs the jailer until the process the helper started exits, which with `--daemonize` is after the jailer's first
/// fork: its status covers the jail's setup up to that fork, and a failure quotes the first [`JAILER_ERRORS_MAX`]
/// bytes of what it wrote to its standard error (the rest is read and dropped). What fails after that fork is not in
/// the status: the launcher finding no API socket is one possible symptom, and the helper may instead find the
/// jail's cgroup empty and roll the jail back.
pub fn run_jailer(mut command: std::process::Command) -> Result<(), String> {
    use std::io::Read as _;
    let mut jailer = command
        .spawn()
        .map_err(|error| format!("the jailer: {error}"))?;
    let (sent, errors) = std::sync::mpsc::channel();
    if let Some(mut pipe) = jailer.stderr.take() {
        let reader = std::thread::Builder::new().spawn(move || {
            let (mut kept, mut chunk) = (Vec::new(), [0u8; 8192]);
            while let Ok(read @ 1..) = pipe.read(&mut chunk) {
                let room = JAILER_ERRORS_MAX.saturating_sub(kept.len());
                kept.extend_from_slice(&chunk[..read.min(room)]);
            }
            let _ = sent.send(kept);
        });
        // A reader that cannot start is the start's failure, never a panic: the jailer is killed, and the caller's
        // rollback ends what it made.
        if let Err(error) = reader {
            return Err(format!(
                "the jailer's error reader: {error}{}",
                kill(&mut jailer)
            ));
        }
    }
    // What the jailer wrote before it exited is in the pipe: a short wait for its end, never a long one.
    let quoted = || {
        errors
            .recv_timeout(Duration::from_millis(500))
            .map(|kept| String::from_utf8_lossy(&kept).trim().to_string())
            .unwrap_or_default()
    };
    // The jailer exits once it has handed the jail to its daemon: its status says whether the jail was set up.
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = jailer
            .try_wait()
            .map_err(|error| format!("the jailer: {error}"))?
        {
            return if status.success() {
                Ok(())
            } else {
                Err(format!("the jailer exited {status}: {}", quoted()))
            };
        }
        if Instant::now() > until {
            let killed = kill(&mut jailer);
            return Err(format!(
                "the jailer did not start in 10 s: {}{killed}",
                quoted()
            ));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Kills the jailer and reaps it only if it has exited already: the helper never waits on it after a kill. What it
/// answers is added to the start's error: nothing, or that the kill failed.
fn kill(jailer: &mut std::process::Child) -> String {
    match jailer.kill() {
        Ok(()) => {
            let _ = jailer.try_wait();
            String::new()
        }
        Err(error) => format!("; killing the jailer failed: {error}"),
    }
}

/// A parent-owned flock. A concurrently forked child can keep the open file
/// description alive until exec, so release the lock before closing our descriptor.
#[derive(Debug)]
pub struct FileLock<F: AsFd = fs::File>(F);

impl FileLock {
    fn file(&self) -> &fs::File {
        &self.0
    }
}

impl<F: AsFd> AsFd for FileLock<F> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl<F: AsFd> Drop for FileLock<F> {
    fn drop(&mut self) {
        let _ = rustix::fs::flock(&self.0, rustix::fs::FlockOperation::Unlock);
    }
}

/// A new jail folder of the pool, with its mark, and its lock ([`lock_jail`]), which the start holds until its jail is
/// placed; its `root` folder is the chroot.
pub fn new_jail(
    settings: &Settings,
    pool: &str,
    name: &str,
) -> Result<(PathBuf, FileLock), String> {
    new_jail_then(settings, pool, name, || ())
}

fn start_lock(settings: &Settings) -> Result<FileLock, String> {
    use rustix::fs::{FlockOperation, Mode, OFlags};
    let path = settings.jails.join(START_LOCK);
    rustix::fs::open(
        &path,
        OFlags::RDONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .and_then(|lock| rustix::fs::fchmod(&lock, Mode::from_raw_mode(0o600)).map(|()| lock))
    .and_then(|lock| {
        rustix::fs::flock(&lock, FlockOperation::LockExclusive).map(|()| FileLock(lock.into()))
    })
    .map_err(|error| format!("{}: {error}", path.display()))
}

// Pool starts hold START_LOCK. This intent is cleared before a process or tap can
// be created, so even a folder with an incomplete ownership mark can be removed.
const STARTING_JAIL: &str = "arca-fc-starting-jail";

fn clear_starting_jail(settings: &Settings) -> Result<(), String> {
    let path = settings.jails.join(STARTING_JAIL);
    fs::remove_file(&path)
        .and_then(|()| fs::File::open(&settings.jails)?.sync_all())
        .map_err(|error| format!("{}: {error}", path.display()))
}

fn recover_interrupted_jail(settings: &Settings) -> Result<(), String> {
    let path = settings.jails.join(STARTING_JAIL);
    let temp = path.with_extension("tmp");
    if let Err(error) = fs::remove_file(&temp)
        && error.kind() != io::ErrorKind::NotFound
    {
        return Err(format!("{}: {error}", temp.display()));
    }
    let name = match fs::read_to_string(&path) {
        Ok(name) => name,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    if !plain(&name, 63) {
        return Err(format!("{}: invalid jail name", path.display()));
    }
    let jail = settings.jail(&name);
    if let Some(_lock) = lock_jail(&jail)? {
        let mark = jail.join("arca-pool");
        let workspace_jail = match fs::read_to_string(&mark) {
            Ok(owner) => owner == workspace::MARK,
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(format!("{}: {error}", mark.display())),
        };
        if !workspace_jail {
            remove_jail(&jail)?;
        }
    }
    let parent = jail.parent().ok_or("a jail has a parent folder")?;
    fs::File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|error| format!("{}: {error}", parent.display()))?;
    clear_starting_jail(settings)
}

fn write_durable_mark(path: &Path, contents: &str) -> io::Result<()> {
    use rustix::fs::{Mode, OFlags};

    let temp = path.with_extension("tmp");
    let mut file = fs::File::from(rustix::fs::open(
        &temp,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o666),
    )?);
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    fs::rename(temp, path)?;
    fs::File::open(path.parent().expect("mark has a directory"))?.sync_all()
}

/// [`new_jail`], which calls `between` once the jail's folder is made and before its lock is held: for a test of what
/// an end and another start of the same name may do meanwhile.
pub fn new_jail_then(
    settings: &Settings,
    pool: &str,
    name: &str,
    between: impl FnOnce(),
) -> Result<(PathBuf, FileLock), String> {
    make_jail(settings, pool, name, || Ok(()), between)
        .map_err(workspace::ExternalLaunchError::into_inner)
}

fn make_jail(
    settings: &Settings,
    pool: &str,
    name: &str,
    check: impl FnOnce() -> Result<(), String>,
    between: impl FnOnce(),
) -> Result<(PathBuf, FileLock), workspace::ExternalLaunchError<String>> {
    use std::os::unix::fs::DirBuilderExt as _;
    let jail = settings.jail(name);
    let root = jail.join("root");
    let pool_jail = pool != workspace::MARK;
    let create_folder = |folder: &Path| {
        fs::DirBuilder::new()
            .mode(JAIL_MODE)
            .create(folder)
            .map_err(|error| format!("{}: {error}", folder.display()))
    };
    let (parent, making) = (|| {
        let parent = jail.parent().ok_or("a jail has a parent folder")?;
        // The jailer's folder for every jail: nobody else may write it (`Settings::check` refuses it otherwise), and the
        // launcher passes through it to the jail's sockets. Its mode is set each time, so one a caller's umask closed is
        // opened again.
        // Making the jail's folder and taking its lock are one step: every start holds the lock of [`START_LOCK`], one file
        // in the jails' folder, 0600 and so the helper's (root's) alone, made when missing and never removed, from before it
        // checks the pool's reservation until it marks the jail under its own lock, so retirement always sees a jail
        // whose start has used the reservation.
        let making = start_lock(settings)?;
        if pool_jail {
            recover_interrupted_jail(settings)?;
        }
        check()?;
        folder(parent, FOLDER_MODE)?;
        match fs::symlink_metadata(&jail) {
            Ok(_) => return Err(format!("the jail {name} exists already")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("{}: {error}", jail.display())),
        }
        if pool_jail {
            let starting = settings.jails.join(STARTING_JAIL);
            write_durable_mark(&starting, name)
                .map_err(|error| format!("{}: {error}", starting.display()))?;
        }
        create_folder(&jail)?;
        Ok((parent, making))
    })()
    .map_err(workspace::ExternalLaunchError::Refused)?;
    // Every failure from here belongs to this attempt, including a failed removal.
    let set_access = |folder: &Path| {
        fs::set_permissions(folder, fs::Permissions::from_mode(JAIL_MODE))
            .map_err(|error| format!("{}: {error}", folder.display()))
            .and_then(|()| {
                if rustix::process::geteuid().is_root() {
                    chown(folder, 0, settings.gid)
                } else {
                    Ok(())
                }
            })
    };
    set_access(&jail).map_err(|why| unmade(&jail, why))?;
    between();
    // From here on a failure removes the folder this start made, under the lock it holds then: [`START_LOCK`]'s,
    // then the jail's own. No Firecracker, cgroup or tap of it is there yet.
    let lock = match lock_jail(&jail) {
        Ok(Some(lock)) => lock,
        Ok(None) => return Err(format!("the jail {name} was ended while it started").into()),
        Err(why) => return Err(unmade(&jail, why).into()),
    };
    let log = root.join(FIRECRACKER_LOG);
    let mark = jail.join("arca-pool");
    let made = create_folder(&root)
        .and_then(|()| set_access(&root))
        .and_then(|()| {
            rustix::fs::mkfifoat(
                rustix::fs::CWD,
                &log,
                rustix::fs::Mode::from_raw_mode(0o640),
            )
            .map_err(|error| format!("{}: {error}", log.display()))?;
            fs::set_permissions(&log, fs::Permissions::from_mode(0o640))
                .map_err(|error| format!("{}: {error}", log.display()))?;
            if !pool_jail {
                return fs::write(&mark, pool)
                    .map_err(|error| format!("{}: {error}", mark.display()));
            }
            write_durable_mark(&mark, pool)
                .map_err(|error| format!("{}: {error}", mark.display()))?;
            fs::File::open(parent)
                .and_then(|dir| dir.sync_all())
                .map_err(|error| format!("{}: {error}", parent.display()))?;
            clear_starting_jail(settings)
        });
    match made {
        Ok(()) => {
            drop(making);
            Ok((root, lock))
        }
        Err(why) => Err(unmade(&jail, why).into()),
    }
}

/// `why`, once the folder `made`, which a failed start made, is removed; and the removal's own failure when there is one.
fn unmade(made: &Path, why: String) -> String {
    match fs::remove_dir_all(made) {
        Ok(()) => why,
        Err(error) => format!("{why}; removing {}: {error}", made.display()),
    }
}

/// Writes the jail's slot mark `arca-slot`, which a start writes before it makes the jail's tap and which `end` reads
/// to delete it. A write that fails removes the mark, so an end reads none (no tap was made) rather than an empty one.
pub fn mark_slot(jail: &Path, slot: u32) -> Result<(), String> {
    let mark = jail.join("arca-slot");
    let write = || {
        if fs::symlink_metadata(&mark).is_ok_and(|metadata| metadata.is_symlink()) {
            return Err(io::Error::other("the slot mark is a link"));
        }
        write_durable_mark(&mark, &slot.to_string())
    };
    write().map_err(|error| {
        let why = format!("{}: {error}", mark.display());
        match fs::remove_file(&mark) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                format!("{why}; removing it: {error}")
            }
            _ => why,
        }
    })
}

/// Moves one file a jail made into the store, owned like the store and read only. A link, or a file with another
/// name elsewhere, is refused: the jail's user can write the folder it comes from, the helper runs as root.
fn keep_file(from: &Path, to: &Path, owner: (u32, u32)) -> Result<(), String> {
    use rustix::fs::{Mode, OFlags};
    let failed = |error: &dyn std::fmt::Display| format!("{}: {error}", from.display());
    let file = rustix::fs::open(
        from,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|error| failed(&error))?;
    let stat = rustix::fs::fstat(&file).map_err(|error| failed(&error))?;
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile
        || stat.st_nlink != 1
    {
        return Err(failed(&"not a plain file of the jail's own"));
    }
    rustix::fs::fchown(
        &file,
        Some(rustix::fs::Uid::from_raw(owner.0)),
        Some(rustix::fs::Gid::from_raw(owner.1)),
    )
    .map_err(|error| failed(&error))?;
    rustix::fs::fchmod(&file, Mode::from_raw_mode(0o444)).map_err(|error| failed(&error))?;
    fs::rename(from, to).map_err(|error| failed(&error))?;
    // The name moved may have been swapped between the checks and the rename: the kept file must be the one checked.
    let kept = fs::symlink_metadata(to).map_err(|error| failed(&error))?;
    if kept.ino() != stat.st_ino || kept.dev() != stat.st_dev {
        let _ = fs::remove_file(to);
        return Err(failed(&"the file changed while it was kept"));
    }
    Ok(())
}

/// The processes a cgroup holds, from its `cgroup.procs`; an error naming it when it cannot be read.
fn procs(group: &Path) -> Result<Vec<u32>, String> {
    let path = group.join("cgroup.procs");
    Ok(fs::read_to_string(&path)
        .map_err(|error| format!("{}: {error}", path.display()))?
        .split_whitespace()
        .filter_map(|pid| pid.parse().ok())
        .collect())
}

/// Takes the jail folder `jail`'s lock, an exclusive `flock` held while the answer is open: a start holds it from
/// making the folder ([`new_jail`]) until its jail's placement is verified, an end throughout, so the two never
/// interleave. `None` when the folder is not there (any more): an end that had the lock first removed it.
pub fn lock_jail(jail: &Path) -> Result<Option<FileLock>, String> {
    lock_jail_with(jail, rustix::fs::FlockOperation::LockExclusive)
}

fn lock_jail_with(
    jail: &Path,
    operation: rustix::fs::FlockOperation,
) -> Result<Option<FileLock>, String> {
    use rustix::fs::{FlockOperation, Mode, OFlags};
    use rustix::io::Errno;
    let failed = |error: &dyn std::fmt::Display| format!("{}: {error}", jail.display());
    for _ in 0..3 {
        let folder = match rustix::fs::open(
            jail,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(folder) => folder,
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => return Err(failed(&error)),
        };
        let folder = match rustix::fs::flock(&folder, operation) {
            Ok(()) => FileLock(fs::File::from(folder)),
            Err(Errno::WOULDBLOCK)
                if matches!(operation, FlockOperation::NonBlockingLockExclusive) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(failed(&error)),
        };
        // The folder locked is the one at the path still: an end may have removed it, and a start made another,
        // while this waited.
        let held = rustix::fs::fstat(&folder).map_err(|error| failed(&error))?;
        match rustix::fs::lstat(jail) {
            Ok(now) if (now.st_dev, now.st_ino) == (held.st_dev, held.st_ino) => {
                return Ok(Some(folder));
            }
            Ok(_) => {}
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => return Err(failed(&error)),
        }
    }
    Err(failed(&"the folder kept changing while it was locked"))
}

fn pids(pids: &[u32]) -> String {
    pids.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Ends the pool's jail `name`: its processes, its tap, its folder. `cgroups` is the host's cgroup v2 hierarchy
/// ([`CGROUPS`]). It kills the jail's cgroup `arca-fc/<name>` by its `cgroup.kill` and answers success only once that
/// cgroup reads `populated 0` and is removed (see [`END_WAIT`]), and its tap is gone; otherwise the jail stays, with its
/// tap and its slot mark, for the next end.
/// It holds the jail's lock throughout (see [`lock_jail`]), so it waits for a start of the same jail to be placed. With
/// no jail folder there is nothing to end: a jail's cgroup and tap are made after its folder and removed before it.
pub fn end_jail(
    settings: &Settings,
    cgroups: &Path,
    net: &Path,
    ip: &str,
    pool: &str,
    name: &str,
) -> Result<(), String> {
    let jail = settings.jail(name);
    let Some(_lock) = lock_jail(&jail)? else {
        return Ok(());
    };
    if fs::read_to_string(jail.join("arca-pool")).ok().as_deref() != Some(pool) {
        return Err(format!("the jail {name} is not pool {pool}'s"));
    }
    end_locked(settings, cgroups, net, ip, pool, name)
}

/// [`end_jail`]'s work, for a caller that holds the jail's lock already and has checked its pool.
fn end_locked(
    settings: &Settings,
    cgroups: &Path,
    net: &Path,
    ip: &str,
    pool: &str,
    name: &str,
) -> Result<(), String> {
    let jail = settings.jail(name);
    end_cgroup(cgroups, &cgroup(cgroups, name)).map_err(|why| format!("the jail {name}: {why}"))?;
    if pool == workspace::MARK {
        workspace::clean_tap(settings, &jail, name)?;
    } else {
        end_tap(&jail.join("arca-slot"), net, ip, pool)?;
    }
    remove_jail(&jail)
}

fn remove_jail(jail: &Path) -> Result<(), String> {
    // Only "not found" is a folder removed already: a folder that cannot be examined is no answer.
    match fs::remove_dir_all(jail) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("{}: {error}", jail.display()))
        }
        _ => Ok(()),
    }
}

/// Deletes the tap of the jail whose slot mark is `mark` with the tool `ip` ([`IP`]). No mark: the start never reached its tap (`jail-boot` and
/// `jail-restore` write it before they make the tap). A mark that cannot be read or holds no slot is an error naming
/// it (as is a slot no pool's subnet holds), and so is a tap still in the host's device list `net` ([`NET_DEVICES`]) after a failed delete: the jail and its
/// mark stay for the next end. A tap a list that is there does not hold is already gone.
fn end_tap(mark: &Path, net: &Path, ip: &str, pool: &str) -> Result<(), String> {
    let text = match fs::read_to_string(mark) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("{}: {error}", mark.display())),
    };
    // Read as a start's slot argument is: digits only.
    let slot: u32 =
        number(&text, "slot").map_err(|error| format!("{}: {error}", mark.display()))?;
    // A start's slot is inside its subnet, and the largest a pool may have, a `/16`, holds [`POOL_USERS`].
    if slot >= POOL_USERS {
        return Err(format!(
            "{}: slot {slot} is outside every pool's subnet",
            mark.display()
        ));
    }
    let tap = tap_name(pool, slot);
    let Err(why) = sh(ip, &["link", "del", &tap]) else {
        return Ok(());
    };
    // Whether the tap is there is the kernel's answer, never the tool's message.
    let device = net.join(&tap);
    match fs::symlink_metadata(&device) {
        // Absent from a list that is there: a missing or partial sysfs is no answer.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match fs::symlink_metadata(net) {
                Ok(list) if list.is_dir() => Ok(()),
                Ok(_) => Err(format!(
                    "the tap {tap}: {why}; {}: not a folder",
                    net.display()
                )),
                Err(error) => Err(format!("the tap {tap}: {why}; {}: {error}", net.display())),
            }
        }
        Err(error) => Err(format!(
            "the tap {tap}: {why}; {}: {error}",
            device.display()
        )),
        Ok(_) => Err(format!("the tap {tap} is still there: {why}")),
    }
}

/// How long `end` waits, after writing `cgroup.kill`, for the jail's cgroup to read `populated 0` and be removed.
pub const END_WAIT: Duration = Duration::from_secs(5);

/// Kills every process of the cgroup `group` by its `cgroup.kill`, waits until its `cgroup.events` reads
/// `populated 0`, then removes it. A cgroup that is not there is already ended, once `root`, the cgroup v2 tree it is
/// in, is there: its own `cgroup.controllers` can be read (otherwise it fails naming `root`). It fails closed, naming
/// the path: a `group` that is a link or a file, a missing `cgroup.kill` (it never creates one), any read or write
/// error, an events file it cannot read, or a cgroup still populated [`END_WAIT`] after the kill.
fn end_cgroup(root: &Path, group: &Path) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::FileExt as _;
    let named = |path: &Path, error: std::io::Error| format!("{}: {error}", path.display());
    match fs::symlink_metadata(group) {
        // Absent from a tree that is there: an unmounted or hidden tree is no answer.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return fs::read(root.join("cgroup.controllers"))
                .map(|_| ())
                .map_err(|error| {
                    format!(
                        "the cgroup root {}: no cgroup v2 tree (cgroup.controllers: {error})",
                        root.display()
                    )
                });
        }
        Err(error) => return Err(named(group, error)),
        // A link or a file is no cgroup of the jail's: nothing is opened or written through it.
        Ok(meta) if !meta.is_dir() => {
            return Err(format!("{}: not a cgroup folder", group.display()));
        }
        Ok(_) => {}
    }
    // Opened before the kill, so the wait reads this cgroup's own events even as the kernel tears it down.
    let events_path = group.join("cgroup.events");
    let events = fs::File::open(&events_path).map_err(|error| named(&events_path, error))?;
    let kill = group.join("cgroup.kill");
    fs::OpenOptions::new()
        .write(true)
        .open(&kill)
        .and_then(|mut file| file.write_all(b"1"))
        .map_err(|error| named(&kill, error))?;
    let until = Instant::now() + END_WAIT;
    let mut buffer = [0_u8; 4096];
    loop {
        let read = events
            .read_at(&mut buffer, 0)
            .map_err(|error| named(&events_path, error))?;
        let text = String::from_utf8_lossy(&buffer[..read]);
        match text
            .lines()
            .find_map(|line| line.strip_prefix("populated "))
        {
            Some("0") => break,
            Some("1") => {}
            _ => {
                return Err(format!(
                    "{}: no populated 0 or 1 in {text:?}",
                    events_path.display()
                ));
            }
        }
        if Instant::now() > until {
            return Err(format!(
                "{}: still populated {} s after cgroup.kill",
                events_path.display(),
                END_WAIT.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    remove_cgroup_until(until, || fs::remove_dir(group)).map_err(|error| named(group, error))
}

fn remove_cgroup_until(
    until: Instant,
    mut remove: impl FnMut() -> std::io::Result<()>,
) -> std::io::Result<()> {
    loop {
        match remove() {
            Err(error)
                if error.raw_os_error() == Some(rustix::io::Errno::BUSY.raw_os_error())
                    && Instant::now() <= until =>
            {
                std::thread::sleep(Duration::from_millis(2));
            }
            result => return result,
        }
    }
}

/// Reservations are root-owned and read and written under START_LOCK. A legacy pool found during retirement can
/// have jails but no recorded range; its reservation stays unknown until retirement finishes.
type PoolRanges = BTreeMap<String, Option<u32>>;
const POOL_RANGES: &str = "arca-fc-pool-ranges.json";

fn pool_ranges(settings: &Settings) -> Result<PoolRanges, String> {
    let path = settings.jails.join(POOL_RANGES);
    match fs::read(&path) {
        Ok(file) => {
            serde_json::from_slice(&file).map_err(|error| format!("{}: {error}", path.display()))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

fn save_pool_ranges(settings: &Settings, ranges: &PoolRanges) -> Result<(), String> {
    use std::io::Write as _;
    let path = settings.jails.join(POOL_RANGES);
    let temp = path.with_extension("tmp");
    let json = serde_json::to_vec(ranges).map_err(|error| error.to_string())?;
    fs::File::create(&temp)
        .and_then(|mut file| {
            file.write_all(&json)?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&temp, &path))
        .and_then(|()| fs::File::open(&settings.jails)?.sync_all())
        .map_err(|error| format!("{}: {error}", path.display()))
}

fn reserve_pool(settings: &Settings, pool: &str, users: u32) -> Result<(), String> {
    if users >= POOLS {
        return Err(format!("pool UID range {users} is not below {POOLS}"));
    }
    let mut ranges = pool_ranges(settings)?;
    if let Some(Some(reserved)) = ranges.get(pool) {
        return if *reserved == users {
            Ok(())
        } else {
            Err(format!("pool {pool} already holds UID range {reserved}"))
        };
    }
    for (owner, range) in &ranges {
        if owner != pool && (range.is_none() || *range == Some(users)) {
            return Err(format!(
                "pool {owner} still holds a reservation that blocks UID range {users}"
            ));
        }
    }
    if let Some(owner) = pool_jails(settings)?
        .keys()
        .find(|name| !ranges.get(*name).is_some_and(Option::is_some))
    {
        return Err(format!(
            "pool {owner} still has jails without a recorded UID range"
        ));
    }
    ranges.insert(pool.to_string(), Some(users));
    save_pool_ranges(settings, &ranges)
}

fn reconcile_pools(
    settings: &Settings,
    pools: &[String],
    end: impl Fn(&str, &str) -> Result<(), String>,
    net_down: impl Fn(&str) -> Result<(), String>,
) -> Result<(), String> {
    let _lock = start_lock(settings)?;
    recover_interrupted_jail(settings)?;
    let mut ranges = pool_ranges(settings)?;
    let mut jails = pool_jails(settings)?;
    for pool in ranges.keys() {
        jails.entry(pool.clone()).or_default();
    }
    let mut failures = Vec::new();
    for (pool, names) in jails {
        let keep = pools.contains(&pool);
        if keep && ranges.get(&pool).is_some_and(Option::is_some) {
            continue;
        }
        if !keep && !ranges.contains_key(&pool) {
            ranges.insert(pool.clone(), None);
            save_pool_ranges(settings, &ranges)?;
        }
        let ended = names.iter().try_for_each(|name| end(&pool, name));
        let retired = ended.and_then(|()| if keep { Ok(()) } else { net_down(&pool) });
        match retired {
            Ok(()) if !keep => {
                ranges.remove(&pool);
                save_pool_ranges(settings, &ranges)?;
            }
            Ok(()) => {}
            Err(error) => failures.push(format!("pool {pool}: {error}")),
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

fn net_down(pool: &str) -> Result<(), String> {
    let table = table_name(pool);
    with_input(
        "nft",
        &["-f", "-"],
        &format!("table inet {table} {{}}\ndelete table inet {table}\n"),
    )
}

/// Validates the requested range before making the jail, under the same lock used to release the range.
fn new_runner_jail(
    settings: &Settings,
    pool: &str,
    name: &str,
    users: u32,
    slot: u32,
) -> Result<(PathBuf, FileLock), String> {
    if users >= POOLS || slot >= POOL_USERS {
        return Err("the jail UID is outside the runner ranges".to_string());
    }
    make_jail(
        settings,
        pool,
        name,
        || {
            if pool_ranges(settings)?.get(pool) != Some(&Some(users)) {
                return Err(format!("pool {pool} does not hold UID range {users}"));
            }
            Ok(())
        },
        || (),
    )
    .map_err(workspace::ExternalLaunchError::into_inner)
}

fn net_up(
    settings: &Settings,
    pool: &str,
    subnet: &Subnet,
    users: u32,
    network: PoolNetwork<'_>,
) -> Result<String, String> {
    let _lock = start_lock(settings)?;
    reserve_pool(settings, pool, users)?;
    fs::write("/proc/sys/net/ipv4/ip_forward", "1")
        .map_err(|error| format!("IPv4 forwarding: {error}"))?;
    with_input("nft", &["-f", "-"], &pool_rules(pool, subnet, network))?;
    let blockers = capture("nft", &["-j", "list", "chains"])
        .map(|chains| forward_blockers(&chains, &table_name(pool)))
        .unwrap_or_default();
    Ok(json!({ "forward": blockers }).to_string())
}

/// What [`SNAPSHOT_MANIFEST`] says of a class's snapshot.
#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
struct SnapshotManifest {
    key: String,
    /// Each of [`SNAPSHOT_FILES`] and its size in bytes.
    files: BTreeMap<String, u64>,
}

impl SnapshotManifest {
    /// The snapshot files in `class` as they are now; an error when one is missing or is no plain file.
    fn of(class: &Path, key: &str) -> Result<Self, String> {
        let files = SNAPSHOT_FILES
            .iter()
            .map(|file| {
                let path = class.join(file);
                let meta = fs::symlink_metadata(&path)
                    .map_err(|error| format!("{}: {error}", path.display()))?;
                if !meta.is_file() {
                    return Err(format!("{}: not a plain file", path.display()));
                }
                Ok(((*file).to_string(), meta.len()))
            })
            .collect::<Result<_, String>>()?;
        Ok(Self {
            key: key.to_string(),
            files,
        })
    }
}

/// Records the snapshot files in `class` as those of `key`, with their sizes, in a file that is `owner`'s (a user and a
/// group: the store's, as the files are) and read only. The files, the record and the folder are on disk when this
/// returns.
pub fn seal_class_snapshot(class: &Path, key: &str, owner: (u32, u32)) -> Result<(), String> {
    let manifest = SnapshotManifest::of(class, key)?;
    for file in SNAPSHOT_FILES {
        sync(&class.join(file))?;
    }
    let path = class.join(SNAPSHOT_MANIFEST);
    let text = serde_json::to_string(&manifest).map_err(|error| error.to_string())?;
    write_durable_mark(&path, &text)
        .and_then(|()| {
            let record = open_record(&path)?;
            std::os::unix::fs::fchown(&record, Some(owner.0), Some(owner.1))?;
            record.set_permissions(fs::Permissions::from_mode(0o444))?;
            record.sync_all()
        })
        .map_err(|error| format!("{}: {error}", path.display()))?;
    sync(class)
}

/// Opens a snapshot's record, never through a link.
fn open_record(path: &Path) -> io::Result<fs::File> {
    use rustix::fs::{Mode, OFlags};
    let record = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(record.into())
}

/// A snapshot's record as it was written; `None` when it is no plain file, larger than [`MANIFEST_MAX`] or damaged.
fn read_record(path: &Path) -> Option<SnapshotManifest> {
    use std::io::Read as _;
    let record = open_record(path).ok()?;
    if !record.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = Vec::new();
    record.take(MANIFEST_MAX + 1).read_to_end(&mut text).ok()?;
    if text.len() as u64 > MANIFEST_MAX {
        return None;
    }
    serde_json::from_slice(&text).ok()
}

/// Whether `class` holds the whole snapshot of `key`: its record names the key, and each file has the size recorded.
/// `mib`, when the class's memory is known, is what the memory file must hold too: Firecracker writes all of it. A
/// snapshot without a record (an older helper's), cut short or of another size is none, and is made again.
///
/// The contents are not read: they were synced before the record was written, and reading a class's whole memory would
/// hold up every start.
pub fn class_snapshot_present(class: &Path, key: &str, mib: Option<u64>) -> bool {
    let Some(recorded) = read_record(&class.join(SNAPSHOT_MANIFEST)) else {
        return false;
    };
    SnapshotManifest::of(class, key).is_ok_and(|now| {
        now == recorded
            && mib.is_none_or(|mib| {
                now.files.get(SNAPSHOT_MEMORY).copied() == mib.checked_mul(1024 * 1024)
            })
    })
}

/// What of the host a jail's start uses; a test supplies its own.
struct Host<'a> {
    cgroups: &'a Path,
    net: &'a Path,
    ip: &'a str,
}

/// A pool's jail to start.
struct NewJail<'a> {
    pool: &'a str,
    name: &'a str,
    subnet: &'a Subnet,
    slot: u32,
    users: u32,
}

/// [`Command::JailBoot`] of these kernel and root files.
fn jail_boot(
    settings: &Settings,
    host: &Host<'_>,
    jail: &NewJail<'_>,
    (kernel, rootfs): (&Path, &Path),
    require_reflinks: bool,
) -> Result<String, String> {
    if require_reflinks {
        check_reflinks(&settings.store, &settings.jails)?;
    }
    place_jail(settings, host, jail, |root| {
        link_or_clone(kernel, &root.join(KERNEL))?;
        clone_file(rootfs, &root.join(ROOT_DISK), 0o600)
    })
}

/// [`Command::JailRestore`] of the snapshot `key`.
fn jail_restore(
    settings: &Settings,
    host: &Host<'_>,
    jail: &NewJail<'_>,
    key: &str,
    require_reflinks: bool,
) -> Result<String, String> {
    let class = settings.store.join(jail.pool).join(key);
    if !class_snapshot_present(&class, key, None) {
        return Err(format!("pool {} has no snapshot {key}", jail.pool));
    }
    place_jail(settings, host, jail, |root| {
        install_snapshot(&class, root, require_reflinks)
    })
}

/// Makes a pool's jail, has `fill` put its files in its root (`true` when the root file is a reflink), and starts it.
/// A step that fails before the start removes the jail this made, and its tap once there may be one. The answer is the
/// helper's.
fn place_jail(
    settings: &Settings,
    host: &Host<'_>,
    jail: &NewJail<'_>,
    fill: impl FnOnce(&Path) -> Result<bool, String>,
) -> Result<String, String> {
    let NewJail {
        pool,
        name,
        slot,
        users,
        ..
    } = *jail;
    // The lock is held until the jail is placed, so an end of it waits and then ends what this made.
    let (root, _lock) = new_runner_jail(settings, pool, name, users, slot)?;
    let folder = settings.jail(name);
    let uid = jail_uid(settings, users, slot);
    let reflink = mark_slot(&folder, slot)
        .and_then(|()| fill(&root))
        .and_then(|reflink| {
            chown(&root.join(ROOT_DISK), uid, settings.gid)?;
            chown(&root.join(FIRECRACKER_LOG), uid, settings.gid)?;
            Ok(reflink)
        })
        .map_err(|why| unmade(&folder, why))?;
    if let Err(why) = make_tap(host.ip, jail, uid, settings.gid) {
        return Err(
            match end_locked(settings, host.cgroups, host.net, host.ip, pool, name) {
                Ok(()) => why,
                Err(error) => format!("{why}; ending the jail {name}: {error}"),
            },
        );
    }
    start_jail(settings, host.cgroups, host.net, host.ip, pool, name, uid)?;
    Ok(json!({ "root": root, "reflink": reflink }).to_string())
}

/// Does one command as root, with the helper's settings. Its answer is what the helper prints.
pub fn execute(settings: &Settings, command: &Command) -> Result<String, String> {
    let host = Host {
        cgroups: Path::new(CGROUPS),
        net: Path::new(NET_DEVICES),
        ip: IP,
    };
    match command {
        Command::Store => serde_json::to_string(&HelperStore::configured(settings.store.clone()))
            .map_err(|error| error.to_string()),
        Command::Gpu(command) => gpu::execute(settings, command),
        Command::Workspace(command) => workspace::execute(settings, command)
            .map_err(workspace::ExternalLaunchError::into_inner),
        Command::NetUp {
            pool,
            subnet,
            users,
        } => net_up(settings, pool, subnet, *users, PoolNetwork::Runner),
        Command::AppNetUp {
            pool,
            subnet,
            users,
            host_destinations,
        } => net_up(
            settings,
            pool,
            subnet,
            *users,
            PoolNetwork::App { host_destinations },
        ),
        Command::CxNetUp {
            pool,
            subnet,
            users,
            egress,
            dns_only,
            host_destinations,
        } => net_up(
            settings,
            pool,
            subnet,
            *users,
            PoolNetwork::Cx {
                egress,
                dns_only: *dns_only,
                host_destinations,
            },
        ),
        Command::NetDown { pool } => {
            net_down(pool)?;
            Ok(String::new())
        }
        Command::Reconcile { pools } => {
            // Once root has turned GPU services off, none of them is left either.
            let on = if settings.gpu_services {
                pools
            } else {
                &[][..]
            };
            let (busy, mut failures): (Vec<_>, Vec<_>) =
                gpu::retire(settings, &gpu::Host::current(), on)?
                    .into_iter()
                    .unzip();
            // A service that still runs keeps its network and its users.
            let kept = [&pools[..], &busy].concat();
            let others = reconcile_pools(
                settings,
                &kept,
                |pool, name| {
                    end_jail(
                        settings,
                        Path::new(CGROUPS),
                        Path::new(NET_DEVICES),
                        IP,
                        pool,
                        name,
                    )
                },
                net_down,
            );
            failures.extend(others.err());
            if failures.is_empty() {
                Ok(String::new())
            } else {
                Err(failures.join("; "))
            }
        }
        Command::Key {
            pool,
            kernel,
            rootfs,
            cpus,
            mib,
            boot,
        } => {
            let inputs = key_inputs(settings, kernel, rootfs, *cpus, *mib, boot)?;
            let key = key_of(&inputs);
            let digest = key_digest(&inputs)
                .map(|byte| format!("{byte:02x}"))
                .concat();
            let class = settings.store.join(pool).join(&key);
            let present = class_snapshot_present(&class, &key, Some(*mib));
            Ok(json!({ "key": key, "digest": digest, "present": present }).to_string())
        }
        Command::JailBoot {
            pool,
            name,
            key: _,
            kernel,
            rootfs,
            subnet,
            slot,
            users,
            require_reflinks,
        } => {
            let (kernel, rootfs) = (shipped(settings, kernel)?, shipped(settings, rootfs)?);
            let jail = NewJail {
                pool,
                name,
                subnet,
                slot: *slot,
                users: *users,
            };
            jail_boot(
                settings,
                &host,
                &jail,
                (&kernel, &rootfs),
                *require_reflinks,
            )
        }
        Command::JailRestore {
            pool,
            name,
            key,
            subnet,
            slot,
            users,
            require_reflinks,
        } => {
            let jail = NewJail {
                pool,
                name,
                subnet,
                slot: *slot,
                users: *users,
            };
            jail_restore(settings, &host, &jail, key, *require_reflinks)
        }
        Command::PublishWorkloadImage(image) => workload::publish(settings, image),
        Command::WorkloadVolume { pool, name, bytes } => {
            workload::provision(settings, workload::VOLUMES, pool, name, *bytes)
        }
        Command::WorkloadVolumeRemove { pool, name } => workload::remove(
            settings,
            workload::VOLUMES,
            pool,
            name,
            Path::new("/sys/block"),
        ),
        Command::JailImage {
            pool,
            name,
            image,
            data,
        } => {
            workload::install(settings, pool, name, image, data)?;
            Ok(String::new())
        }
        Command::Keep { pool, name, key } => {
            let jail = settings.jail(name);
            if fs::read_to_string(jail.join("arca-pool")).ok().as_deref() != Some(pool.as_str()) {
                return Err(format!("the jail {name} is not pool {pool}'s"));
            }
            let group = cgroup(Path::new(CGROUPS), name);
            if group.exists() {
                let _ = fs::write(group.join("cgroup.kill"), "1");
            }
            let class = settings.store.join(pool).join(key);
            let part = settings.store.join(pool).join(format!("{key}.part"));
            let store = fs::metadata(&settings.store)
                .map_err(|error| format!("{}: {error}", settings.store.display()))?;
            let _ = fs::remove_dir_all(&part);
            // The pool folder gets its mode only from the mkdir that made it: an existing one keeps its mode and owner.
            use std::os::unix::fs::DirBuilderExt as _;
            let pool_folder = settings.store.join(pool);
            match fs::DirBuilder::new().mode(FOLDER_MODE).create(&pool_folder) {
                Ok(()) => {
                    fs::set_permissions(&pool_folder, fs::Permissions::from_mode(FOLDER_MODE))
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::AlreadyExists
                        && pool_folder.is_dir() =>
                {
                    Ok(())
                }
                Err(error) => Err(error),
            }
            .map_err(|error| format!("{}: {error}", pool_folder.display()))?;
            folder(&part, FOLDER_MODE)?;
            let owner = (store.uid(), store.gid());
            let kept = SNAPSHOT_FILES
                .iter()
                .try_for_each(|file| {
                    keep_file(&jail.join("root").join(file), &part.join(file), owner)
                })
                // Whole and on disk before it has the class's name: a power cut leaves no snapshot rather than part
                // of one.
                .and_then(|()| seal_class_snapshot(&part, key, owner));
            if let Err(why) = kept {
                let _ = fs::remove_dir_all(&part);
                return Err(why);
            }
            let _ = fs::remove_dir_all(&class);
            fs::rename(&part, &class).map_err(|error| format!("{}: {error}", class.display()))?;
            sync(&pool_folder)?;
            sync(&settings.store)?;
            Ok(String::new())
        }
        Command::Prune { pool, keys } => {
            let folder = settings.store.join(pool);
            let mut removed = Vec::new();
            for entry in fs::read_dir(&folder).into_iter().flatten().flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !keys.contains(&name) {
                    fs::remove_dir_all(entry.path())
                        .map_err(|error| format!("{}: {error}", entry.path().display()))?;
                    removed.push(name);
                }
            }
            Ok(json!({ "removed": removed }).to_string())
        }
        Command::End { pool, name } => end_jail(
            settings,
            Path::new(CGROUPS),
            Path::new(NET_DEVICES),
            IP,
            pool,
            name,
        )
        .map(|()| String::new()),
        Command::List { pool } => list_jails(settings, pool),
    }
}

/// The pool's jails, as the helper answers `list`: the folders marked with the pool's name. The launcher ends each at
/// its start, and its sweep ends those it does not know.
pub fn list_jails(settings: &Settings, pool: &str) -> Result<String, String> {
    let _lock = start_lock(settings)?;
    recover_interrupted_jail(settings)?;
    let names = pool_jails(settings)?.remove(pool).unwrap_or_default();
    Ok(json!(names).to_string())
}

fn pool_jails(settings: &Settings) -> Result<BTreeMap<String, Vec<String>>, String> {
    let path = settings.jails.join(settings.exec_name());
    let mut pools = BTreeMap::<String, Vec<String>>::new();
    let entries = match fs::read_dir(&path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(pools),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    for entry in entries {
        let entry = entry.map_err(|error| format!("{}: {error}", path.display()))?;
        let pool = match fs::read_to_string(entry.path().join("arca-pool")) {
            Ok(pool) if pool != workspace::MARK => pool,
            _ => continue,
        };
        let Ok(pool) = pool_ok(&pool) else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        pools.entry(pool).or_default().push(name);
    }
    for names in pools.values_mut() {
        names.sort_unstable();
    }
    Ok(pools)
}

/// A file's owner and mode, for the helper's check of its own settings file: root's, and nobody else may write it.
pub fn settings_file_is_roots(path: &Path) -> io::Result<()> {
    let meta = fs::metadata(path)?;
    if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "must be root's and writable by root only",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod pool_tests {
    use super::*;

    /// A start that is under way while the helper is replaced starts the new one: its own file has no name any more.
    #[test]
    fn a_helper_that_was_replaced_while_it_runs_starts_the_one_in_its_place() {
        let dir = std::env::temp_dir().join(format!("arca-fc-replaced-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("folder");
        let dir = fs::canonicalize(&dir).expect("folder");
        // It keeps its name: one program may be all of the core utilities, and goes by the name it is started with.
        let (helper, new) = (dir.join("sleep"), dir.join("new"));
        fs::copy("/bin/sleep", &helper).expect("a program");
        fs::copy("/bin/sleep", &new).expect("a program");
        let mut running = std::process::Command::new(&helper)
            .arg("60")
            .spawn()
            .expect("run it");
        let own = || fs::read_link(format!("/proc/{}/exe", running.id())).expect("its own path");
        assert_eq!(in_place_of_replaced(own()), helper);
        fs::rename(&new, &helper).expect("replace it");
        let named = own();
        assert_ne!(named, helper, "the kernel names the old file");
        assert_eq!(in_place_of_replaced(named.clone()), helper);
        // A file that really has such a name is itself.
        fs::write(&named, "").expect("a file");
        assert_eq!(in_place_of_replaced(named.clone()), named);
        running.kill().expect("end it");
        running.wait().expect("ended");
        fs::remove_dir_all(dir).expect("remove test directory");
    }

    #[test]
    fn store_has_no_arguments() {
        let args = Command::Store.args();
        assert_eq!(args, ["store"]);
        assert_eq!(Command::parse(&args), Ok(Command::Store));
        assert!(Command::parse(&["store".into(), "/another/store".into()]).is_err());
    }

    #[test]
    fn app_net_up_parses_its_pool_subnet_and_uid_range() {
        let args = ["app-net-up", "pool-fixture", "172.16.0.0/28", "0"].map(String::from);
        let command = Command::AppNetUp {
            pool: "pool-fixture".into(),
            subnet: Subnet::parse("172.16.0.0/28").unwrap(),
            users: 0,
            host_destinations: vec![],
        };
        assert_eq!(Command::parse(&args).unwrap(), command);
        assert_eq!(command.args(), args);
        assert!(Command::parse(&args[..3]).is_err());
        for (index, invalid) in [(1, "bad/pool"), (2, "invalid"), (3, "4294967295")] {
            let mut invalid_args = args.clone();
            invalid_args[index] = invalid.into();
            assert!(Command::parse(&invalid_args).is_err());
        }
    }

    #[test]
    fn app_pool_rules_allow_public_dns_https_and_host_replies() {
        let subnet = Subnet::parse("172.16.0.0/28").unwrap();
        assert_eq!(
            pool_rules(
                "pool-fixture",
                &subnet,
                PoolNetwork::App {
                    host_destinations: &[],
                },
            ),
            r#"table inet arca_fc_f01f564 {}
delete table inet arca_fc_f01f564
table inet arca_fc_f01f564 {
  chain guard { type filter hook prerouting priority -300; policy accept;
    iifname "fcf01f564*" meta nfproto ipv6 drop
    iifname "fcf01f564*" ether saddr != 06:00:0a:d9:00:02 drop
    iifname "fcf01f564*" iifname . ip saddr != { "fcf01f5640000" . 172.16.0.2, "fcf01f5640001" . 172.16.0.6, "fcf01f5640002" . 172.16.0.10, "fcf01f5640003" . 172.16.0.14 } drop
  }
  chain input { type filter hook input priority -10; policy accept;
  iifname "fcf01f564*" ct state established,related accept
    iifname "fcf01f564*" drop
  }
  chain forward { type filter hook forward priority -10; policy accept;
    iifname "fcf01f564*" meta nfproto ipv6 drop
    iifname "fcf01f564*" ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4, 192.0.0.0-192.0.0.8, 192.0.0.11-192.0.0.255, 192.0.2.0/24, 192.88.99.0/24, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24 } drop
    iifname "fcf01f564*" meta l4proto { udp, tcp } th dport 53 accept
    iifname "fcf01f564*" tcp dport 443 accept
    iifname "fcf01f564*" drop
    oifname "fcf01f564*" ct state established,related accept
    oifname "fcf01f564*" drop
  }
  chain postrouting { type nat hook postrouting priority 100; policy accept;
    ip saddr 172.16.0.0/28 oifname != "fcf01f564*" masquerade
  }
}
"#
        );
    }

    #[test]
    fn runner_pool_rules_keep_their_existing_ruleset() {
        let subnet = Subnet::parse("172.16.0.0/28").unwrap();
        assert_eq!(
            nft_rules("pool-fixture", &subnet),
            r#"table inet arca_fc_f01f564 {}
delete table inet arca_fc_f01f564
table inet arca_fc_f01f564 {
  chain guard { type filter hook prerouting priority -300; policy accept;
    iifname "fcf01f564*" meta nfproto ipv6 drop
    iifname "fcf01f564*" ether saddr != 06:00:0a:d9:00:02 drop
    iifname "fcf01f564*" iifname . ip saddr != { "fcf01f5640000" . 172.16.0.2, "fcf01f5640001" . 172.16.0.6, "fcf01f5640002" . 172.16.0.10, "fcf01f5640003" . 172.16.0.14 } drop
  }
  chain input { type filter hook input priority -10; policy accept;
    iifname "fcf01f564*" drop
  }
  chain forward { type filter hook forward priority -10; policy accept;
    iifname "fcf01f564*" meta nfproto ipv6 drop
    iifname "fcf01f564*" ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } drop
    iifname "fcf01f564*" accept
    oifname "fcf01f564*" ct state established,related accept
    oifname "fcf01f564*" drop
  }
  chain postrouting { type nat hook postrouting priority 100; policy accept;
    ip saddr 172.16.0.0/28 oifname != "fcf01f564*" masquerade
  }
}
"#
        );
    }

    #[test]
    fn cx_pool_rules_allow_only_configured_guest_egress_and_host_replies() {
        let subnet = Subnet::parse("172.16.0.0/28").unwrap();
        let egress = [Ipv4Addr::new(192, 0, 2, 53), Ipv4Addr::new(203, 0, 113, 7)];
        assert_eq!(
            pool_rules(
                "pool-fixture",
                &subnet,
                PoolNetwork::Cx {
                    egress: &egress,
                    dns_only: false,
                    host_destinations: &[],
                },
            ),
            r#"table inet arca_fc_f01f564 {}
delete table inet arca_fc_f01f564
table inet arca_fc_f01f564 {
  chain guard { type filter hook prerouting priority -300; policy accept;
    iifname "fcf01f564*" meta nfproto ipv6 drop
    iifname "fcf01f564*" ether saddr != 06:00:0a:d9:00:02 drop
    iifname "fcf01f564*" iifname . ip saddr != { "fcf01f5640000" . 172.16.0.2, "fcf01f5640001" . 172.16.0.6, "fcf01f5640002" . 172.16.0.10, "fcf01f5640003" . 172.16.0.14 } drop
  }
  chain input { type filter hook input priority -10; policy accept;
  iifname "fcf01f564*" ct state established,related accept
    iifname "fcf01f564*" drop
  }
  chain forward { type filter hook forward priority -10; policy accept;
    iifname "fcf01f564*" meta nfproto ipv6 drop
  iifname "fcf01f564*" ip daddr { 192.0.2.53, 203.0.113.7 } accept
  iifname "fcf01f564*" drop
    oifname "fcf01f564*" ct state established,related accept
    oifname "fcf01f564*" drop
  }
  chain postrouting { type nat hook postrouting priority 100; policy accept;
    ip saddr 172.16.0.0/28 oifname != "fcf01f564*" masquerade
  }
}
"#
        );
    }

    #[test]
    fn function_pool_only_allows_tcp_and_udp_to_dns_port_53() {
        let subnet = Subnet::parse("172.16.0.0/28").unwrap();
        let dns = ["192.0.2.53".parse().unwrap()];
        let command = Command::CxNetUp {
            pool: "pool-fixture".into(),
            subnet,
            users: 1,
            egress: dns.to_vec(),
            dns_only: true,
            host_destinations: vec![],
        };
        assert_eq!(command.args()[0], "function-net-up");
        assert_eq!(Command::parse(&command.args()).unwrap(), command);
        let rules = pool_rules(
            "pool-fixture",
            &subnet,
            PoolNetwork::Cx {
                egress: &dns,
                dns_only: true,
                host_destinations: &[],
            },
        );
        let dns_rules = rules
            .lines()
            .filter(|line| line.contains("192.0.2.53"))
            .collect::<Vec<_>>();
        assert_eq!(
            dns_rules,
            [
                r#"  iifname "fcf01f564*" ip daddr { 192.0.2.53 } meta l4proto { udp, tcp } th dport 53 accept"#
            ]
        );
    }

    #[test]
    fn cx_net_up_round_trips_its_egress_destinations() {
        for egress in [
            vec![],
            vec![Ipv4Addr::new(192, 0, 2, 53), Ipv4Addr::new(203, 0, 113, 7)],
        ] {
            let command = Command::CxNetUp {
                pool: "pool-fixture".into(),
                subnet: Subnet::parse("172.16.0.0/28").unwrap(),
                users: 17,
                egress,
                dns_only: false,
                host_destinations: vec![],
            };
            assert_eq!(Command::parse(&command.args()).unwrap(), command);
        }
    }

    fn host_dest(address: &str, port: u16) -> HostDestination {
        HostDestination {
            address: address.parse().unwrap(),
            port,
        }
    }

    #[test]
    fn app_and_cx_net_up_round_trip_host_destinations_and_reject_function_pools() {
        let subnet = Subnet::parse("172.16.0.0/28").unwrap();
        let destinations = vec![host_dest("10.218.0.1", 8765), host_dest("100.64.0.1", 9000)];

        let empty_app = Command::AppNetUp {
            pool: "pool-fixture".into(),
            subnet,
            users: 0,
            host_destinations: vec![],
        };
        assert!(!empty_app.args().iter().any(|arg| arg == "--host"));
        assert_eq!(Command::parse(&empty_app.args()).unwrap(), empty_app);

        let app = Command::AppNetUp {
            pool: "pool-fixture".into(),
            subnet,
            users: 0,
            host_destinations: destinations.clone(),
        };
        assert_eq!(
            app.args(),
            [
                "app-net-up",
                "pool-fixture",
                "172.16.0.0/28",
                "0",
                "--host",
                "10.218.0.1:8765",
                "--host",
                "100.64.0.1:9000",
            ]
        );
        assert_eq!(Command::parse(&app.args()).unwrap(), app);

        let empty_cx = Command::CxNetUp {
            pool: "pool-fixture".into(),
            subnet,
            users: 2,
            egress: vec![Ipv4Addr::new(192, 0, 2, 53)],
            dns_only: false,
            host_destinations: vec![],
        };
        assert!(!empty_cx.args().iter().any(|arg| arg == "--host"));
        assert_eq!(Command::parse(&empty_cx.args()).unwrap(), empty_cx);

        let cx = Command::CxNetUp {
            pool: "pool-fixture".into(),
            subnet,
            users: 2,
            egress: vec![Ipv4Addr::new(192, 0, 2, 53)],
            dns_only: false,
            host_destinations: destinations,
        };
        assert_eq!(Command::parse(&cx.args()).unwrap(), cx);

        let func_args = [
            "function-net-up",
            "pool-fixture",
            "172.16.0.0/28",
            "1",
            "192.0.2.53",
            "--host",
            "10.218.0.1:8765",
        ]
        .map(String::from);
        let err = Command::parse(&func_args).unwrap_err();
        assert!(err.contains("function pools"), "unexpected error: {err}");

        let mixed_args = [
            "cx-net-up",
            "pool-fixture",
            "172.16.0.0/28",
            "1",
            "--host",
            "10.218.0.1:8765",
            "192.0.2.53",
        ]
        .map(String::from);
        assert!(Command::parse(&mixed_args).is_err());

        let mut at_limit: Vec<String> = ["cx-net-up", "pool-fixture", "172.16.0.0/28", "1"]
            .map(String::from)
            .to_vec();
        at_limit.extend((1..=64).map(|i| format!("192.0.2.{i}")));
        at_limit.extend(["--host".to_string(), "10.218.0.1:8765".to_string()]);
        assert!(Command::parse(&at_limit).is_ok());

        let mut over_limit: Vec<String> = ["cx-net-up", "pool-fixture", "172.16.0.0/28", "1"]
            .map(String::from)
            .to_vec();
        over_limit.extend((1..=65).map(|i| format!("192.0.2.{i}")));
        assert!(Command::parse(&over_limit).is_err());
    }

    #[test]
    fn parse_host_destinations_validates_syntax_ranges_duplicates_and_limit() {
        let valid = [
            "--host",
            "10.218.0.1:8765",
            "--host",
            "172.16.0.1:9000",
            "--host",
            "192.168.1.1:8080",
            "--host",
            "100.64.0.1:8765",
        ];
        assert_eq!(
            parse_host_destinations(&valid).unwrap(),
            vec![
                host_dest("10.218.0.1", 8765),
                host_dest("172.16.0.1", 9000),
                host_dest("192.168.1.1", 8080),
                host_dest("100.64.0.1", 8765),
            ]
        );

        let invalid_cases: &[&[&str]] = &[
            &["--host"],
            &["--other", "10.218.0.1:8765"],
            &["--host", "10.218.0.1:8765", "--host"],
            &["--host", "[::1]:80"],
            &["--host", "10.218.0.1:0"],
            &["--host", "127.0.0.1:8080"],
            &["--host", "0.0.0.0:8080"],
            &["--host", "169.254.169.254:80"],
            &["--host", "8.8.8.8:443"],
            &["--host", "224.0.0.1:80"],
            &["--host", "255.255.255.255:80"],
            &["--host", "100.100.100.100:53"],
            &["--host", "100.100.100.200:80"],
            &["--host", "172.15.255.255:80"],
            &["--host", "172.32.0.0:80"],
            &["--host", "100.63.255.255:80"],
            &["--host", "100.128.0.0:80"],
            &["--host", "10.218.0.1:8765", "--host", "10.218.0.1:8765"],
        ];
        for case in invalid_cases {
            assert!(
                parse_host_destinations(case).is_err(),
                "expected rejection for {case:?}"
            );
        }

        let too_many_owned: Vec<String> = (1..=(MAX_HOST_DESTINATIONS + 1))
            .flat_map(|i| ["--host".to_string(), format!("10.218.0.{i}:8765")])
            .collect();
        let too_many: Vec<&str> = too_many_owned.iter().map(String::as_str).collect();
        assert!(parse_host_destinations(&too_many[..MAX_HOST_DESTINATIONS * 2]).is_ok());
        assert!(parse_host_destinations(&too_many).is_err());
    }

    #[test]
    fn pool_rules_place_host_destinations_only_in_sorted_input_chain() {
        fn chain_body<'a>(rules: &'a str, name: &str) -> &'a str {
            let start = rules
                .find(&format!("chain {name} {{"))
                .expect("chain present");
            let rest = &rules[start..];
            let end = rest.find("\n  }\n").expect("chain closing brace");
            &rest[..end]
        }

        let subnet = Subnet::parse("172.16.0.0/28").unwrap();
        let destinations = [
            host_dest("100.64.0.1", 8765),
            host_dest("10.218.0.1", 9000),
            host_dest("10.218.0.1", 8765),
        ];
        let egress = [Ipv4Addr::new(192, 0, 2, 53)];
        let networks = [
            PoolNetwork::App {
                host_destinations: &destinations,
            },
            PoolNetwork::Cx {
                egress: &egress,
                dns_only: false,
                host_destinations: &destinations,
            },
        ];

        let can_check_nft = std::process::Command::new("unshare")
            .args(["-rn", "nft", "--version"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        if !can_check_nft {
            eprintln!("skipping live nft -c check: unprivileged network namespace unavailable");
        }

        for network in networks {
            let rules = pool_rules("pool-fixture", &subnet, network);
            let input = chain_body(&rules, "input");
            let forward = chain_body(&rules, "forward");
            let established = input
                .find("ct state established,related accept")
                .expect("established rule");
            let first = input
                .find("    iifname \"fcf01f564*\" ip daddr 10.218.0.1 tcp dport 8765 accept\n")
                .expect("first host destination");
            let second = input
                .find("    iifname \"fcf01f564*\" ip daddr 10.218.0.1 tcp dport 9000 accept\n")
                .expect("second host destination");
            let third = input
                .find("    iifname \"fcf01f564*\" ip daddr 100.64.0.1 tcp dport 8765 accept\n")
                .expect("third host destination");
            let drop_pos = input
                .find("    iifname \"fcf01f564*\" drop")
                .expect("input drop");
            assert!(established < first && first < second && second < third && third < drop_pos);
            for needle in ["10.218.0.1", "100.64.0.1", "8765", "9000"] {
                assert!(
                    !forward.contains(needle),
                    "forward chain leaked {needle}:\n{forward}"
                );
            }

            if can_check_nft {
                let mut nft = std::process::Command::new("unshare")
                    .args(["-rn", "nft", "-c", "-f", "-"])
                    .stdin(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .expect("nft");
                nft.stdin
                    .take()
                    .expect("stdin")
                    .write_all(rules.as_bytes())
                    .expect("rules");
                let output = nft.wait_with_output().expect("nft");
                assert!(
                    output.status.success(),
                    "nft -c: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }

        let dns_only_rules = pool_rules(
            "pool-fixture",
            &subnet,
            PoolNetwork::Cx {
                egress: &egress,
                dns_only: true,
                host_destinations: &destinations,
            },
        );
        for needle in ["10.218.0.1", "100.64.0.1", "8765", "9000"] {
            assert!(!dns_only_rules.contains(needle));
        }
    }

    #[test]
    fn a_leftover_legacy_jail_blocks_both_pools_from_reserving_a_range() {
        let dir = std::env::temp_dir().join(format!("arca-fc-legacy-pool-{}", std::process::id()));
        fs::create_dir(&dir).expect("test directory");
        let settings = Settings {
            firecracker: "firecracker".into(),
            jailer: "jailer".into(),
            jails: dir.clone(),
            store: dir.clone(),
            images: dir.clone(),
            uid_base: 200_000,
            workspace_storage: Default::default(),
            vm_import_max_bytes: None,
            gpu_services: false,
            gid: rustix::process::getegid().as_raw(),
        };
        let jail = settings.jail("legacy-job");
        fs::create_dir_all(&jail).expect("legacy jail");
        fs::write(jail.join("arca-pool"), "legacy").expect("mark");
        let failure = reconcile_pools(
            &settings,
            &["second".to_string()],
            |pool, name| {
                assert_eq!((pool, name), ("legacy", "legacy-job"));
                Err("jail remains".to_string())
            },
            |_| panic!("the jail remains"),
        );
        assert!(failure.unwrap_err().contains("jail remains"));
        assert!(jail.is_dir());
        assert!(reserve_pool(&settings, "legacy", 1).is_err());
        assert!(reserve_pool(&settings, "second", 0).is_err());
        assert_eq!(
            pool_ranges(&settings).expect("ranges").get("legacy"),
            Some(&None)
        );
        fs::remove_dir_all(dir).expect("remove test directory");
    }

    /// The folders of one pool, `acme`, with a sealed snapshot, a kernel and a root file, a `jailer` that only joins the
    /// jail's cgroup, and a cgroup tree and a device list of its own. The jails' user is the test's, so it runs as any.
    struct PoolLab {
        dir: PathBuf,
        settings: Settings,
        /// Whether the test's folder is on a file system with reflinks.
        reflinks: bool,
    }

    impl PoolLab {
        const KEY: &str = "0123456789abcdef";
        const SUBNET: Subnet = Subnet {
            base: Ipv4Addr::new(10, 0, 0, 0),
            prefix: 24,
        };

        fn new(test: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("arca-fc-{test}-{}", std::process::id()));
            for folder in ["jails", "images", "net", "cgroups/arca-fc", "store"] {
                fs::create_dir_all(dir.join(folder)).expect("folder");
            }
            // Images are taken only from folders nobody else may write, whatever this test's umask.
            for folder in ["", "images"] {
                fs::set_permissions(dir.join(folder), fs::Permissions::from_mode(0o755))
                    .expect("mode");
            }
            fs::write(dir.join("cgroups/cgroup.controllers"), "").expect("cgroup v2");
            let settings = Settings {
                firecracker: dir.join("firecracker"),
                jailer: dir.join("jailer"),
                jails: dir.join("jails"),
                store: dir.join("store"),
                images: dir.join("images"),
                uid_base: rustix::process::geteuid().as_raw(),
                workspace_storage: Default::default(),
                vm_import_max_bytes: None,
                gpu_services: false,
                gid: rustix::process::getegid().as_raw(),
            };
            for file in [KERNEL, ROOT_DISK] {
                let path = settings.images.join(file);
                fs::write(&path, [7; 8192]).expect("image");
                fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).expect("mode");
            }
            let class = settings.store.join("acme").join(Self::KEY);
            fs::create_dir_all(&class).expect("class");
            for file in SNAPSHOT_FILES {
                fs::write(class.join(file), [7; 8192]).expect("file");
            }
            let owner = (rustix::process::geteuid().as_raw(), settings.gid);
            seal_class_snapshot(&class, Self::KEY, owner).expect("sealed");
            reserve_pool(&settings, "acme", 0).expect("range");
            let copy = dir.join("copy");
            let reflinks = clone_file(&class.join(ROOT_DISK), &copy, 0o600).expect("copied");
            fs::remove_file(&copy).expect("copy");
            Self {
                dir,
                settings,
                reflinks,
            }
        }

        fn class(&self) -> PathBuf {
            self.settings.store.join("acme").join(Self::KEY)
        }

        fn boot(name: &str, require_reflinks: bool) -> Command {
            Command::JailBoot {
                pool: "acme".into(),
                name: name.into(),
                key: Self::KEY.into(),
                kernel: KERNEL.into(),
                rootfs: ROOT_DISK.into(),
                subnet: Self::SUBNET,
                slot: 0,
                users: 0,
                require_reflinks,
            }
        }

        fn restore(name: &str, require_reflinks: bool) -> Command {
            Command::JailRestore {
                pool: "acme".into(),
                name: name.into(),
                key: Self::KEY.into(),
                subnet: Self::SUBNET,
                slot: 0,
                users: 0,
                require_reflinks,
            }
        }

        /// The start of a jail whose taps are made and deleted with the program `ip`.
        fn start(
            &self,
            ip: &str,
            name: &str,
            start: impl FnOnce(&Settings, &Host<'_>, &NewJail<'_>) -> Result<String, String>,
        ) -> Result<String, String> {
            let host = Host {
                cgroups: &self.dir.join("cgroups"),
                net: &self.dir.join("net"),
                ip,
            };
            let jail = NewJail {
                pool: "acme",
                name,
                subnet: &Self::SUBNET,
                slot: 0,
                users: 0,
            };
            start(&self.settings, &host, &jail)
        }

        /// The jail's cgroup is there before the jailer joins it, as in a real cgroup tree.
        fn joins(&self, name: &str) {
            let procs = self
                .dir
                .join("cgroups/arca-fc")
                .join(name)
                .join("cgroup.procs");
            fs::create_dir(procs.parent().expect("cgroup")).expect("cgroup");
            fs::write(&procs, "").expect("procs");
            // Written by a child, so no other test's child holds it open for write when it is run.
            let written = std::process::Command::new("sh")
                .args([
                    "-c",
                    "printf '#!/bin/sh\necho 4242 > %s\n' \"$2\" > \"$1\" && chmod 755 \"$1\"",
                    "sh",
                ])
                .args([&self.settings.jailer, &procs])
                .status()
                .expect("sh runs");
            assert!(written.success());
        }

        /// What the jails' folder holds besides the helper's own locks and ranges: jails, and files of a check.
        fn left(&self) -> Vec<String> {
            let jails = &self.settings.jails;
            let names = |folder: &Path| {
                fs::read_dir(folder)
                    .into_iter()
                    .flatten()
                    .map(|entry| {
                        entry
                            .expect("entry")
                            .file_name()
                            .into_string()
                            .expect("name")
                    })
                    .collect::<Vec<_>>()
            };
            let mut left = names(&jails.join(self.settings.exec_name()));
            left.extend(
                names(jails)
                    .into_iter()
                    .filter(|name| name.contains("reflink")),
            );
            left
        }
    }

    impl Drop for PoolLab {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    /// A copy that must be a reflink is one, or fails with nothing copied; it never becomes a full copy. The test's
    /// folder may be on either kind of file system, and both answers are checked for what they are.
    #[test]
    fn a_restore_never_copies_a_root_file_in_full() {
        let lab = PoolLab::new("restore");
        let settings = &lab.settings;
        let image = lab.class().join(ROOT_DISK);
        let copy = lab.dir.join("copy");
        match reflink_file(&image, &copy, 0o600) {
            Ok(()) => {
                assert!(lab.reflinks);
                assert_eq!(fs::read(&copy).expect("copy"), [7; 8192]);
            }
            Err(why) => {
                assert!(!lab.reflinks, "{why}");
                assert!(why.contains("not copied in full"), "{why}");
                assert!(!copy.exists(), "nothing is left");
            }
        }
        // On a file system with reflinks the restore would go on to the host's network: only the refusal is run.
        if !lab.reflinks {
            let why = execute(settings, &PoolLab::restore("acme-0-1", true)).expect_err("refused");
            assert!(why.contains("not copied in full"), "{why}");
            assert!(!settings.jail("acme-0-1").exists());
        }
        // A snapshot cut short after it was kept is none, and no jail is made for it.
        fs::write(lab.class().join(SNAPSHOT_MEMORY), [7; 4096]).expect("cut");
        let why = execute(settings, &PoolLab::restore("acme-0-2", true)).expect_err("refused");
        assert_eq!(why, format!("pool acme has no snapshot {}", PoolLab::KEY));
        assert!(!settings.jail("acme-0-2").exists());
        assert_eq!(lab.left(), Vec::<String>::new());
    }

    #[test]
    fn a_boot_that_needs_reflinks_is_refused_before_its_jail_is_made() {
        let lab = PoolLab::new("boot-check");
        let (store, jails) = (&lab.settings.store, &lab.settings.jails);
        // A file of the same name that a killed helper left does not stop the check.
        let stale = jails.join(format!("arca-fc-reflink-{}", std::process::id()));
        fs::write(&stale, "stale").expect("stale");
        assert_eq!(check_reflinks(store, jails).is_ok(), lab.reflinks);
        assert_eq!(
            lab.left(),
            Vec::<String>::new(),
            "the check's files are gone"
        );
        if !lab.reflinks {
            let why =
                execute(&lab.settings, &PoolLab::boot("acme-s-1", true)).expect_err("refused");
            assert!(why.contains("not copied in full"), "{why}");
            assert!(!lab.settings.jail("acme-s-1").exists());
            assert_eq!(lab.left(), Vec::<String>::new());
        }
        let why = check_reflinks(&lab.dir.join("gone"), jails).expect_err("no store");
        assert!(why.contains("gone"), "{why}");
    }

    #[test]
    fn a_store_and_jails_on_two_file_systems_are_refused_by_name() {
        let (store, jails) = (Path::new("/a/store"), Path::new("/b/jails"));
        assert_eq!(one_file_system((store, 7), (jails, 7)), Ok(()));
        let why = one_file_system((store, 7), (jails, 8)).expect_err("two file systems");
        for named in ["`store`", "/a/store", "`jails`", "/b/jails", "different"] {
            assert!(why.contains(named), "{named}: {why}");
        }
    }

    /// The app and CX pools' machines only read their root file: they start on ext4 and every other file system.
    #[test]
    fn a_pool_that_needs_no_reflinks_boots_and_restores_on_any_file_system() {
        let lab = PoolLab::new("no-reflinks");
        let images = &lab.settings.images;
        let (kernel, rootfs) = (images.join(KERNEL), images.join(ROOT_DISK));
        lab.joins("acme-s-1");
        let booted = lab
            .start("true", "acme-s-1", |settings, host, jail| {
                jail_boot(settings, host, jail, (&kernel, &rootfs), false)
            })
            .expect("boots");
        lab.joins("acme-0-1");
        let restored = lab
            .start("true", "acme-0-1", |settings, host, jail| {
                jail_restore(settings, host, jail, PoolLab::KEY, false)
            })
            .expect("restores");
        for (name, answer, files) in [
            ("acme-s-1", booted, &[KERNEL, ROOT_DISK][..]),
            ("acme-0-1", restored, &SNAPSHOT_FILES[..]),
        ] {
            let root = lab.settings.jail(name).join("root");
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&answer).expect("json"),
                json!({ "root": root, "reflink": lab.reflinks }),
                "the answer says what kind of copy it was"
            );
            for file in files {
                assert_eq!(
                    fs::read(root.join(file)).expect("file"),
                    [7; 8192],
                    "{file}"
                );
            }
        }
    }

    #[test]
    fn a_start_that_fails_before_the_jailer_leaves_no_jail() {
        let lab = PoolLab::new("unwound");
        // Its files: one is there already when the next cannot be made.
        let why = lab
            .start("true", "acme-0-1", |settings, host, jail| {
                place_jail(settings, host, jail, |root| {
                    assert!(settings.jail("acme-0-1").join("arca-slot").exists());
                    fs::write(root.join(ROOT_DISK), "part").expect("part");
                    Err("the disk is full".to_string())
                })
            })
            .expect_err("no files");
        assert_eq!(why, "the disk is full");
        assert_eq!(lab.left(), Vec::<String>::new());
        // The owner of its files: the root file is missing.
        let why = lab
            .start("true", "acme-0-1", |settings, host, jail| {
                place_jail(settings, host, jail, |_| Ok(true))
            })
            .expect_err("no root file");
        assert!(why.contains(ROOT_DISK), "{why}");
        assert_eq!(lab.left(), Vec::<String>::new());
        // Its tap, in a boot and in a restore.
        let images = &lab.settings.images;
        let (kernel, rootfs) = (images.join(KERNEL), images.join(ROOT_DISK));
        lab.start("false", "acme-s-1", |settings, host, jail| {
            jail_boot(settings, host, jail, (&kernel, &rootfs), false)
        })
        .expect_err("no tap");
        assert_eq!(lab.left(), Vec::<String>::new());
        lab.start("false", "acme-0-1", |settings, host, jail| {
            jail_restore(settings, host, jail, PoolLab::KEY, false)
        })
        .expect_err("no tap");
        assert_eq!(lab.left(), Vec::<String>::new());
        // A tap that is there and cannot be deleted keeps the jail and its slot mark, for the next end.
        let tap = lab.dir.join("net").join(tap_name("acme", 0));
        fs::write(&tap, "").expect("tap");
        let why = lab
            .start("false", "acme-0-1", |settings, host, jail| {
                jail_restore(settings, host, jail, PoolLab::KEY, false)
            })
            .expect_err("no tap");
        assert!(why.contains("still there"), "{why}");
        assert!(lab.settings.jail("acme-0-1").join("arca-slot").exists());
    }

    #[test]
    fn a_removed_pools_range_stays_reserved_until_its_jail_tap_and_rules_are_gone() {
        let dir =
            std::env::temp_dir().join(format!("arca-fc-pool-retirement-{}", std::process::id()));
        fs::create_dir(&dir).expect("test directory");
        let settings = Settings {
            firecracker: "firecracker".into(),
            jailer: "jailer".into(),
            jails: dir.clone(),
            store: dir.clone(),
            images: dir.clone(),
            uid_base: 200_000,
            workspace_storage: Default::default(),
            vm_import_max_bytes: None,
            gpu_services: false,
            gid: rustix::process::getegid().as_raw(),
        };
        reserve_pool(&settings, "original", 0).expect("original reservation");
        assert_eq!(jail_uid(&settings, 0, 17), settings.uid_base + 17);
        assert!(new_runner_jail(&settings, "original", "original-job", 1, 0).is_err());
        assert!(new_runner_jail(&settings, "other", "other-job", 0, 0).is_err());
        assert!(new_runner_jail(&settings, "original", "original-job", 0, POOL_USERS).is_err());
        drop(new_runner_jail(&settings, "original", "original-job", 0, 0).expect("jail"));
        let jail = settings.jail("original-job");
        mark_slot(&jail, 0).expect("slot");
        let cgroups = dir.join("cgroups");
        let net = dir.join("net");
        fs::create_dir(&cgroups).expect("cgroups");
        fs::write(cgroups.join("cgroup.controllers"), "").expect("cgroup v2");
        fs::create_dir(&net).expect("network devices");
        let tap = net.join(tap_name("original", 0));
        fs::write(&tap, "").expect("tap still present");
        let end = |pool: &str, name: &str| end_jail(&settings, &cgroups, &net, "false", pool, name);
        let kept = vec!["second".to_string()];
        let failure = reconcile_pools(&settings, &kept, end, |_| panic!("the tap remains"));
        assert!(failure.unwrap_err().contains("still there"));
        assert!(jail.exists());
        assert!(
            reserve_pool(&settings, "second", 0).is_err(),
            "range survives the restart"
        );
        reserve_pool(&settings, "third", 1).expect("another range stays available");
        fs::remove_file(&tap).expect("tap gone");
        let failure = reconcile_pools(&settings, &kept, end, |pool| {
            if pool == "original" {
                Err("its rules remain".to_string())
            } else {
                Ok(())
            }
        });
        assert!(failure.unwrap_err().contains("its rules remain"));
        assert!(!jail.exists());
        assert!(reserve_pool(&settings, "second", 0).is_err());
        reconcile_pools(&settings, &kept, end, |_| Ok(())).expect("retired");
        reserve_pool(&settings, "second", 0).expect("range can now be reused");
        assert!(
            reserve_pool(&settings, "second", 1).is_err(),
            "a pool keeps its range"
        );
        fs::remove_dir_all(dir).expect("remove test directory");
    }
}
