//! `replica_signals`: each local replica's host-measured signals, read-only, at Viewer scope.
//!
//! Every figure is measured by this kernel on the host (`node_cross_checked`): the replica's own cgroup v2 files
//! ([`arca_metrics::cgroup`]), the host's Incus record of its instance, and the service's record on this node. No argument
//! carries a figure (the params are closed), and nothing is read from inside a guest or asked of an engine, so a
//! tenant's code cannot inflate or deflate what a supervisor reads.
//!
//! - The host's cgroup tree is read only while the node's metrics source is affirmatively this machine: explicit config
//!   or the Incus server's name matching the local host name, never the socket-path guess a host socket mounted in a
//!   container also passes. With a remote Incus, or Arca in a container, this machine's `/sys/fs/cgroup` is not the
//!   replica's host, and every cgroup signal is `missing` with `no_trusted_source`.
//! - An Incus instance counts only when it is the one Arca recorded: its type is the service's backend, its
//!   `volatile.uuid` is the UUID of the kernel's own journaled create, it carries the kernel's entry mark, and the
//!   contacted daemon places it on itself ([`DaemonPlacement`]): a standalone daemon (`GET /1.0` says
//!   `server_clustered: false`) with no member in the instance's `location`, or a cluster member whose own
//!   `server_name` is exactly that `location`. A clustered daemon forwards the request and answers with another
//!   member's process id; a daemon whose clustering cannot be read places nothing. A recreated, foreign or forwarded
//!   instance yields `no_trusted_source`.
//! - `cgroup_memory_psi_some_avg10`, `replica_rss_watermark_ratio`, `cgroup_cpu_throttled_ratio`: the replica's cgroup.
//!   For an Incus instance it is resolved only from the host's `/proc/<pid>/cgroup` of the process id Incus gives (a
//!   nested systemd payload or a virtual machine's QEMU included), and kept only when that path's outermost
//!   `lxc.payload.*` component is the instance's own `lxc.payload.<project>_<name>` (`lxc.payload.<name>` in `default`).
//!   No process id, a shared or unresolved cgroup, or a payload nested beneath another instance's is
//!   `no_trusted_source`. The process directory is held open across the read, and its start time
//!   (`/proc/<pid>/stat`) must read before the cgroup is resolved and read the same after the instance is read again
//!   from Incus: a lost or changed start time, or a different UUID, entry mark, type, placement, process id, device or
//!   profile record, means another incarnation may have been read, and every signal is `no_trusted_source`. A
//!   Firecracker jail's cgroup is `arca-fc/ws-<32 hex digits>`, opened beneath the one root handle whose
//!   `cgroup.controllers` was checked. Every directory and file is opened beneath the pinned root without following a
//!   link ([`crate::cgroup_tree`]).
//! - `kv_cache_usage_pct`: never measured, since the host cannot check an engine's KV occupancy (a fixed KV arena holds
//!   the same VRAM whether it is full or empty). It is `not_applicable` only for a replica live on this host's own
//!   trees, when the host verifies it cannot hold one: the service's record says its approved template is not
//!   `inference`; the record, the instance's UUID and the absence of any update, reconfigure or pending plan (in memory
//!   and in the durable boot record, [`crate::boot_unsettled`]) are the same before and after the host I/O; and either its bound Incus instance
//!   has complete and consistent device records with no GPU, passthrough, accelerated or unmanaged NIC, host-path or
//!   malformed disk, or raw LXC/QEMU configuration beyond what the record applies, or its Firecracker jail is verified
//!   live on this host's cgroup tree. A replica verified stopped (an Incus instance whose status is `Stopped`, or an
//!   emptied or ended jail) holds none: `missing` with `not_running`, unsettled or not. An Incus instance in any other
//!   state (`Frozen`, `Starting`, `Stopping`, `Error`) may still hold its memory: `no_trusted_source`, as is a remote
//!   one's. The instance's profiles must read as a list of names both times. Anything else is
//!   `missing`. A service found unsettled only after the host I/O, with its process and incarnation verified unchanged,
//!   keeps the cgroup readings of that process and has its KV verdict `no_trusted_source`.
//! - `prefix_cache_hit_ratio`: always `missing` with `no_trusted_source`. Neither routing nor TTFT proves a hit.
//! - `replica_drain_state`: `missing` with `no_trusted_source` (`stale` on a stale row). It comes from the kernel's
//!   lifecycle drain record, which Slice E5 adds; process liveness is not a drain state.
//!
//! The clock is read first, then the service records, so a pause while they load ages the classification; each row is
//! stamped before its host I/O; then one clock reading, taken after all of the host I/O, ages each row. Each reading
//! is a wall time and a monotonic time ([`ClockReading`]), and an input is stale when either says it is older than the
//! bound (15 s by default) or stamped after the answer: a wall clock stepped back cannot hide the time spent. A stale
//! row has every observed signal `missing` with `stale`, `kv_cache_usage_pct` and `replica_drain_state` included.
//! `kv_cache_usage_pct` is aged from the older of its host reading and the service record it classifies, and its
//! `measuredAt` is that older time, so a late row never carries an old classification as fresh.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use arca_incus::{IncusRead, UnixIncus};
use arca_kernel::desired::{Entry, EntryId};
use arca_kernel::identity::NodeId;
use arca_kernel::ownership::KERNEL_ENTRY_KEY;
use arca_mcp::{CallError, Caller, ToolHandler};
use arca_metrics::cgroup::{self, CgroupReplicaReading, MissingReason, Signal};
use serde_json::{Map, Value, json};

use crate::cgroup_tree::{PinnedDir, Refused};
use crate::config::NodeConfig;
use crate::handlers::iso_utc;
use crate::kernel::Kernel;
use crate::service::{ServiceBackend, ServiceConfig};

/// The verb's name.
pub const VERB: &str = "replica_signals";

/// How old a host reading may be when the answer is made, in milliseconds. An older one counts as missing.
pub const DEFAULT_MAX_AGE_MS: u64 = 15_000;

/// Where the host's cgroup v2 hierarchy is mounted.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Where the host's process files are mounted.
pub const PROC_ROOT: &str = "/proc";

/// The cgroup every Firecracker jail is placed under (the helper's `PARENT_CGROUP`).
pub const FIRECRACKER_CGROUP: &str = "arca-fc";

/// The Incus device types a replica may carry and still be verified free of an accelerator. Every other type (`gpu`,
/// `pci`, `usb`, `unix-char`, `unix-block`, `unix-hotplug`, `infiniband`, `tpm`, ...) may hand a device to the replica.
const PLAIN_DEVICE_TYPES: [&str; 4] = ["disk", "nic", "proxy", "none"];

/// The disk sources Incus generates itself for a virtual machine's configuration drives: no host path behind them.
const GENERATED_DISK_SOURCES: [&str; 2] = ["cloud-init:config", "agent:config"];

/// The NIC types that are software alone: no host device is handed to the replica. `physical` and `sriov` (a VF passed
/// through with VFIO to a virtual machine) are not, and neither is a type Arca does not know.
const SOFTWARE_NIC_TYPES: [&str; 5] = ["bridged", "ovn", "routed", "macvlan", "ipvlan"];

/// The one `raw.lxc` line that cannot hand the replica anything: Arca's own `no_new_privs`.
const NO_NEW_PRIVS: &str = "lxc.no_new_privs=1";

const SOURCE: &str = arca_api::verbs::REPLICA_SIGNAL_SOURCE;

/// One reading of the clock: the wall time a reading is stamped with, and a monotonic time that a wall clock stepped
/// back or forward does not move, both in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockReading {
    /// Milliseconds since the Unix epoch: what `measuredAt` says.
    pub wall_ms: u64,
    /// Milliseconds since a fixed point of this process: what the age is measured with, alongside the wall time.
    pub mono_ms: u64,
}

impl ClockReading {
    /// Whether an input read at `self` is stale at `now`: older than `max_age_ms` by either clock, or stamped after
    /// `now` by either. A wall clock stepped back during a long call cannot make an old input look fresh, and a wall
    /// time in the future is still refused.
    pub fn stale_at(self, now: ClockReading, max_age_ms: u64) -> bool {
        now.mono_ms < self.mono_ms
            || now.mono_ms - self.mono_ms > max_age_ms
            || now.wall_ms < self.wall_ms
            || now.wall_ms - self.wall_ms > max_age_ms
    }
}

/// The clock the handler reads. The server reads the system's; a test supplies its own readings.
pub type SampleClock = Arc<dyn Fn() -> ClockReading + Send + Sync>;

/// The system's clock: the wall time, and the time since this process first read it on a monotonic clock.
pub fn system_clock() -> SampleClock {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let epoch = *EPOCH.get_or_init(Instant::now);
    Arc::new(move || ClockReading {
        wall_ms: crate::handlers::now_ms(),
        mono_ms: u64::try_from(Instant::now().duration_since(epoch).as_millis())
            .unwrap_or(u64::MAX),
    })
}

/// What the contacted Incus daemon says about where it runs instances, from `GET /1.0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonPlacement {
    /// `environment.server_clustered` is `false`: every instance it answers for is its own, and its `location` names
    /// no member (absent, null, empty or `none`).
    Standalone,
    /// `environment.server_clustered` is `true` and `environment.server_name` names this member: only an instance whose
    /// `location` is exactly that name runs here.
    Clustered { member: String },
    /// The document could not be read, `server_clustered` is missing or not a boolean, or a cluster member did not name
    /// itself: nothing is placed here.
    Unknown,
}

impl DaemonPlacement {
    /// The placement a `GET /1.0` answer (its metadata) gives.
    pub fn from_server(server: &Value) -> DaemonPlacement {
        let environment = server.get("environment");
        match environment
            .and_then(|environment| environment.get("server_clustered"))
            .and_then(Value::as_bool)
        {
            Some(false) => DaemonPlacement::Standalone,
            Some(true) => match environment
                .and_then(|environment| environment.get("server_name"))
                .and_then(Value::as_str)
            {
                Some(member) if !member.is_empty() => DaemonPlacement::Clustered {
                    member: member.to_string(),
                },
                _ => DaemonPlacement::Unknown,
            },
            None => DaemonPlacement::Unknown,
        }
    }

    /// Whether an instance whose `location` is `location` runs on this daemon's own machine.
    pub fn places_here(&self, location: Option<&Value>) -> bool {
        match self {
            DaemonPlacement::Standalone => match location {
                None | Some(Value::Null) => true,
                Some(Value::String(location)) => location.is_empty() || location == "none",
                Some(_) => false,
            },
            DaemonPlacement::Clustered { member } => {
                matches!(location, Some(Value::String(location)) if location == member)
            }
            DaemonPlacement::Unknown => false,
        }
    }
}

/// The Incus type of a managed network, from its `GET /1.0/networks/<name>` answer, as a NIC on it counts: `bridge`
/// (a NIC on it is `bridged`), `ovn` or `macvlan`. `None` unless the answer says `managed: true`, since an unmanaged
/// host interface answers with the same type strings, and for every other type (`sriov`, `physical`, one Arca does not
/// know).
pub fn managed_network_type(row: &Value) -> Option<String> {
    if row.get("managed") != Some(&Value::Bool(true)) {
        return None;
    }
    match row.get("type")?.as_str()? {
        "bridge" => Some("bridged".to_string()),
        "ovn" => Some("ovn".to_string()),
        "macvlan" => Some("macvlan".to_string()),
        _ => None,
    }
}

/// One of Arca's marks in an instance's own config, as Incus gave it: absent, a string, or anything else. Arca writes only
/// strings, so an `Invalid` mark is never Arca's: it matches no record, and never compares equal to an absent one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkValue {
    Absent,
    Text(String),
    Invalid,
}

impl MarkValue {
    fn of(config: &Map<String, Value>, key: &str) -> MarkValue {
        match config.get(key) {
            None => MarkValue::Absent,
            Some(Value::String(text)) => MarkValue::Text(text.clone()),
            Some(_) => MarkValue::Invalid,
        }
    }

    /// Whether it is exactly `wanted`: a string equal to it, or absent when `wanted` is `None`. `Invalid` is neither.
    fn is(&self, wanted: Option<&str>) -> bool {
        match (self, wanted) {
            (MarkValue::Absent, None) => true,
            (MarkValue::Text(text), Some(wanted)) => text == wanted,
            _ => false,
        }
    }
}

/// An instance's power, as its Incus status says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerState {
    /// `Running`, or `Ready` (a running instance whose guest has said it is ready).
    Live,
    /// `Stopped`: no process runs, so nothing holds a cache.
    Stopped,
    /// Anything else (`Frozen`, `Starting`, `Stopping`, `Error`, a status Arca does not know): a frozen process keeps its
    /// memory, so this is neither live nor stopped.
    Indeterminate,
}

impl PowerState {
    fn of(status: &str) -> PowerState {
        match status {
            "Running" | "Ready" => PowerState::Live,
            "Stopped" => PowerState::Stopped,
            _ => PowerState::Indeterminate,
        }
    }
}

/// What the host's Incus record says about one instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostInstance {
    /// Its power, from its status.
    pub power: PowerState,
    /// Its `type`: `container` or `virtual-machine`.
    pub kind: String,
    /// Its `volatile.uuid`.
    pub uuid: Option<String>,
    /// The kernel's entry mark in its own config.
    pub entry: Option<String>,
    /// The contacted daemon runs it on its own machine ([`DaemonPlacement::places_here`]).
    pub placed_here: bool,
    /// Its device and config records are complete and consistent and hold no accelerator: each device is a plain type,
    /// each NIC is software alone with no hardware acceleration, every disk is a legal root disk, managed volume or a
    /// virtual machine's generated drive, and no `raw.*` key adds configuration Incus does not model.
    pub accelerator_free: bool,
    /// The `raw.lxc` of its own config, as Arca applies it from the service's record.
    pub raw_lxc: Option<String>,
    /// The `raw.lxc` Arca marked as its own ([`crate::service::RAW_LXC_KEY`]).
    pub raw_lxc_mark: MarkValue,
    /// The template Arca made it from ([`crate::service::TEMPLATE_KEY`]).
    pub template: MarkValue,
    /// The process id of its init (a container) or its QEMU (a virtual machine), when Incus gives one.
    pub pid: Option<u32>,
    /// Its own device records, exactly as Incus gave them.
    pub devices: Map<String, Value>,
    /// Its expanded device records (its profiles' included), exactly as Incus gave them.
    pub expanded_devices: Map<String, Value>,
    /// The names of its profiles, in Incus's order (empty when it has none, as a virtual machine may).
    pub profiles: Vec<String>,
}

impl HostInstance {
    /// The instance object Incus answers for `GET /1.0/instances/<name>?recursion=1`, from a daemon placed as
    /// `placement` says. `None` when its status, type, config, expanded config, devices, expanded devices or profiles
    /// (an array of names, empty or not) are missing or malformed, which a real answer never is: a record the host
    /// cannot read verifies nothing. `network_type` is how
    /// a NIC on a managed network counts by the network's name ([`managed_network_type`]), or `None` when it cannot be
    /// read or is not managed.
    pub fn from_row(
        row: &Value,
        placement: &DaemonPlacement,
        network_type: &dyn Fn(&str) -> Option<String>,
    ) -> Option<HostInstance> {
        let status = row.get("status")?.as_str()?;
        let kind = row.get("type")?.as_str()?;
        let config = row.get("config")?.as_object()?;
        let expanded_config = row.get("expanded_config")?.as_object()?;
        let devices = row.get("devices")?.as_object()?;
        let expanded_devices = row.get("expanded_devices")?.as_object()?;
        // Every profile a name: two records that both lack the list, or both hold something else, are never the same.
        let profiles = row
            .get("profiles")?
            .as_array()?
            .iter()
            .map(|profile| profile.as_str().map(str::to_string))
            .collect::<Option<Vec<String>>>()?;
        let text = |key: &str| config.get(key).and_then(Value::as_str).map(str::to_string);
        let vm = kind == "virtual-machine";
        Some(HostInstance {
            power: PowerState::of(status),
            kind: kind.to_string(),
            uuid: text("volatile.uuid"),
            entry: text(KERNEL_ENTRY_KEY),
            placed_here: placement.places_here(row.get("location")),
            accelerator_free: devices_consistent(devices, expanded_devices)
                && expanded_devices
                    .values()
                    .all(|device| plain_device(device, vm, network_type))
                && plain_config(config)
                && plain_config(expanded_config),
            raw_lxc: text("raw.lxc"),
            raw_lxc_mark: MarkValue::of(config, crate::service::RAW_LXC_KEY),
            template: MarkValue::of(config, crate::service::TEMPLATE_KEY),
            pid: row
                .get("state")
                .and_then(|state| state.get("pid"))
                .and_then(Value::as_u64)
                .filter(|pid| *pid > 0)
                .and_then(|pid| u32::try_from(pid).ok()),
            devices: devices.clone(),
            expanded_devices: expanded_devices.clone(),
            profiles,
        })
    }

    /// The same incarnation as `other`, as far as Incus can tell: its UUID, entry mark, type, placement, process id,
    /// raw LXC and Arca's marks, and every device record and profile, exactly. Running and Ready count alike.
    fn same_incarnation(&self, other: &HostInstance) -> bool {
        self == other
    }
}

/// Every device of the instance's own record is in its expanded record, unchanged: the expanded record is the whole of it.
fn devices_consistent(devices: &Map<String, Value>, expanded: &Map<String, Value>) -> bool {
    devices
        .iter()
        .all(|(name, device)| expanded.get(name) == Some(device))
}

/// A config with no `raw.*` key, apart from a `raw.lxc` that holds only [`NO_NEW_PRIVS`].
fn plain_config(config: &Map<String, Value>) -> bool {
    config.iter().all(|(key, value)| {
        if !key.starts_with("raw.") {
            return true;
        }
        key == "raw.lxc"
            && value.as_str().is_some_and(|text| {
                text.lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                    .all(|line| line == NO_NEW_PRIVS)
            })
    })
}

/// A device that cannot hand an accelerator to the instance. `vm` is whether the instance is a virtual machine.
fn plain_device(device: &Value, vm: bool, network_type: &dyn Fn(&str) -> Option<String>) -> bool {
    let kind = device.get("type").and_then(Value::as_str);
    if !kind.is_some_and(|kind| PLAIN_DEVICE_TYPES.contains(&kind)) {
        return false;
    }
    match kind {
        Some("disk") => plain_disk(device, vm),
        Some("nic") => {
            software_acceleration(device)
                && nic_type(device, network_type)
                    .is_some_and(|nictype| SOFTWARE_NIC_TYPES.contains(&nictype.as_str()))
        }
        _ => true,
    }
}

/// A NIC with no hardware acceleration: no `acceleration` key, or `none`. An OVN NIC with `sriov` or `vdpa` is handed a
/// VF of a host card (bound to VFIO for a virtual machine) while its type stays `ovn`; an empty, unknown or non-string
/// value is not known to be software alone.
fn software_acceleration(device: &Value) -> bool {
    match device.get("acceleration") {
        None => true,
        Some(Value::String(mode)) => mode == "none",
        Some(_) => false,
    }
}

/// The NIC's type: its own `nictype`, or the one its managed `network` gives ([`managed_network_type`]). `None` when it
/// names both, neither, or a network that cannot be read, is not managed, or whose type hands the replica a host
/// device (`sriov`, `physical`).
fn nic_type(device: &Value, network_type: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    match (device.get("nictype"), device.get("network")) {
        (Some(Value::String(nictype)), None) => Some(nictype.clone()),
        (None, Some(Value::String(network))) if !network.is_empty() => network_type(network),
        _ => None,
    }
}

/// A disk of one of the shapes Incus gives a replica without a host path: the root disk (`path` `/`, a pool, no
/// source), a managed storage volume (a pool and a volume name as its source, and on a container an absolute mount
/// `path` other than `/`, which Incus requires of a filesystem volume), or a virtual machine's configuration drive
/// Incus generates (no pool). A host path of any kind (`/`, `/dev/...`, `/srv/...`), a source that is not a string, a
/// pooled disk with no source off the root, a container volume with no usable mount path, or a generated drive on a
/// container is refused.
fn plain_disk(device: &Value, vm: bool) -> bool {
    let pool = device.get("pool");
    let pooled = pool
        .and_then(Value::as_str)
        .is_some_and(|pool| !pool.is_empty());
    let path = device.get("path");
    let root = path.and_then(Value::as_str) == Some("/");
    match device.get("source") {
        None => pooled && root,
        // The root disk is the pool's own instance volume: one that names a source is not that shape.
        Some(_) if root => false,
        Some(Value::String(source)) if GENERATED_DISK_SOURCES.contains(&source.as_str()) => {
            vm && pool.is_none()
        }
        Some(Value::String(source)) => {
            pooled
                && !source.is_empty()
                && !source.contains('/')
                && !source.contains(':')
                && (vm
                    || path
                        .and_then(Value::as_str)
                        .is_some_and(|path| path.starts_with('/') && path.len() > 1))
        }
        Some(_) => false,
    }
}

/// The host's record of instances. A test supplies its own.
pub trait HostInstances: Send + Sync {
    /// The instance `name` in `project`, or `None` when it cannot be read.
    fn instance(&self, project: &str, name: &str) -> Option<HostInstance>;
}

/// The node's Incus daemon, with GET requests only.
pub struct IncusInstances(pub UnixIncus);

impl HostInstances for IncusInstances {
    fn instance(&self, project: &str, name: &str) -> Option<HostInstance> {
        if !plain_name(project) || !plain_name(name) {
            return None;
        }
        // Where the daemon runs what it answers for, read with each instance: a daemon that joins a cluster between two
        // calls is never taken for a standalone one.
        let placement = self
            .0
            .get("/1.0")
            .map_or(DaemonPlacement::Unknown, |server| {
                DaemonPlacement::from_server(&server)
            });
        let row = self
            .0
            .get(&format!(
                "/1.0/instances/{name}?project={project}&recursion=1"
            ))
            .ok()?;
        let network_type = |network: &str| -> Option<String> {
            if !plain_name(network) {
                return None;
            }
            managed_network_type(
                &self
                    .0
                    .get(&format!("/1.0/networks/{network}?project={project}"))
                    .ok()?,
            )
        };
        HostInstance::from_row(&row, &placement, &network_type)
    }
}

/// The node's records as one call reads them.
pub struct NodeRecords {
    pub entries: Vec<Entry>,
    pub node: NodeId,
}

/// The node's records, read once per call.
pub type Records = Arc<dyn Fn() -> Result<NodeRecords, CallError> + Send + Sync>;

/// What the kernel holds now of one service that a call selected, read under one kernel lock, with the durable boot
/// record ([`crate::boot_unsettled`], `service-boot-unsettled.json`) read after it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Recorded {
    /// The UUID of its instance, from the kernel's own journaled create.
    pub uuid: Option<String>,
    /// An update or reconfigure of it is running, was interrupted or failed without putting the old version back (the
    /// durable boot record, `service-boot-unsettled.json`, says so), its root may not be its record's image
    /// (`service-image-unsettled.json`), or a plan for it is pending: what its running process booted is not known to
    /// be its config.
    pub unsettled: bool,
    /// The service's record as the kernel holds it now (its entry's config), while the entry is an enabled
    /// `arca.service`; `None` once it is gone or disabled.
    pub config: Option<Value>,
}

/// [`Recorded`] of the service entry and its instance name, asked only for the services a call answers for.
pub type Recall = Arc<dyn Fn(&EntryId, &str) -> Result<Recorded, CallError> + Send + Sync>;

/// What the kernel holds of one service, for [`node_recall`]: its instance's uuid from the journaled create, whether a
/// removal plan waits for its entry, and its record while the entry is an enabled service.
pub struct KernelHeld {
    pub uuid: Option<String>,
    pub pending: bool,
    pub config: Option<Value>,
}

/// What the kernel holds of one service by its entry and instance name.
pub type KernelView = Arc<dyn Fn(&EntryId, &str) -> Result<KernelHeld, CallError> + Send + Sync>;

/// The node's recall: what `view` reads from the kernel, unsettled also while the node's durable records under
/// `node`'s state directory say so. The durable boot record outlives a restart of Arca, which loses the in-memory claim
/// of an update under way, and is kept per entry, never rotated. The root's own record counts too: a reconfigure can
/// settle the boot while the root is still not known to be the record's image.
pub fn node_recall(node: NodeConfig, view: KernelView) -> Recall {
    Arc::new(move |entry: &EntryId, instance: &str| {
        let held = view(entry, instance)?;
        let unsettled = held.pending
            || crate::handlers::service_update::is_updating(&node, entry)
            || crate::boot_unsettled::boot_or_image_unsettled(&node, entry);
        Ok(Recorded {
            uuid: held.uuid,
            unsettled,
            config: held.config,
        })
    })
}

/// This host's own cgroup and process trees, or `None` when they are not the replicas' host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRoots {
    pub cgroup: PathBuf,
    pub proc: PathBuf,
}

/// The node's [`LocalRoots`] while its metrics source is a settled local daemon, else `None`.
pub type Locality = Arc<dyn Fn() -> Option<LocalRoots> + Send + Sync>;

/// The `replica_signals` handler.
pub struct ReplicaSignals {
    records: Records,
    recall: Recall,
    locality: Locality,
    host: Arc<dyn HostInstances>,
    clock: SampleClock,
    max_age_ms: u64,
}

/// One selected service: its entry, its record as the call's snapshot holds it, and that record parsed.
struct Selected {
    entry: EntryId,
    raw: Value,
    config: ServiceConfig,
}

impl ReplicaSignals {
    /// The node's handler: its kernel's records, its Incus, and the host's trees while `local` says they are its host.
    pub fn new(
        kernel: Arc<Mutex<Kernel>>,
        cfg: &NodeConfig,
        clock: SampleClock,
        local: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Self {
        let records: Records = {
            let kernel = Arc::clone(&kernel);
            Arc::new(move || {
                let kernel = crate::handlers::lock(&kernel)?;
                Ok(NodeRecords {
                    entries: kernel.entries().to_vec(),
                    node: kernel.node_id(),
                })
            })
        };
        let recall = node_recall(
            cfg.clone(),
            Arc::new(move |entry: &EntryId, instance: &str| {
                let kernel = crate::handlers::lock(&kernel)?;
                Ok(KernelHeld {
                    uuid: kernel.service_uuid(entry, instance),
                    pending: kernel
                        .pending_plans()
                        .iter()
                        .any(|plan| &plan.entry == entry),
                    config: kernel
                        .entries()
                        .iter()
                        .find(|live| {
                            &live.id == entry && live.plugin.0 == "arca.service" && !live.disabled
                        })
                        .map(|live| live.config.clone()),
                })
            }),
        );
        let locality: Locality = Arc::new(move || {
            local().then(|| LocalRoots {
                cgroup: PathBuf::from(CGROUP_ROOT),
                proc: PathBuf::from(PROC_ROOT),
            })
        });
        Self::with_parts(
            records,
            recall,
            locality,
            Arc::new(IncusInstances(UnixIncus::new(cfg.incus.socket.clone()))),
            clock,
        )
    }

    /// A handler over the given records, recall, host trees, host record and clock.
    pub fn with_parts(
        records: Records,
        recall: Recall,
        locality: Locality,
        host: Arc<dyn HostInstances>,
        clock: SampleClock,
    ) -> Self {
        Self {
            records,
            recall,
            locality,
            host,
            clock,
            max_age_ms: DEFAULT_MAX_AGE_MS,
        }
    }

    /// The staleness bound, in milliseconds (at least 1 s).
    pub fn with_max_age_ms(mut self, max_age_ms: u64) -> Self {
        self.max_age_ms = max_age_ms.max(1_000);
        self
    }

    /// The handler as the server's table holds it.
    pub fn handler(self) -> (&'static str, Arc<dyn ToolHandler>) {
        (VERB, Arc::new(self))
    }

    fn rows(&self, args: &Value, caller: &Caller) -> Result<Vec<Value>, CallError> {
        let tenant = args.get("tenant").and_then(Value::as_str);
        let service = args.get("service").and_then(Value::as_str);
        let limit = caller.limits.services.as_ref();
        // Stamped before the records are read: a pause while they load ages every row's KV classification.
        let classified_at = (self.clock)();
        let records = (self.records)()?;
        // The services this caller may read, before anything else: a group is resolved against them only, and a
        // service the token may not read costs the kernel and the host nothing.
        let authorized: Vec<Selected> = records
            .entries
            .iter()
            .filter(|entry| entry.plugin.0 == "arca.service" && !entry.disabled)
            .filter_map(|entry| {
                serde_json::from_value::<ServiceConfig>(entry.config.clone())
                    .ok()
                    .map(|config| Selected {
                        entry: entry.id.clone(),
                        raw: entry.config.clone(),
                        config,
                    })
            })
            // A function runs once and stops: it is not a replica.
            .filter(|selected| selected.config.function.is_none())
            .filter(|selected| selected.config.tenant.as_ref().map(|t| t.id.as_str()) == tenant)
            .filter(|selected| {
                limit.is_none_or(|limit| limit.allows(tenant, &selected.config.name))
            })
            .collect();
        // A token limited to services learns nothing of a group whose member it may not read: that answer is the one
        // an absent group gets, word for word, and no host is read for it.
        let member = match args.get("group").and_then(Value::as_str) {
            None => None,
            Some(group) => {
                let found = crate::group::local_member_service(
                    &records.entries,
                    records.node,
                    tenant,
                    group,
                );
                match limit {
                    None => Some(found?),
                    Some(_) => match found {
                        Ok(member)
                            if authorized
                                .iter()
                                .any(|selected| selected.config.name == member) =>
                        {
                            Some(member)
                        }
                        _ => return Err(crate::group::missing_group()),
                    },
                }
            }
        };
        let mut selected: Vec<Selected> = authorized
            .into_iter()
            .filter(|selected| service.is_none_or(|service| selected.config.name == service))
            .filter(|selected| {
                member
                    .as_deref()
                    .is_none_or(|member| selected.config.name == member)
            })
            .collect();
        selected.sort_by(|a, b| a.config.name.cmp(&b.config.name));
        if selected.is_empty() {
            return Ok(Vec::new());
        }
        let roots = (self.locality)();
        let mut observed = Vec::with_capacity(selected.len());
        for one in &selected {
            // The kernel is asked only of the services this answer is for.
            let before = (self.recall)(&one.entry, &one.config.instance)?;
            observed.push(self.observe(one, &before, roots.as_ref(), classified_at));
        }
        // One reading of the clock, after every row's host I/O, ages them all.
        let now = (self.clock)();
        Ok(observed
            .into_iter()
            .map(|observed| observed.answer(now, self.max_age_ms))
            .collect())
    }

    /// One replica's host observations, stamped before its first host read. `before` is what the kernel held of the
    /// service just before; it is asked again after the host I/O, and the row stands only on one version of it.
    fn observe(
        &self,
        selected: &Selected,
        before: &Recorded,
        roots: Option<&LocalRoots>,
        classified_at: ClockReading,
    ) -> Observed {
        let Selected { entry, raw, config } = selected;
        let backend = Backend::of(config);
        let measured_at = (self.clock)();
        let missing = |reason| CgroupReplicaReading::missing(measured_at.wall_ms, reason);
        let row = |replica: String, reading, kv| Observed {
            replica,
            service: config.name.clone(),
            project: config.project.clone(),
            tenant: config.tenant.as_ref().map(|tenant| tenant.id.clone()),
            backend,
            reading,
            kv,
            measured_at,
            classified_at,
        };
        let replica = match backend {
            Backend::Firecracker => config
                .id
                .as_deref()
                .and_then(jail_name)
                .unwrap_or_else(|| config.instance.clone()),
            Backend::Container | Backend::VirtualMachine => config.instance.clone(),
        };
        // The record this call classifies by is no longer the kernel's (changed, disabled, removed or recreated
        // between the snapshot and now): no host is read for a version the answer cannot stand on.
        if before.config.as_ref() != Some(raw) {
            return row(
                replica,
                missing(MissingReason::NoTrustedSource),
                Err(MissingReason::NoTrustedSource),
            );
        }
        let (reading, kv) = match backend {
            Backend::Container | Backend::VirtualMachine => {
                self.observe_incus(entry, config, before, roots, backend, measured_at.wall_ms)
            }
            Backend::Firecracker => {
                let jail = config.id.as_deref().and_then(jail_name);
                let dir = match (roots, &jail) {
                    (None, _) => Err(MissingReason::NoTrustedSource),
                    (Some(_), None) => Err(MissingReason::Unreadable),
                    (Some(roots), Some(jail)) => live_jail(roots, jail),
                };
                match dir {
                    // Firecracker passes no PCI device through to its guest, so a jail verified live on this host's
                    // cgroup tree never holds a GPU.
                    Ok(dir) => (
                        cgroup::read_replica_with(|leaf| dir.read(leaf), measured_at.wall_ms),
                        if before.unsettled {
                            Err(MissingReason::NoTrustedSource)
                        } else {
                            kv_verdict(true, config)
                        },
                    ),
                    // An emptied or ended jail, on a tree verified to be this host's cgroup v2: nothing runs, as a
                    // stopped Incus instance. Anything else proves nothing.
                    Err(MissingReason::NotRunning) => (
                        missing(MissingReason::NotRunning),
                        Err(MissingReason::NotRunning),
                    ),
                    Err(reason) => (missing(reason), Err(MissingReason::NoTrustedSource)),
                }
            }
        };
        // The same version of the service after the host I/O as before it: a UUID or record that changed means the
        // host may have been read for another incarnation or another approved config, and nothing of it counts; an
        // update or reconfigure that began (or a plan that came) meanwhile leaves the KV verdict unproven.
        let after = (self.recall)(entry, &config.instance).ok();
        let (reading, kv) = match after {
            // The cgroup reading stands on the verified unchanged process and incarnation (its PID, start time, UUID
            // and the service's record), whatever began meanwhile; the KV verdict needs the config to be the boot's
            // too. A replica found stopped holds no KV cache at all, so it stays `not_running`.
            Some(after) if after.uuid == before.uuid && after.config == before.config => (
                reading,
                match kv {
                    Err(MissingReason::NotRunning) => kv,
                    _ if after.unsettled => Err(MissingReason::NoTrustedSource),
                    _ => kv,
                },
            ),
            _ => (
                missing(MissingReason::NoTrustedSource),
                Err(MissingReason::NoTrustedSource),
            ),
        };
        row(replica, reading, kv)
    }

    /// An Incus replica's reading and KV verdict. The KV verdict is `not_applicable` only for a live instance on this
    /// host's own trees whose bound reading succeeded: a remote one is `no_trusted_source`, a positively stopped one
    /// `not_running` and one in any other state (frozen, starting, stopping, failed) `no_trusted_source`, since none
    /// lets the host check what the running boot applied.
    fn observe_incus(
        &self,
        entry: &EntryId,
        config: &ServiceConfig,
        recorded: &Recorded,
        roots: Option<&LocalRoots>,
        backend: Backend,
        measured_at_ms: u64,
    ) -> (CgroupReplicaReading, Signal<()>) {
        let missing = |reason| CgroupReplicaReading::missing(measured_at_ms, reason);
        let Some(host) = self.host.instance(&config.project, &config.instance) else {
            return (
                missing(MissingReason::Unreadable),
                Err(MissingReason::NoTrustedSource),
            );
        };
        if !bound(&host, backend, entry, recorded.uuid.as_ref()) {
            return (
                missing(MissingReason::NoTrustedSource),
                Err(MissingReason::NoTrustedSource),
            );
        }
        let roots = match roots {
            None => {
                return (
                    missing(MissingReason::NoTrustedSource),
                    Err(MissingReason::NoTrustedSource),
                );
            }
            // Positively stopped: no process holds a cache.
            Some(_) if host.power == PowerState::Stopped => {
                return (
                    missing(MissingReason::NotRunning),
                    Err(MissingReason::NotRunning),
                );
            }
            // Frozen, starting, stopping, failed or unknown: a process may still hold its memory, and none is read.
            Some(_) if host.power == PowerState::Indeterminate => {
                return (
                    missing(MissingReason::NoTrustedSource),
                    Err(MissingReason::NoTrustedSource),
                );
            }
            Some(roots) => roots,
        };
        match self.read_bound(
            roots,
            config,
            backend,
            entry,
            recorded,
            &host,
            measured_at_ms,
        ) {
            Ok(reading) => {
                // The exemption holds only for config the running process booted with: none pending, none in flight
                // or interrupted, the raw LXC Arca applies from the record and Arca's own marks on the instance.
                let settled = !recorded.unsettled && arca_managed(&host, config, backend);
                (
                    reading,
                    if settled {
                        kv_verdict(host.accelerator_free, config)
                    } else {
                        Err(MissingReason::NoTrustedSource)
                    },
                )
            }
            // Ownership could not be proven, or another incarnation was read: nothing of it counts.
            Err(reason) => (missing(reason), Err(MissingReason::NoTrustedSource)),
        }
    }

    /// The live Incus instance's cgroup reading, bound to the incarnation `host` describes. Its process directory is
    /// held open from before its cgroup is resolved until after the instance is read again, and its start time must
    /// read before and read the same after: without a process id or a start time, with a cgroup the process does not
    /// own, or with an instance or process that changed across the read, it is `NoTrustedSource`.
    #[allow(clippy::too_many_arguments)]
    fn read_bound(
        &self,
        roots: &LocalRoots,
        config: &ServiceConfig,
        backend: Backend,
        entry: &EntryId,
        recorded: &Recorded,
        host: &HostInstance,
        measured_at_ms: u64,
    ) -> Result<CgroupReplicaReading, MissingReason> {
        let payload =
            payload_name(&config.project, &config.instance).ok_or(MissingReason::Unreadable)?;
        // No process id from Incus: nothing ties any cgroup to this instance.
        let pid = host.pid.ok_or(MissingReason::NoTrustedSource)?;
        let process = PinnedDir::open(&roots.proc, &[pid.to_string()])
            .map_err(|_| MissingReason::NoTrustedSource)?;
        // The process's generation: without it, a later process that reuses the id cannot be told from this one.
        let started = process
            .read("stat")
            .ok()
            .and_then(|text| start_time(&text, pid))
            .ok_or(MissingReason::NoTrustedSource)?;
        let text = process.read("cgroup")?;
        let components = owned_cgroup(&text, &payload).ok_or(MissingReason::NoTrustedSource)?;
        let dir =
            PinnedDir::open(&roots.cgroup, &components).map_err(|_| MissingReason::Unreadable)?;
        let reading = cgroup::read_replica_with(|leaf| dir.read(leaf), measured_at_ms);
        // The same incarnation after the read as before it, by Incus and by the process itself.
        let again = self
            .host
            .instance(&config.project, &config.instance)
            .ok_or(MissingReason::NoTrustedSource)?;
        if !bound(&again, backend, entry, recorded.uuid.as_ref()) || !host.same_incarnation(&again)
        {
            return Err(MissingReason::NoTrustedSource);
        }
        let still = process
            .read("stat")
            .ok()
            .and_then(|text| start_time(&text, pid));
        if still != Some(started) {
            return Err(MissingReason::NoTrustedSource);
        }
        Ok(reading)
    }
}

/// Whether the instance carries what Arca writes from the service's record: the template it was made from (an
/// adopted service was made by someone else and carries none), and on a container the `raw.lxc` the record applies
/// and the mark Arca puts beside declared lines ([`crate::service::RAW_LXC_KEY`]), present exactly when the record
/// declares lines.
fn arca_managed(host: &HostInstance, config: &ServiceConfig, backend: Backend) -> bool {
    // A mark that is not a string is not Arca's, on an adopted service too, and on any backend: a virtual machine's
    // raw LXC is not compared, but a malformed mark on it was still not written by Arca.
    if host.template == MarkValue::Invalid || host.raw_lxc_mark == MarkValue::Invalid {
        return false;
    }
    let template = config.adopted || host.template.is(Some(config.template.as_str()));
    let raw = backend != Backend::Container || {
        let wanted = crate::service::raw_lxc_value(config);
        let mark = wanted.as_deref().filter(|_| !config.raw_lxc.is_empty());
        host.raw_lxc == wanted && host.raw_lxc_mark.is(mark)
    };
    template && raw
}

impl ToolHandler for ReplicaSignals {
    fn call(&self, args: Value, caller: &Caller) -> Result<Value, CallError> {
        let verb = arca_api::verb(VERB).expect("registered verb");
        arca_api::conforms(&(verb.params)(), &args).map_err(CallError::Invalid)?;
        // The door relays a call that names a linked node and takes the argument out; one that reaches here names none.
        if args.get(arca_api::verbs::NODE).is_some() {
            return Err(CallError::Invalid(
                "node: this kernel answers for its own replicas only".into(),
            ));
        }
        // The door binds a tenant token to its tenant before this runs; the handler holds the same line, so a direct call
        // can never read another tenant's replicas or the node's own.
        if let Some(bound) = &caller.limits.tenant
            && args.get("tenant").and_then(Value::as_str) != Some(bound.as_str())
        {
            return Err(CallError::Refused {
                code: arca_api::tenant::OUTSIDE_TENANT.into(),
                message: "the call names another tenant, or none".into(),
            });
        }
        let answer = json!({
            "replicas": self.rows(&args, caller)?,
            "maxAgeSeconds": self.max_age_ms.div_ceil(1_000),
        });
        match &caller.limits.services {
            None => Ok(answer),
            Some(services) => arca_api::limits::cut(verb, services, &args, answer)
                .ok_or(CallError::Forbidden { verb: VERB.into() }),
        }
    }
}

/// What the host showed of one replica, before it is aged.
struct Observed {
    replica: String,
    service: String,
    project: String,
    tenant: Option<String>,
    backend: Backend,
    reading: CgroupReplicaReading,
    kv: Signal<()>,
    /// When the host I/O for this row began.
    measured_at: ClockReading,
    /// When the clock was read, just before the service records that classified `kv` were.
    classified_at: ClockReading,
}

impl Observed {
    /// The row as it is answered at `now`: a reading older than `max_age_ms` by either clock, or stamped after `now`,
    /// has every observed signal missing as stale.
    fn answer(self, now: ClockReading, max_age_ms: u64) -> Value {
        let stale = self.measured_at.stale_at(now, max_age_ms);
        // The KV verdict is as old as the older of its two inputs: the host reading and the service record.
        let classification_stale = self.classified_at.stale_at(now, max_age_ms);
        let at = iso_utc(self.measured_at.wall_ms);
        // KV says the older of its inputs' times, so a consumer never reads more life into it than it has left.
        let kv_at = iso_utc(self.measured_at.wall_ms.min(self.classified_at.wall_ms));
        let reading = if stale {
            CgroupReplicaReading::missing(self.reading.measured_at_ms, MissingReason::Stale)
        } else {
            self.reading
        };
        let drain = if stale {
            MissingReason::Stale
        } else {
            MissingReason::NoTrustedSource
        };
        let kv = if stale || classification_stale {
            Err(MissingReason::Stale)
        } else {
            self.kv
        };
        let mut row = json!({
            "replica": self.replica,
            "service": self.service,
            "project": self.project,
            "backend": self.backend.as_str(),
            "source": SOURCE,
            "measuredAt": at,
            "signals": {
                "cgroup_memory_psi_some_avg10": measured(reading.memory_psi_some_avg10, &at),
                "replica_rss_watermark_ratio": measured(reading.rss_watermark_ratio, &at),
                "cgroup_cpu_throttled_ratio": measured(reading.cpu_throttled_ratio, &at),
                "kv_cache_usage_pct": unmeasured(kv, &kv_at),
                "prefix_cache_hit_ratio": missing(MissingReason::NoTrustedSource, &at),
                // The kernel's lifecycle drain record (Slice E5) is its only source: process liveness is not one.
                "replica_drain_state": missing(drain, &at),
            },
        });
        if let Some(tenant) = self.tenant {
            row["tenant"] = json!(tenant);
        }
        row
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Backend {
    Container,
    VirtualMachine,
    Firecracker,
}

impl Backend {
    fn of(config: &ServiceConfig) -> Backend {
        match (&config.backend, &config.vm) {
            (Some(ServiceBackend::Firecracker { .. }), _) => Backend::Firecracker,
            (None, Some(_)) => Backend::VirtualMachine,
            (None, None) => Backend::Container,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Backend::Container => "container",
            Backend::VirtualMachine => "virtual-machine",
            Backend::Firecracker => "firecracker",
        }
    }
}

/// Whether the live instance is the one Arca recorded for this service: the backend's type, the UUID of the kernel's
/// journaled create, and the kernel's entry mark.
fn bound(
    host: &HostInstance,
    backend: Backend,
    entry: &EntryId,
    recorded_uuid: Option<&String>,
) -> bool {
    let kind = match backend {
        Backend::Container => "container",
        Backend::VirtualMachine => "virtual-machine",
        Backend::Firecracker => return false,
    };
    host.kind == kind
        && host.placed_here
        && recorded_uuid.is_some()
        && host.uuid.as_ref() == recorded_uuid
        && host.entry.as_deref() == Some(entry.0.as_str())
}

/// Whether the replica is verified unable to hold a KV cache. Fails closed: `NoTrustedSource` unless the host verifies
/// it holds no accelerator and the service's record says its approved template is not `inference`.
fn kv_verdict(accelerator_free: bool, config: &ServiceConfig) -> Signal<()> {
    Err(if accelerator_free && config.inference == Some(false) {
        MissingReason::NotKvCapable
    } else {
        MissingReason::NoTrustedSource
    })
}

/// A measured signal: present with its value, or missing with its reason.
fn measured(signal: Signal<f64>, at: &str) -> Value {
    match signal {
        Ok(value) => {
            json!({"status": "present", "value": value, "source": SOURCE, "measuredAt": at})
        }
        Err(reason) => missing(reason, at),
    }
}

/// A signal the host never measures: not applicable when the host verifies it cannot exist, else missing.
fn unmeasured(signal: Signal<()>, at: &str) -> Value {
    match signal {
        Err(MissingReason::NotKvCapable) => json!({
            "status": "not_applicable", "value": null, "source": SOURCE, "measuredAt": at,
            "reason": MissingReason::NotKvCapable.as_str(),
        }),
        Err(reason) => missing(reason, at),
        Ok(()) => missing(MissingReason::NoTrustedSource, at),
    }
}

fn missing(reason: MissingReason, at: &str) -> Value {
    json!({"status": "missing", "value": null, "source": SOURCE, "measuredAt": at, "reason": reason.as_str()})
}

/// An Incus instance's payload cgroup name: `lxc.payload.<name>` in the `default` project, `lxc.payload.<project>_<name>`
/// in any other. `None` for a name that could climb out of the tree.
pub fn payload_name(project: &str, instance: &str) -> Option<String> {
    if !plain_name(project) || !plain_name(instance) {
        return None;
    }
    Some(if project == "default" {
        format!("lxc.payload.{instance}")
    } else {
        format!("lxc.payload.{project}_{instance}")
    })
}

/// The cgroup a process's `/proc/<pid>/cgroup` text places it in, cut at the instance's own `payload` component: the
/// components from the cgroup root down to and including it. `None` unless there is exactly one cgroup v2 line (`0::`)
/// whose outermost `lxc.payload.*` component is `payload` itself: a process in the root, a shared or daemon cgroup, a
/// path that does not name this instance, or one nested beneath another instance's payload is not the replica's own.
pub fn owned_cgroup(text: &str, payload: &str) -> Option<Vec<String>> {
    let mut unified = text.lines().filter_map(|line| line.strip_prefix("0::"));
    let path = unified.next()?;
    if unified.next().is_some() {
        return None;
    }
    let components: Vec<&str> = path.strip_prefix('/')?.split('/').collect();
    if !components
        .iter()
        .all(|component| crate::cgroup_tree::plain_component(component))
    {
        return None;
    }
    // The outermost payload owns everything below it: a guest can make cgroups below its own, never above it, and a
    // process beneath another instance's payload is that instance's, whatever it names further down.
    let at = components
        .iter()
        .position(|component| component.starts_with("lxc.payload."))?;
    if components[at] != payload {
        return None;
    }
    Some(components[..=at].iter().map(|c| (*c).to_string()).collect())
}

/// The process start time in `/proc/<pid>/stat` (its 22nd field): what tells a process from a later one that reuses its
/// id. The text must begin with the process id `pid` itself, then a space and the command in parentheses, which may hold
/// spaces and parentheses of its own: the command ends at the last `)`, and the fields are counted after it.
fn start_time(stat: &str, pid: u32) -> Option<u64> {
    // The id exactly as the kernel prints it, in canonical decimal: `05` is not `5`.
    let rest = stat.strip_prefix(&format!("{pid} ("))?;
    let (_, fields) = rest.rsplit_once(')')?;
    fields.split_whitespace().nth(19)?.parse().ok()
}

/// The length of a service id's hex part, as `arca-fc-helper` takes it: 32 lower-case hex digits.
const SERVICE_ID_HEX: usize = 32;

/// The Firecracker jail of the service `id` (`svc_` and 32 lower-case hex digits, the only form `arca-fc-helper`
/// accepts): `ws-<hex>`.
fn jail_name(id: &str) -> Option<String> {
    let hex = id.strip_prefix("svc_")?;
    (hex.len() == SERVICE_ID_HEX
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    .then(|| format!("ws-{hex}"))
}

/// The jail's cgroup directory, when it holds its processes (`cgroup.events` says `populated 1`). The root must be a
/// cgroup v2 tree (its `cgroup.controllers` reads) before a jail that is not there counts as ended: on a tree that is not
/// mounted, an absent jail proves nothing. The jail is opened beneath that same root handle, never by name again.
fn live_jail(roots: &LocalRoots, jail: &str) -> Result<PinnedDir, MissingReason> {
    let root =
        PinnedDir::open::<&str>(&roots.cgroup, &[]).map_err(|_| MissingReason::Unreadable)?;
    root.read("cgroup.controllers")
        .map_err(|_| MissingReason::Unreadable)?;
    let dir = root
        .open_below(&[FIRECRACKER_CGROUP, jail])
        .map_err(|refused| match refused {
            Refused::NotFound => MissingReason::NotRunning,
            Refused::Unreadable => MissingReason::Unreadable,
        })?;
    let events = dir.read("cgroup.events")?;
    let line = events
        .lines()
        .find(|line| line.split_whitespace().next() == Some("populated"))
        .ok_or(MissingReason::Malformed)?;
    match line.split_whitespace().nth(1) {
        Some("1") => Ok(dir),
        Some("0") => Err(MissingReason::NotRunning),
        _ => Err(MissingReason::Malformed),
    }
}

/// A project or instance name that stays one path component and one URL segment.
fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

#[cfg(test)]
#[path = "replica_signals_tests.rs"]
mod tests;
