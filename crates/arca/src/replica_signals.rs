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
//!   `volatile.uuid` is the UUID of the kernel's own journaled create, it carries the kernel's entry mark, and Incus
//!   places it on this server (no cluster member in its `location`, since a clustered daemon forwards the request and
//!   answers with another member's process id). A recreated, foreign or forwarded instance yields `no_trusted_source`.
//! - `cgroup_memory_psi_some_avg10`, `replica_rss_watermark_ratio`, `cgroup_cpu_throttled_ratio`: the replica's cgroup.
//!   For an Incus instance it is resolved only from the host's `/proc/<pid>/cgroup` of the process id Incus gives (a
//!   nested systemd payload or a virtual machine's QEMU included), and kept only when that path's outermost
//!   `lxc.payload.*` component is the instance's own `lxc.payload.<project>_<name>` (`lxc.payload.<name>` in `default`).
//!   No process id, a shared or unresolved cgroup, or a payload nested beneath another instance's is
//!   `no_trusted_source`. The process directory is held open across the read, and the instance is read again from
//!   Incus after it: a different UUID, entry mark, type, process id or process start time (`/proc/<pid>/stat`, when the
//!   host has it) means another incarnation was read, and every signal is `no_trusted_source`. A Firecracker jail's
//!   cgroup is `arca-fc/ws-<32 hex digits>`, opened beneath the one root handle whose `cgroup.controllers` was checked.
//!   Every directory and file is opened beneath the pinned root without following a link ([`crate::cgroup_tree`]).
//! - `kv_cache_usage_pct`: never measured, since the host cannot check an engine's KV occupancy (a fixed KV arena holds
//!   the same VRAM whether it is full or empty). It is `not_applicable` only when the host verifies the replica cannot
//!   hold one: the service's record says its approved template is not `inference`, no update or reconfigure of it is
//!   running and no plan for it is pending, and either its bound Incus instance has complete and consistent device
//!   records with no GPU, passthrough, hardware NIC, host-path or malformed disk, or raw LXC/QEMU configuration beyond
//!   what the record applies, or its Firecracker jail is verified live on this host's cgroup tree. Anything else is
//!   `missing`.
//! - `prefix_cache_hit_ratio`: always `missing` with `no_trusted_source`. Neither routing nor TTFT proves a hit.
//! - `replica_drain_state`: `missing` with `no_trusted_source`. It comes from the kernel's lifecycle drain record, which
//!   Slice E5 adds; process liveness is not a drain state.
//!
//! The service records are read and stamped first, before any host I/O; then every row is read; then one clock
//! reading, taken after all of the host I/O, ages each row. A row whose host reading is older than the staleness bound
//! (15 s by default), or stamped after that reading, has every observed signal `missing` with `stale`,
//! `kv_cache_usage_pct` and `replica_drain_state` included. `kv_cache_usage_pct` is aged from the older of its host
//! reading and the service record it classifies, so a late row never carries an old classification as fresh.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use arca_incus::{IncusRead, UnixIncus};
use arca_kernel::desired::{Entry, EntryId};
use arca_kernel::identity::NodeId;
use arca_kernel::ownership::KERNEL_ENTRY_KEY;
use arca_mcp::{CallError, Caller, ToolHandler};
use arca_metrics::cgroup::{self, CgroupReplicaReading, MissingReason, Signal};
use serde_json::{Map, Value, json};

use crate::cgroup_tree::{PinnedDir, Refused};
use crate::config::NodeConfig;
use crate::handlers::{Clock, iso_utc};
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

/// What the host's Incus record says about one instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostInstance {
    /// Incus reports it `Running`, or `Ready` (a running instance whose guest has said it is ready).
    pub live: bool,
    /// Its `type`: `container` or `virtual-machine`.
    pub kind: String,
    /// Its `volatile.uuid`.
    pub uuid: Option<String>,
    /// The kernel's entry mark in its own config.
    pub entry: Option<String>,
    /// Incus answers for it from this server: its `location` is absent, empty or `none` (a daemon that is not
    /// clustered). A member's name means a clustered daemon may have forwarded the request to the machine that runs it.
    pub placed_here: bool,
    /// Its device and config records are complete and consistent and hold no accelerator: each device is a plain type,
    /// each NIC is software alone, every disk is a legal root disk, managed volume or a virtual machine's generated
    /// drive, and no `raw.*` key adds configuration Incus does not model.
    pub accelerator_free: bool,
    /// The `raw.lxc` of its own config, as Arca applies it from the service's record.
    pub raw_lxc: Option<String>,
    /// The process id of its init (a container) or its QEMU (a virtual machine), when Incus gives one.
    pub pid: Option<u32>,
}

impl HostInstance {
    /// The instance object Incus answers for `GET /1.0/instances/<name>?recursion=1`. `None` when its status, type,
    /// config, expanded config, devices or expanded devices are missing, which a real answer always has: a record the
    /// host cannot read verifies nothing. `network_type` is the Incus type of a managed network by name (`bridge`,
    /// `ovn`, `macvlan`, `sriov`, `physical`), or `None` when it cannot be read.
    pub fn from_row(
        row: &Value,
        network_type: &dyn Fn(&str) -> Option<String>,
    ) -> Option<HostInstance> {
        let status = row.get("status")?.as_str()?;
        let kind = row.get("type")?.as_str()?;
        let config = row.get("config")?.as_object()?;
        let expanded_config = row.get("expanded_config")?.as_object()?;
        let devices = row.get("devices")?.as_object()?;
        let expanded_devices = row.get("expanded_devices")?.as_object()?;
        let text = |key: &str| config.get(key).and_then(Value::as_str).map(str::to_string);
        let vm = kind == "virtual-machine";
        Some(HostInstance {
            live: matches!(status, "Running" | "Ready"),
            kind: kind.to_string(),
            uuid: text("volatile.uuid"),
            entry: text(KERNEL_ENTRY_KEY),
            placed_here: match row.get("location") {
                None | Some(Value::Null) => true,
                Some(Value::String(location)) => location.is_empty() || location == "none",
                Some(_) => false,
            },
            accelerator_free: devices_consistent(devices, expanded_devices)
                && expanded_devices
                    .values()
                    .all(|device| plain_device(device, vm, network_type))
                && plain_config(config)
                && plain_config(expanded_config),
            raw_lxc: text("raw.lxc"),
            pid: row
                .get("state")
                .and_then(|state| state.get("pid"))
                .and_then(Value::as_u64)
                .filter(|pid| *pid > 0)
                .and_then(|pid| u32::try_from(pid).ok()),
        })
    }

    /// The same incarnation as `other`, as far as Incus can tell: its UUID, entry mark, type, placement, process id,
    /// raw LXC and device verdict are unchanged. Running and Ready count alike.
    fn same_incarnation(&self, other: &HostInstance) -> bool {
        self.kind == other.kind
            && self.uuid == other.uuid
            && self.entry == other.entry
            && self.placed_here == other.placed_here
            && self.pid == other.pid
            && self.raw_lxc == other.raw_lxc
            && self.accelerator_free == other.accelerator_free
            && self.live == other.live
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
        Some("nic") => nic_type(device, network_type)
            .is_some_and(|nictype| SOFTWARE_NIC_TYPES.contains(&nictype.as_str())),
        _ => true,
    }
}

/// The NIC's type: its own `nictype`, or the one its managed `network` gives (`bridge` is `bridged`; `ovn` and
/// `macvlan` keep their names). `None` when it names both, neither, or a network that cannot be read or whose type
/// hands the replica a host device (`sriov`, `physical`).
fn nic_type(device: &Value, network_type: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    match (device.get("nictype"), device.get("network")) {
        (Some(Value::String(nictype)), None) => Some(nictype.clone()),
        (None, Some(Value::String(network))) if !network.is_empty() => {
            match network_type(network)?.as_str() {
                "bridge" => Some("bridged".to_string()),
                "ovn" => Some("ovn".to_string()),
                "macvlan" => Some("macvlan".to_string()),
                _ => None,
            }
        }
        _ => None,
    }
}

/// A disk of one of the shapes Incus gives a replica without a host path: the root disk (`path` `/`, a pool, no
/// source), a managed storage volume (a pool and a volume name as its source), or a virtual machine's configuration
/// drive Incus generates (no pool). A host path of any kind (`/`, `/dev/...`, `/srv/...`), a source that is not a
/// string, a pooled disk with no source off the root, or a generated drive on a container is refused.
fn plain_disk(device: &Value, vm: bool) -> bool {
    let pool = device.get("pool");
    let pooled = pool
        .and_then(Value::as_str)
        .is_some_and(|pool| !pool.is_empty());
    let root = device.get("path").and_then(Value::as_str) == Some("/");
    match device.get("source") {
        None => pooled && root,
        // The root disk is the pool's own instance volume: one that names a source is not that shape.
        Some(_) if root => false,
        Some(Value::String(source)) if GENERATED_DISK_SOURCES.contains(&source.as_str()) => {
            vm && pool.is_none()
        }
        Some(Value::String(source)) => {
            pooled && !source.is_empty() && !source.contains('/') && !source.contains(':')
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
            self.0
                .get(&format!("/1.0/networks/{network}?project={project}"))
                .ok()?
                .get("type")?
                .as_str()
                .map(str::to_string)
        };
        HostInstance::from_row(&row, &network_type)
    }
}

/// The node's records as one call reads them.
pub struct NodeRecords {
    pub entries: Vec<Entry>,
    pub node: NodeId,
}

/// The node's records, read once per call.
pub type Records = Arc<dyn Fn() -> Result<NodeRecords, CallError> + Send + Sync>;

/// What the kernel holds now of one service that a call selected.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Recorded {
    /// The UUID of its instance, from the kernel's own journaled create.
    pub uuid: Option<String>,
    /// An update or reconfigure of it is running, or a plan for it is pending: the instance's config may be ahead of
    /// what its running process booted with.
    pub unsettled: bool,
}

/// [`Recorded`] of the service entry and its instance name, asked only for the services a call answers for.
pub type Recall = Arc<dyn Fn(&EntryId, &str) -> Result<Recorded, CallError> + Send + Sync>;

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
    clock: Clock,
    max_age_ms: u64,
}

impl ReplicaSignals {
    /// The node's handler: its kernel's records, its Incus, and the host's trees while `local` says they are its host.
    pub fn new(
        kernel: Arc<Mutex<Kernel>>,
        cfg: &NodeConfig,
        clock: Clock,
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
        let recall: Recall = {
            let node = cfg.clone();
            Arc::new(move |entry: &EntryId, instance: &str| {
                let kernel = crate::handlers::lock(&kernel)?;
                Ok(Recorded {
                    uuid: kernel.service_uuid(entry, instance),
                    unsettled: crate::handlers::service_update::is_updating(&node, entry)
                        || kernel
                            .pending_plans()
                            .iter()
                            .any(|plan| &plan.entry == entry),
                })
            })
        };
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
        clock: Clock,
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
        let records = (self.records)()?;
        // The records are stamped before any host I/O: a row's KV classification is no fresher than this.
        let classified_at = (self.clock)();
        // The services this caller may read, before anything else: a group is resolved against them only, and a
        // service the token may not read costs the kernel and the host nothing.
        let authorized: Vec<(EntryId, ServiceConfig)> = records
            .entries
            .iter()
            .filter(|entry| entry.plugin.0 == "arca.service" && !entry.disabled)
            .filter_map(|entry| {
                serde_json::from_value::<ServiceConfig>(entry.config.clone())
                    .ok()
                    .map(|config| (entry.id.clone(), config))
            })
            // A function runs once and stops: it is not a replica.
            .filter(|(_, config)| config.function.is_none())
            .filter(|(_, config)| config.tenant.as_ref().map(|t| t.id.as_str()) == tenant)
            .filter(|(_, config)| limit.is_none_or(|limit| limit.allows(tenant, &config.name)))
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
                            if authorized.iter().any(|(_, config)| config.name == member) =>
                        {
                            Some(member)
                        }
                        _ => return Err(crate::group::missing_group()),
                    },
                }
            }
        };
        let mut configs: Vec<(EntryId, ServiceConfig)> = authorized
            .into_iter()
            .filter(|(_, config)| service.is_none_or(|service| config.name == service))
            .filter(|(_, config)| member.as_deref().is_none_or(|member| config.name == member))
            .collect();
        configs.sort_by(|a, b| a.1.name.cmp(&b.1.name));
        if configs.is_empty() {
            return Ok(Vec::new());
        }
        let roots = (self.locality)();
        let mut observed = Vec::with_capacity(configs.len());
        for (entry, config) in &configs {
            // The kernel is asked only of the services this answer is for.
            let recorded = (self.recall)(entry, &config.instance)?;
            observed.push(self.observe(entry, config, &recorded, roots.as_ref(), classified_at));
        }
        // One reading of the clock, after every row's host I/O, ages them all.
        let now = (self.clock)();
        Ok(observed
            .into_iter()
            .map(|observed| observed.answer(now, self.max_age_ms))
            .collect())
    }

    /// One replica's host observations, stamped before its first host read.
    fn observe(
        &self,
        entry: &EntryId,
        config: &ServiceConfig,
        recorded: &Recorded,
        roots: Option<&LocalRoots>,
        classified_at: u64,
    ) -> Observed {
        let backend = Backend::of(config);
        let measured_at = (self.clock)();
        let missing = |reason| CgroupReplicaReading::missing(measured_at, reason);
        let (replica, reading, kv) = match backend {
            Backend::Container | Backend::VirtualMachine => {
                let host = self.host.instance(&config.project, &config.instance);
                let (reading, kv) = match host {
                    None => (
                        missing(MissingReason::Unreadable),
                        Err(MissingReason::NoTrustedSource),
                    ),
                    Some(host) if !bound(&host, backend, entry, recorded.uuid.as_ref()) => (
                        missing(MissingReason::NoTrustedSource),
                        Err(MissingReason::NoTrustedSource),
                    ),
                    Some(host) => {
                        let read = match roots {
                            None => Ok(missing(MissingReason::NoTrustedSource)),
                            Some(_) if !host.live => Ok(missing(MissingReason::NotRunning)),
                            Some(roots) => self.read_bound(
                                roots,
                                config,
                                backend,
                                entry,
                                recorded,
                                &host,
                                measured_at,
                            ),
                        };
                        match read {
                            Ok(reading) => {
                                // The exemption holds only for config the running process booted with: none
                                // pending, none in flight, and the raw LXC Arca applies from the record.
                                let settled = !recorded.unsettled
                                    && (backend != Backend::Container
                                        || host.raw_lxc == crate::service::raw_lxc_value(config));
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
                };
                (config.instance.clone(), reading, kv)
            }
            Backend::Firecracker => {
                let jail = config.id.as_deref().and_then(jail_name);
                let dir = match (roots, &jail) {
                    (None, _) => Err(MissingReason::NoTrustedSource),
                    (Some(_), None) => Err(MissingReason::Unreadable),
                    (Some(roots), Some(jail)) => live_jail(roots, jail),
                };
                let (reading, kv) = match dir {
                    // Firecracker passes no PCI device through to its guest, so a jail verified live on this host's
                    // cgroup tree never holds a GPU.
                    Ok(dir) => (
                        cgroup::read_replica_with(|leaf| dir.read(leaf), measured_at),
                        if recorded.unsettled {
                            Err(MissingReason::NoTrustedSource)
                        } else {
                            kv_verdict(true, config)
                        },
                    ),
                    Err(reason) => (missing(reason), Err(MissingReason::NoTrustedSource)),
                };
                (jail.unwrap_or_else(|| config.instance.clone()), reading, kv)
            }
        };
        Observed {
            replica,
            service: config.name.clone(),
            project: config.project.clone(),
            tenant: config.tenant.as_ref().map(|tenant| tenant.id.clone()),
            backend,
            reading,
            kv,
            classified_at,
        }
    }

    /// The live Incus instance's cgroup reading, bound to the incarnation `host` describes. Its process directory is
    /// held open from before its cgroup is resolved until after the instance is read again: without a process id, a
    /// cgroup the process does not own, or an instance that changed across the read, it is `NoTrustedSource`.
    #[allow(clippy::too_many_arguments)]
    fn read_bound(
        &self,
        roots: &LocalRoots,
        config: &ServiceConfig,
        backend: Backend,
        entry: &EntryId,
        recorded: &Recorded,
        host: &HostInstance,
        measured_at: u64,
    ) -> Result<CgroupReplicaReading, MissingReason> {
        let payload =
            payload_name(&config.project, &config.instance).ok_or(MissingReason::Unreadable)?;
        // No process id from Incus: nothing ties any cgroup to this instance.
        let pid = host.pid.ok_or(MissingReason::NoTrustedSource)?;
        let process = PinnedDir::open(&roots.proc, &[pid.to_string()])
            .map_err(|_| MissingReason::NoTrustedSource)?;
        let started = match process.read("stat") {
            Ok(text) => Some(start_time(&text).ok_or(MissingReason::NoTrustedSource)?),
            Err(_) => None,
        };
        let text = process.read("cgroup")?;
        let components = owned_cgroup(&text, &payload).ok_or(MissingReason::NoTrustedSource)?;
        let dir =
            PinnedDir::open(&roots.cgroup, &components).map_err(|_| MissingReason::Unreadable)?;
        let reading = cgroup::read_replica_with(|leaf| dir.read(leaf), measured_at);
        // The same incarnation after the read as before it, by Incus and by the process itself.
        let again = self
            .host
            .instance(&config.project, &config.instance)
            .ok_or(MissingReason::NoTrustedSource)?;
        if !bound(&again, backend, entry, recorded.uuid.as_ref()) || !host.same_incarnation(&again)
        {
            return Err(MissingReason::NoTrustedSource);
        }
        if let Some(started) = started {
            let still = process.read("stat").ok().and_then(|text| start_time(&text));
            if still != Some(started) {
                return Err(MissingReason::NoTrustedSource);
            }
        }
        Ok(reading)
    }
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
    /// When the service record that classified `kv` was read.
    classified_at: u64,
}

impl Observed {
    /// The row as it is answered at `now`: a reading older than `max_age_ms`, or stamped after `now`, has every
    /// observed signal missing as stale.
    fn answer(self, now: u64, max_age_ms: u64) -> Value {
        let stale = self.reading.is_stale(now, max_age_ms);
        // The KV verdict is as old as the older of its two inputs: the host reading and the service record.
        let classification_stale =
            now < self.classified_at || now - self.classified_at > max_age_ms;
        let at = iso_utc(self.reading.measured_at_ms);
        let reading = self.reading.at(now, max_age_ms);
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
                "kv_cache_usage_pct": unmeasured(kv, &at),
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

/// The process start time in `/proc/<pid>/stat` (its 22nd field, counted after the command in parentheses, which may
/// hold spaces): what tells a process from a later one that reuses its id.
fn start_time(stat: &str) -> Option<u64> {
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(19)?.parse().ok()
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
