//! `replica_signals`: each local replica's host-measured signals, read-only, at Viewer scope.
//!
//! Every figure is measured by this kernel on the host (`node_cross_checked`): the replica's own cgroup v2 files
//! ([`arca_metrics::cgroup`]), the host's Incus record of its instance, and the service's record and template on this
//! node. No argument carries a figure (the params are closed), and nothing is read from inside a guest or asked of an
//! engine, so a tenant's code cannot inflate or deflate what a supervisor reads.
//!
//! - `cgroup_memory_psi_some_avg10`, `replica_rss_watermark_ratio`, `cgroup_cpu_throttled_ratio`: the replica's cgroup,
//!   an Incus container's payload cgroup (`lxc.payload.<name>` in the `default` project, `lxc.payload.<project>_<name>`
//!   in any other) or a Firecracker jail's (`arca-fc/ws-<id>`). A virtual machine's host cgroup is not resolved, so
//!   its three are missing.
//! - `kv_cache_usage_pct`: never measured, since the host cannot check an engine's KV occupancy (a fixed KV arena holds
//!   the same VRAM whether it is full or empty). It is `not_applicable` only when the host verifies the replica cannot
//!   hold one: its host config attaches no GPU or passthrough device, and its template is not marked `inference`.
//!   Anything else, an unreadable instance or template included, is `missing` with `no_trusted_source`.
//! - `prefix_cache_hit_ratio`: always `missing` with `no_trusted_source`. Neither routing nor TTFT proves a hit.
//! - `replica_drain_state`: `serving` while the host runs the replica; `missing` with a reason otherwise.
//!
//! A reading older than the staleness bound (15 s by default) when the answer is made is dropped: each of its signals is
//! `missing` with `stale`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use arca_incus::{IncusRead, UnixIncus};
use arca_kernel::desired::Entry;
use arca_kernel::identity::NodeId;
use arca_mcp::{CallError, Caller, ToolHandler};
use arca_metrics::cgroup::{self, CgroupReplicaReading, MissingReason, Signal};
use serde_json::{Value, json};

use crate::config::NodeConfig;
use crate::handlers::{Clock, iso_utc};
use crate::kernel::Kernel;
use crate::service::{ServiceBackend, ServiceConfig, Template};

/// The verb's name.
pub const VERB: &str = "replica_signals";

/// How old a host reading may be when the answer is made, in milliseconds. An older one counts as missing.
pub const DEFAULT_MAX_AGE_MS: u64 = 15_000;

/// Where the host's cgroup v2 hierarchy is mounted.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// The cgroup every Firecracker jail is placed under (the helper's `PARENT_CGROUP`).
pub const FIRECRACKER_CGROUP: &str = "arca-fc";

/// The Incus device types a replica may carry and still be verified free of an accelerator. Every other type (`gpu`,
/// `pci`, `usb`, `unix-char`, `unix-block`, `unix-hotplug`, `infiniband`, ...) may hand a device to the replica.
const PLAIN_DEVICE_TYPES: [&str; 4] = ["disk", "nic", "proxy", "none"];

const SOURCE: &str = arca_api::verbs::REPLICA_SIGNAL_SOURCE;

/// What the host's Incus record says about one instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostInstance {
    /// Incus reports it `Running`.
    pub running: bool,
    /// Its expanded devices hold no accelerator: each is a plain type, and no disk hands in a `/dev` node.
    pub accelerator_free: bool,
}

impl HostInstance {
    /// The instance object Incus answers for `GET /1.0/instances/<name>`. `None` when it has no status or no expanded
    /// devices, which a real answer always has: a record the host cannot read verifies nothing.
    pub fn from_row(row: &Value) -> Option<HostInstance> {
        let status = row.get("status")?.as_str()?;
        let devices = row.get("expanded_devices")?.as_object()?;
        Some(HostInstance {
            running: status == "Running",
            accelerator_free: devices.values().all(plain_device),
        })
    }
}

/// A device that cannot hand an accelerator to the instance.
fn plain_device(device: &Value) -> bool {
    let kind = device.get("type").and_then(Value::as_str);
    if !kind.is_some_and(|kind| PLAIN_DEVICE_TYPES.contains(&kind)) {
        return false;
    }
    // A disk device can pass a device node in (`source: /dev/nvidia0`, `/dev/dri/...`).
    kind != Some("disk")
        || !device
            .get("source")
            .and_then(Value::as_str)
            .is_some_and(|source| source.trim_start().starts_with("/dev"))
}

/// The host's record of instances. A test supplies its own.
pub trait HostInstances: Send + Sync {
    /// The instance `name` in `project`, or `None` when it cannot be read.
    fn instance(&self, project: &str, name: &str) -> Option<HostInstance>;
}

/// The local Incus daemon, with GET requests only.
pub struct IncusInstances(pub UnixIncus);

impl HostInstances for IncusInstances {
    fn instance(&self, project: &str, name: &str) -> Option<HostInstance> {
        if !plain_name(project) || !plain_name(name) {
            return None;
        }
        let row = self
            .0
            .get(&format!("/1.0/instances/{name}?project={project}"))
            .ok()?;
        HostInstance::from_row(&row)
    }
}

/// The node's records and its own id, read once per call.
pub type Records = Arc<dyn Fn() -> Result<(Vec<Entry>, NodeId), CallError> + Send + Sync>;

/// The `replica_signals` handler.
pub struct ReplicaSignals {
    records: Records,
    templates: PathBuf,
    cgroup_root: PathBuf,
    host: Arc<dyn HostInstances>,
    clock: Clock,
    max_age_ms: u64,
}

impl ReplicaSignals {
    /// The node's handler: its kernel's records, its templates, the host's cgroup tree and its local Incus.
    pub fn new(kernel: Arc<Mutex<Kernel>>, cfg: &NodeConfig, clock: Clock) -> Self {
        let records: Records = Arc::new(move || {
            let kernel = crate::handlers::lock(&kernel)?;
            Ok((kernel.entries().to_vec(), kernel.node_id()))
        });
        Self::with_parts(
            records,
            cfg.state_dir.join("templates"),
            PathBuf::from(CGROUP_ROOT),
            Arc::new(IncusInstances(UnixIncus::new(cfg.incus.socket.clone()))),
            clock,
        )
    }

    /// A handler over the given records, template folder, cgroup root, host record and clock.
    pub fn with_parts(
        records: Records,
        templates: PathBuf,
        cgroup_root: PathBuf,
        host: Arc<dyn HostInstances>,
        clock: Clock,
    ) -> Self {
        Self {
            records,
            templates,
            cgroup_root,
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

    fn rows(&self, args: &Value) -> Result<Vec<Value>, CallError> {
        let tenant = args.get("tenant").and_then(Value::as_str);
        let service = args.get("service").and_then(Value::as_str);
        let (entries, node) = (self.records)()?;
        let member = args
            .get("group")
            .and_then(Value::as_str)
            .map(|group| crate::group::local_member_service(&entries, node, tenant, group))
            .transpose()?;
        let mut configs: Vec<ServiceConfig> = entries
            .iter()
            .filter(|entry| entry.plugin.0 == "arca.service" && !entry.disabled)
            .filter_map(|entry| serde_json::from_value::<ServiceConfig>(entry.config.clone()).ok())
            // A function runs once and stops: it is not a replica.
            .filter(|config| config.function.is_none())
            .filter(|config| config.tenant.as_ref().map(|t| t.id.as_str()) == tenant)
            .filter(|config| service.is_none_or(|service| config.name == service))
            .filter(|config| member.as_deref().is_none_or(|member| config.name == member))
            .collect();
        configs.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(configs.iter().map(|config| self.row(config)).collect())
    }

    fn row(&self, config: &ServiceConfig) -> Value {
        let backend = Backend::of(config);
        let measured_at = (self.clock)();
        let host = match backend {
            Backend::Firecracker => None,
            Backend::Container | Backend::VirtualMachine => {
                self.host.instance(&config.project, &config.instance)
            }
        };
        let (replica, reading, drain) = match backend {
            Backend::Container => {
                let replica = config.instance.clone();
                let (reading, drain) = match &host {
                    None => (
                        CgroupReplicaReading::missing(measured_at, MissingReason::Unreadable),
                        Err(MissingReason::Unreadable),
                    ),
                    Some(host) if !host.running => (
                        CgroupReplicaReading::missing(measured_at, MissingReason::NotRunning),
                        Err(MissingReason::NotRunning),
                    ),
                    Some(_) => (
                        container_cgroup(&self.cgroup_root, &config.project, &config.instance)
                            .map_or_else(
                                || {
                                    CgroupReplicaReading::missing(
                                        measured_at,
                                        MissingReason::Unreadable,
                                    )
                                },
                                |dir| cgroup::read_replica(&dir, measured_at),
                            ),
                        Ok(()),
                    ),
                };
                (replica, reading, drain)
            }
            Backend::VirtualMachine => {
                let drain = match &host {
                    None => Err(MissingReason::Unreadable),
                    Some(host) if !host.running => Err(MissingReason::NotRunning),
                    Some(_) => Ok(()),
                };
                (
                    config.instance.clone(),
                    CgroupReplicaReading::missing(measured_at, MissingReason::NoTrustedSource),
                    drain,
                )
            }
            Backend::Firecracker => {
                let jail = config.id.as_deref().and_then(jail_name);
                let dir = jail
                    .as_deref()
                    .map(|jail| self.cgroup_root.join(FIRECRACKER_CGROUP).join(jail));
                let drain = dir
                    .as_deref()
                    .map_or(Err(MissingReason::Unreadable), populated);
                let reading = match (&dir, drain) {
                    (Some(dir), Ok(())) => cgroup::read_replica(dir, measured_at),
                    (_, Err(reason)) => CgroupReplicaReading::missing(measured_at, reason),
                    (None, Ok(())) => {
                        CgroupReplicaReading::missing(measured_at, MissingReason::Unreadable)
                    }
                };
                (
                    jail.unwrap_or_else(|| config.instance.clone()),
                    reading,
                    drain,
                )
            }
        };
        // The bound is checked when the answer is made: a read that took too long is not served as fresh.
        let now = (self.clock)();
        let stale = reading.is_stale(now, self.max_age_ms);
        let reading = reading.at(now, self.max_age_ms);
        let drain = if stale {
            Err(MissingReason::Stale)
        } else {
            drain
        };
        let at = iso_utc(measured_at);
        let kv = kv_verdict(backend, host.as_ref(), self.template(config).as_ref());
        let mut row = json!({
            "replica": replica,
            "service": config.name,
            "project": config.project,
            "backend": backend.as_str(),
            "source": SOURCE,
            "measuredAt": at,
            "signals": {
                "cgroup_memory_psi_some_avg10": measured(reading.memory_psi_some_avg10, &at),
                "replica_rss_watermark_ratio": measured(reading.rss_watermark_ratio, &at),
                "cgroup_cpu_throttled_ratio": measured(reading.cpu_throttled_ratio, &at),
                "kv_cache_usage_pct": unmeasured(kv, &at),
                "prefix_cache_hit_ratio": unmeasured(Err(MissingReason::NoTrustedSource), &at),
                "replica_drain_state": drain_state(drain, &at),
            },
        });
        if let Some(tenant) = &config.tenant {
            row["tenant"] = json!(tenant.id);
        }
        row
    }

    /// The service's template as installed on this node, or `None` when it cannot be read.
    fn template(&self, config: &ServiceConfig) -> Option<Template> {
        crate::service::template_name_ok(&config.template)
            .then(|| crate::service::load_template(&self.templates, &config.template).ok())
            .flatten()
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
            "replicas": self.rows(&args)?,
            "maxAgeSeconds": self.max_age_ms.div_ceil(1_000),
        });
        match &caller.limits.services {
            None => Ok(answer),
            Some(services) => arca_api::limits::cut(verb, services, &args, answer)
                .ok_or(CallError::Forbidden { verb: VERB.into() }),
        }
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

/// Whether the replica is verified unable to hold a KV cache. Fails closed: `NoTrustedSource` unless the host record
/// and the template both say so.
fn kv_verdict(
    backend: Backend,
    host: Option<&HostInstance>,
    template: Option<&Template>,
) -> Signal<()> {
    // Firecracker passes no PCI device through to its guest, so a jail never holds a GPU.
    let accelerator_free = match backend {
        Backend::Firecracker => true,
        Backend::Container | Backend::VirtualMachine => host.is_some_and(|h| h.accelerator_free),
    };
    let not_inference = template.is_some_and(|template| !template.inference);
    Err(if accelerator_free && not_inference {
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

fn drain_state(signal: Signal<()>, at: &str) -> Value {
    match signal {
        Ok(()) => {
            json!({"status": "present", "value": "serving", "source": SOURCE, "measuredAt": at})
        }
        Err(reason) => missing(reason, at),
    }
}

fn missing(reason: MissingReason, at: &str) -> Value {
    json!({"status": "missing", "value": null, "source": SOURCE, "measuredAt": at, "reason": reason.as_str()})
}

/// An Incus container's payload cgroup: `lxc.payload.<name>` in the `default` project, `lxc.payload.<project>_<name>`
/// in any other. `None` for a name that could climb out of the tree.
pub fn container_cgroup(root: &Path, project: &str, instance: &str) -> Option<PathBuf> {
    if !plain_name(project) || !plain_name(instance) {
        return None;
    }
    Some(if project == "default" {
        root.join(format!("lxc.payload.{instance}"))
    } else {
        root.join(format!("lxc.payload.{project}_{instance}"))
    })
}

/// The Firecracker jail of the service `id` (`svc_<hex>`): `ws-<hex>`.
fn jail_name(id: &str) -> Option<String> {
    let hex = id.strip_prefix("svc_")?;
    (!hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| format!("ws-{hex}"))
}

/// Whether the jail's cgroup holds its processes: `cgroup.events` says `populated 1`. A cgroup that is gone was ended.
fn populated(dir: &Path) -> Signal<()> {
    match std::fs::symlink_metadata(dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(MissingReason::NotRunning);
        }
        Ok(meta) if meta.is_dir() => {}
        _ => return Err(MissingReason::Unreadable),
    }
    let events = cgroup::read_bounded(&dir.join("cgroup.events"))?;
    let line = events
        .lines()
        .find(|line| line.split_whitespace().next() == Some("populated"))
        .ok_or(MissingReason::Malformed)?;
    match line.split_whitespace().nth(1) {
        Some("1") => Ok(()),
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
