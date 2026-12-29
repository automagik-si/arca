//! Node-side lifecycle for the Cloud workspace backend.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use arca_fc_agent::{Identity, WorkspaceStart};
use arca_incus::UnixIncus;
use arca_kernel::desired::{Entry, EntryId};
use arca_mcp::CallError;
use arca_microvm::Workspace;
use arca_netproject::tenant::{PolicyRule, Purpose};
use arca_runners::firecracker::helper::{
    Command, ExecHelper, WORKSPACE_GATEWAY, WorkspaceCommand, WorkspaceNetwork, WorkspaceRule,
    WorkspaceStorage,
};
use arca_runners::launcher::LaunchError;
use serde_json::{Value, json};

use crate::config::{NodeConfig, WorkspaceMicrovm};
use crate::desired_store::EntryChange;
use crate::handlers::{host_observation, iso_utc, now_ms, service_entries, service_entry};
use crate::kernel::Kernel;
use crate::service::{ServiceBackend, ServiceConfig};

pub(crate) mod import;

pub(crate) const IMPORTED: &str = "cloud-imported-vm";
pub(crate) const TEMPLATE: &str = "cloud-automagik-workspace";
pub(crate) const CPUS: u32 = 2;
pub(crate) const MEMORY: &str = "4GiB";
pub(crate) const ROOT_DISK: &str = "20GiB";
const DESIRED_STATE: &str = "desired_state";

fn selected(
    opt_in: Option<&WorkspaceMicrovm>,
    tenant: Option<&str>,
    template: &str,
    reach: Option<&str>,
) -> Option<ServiceBackend> {
    opt_in
        .filter(|cfg| {
            cfg.tenant.as_deref().is_none_or(|id| Some(id) == tenant)
                && template == TEMPLATE
                && reach == Some("cloud")
        })
        .map(|cfg| ServiceBackend::Firecracker {
            rootfs: cfg.rootfs.clone(),
            storage: WorkspaceStorage::Rbd,
        })
}

pub(crate) fn select(
    node: &NodeConfig,
    tenant: Option<&str>,
    config: &ServiceConfig,
) -> Option<ServiceBackend> {
    let settings = config.vm.as_ref().and_then(|vm| vm.guest_settings());
    selected(
        node.kernel.workspace_microvm.as_ref(),
        tenant,
        &config.template,
        settings.as_ref().and_then(|s| s["reach"].as_str()),
    )
}

pub(crate) fn record(entries: &[Entry], project: &str, instance: &str) -> Option<ServiceConfig> {
    service_entries(entries)
        .into_iter()
        .map(|(_, record)| record)
        .find(|record| {
            record.backend.is_some() && record.project == project && record.instance == instance
        })
}

pub(crate) fn refused(why: impl ToString) -> CallError {
    CallError::Refused {
        code: "WorkspaceMicrovm".into(),
        message: why.to_string(),
    }
}

fn id(config: &ServiceConfig) -> Result<&str, CallError> {
    config
        .id
        .as_deref()
        .ok_or_else(|| refused("workspace has no service ID"))
}

pub(crate) fn runner(node: &NodeConfig) -> Result<(&str, &[String]), CallError> {
    node.runners
        .as_ref()
        .and_then(|runners| {
            runners.pools.iter().find_map(|pool| {
                if pool.launcher == arca_runners::config::LauncherKind::Firecracker {
                    pool.firecracker.as_ref()
                } else {
                    None
                }
            })
        })
        .map(|runner| (runner.kernel.as_str(), runner.helper.as_slice()))
        .or_else(|| {
            let app = &node.workloads.as_ref()?.app.as_ref()?.settings;
            Some((app.kernel.as_str(), app.helper.as_slice()))
        })
        .ok_or_else(|| refused("the workspace needs this node's Firecracker kernel and helper"))
}

#[cfg(test)]
thread_local! {
    pub(crate) static TEST_HELPER: std::cell::RefCell<Option<arca_mvm_engine::fake::FakeHelper>> =
        const { std::cell::RefCell::new(None) };
}

fn with<T>(
    node: &NodeConfig,
    config: &ServiceConfig,
    action: impl FnOnce(Workspace<'_>) -> Result<T, LaunchError>,
) -> Result<T, CallError> {
    let (kernel, args) = runner(node)?;
    let storage = match config.backend {
        Some(ServiceBackend::Firecracker { storage, .. }) => storage,
        Some(ServiceBackend::Imported { .. }) => WorkspaceStorage::Local,
        None => WorkspaceStorage::Rbd,
    };
    let live_move = (node.kernel.workspace_microvm.as_ref()).is_some_and(|spaces| spaces.live_move);
    #[cfg(test)]
    if let Some(helper) = TEST_HELPER.with(|helper| helper.borrow().clone()) {
        return action(Workspace {
            helper: &helper,
            kernel,
            id: id(config)?,
            storage,
            live_move,
        })
        .map_err(refused);
    }
    let helper = ExecHelper::new(args.to_vec()).map_err(refused)?;
    action(Workspace {
        helper: &helper,
        kernel,
        id: id(config)?,
        storage,
        live_move,
    })
    .map_err(refused)
}

/// Whether the helper takes this kernel or root file for a boot. An older helper only says whether it is there.
fn boot_file(workspace: &Workspace<'_>, file: &str) -> Result<(), LaunchError> {
    let exists = WorkspaceCommand::RootfsExists(file.into());
    let answer = workspace.helper.run(&Command::Workspace(exists))?;
    if answer.trim() == "true" {
        return Ok(());
    }
    Err(LaunchError(format!(
        "{file} is missing from the Firecracker image folder"
    )))
}

/// The root file a start takes: the node's configured one, or the recorded one if the helper does not take that.
/// The second value then says why.
fn root_file<'a>(
    node: &'a NodeConfig,
    workspace: &Workspace<'_>,
    recorded: &'a str,
) -> (&'a str, Option<String>) {
    let configured = node.kernel.workspace_microvm.as_ref();
    match configured.map(|cfg| cfg.rootfs.as_str()) {
        Some(configured) if configured != recorded => match boot_file(workspace, configured) {
            Ok(()) => (configured, None),
            Err(why) => (recorded, Some(format!("{configured} was refused: {why}"))),
        },
        _ => (recorded, None),
    }
}

/// A start that failed with the recorded root file also says why it did not take the configured one.
fn with_refusal(error: LaunchError, refusal: Option<&String>) -> LaunchError {
    match refusal {
        Some(refusal) => LaunchError(format!("{error}; {refusal}")),
        None => error,
    }
}

/// Asked before a restart stops the guest: whether the next start's kernel and root file would be taken.
pub(crate) fn check_boot_files(node: &NodeConfig, config: &ServiceConfig) -> Result<(), CallError> {
    with(node, config, |workspace| {
        boot_file(&workspace, workspace.kernel)?;
        // An imported VM's root file is its own disk.
        let Some(ServiceBackend::Firecracker { rootfs, .. }) = &config.backend else {
            return Ok(());
        };
        let (file, refusal) = root_file(node, &workspace, rootfs);
        boot_file(&workspace, file).map_err(|error| with_refusal(error, refusal.as_ref()))
    })
}

fn state_dir(node: &NodeConfig, config: &ServiceConfig) -> PathBuf {
    node.state_dir
        .join("workspace-microvms")
        .join(config.entry_id())
}

pub(crate) fn intended_running(
    node: &NodeConfig,
    config: &ServiceConfig,
) -> Result<bool, CallError> {
    let dir = state_dir(node, config);
    match fs::read(dir.join(DESIRED_STATE)) {
        Ok(state) if state == b"running" => Ok(true),
        Ok(state) if state == b"stopped" => Ok(false),
        Ok(_) => Err(refused("invalid workspace desired power state")),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            dir.join("started").try_exists().map_err(refused)
        }
        Err(error) => Err(refused(error)),
    }
}

/// Record power intent while holding the workspace's start lock.
pub(crate) fn set_intended_running(
    node: &NodeConfig,
    config: &ServiceConfig,
    _lock: &File,
    running: bool,
) -> Result<(), CallError> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    let dir = state_dir(node, config);
    let temp = dir.join(".desired_state.tmp");
    let save = || -> std::io::Result<()> {
        match fs::remove_file(&temp) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(if running { b"running" } else { b"stopped" })?;
        file.sync_all()?;
        fs::rename(&temp, dir.join(DESIRED_STATE))?;
        File::open(&dir)?.sync_all()?;
        // The first start can also have created the workspace directory and its parent.
        File::open(node.state_dir.join("workspace-microvms"))?.sync_all()?;
        File::open(&node.state_dir)?.sync_all()
    };
    save().map_err(refused)
}

/// How long a lock that was let go can still look taken: a helper that is just being started has a copy of every open file
/// until it runs.
const COPIED_LOCK: Duration = Duration::from_millis(200);

/// Take this workspace's lock without waiting for a start under the node's write gate.
pub(crate) fn start_lock(node: &NodeConfig, config: &ServiceConfig) -> Result<File, CallError> {
    let dir = state_dir(node, config);
    fs::create_dir_all(&dir).map_err(refused)?;
    match config.id.as_deref() {
        Some(id) if arca_mvm_engine::helper::workspace::validate_id(id).is_ok() => {
            lock_lifecycle(&node.state_dir, id)
        }
        _ => lock_path(&dir, "start.lock"),
    }
}

/// The CLI and receiving Link handler only have the workspace ID.
pub(crate) fn lock_lifecycle(state: &std::path::Path, id: &str) -> Result<File, CallError> {
    arca_mvm_engine::helper::workspace::validate_id(id).map_err(refused)?;
    let dir = state.join("workspace-microvms").join(".lifecycle");
    fs::create_dir_all(&dir).map_err(refused)?;
    lock_path(&dir, id)
}

fn lock_path(dir: &std::path::Path, name: &str) -> Result<File, CallError> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(dir.join(name))
        .map_err(refused)?;
    let until = Instant::now() + COPIED_LOCK;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) if Instant::now() < until => {
                std::thread::park_timeout(Duration::from_millis(5));
            }
            Err(TryLockError::WouldBlock) => {
                return Err(refused(
                    "the workspace is still starting, stopping or moving; retry after it finishes",
                ));
            }
            Err(TryLockError::Error(error)) => return Err(refused(error)),
        }
    }
}

/// The workspace's lock, waited for until `until`.
pub(crate) fn start_lock_by(
    node: &NodeConfig,
    config: &ServiceConfig,
    until: Instant,
) -> Option<File> {
    loop {
        match start_lock(node, config) {
            Ok(lock) => return Some(lock),
            Err(_) if Instant::now() < until => {
                std::thread::park_timeout(Duration::from_millis(50));
            }
            Err(_) => return None,
        }
    }
}

pub(crate) fn bind_storage(node: &NodeConfig, config: &mut ServiceConfig) -> Result<(), CallError> {
    if let Some(ServiceBackend::Firecracker { .. }) = config.backend {
        let selected = configured_storage(node, config)?;
        if let Some(ServiceBackend::Firecracker { storage, .. }) = &mut config.backend {
            *storage = selected;
        }
    }
    Ok(())
}

fn configured_storage(
    node: &NodeConfig,
    config: &ServiceConfig,
) -> Result<WorkspaceStorage, CallError> {
    with(node, config, |workspace| {
        let answer = workspace
            .helper
            .run(&Command::Workspace(WorkspaceCommand::Storage))?;
        serde_json::from_str(&answer)
            .map_err(|error| LaunchError(format!("workspace storage selection: {error}")))
    })
}

pub(crate) fn configure_imported(
    node: &NodeConfig,
    config: &mut ServiceConfig,
) -> Result<(), CallError> {
    let vm = config
        .vm
        .as_ref()
        .ok_or_else(|| refused("missing VM record"))?;
    let settings = vm
        .guest_settings()
        .ok_or_else(|| refused("missing VM settings"))?;
    let disk = settings["diskImage"]
        .as_str()
        .filter(|name| arca_mvm_engine::helper::raw_image::name_ok(name))
        .ok_or_else(|| refused("diskImage must be an ext4 basename"))?;
    let vcpu = settings["vcpu"]
        .as_u64()
        .filter(|n| (1..=32).contains(n))
        .ok_or_else(|| refused("vcpu must be an integer from 1 to 32"))? as u32;
    let mem_mib = settings["memMib"]
        .as_u64()
        .filter(|n| (512..=65536).contains(n))
        .ok_or_else(|| refused("memMib must be an integer from 512 to 65536"))?;
    let bytes: u64 = with(node, config, |w| {
        w.helper
            .run(&Command::Workspace(WorkspaceCommand::ImageSize(
                disk.into(),
            )))
    })?
    .trim()
    .parse()
    .map_err(refused)?;
    let limits = config
        .limits
        .as_mut()
        .ok_or_else(|| refused("missing VM limits"))?;
    limits.cpu = Some(vcpu.to_string());
    limits.memory = Some(format!("{mem_mib}MiB"));
    config.vm.as_mut().expect("VM record").root_size = format!("{bytes}B");
    config.backend = Some(ServiceBackend::Imported {
        vcpu,
        mem_mib,
        disk_image: disk.into(),
        bytes,
    });
    Ok(())
}

pub(crate) fn create(node: &NodeConfig, config: &ServiceConfig) -> Result<(), CallError> {
    with(node, config, |workspace| match &config.backend {
        Some(ServiceBackend::Imported {
            disk_image, bytes, ..
        }) => workspace
            .helper
            .run(&Command::Workspace(WorkspaceCommand::AdoptImage {
                id: workspace.id.into(),
                image: disk_image.clone(),
                bytes: *bytes,
            }))
            .map(|_| ()),
        _ => workspace.create(),
    })
}

pub(crate) fn running(node: &NodeConfig, config: &ServiceConfig) -> Result<bool, CallError> {
    with(node, config, |workspace| {
        workspace.inspect().map(|state| state.running)
    })
}

/// Read the helper's live state without holding any workspace lock. Cancellation by the HTTP
/// listener drops the child process as well as its wait.
pub(crate) async fn inspect_running(node: &NodeConfig, config: &ServiceConfig) -> Option<bool> {
    let (_, helper) = runner(node).ok()?;
    let (program, prefix) = helper.split_first()?;
    let inspect = Command::Workspace(WorkspaceCommand::Inspect(id(config).ok()?.into()));
    let output = tokio::process::Command::new(program)
        .args(prefix)
        .args(inspect.args())
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let state: Value = serde_json::from_slice(&output.stdout).ok()?;
    state["running"].as_bool()
}

/// Wait briefly for a surviving VM. A stopped VM has no guest to ask.
pub(crate) fn readiness(
    node: &NodeConfig,
    config: &ServiceConfig,
) -> Result<Option<bool>, CallError> {
    if matches!(config.backend, Some(ServiceBackend::Imported { .. })) {
        return Ok(running(node, config)?.then_some(true));
    }
    with(node, config, |workspace| {
        workspace.readiness(Duration::from_secs(30))
    })
}

pub(crate) fn live(node: &NodeConfig, config: &ServiceConfig) -> Result<Value, CallError> {
    Ok(live_row(node, config, running(node, config)?))
}

pub(crate) fn status(node: &NodeConfig, config: &ServiceConfig) -> Result<Value, CallError> {
    let inspection = with(node, config, |workspace| workspace.inspect())?;
    let mut live = live_row(node, config, inspection.running);
    if !matches!(config.backend, Some(ServiceBackend::Imported { .. }))
        && let Some(release) = inspection.running_release()
    {
        live["runningRelease"] = match release {
            Ok(record) => json!(record),
            Err(problem) => json!({ "problem": problem }),
        };
    }
    Ok(live)
}

fn live_row(node: &NodeConfig, config: &ServiceConfig, running: bool) -> Value {
    let started = fs::read_to_string(state_dir(node, config).join("started")).ok();
    let (cpu, memory, disk) = match config.backend {
        Some(ServiceBackend::Imported {
            vcpu,
            mem_mib,
            bytes,
            ..
        }) => (
            vcpu,
            format!("{mem_mib}MiB"),
            format!("{}GiB", bytes as f64 / (1u64 << 30) as f64),
        ),
        _ => (CPUS, MEMORY.to_string(), ROOT_DISK.to_string()),
    };
    json!({
        "name": config.instance,
        "project": config.project,
        "type": crate::service::VM_KIND,
        "status": if running { "Running" } else { "Stopped" },
        "last_used_at": started,
        "config": { "limits.cpu": cpu.to_string(), "limits.memory": memory },
        "devices": { "root": { "type": "disk", "path": "/", "size": disk } }
    })
}

pub(crate) fn edge(entries: &[Entry]) -> Option<ServiceConfig> {
    crate::handlers::node_edge(&service_entries(entries)).map(|(_, edge)| edge.clone())
}

/// Read the node's own IPv4 addresses for the workspace firewall on a host without Incus.
fn local_host_addresses() -> Result<Value, CallError> {
    let output = std::process::Command::new("ip")
        .args(["-j", "-4", "address", "show"])
        .output()
        .map_err(refused)?;
    if !output.status.success() {
        return Err(refused("the host's IPv4 addresses could not be read"));
    }
    #[derive(serde::Deserialize)]
    struct Interface {
        addr_info: Vec<Address>,
    }
    #[derive(serde::Deserialize)]
    struct Address {
        local: std::net::Ipv4Addr,
        prefixlen: u8,
    }
    let interfaces: Vec<Interface> = serde_json::from_slice(&output.stdout).map_err(refused)?;
    let addresses = interfaces
        .into_iter()
        .flat_map(|interface| interface.addr_info)
        .map(|address| (address.local.into(), Some(address.prefixlen)))
        .collect::<Vec<_>>();
    Ok(arca_providers::incus::host_addresses_value(&addresses))
}

fn network(
    node: &NodeConfig,
    config: &ServiceConfig,
    edge: Option<&ServiceConfig>,
) -> Result<WorkspaceNetwork, CallError> {
    let standalone = node.incus.is_none();
    let hosts = match &node.incus {
        Some(incus) => host_observation(&UnixIncus::new(incus.socket.clone()))?,
        None => local_host_addresses()?,
    };
    let mut policy = crate::service::workspace_policy(config, &hosts, edge);
    let mut dns = config.gateway.parse().map_err(refused)?;
    if standalone {
        dns = node
            .workloads
            .as_ref()
            .and_then(|workloads| workloads.app.as_ref())
            .and_then(|app| app.settings.dns.first())
            .copied()
            .unwrap_or(dns);
        policy.ingress.clear();
        for protocol in ["tcp", "udp"] {
            policy.egress.insert(
                0,
                PolicyRule::new(
                    Purpose::Dns,
                    true,
                    vec![format!("{dns}/32")],
                    "configured workspace DNS",
                )
                .on(protocol, "53"),
            );
        }
    }
    let rules = |rules: Vec<PolicyRule>| {
        rules
            .into_iter()
            .filter(|rule| rule.destination.as_slice() != ["::/0"])
            .map(|rule| WorkspaceRule {
                allow: rule.allow,
                source: rule.source,
                destination: rule.destination,
                protocol: rule.protocol.into(),
                ports: rule.ports,
                front: rule.purpose == Purpose::Front,
            })
            .collect()
    };
    Ok(WorkspaceNetwork {
        address: config.ipv4.parse().map_err(refused)?,
        dns,
        standalone,
        routed_tcp_ports: if standalone {
            config
                .workload_routes
                .values()
                .map(|route| route.port)
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect()
        } else {
            Vec::new()
        },
        ingress: rules(policy.ingress),
        egress: rules(policy.egress),
    })
}

pub(crate) fn sync_network(
    node: &NodeConfig,
    config: &ServiceConfig,
    edge: Option<&ServiceConfig>,
) -> Result<(), CallError> {
    if running(node, config)? {
        let rules = network(node, config, edge)?;
        with(node, config, |workspace| workspace.network(rules))?;
    }
    Ok(())
}

const INSTALL_PROGRESS: &str = "arca-automagik-workspace: progress install done\narca-automagik-workspace: progress signature done\n";

fn start_progress(path: &std::path::Path, answers: &str) -> Result<(), CallError> {
    fs::write(
        path,
        format!("{INSTALL_PROGRESS}arca-automagik-workspace: progress answers {answers}\n"),
    )
    .map_err(refused)
}

/// The VM accepted WorkspaceStart. The lock stays held until readiness and its
/// result have been recorded, even while the node's gates are released.
pub(crate) struct Starting {
    guest: Option<GuestStart>,
    /// Which root file it started with, and why not with the node's configured one.
    pub(crate) note: Option<String>,
    _lock: File,
}

struct GuestStart {
    handle: arca_microvm::start::Starting,
    rootfs: Option<String>,
    progress: PathBuf,
}

impl Starting {
    pub(crate) fn wait(&self) -> Result<(), CallError> {
        self.guest
            .as_ref()
            .map_or(Ok(()), |guest| guest.handle.wait().map_err(refused))
    }

    /// Record the outcome under the node's write gate. Re-read the record so
    /// changes made during the wait are preserved.
    pub(crate) fn finish(
        self,
        kernel: &Mutex<Kernel>,
        config: &ServiceConfig,
        ready: Result<(), CallError>,
    ) -> Result<(), CallError> {
        let Some(guest) = self.guest else {
            return ready;
        };
        let result = ready.and_then(|()| {
            if let Some(rootfs) = guest.rootfs {
                let unsaved = || refused("the workspace root image could not be saved");
                let mut kernel = kernel.lock().map_err(|_| unsaved())?;
                let mut current = record(kernel.entries(), &config.project, &config.instance)
                    .filter(|current| current.id == config.id)
                    .ok_or_else(unsaved)?;
                let Some(ServiceBackend::Firecracker {
                    rootfs: recorded, ..
                }) = &mut current.backend
                else {
                    return Err(unsaved());
                };
                *recorded = rootfs;
                let value = serde_json::to_value(&current).map_err(refused)?;
                let entry = service_entry(&current.entry_id(), "arca.service", value);
                kernel
                    .propose(vec![EntryChange::Put(entry)], now_ms())
                    .map_err(|_| unsaved())?;
            }
            Ok(())
        });
        let answers = if result.is_ok() { "done" } else { "failed" };
        let progress = start_progress(&guest.progress, answers);
        result.and(progress)
    }
}

/// Refuses to make a VM once the host stops. A start that is under way asks as late as it can: a guest that boots now
/// would be cut off with the host. The next start of Arca starts it.
fn ensure_host_stays(kernel: &Mutex<Kernel>) -> Result<(), LaunchError> {
    let kernel = kernel.lock().unwrap_or_else(PoisonError::into_inner);
    if kernel.host_stops.load(Ordering::SeqCst) {
        return Err(LaunchError(
            "the host stops, so nothing is started any more; the next start of Arca starts it"
                .into(),
        ));
    }
    Ok(())
}

pub(crate) fn start(
    node: &NodeConfig,
    kernel: &Mutex<Kernel>,
    config: &ServiceConfig,
    lock: File,
) -> Result<Starting, CallError> {
    config.ensure_not_removing().map_err(refused)?;
    if let Some(ServiceBackend::Imported { vcpu, mem_mib, .. }) = config.backend {
        let rules = network(node, config, None)?;
        let dir = state_dir(node, config);
        set_intended_running(node, config, &lock, true)?;
        with(node, config, |w| {
            ensure_host_stays(kernel)?;
            w.start_imported(vcpu, mem_mib, rules)
        })?;
        fs::write(dir.join("started"), iso_utc(now_ms())).map_err(refused)?;
        return Ok(Starting {
            guest: None,
            note: None,
            _lock: lock,
        });
    }
    let Some(ServiceBackend::Firecracker { rootfs, .. }) = &config.backend else {
        return Err(refused("the service has no Firecracker root image"));
    };
    let settings = config
        .vm
        .as_ref()
        .and_then(|vm| vm.guest_settings())
        .ok_or_else(|| refused("workspace settings are missing"))?;
    let entry = EntryId(config.entry_id());
    let secrets = config
        .secret_refs
        .iter()
        .map(|(key, reference)| {
            arca_providers::incus::read_entry_secret(
                &node.state_dir.join("secrets"),
                &entry,
                reference,
            )
            .map(|value| (key.clone(), value))
            .map_err(|why| refused(format!("could not read workspace secret {key}: {why}")))
        })
        .collect::<Result<_, _>>()?;
    let (edge, current) = {
        let kernel = kernel.lock().map_err(refused)?;
        let entries = kernel.entries();
        let current = record(entries, &config.project, &config.instance)
            .filter(|current| current.id == config.id)
            .ok_or_else(|| refused("workspace changed before starting"))?;
        (edge(entries), current)
    };
    current.ensure_not_removing().map_err(refused)?;
    let rules = network(node, &current, edge.as_ref())?;
    let mut seed = [0; 64];
    getrandom::fill(&mut seed).map_err(refused)?;
    let identity = Identity {
        hostname: config.instance.clone(),
        machine_id: id(config)?.trim_start_matches("svc_").into(),
        seed: seed.iter().map(|byte| format!("{byte:02x}")).collect(),
        unix_ms: now_ms(),
        address: format!("{}/32", rules.address),
        gateway: WORKSPACE_GATEWAY.to_string(),
        dns: vec![rules.dns.to_string()],
    };
    let dir = state_dir(node, config);
    let progress = dir.join("progress");
    set_intended_running(node, config, &lock, true)?;
    start_progress(&progress, "working")?;
    let result = with(node, config, |workspace| {
        let (file, refusal) = root_file(node, &workspace, rootfs);
        ensure_host_stays(kernel)?;
        let guest = workspace
            .start(
                file,
                rules,
                identity,
                WorkspaceStart { settings, secrets },
                || {
                    fs::write(dir.join("started"), iso_utc(now_ms()))
                        .map_err(|error| LaunchError(error.to_string()))
                },
            )
            .map_err(|error| with_refusal(error, refusal.as_ref()))?;
        let new = (file != rootfs).then(|| file.to_owned());
        Ok((guest, new, refusal))
    });
    match result {
        Ok((guest, new, refusal)) => {
            let note = refusal.map(|refusal| format!("started with {rootfs}; {refusal}"));
            if let Some(note) = &note {
                eprintln!("arca: workspace {} {note}", config.name);
            }
            Ok(Starting {
                guest: Some(GuestStart {
                    handle: guest,
                    rootfs: new,
                    progress,
                }),
                note,
                _lock: lock,
            })
        }
        Err(error) => {
            let _ = start_progress(&progress, "failed");
            Err(error)
        }
    }
}

pub(crate) fn stop(
    node: &NodeConfig,
    config: &ServiceConfig,
) -> Result<arca_microvm::stop::StopOutcome, CallError> {
    let lock = start_lock(node, config)?;
    let outcome = stop_locked(node, config, &lock)?;
    set_intended_running(node, config, &lock, false)?;
    Ok(outcome)
}

pub(crate) fn stop_locked(
    node: &NodeConfig,
    config: &ServiceConfig,
    _lock: &File,
) -> Result<arca_microvm::stop::StopOutcome, CallError> {
    shut_down(node, config)
}

/// Asks the guest to shut down and waits for it. Only a host that stops does this without the workspace's lock.
pub(crate) fn shut_down(
    node: &NodeConfig,
    config: &ServiceConfig,
) -> Result<arca_microvm::stop::StopOutcome, CallError> {
    with(node, config, |w| {
        if imported(config) {
            w.stop_imported()
        } else {
            w.stop()
        }
    })
}

/// Ends the VM at once, which is a power cut for its guest.
pub(crate) fn kill(node: &NodeConfig, config: &ServiceConfig) -> Result<bool, CallError> {
    with(node, config, |w| w.kill())
}

/// Whether the guest is a VM from elsewhere, with no agent of Arca's in it.
pub(crate) fn imported(config: &ServiceConfig) -> bool {
    matches!(config.backend, Some(ServiceBackend::Imported { .. }))
}

pub(crate) fn update_now(node: &NodeConfig, config: &ServiceConfig) -> Result<(), CallError> {
    config.ensure_not_removing().map_err(refused)?;
    import::check_lifecycle(node, config)?;
    with(node, config, |workspace| workspace.update_now())
}

pub(crate) fn remove(node: &NodeConfig, config: &ServiceConfig) -> Result<(), CallError> {
    let lock = start_lock(node, config)?;
    let removed = if matches!(config.backend, Some(ServiceBackend::Imported { .. })) {
        stop_locked(node, config, &lock)?;
        with(node, config, |w| {
            w.helper
                .run(&Command::Workspace(WorkspaceCommand::Remove(
                    w.id.into(),
                    w.storage,
                )))
                .map(|_| ())
        })
    } else {
        with(node, config, |workspace| workspace.remove())
    };
    if removed.is_ok() {
        let _ = fs::remove_dir_all(state_dir(node, config));
    }
    let unlocked = lock.unlock().map_err(refused);
    removed.and(unlocked)
}

pub(crate) fn log_text(node: &NodeConfig, config: &ServiceConfig) -> Result<String, CallError> {
    if matches!(config.backend, Some(ServiceBackend::Imported { .. })) {
        return with(node, config, |w| {
            w.helper
                .run(&Command::Workspace(WorkspaceCommand::Console(w.id.into())))
        });
    }
    Ok(fs::read_to_string(state_dir(node, config).join("progress")).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_cloud_creates_in_the_opted_in_tenant_take_firecracker() {
        let cfg = WorkspaceMicrovm {
            tenant: Some("aaaaaaaa".into()),
            rootfs: "workspace.ext4".into(),
            live_move: false,
        };
        assert_eq!(
            selected(Some(&cfg), Some("aaaaaaaa"), TEMPLATE, Some("cloud")),
            Some(ServiceBackend::Firecracker {
                rootfs: cfg.rootfs.clone(),
                storage: WorkspaceStorage::Rbd,
            })
        );
        assert_eq!(
            selected(None, Some("aaaaaaaa"), TEMPLATE, Some("cloud")),
            None
        );
        assert_eq!(
            selected(Some(&cfg), Some("bbbbbbbb"), TEMPLATE, Some("cloud")),
            None
        );
        assert_eq!(
            selected(Some(&cfg), Some("aaaaaaaa"), "another-vm", Some("cloud")),
            None
        );
        assert_eq!(
            selected(Some(&cfg), Some("aaaaaaaa"), TEMPLATE, Some("tailnet")),
            None
        );
    }

    #[test]
    fn lock_path_waits_out_a_copied_lock_and_names_moves_when_still_held() {
        let dir =
            std::env::temp_dir().join(format!("arca-ws-lock-{}-{}", std::process::id(), now_ms()));
        fs::create_dir_all(&dir).unwrap();

        // A lock held longer than COPIED_LOCK refuses with the combined starting/stopping/moving message.
        let held = lock_path(&dir, "ws-busy").unwrap();
        let err = lock_path(&dir, "ws-busy").unwrap_err();
        assert!(
            matches!(
                &err,
                CallError::Refused { message, .. }
                    if message == "the workspace is still starting, stopping or moving; retry after it finishes"
            ),
            "unexpected refusal: {err:?}"
        );
        drop(held);

        // A transient copied lock released within COPIED_LOCK succeeds once released.
        let brief = lock_path(&dir, "ws-brief").unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            drop(brief);
        });
        let acquired = lock_path(&dir, "ws-brief");
        releaser.join().unwrap();
        assert!(
            acquired.is_ok(),
            "expected copied lock to clear: {acquired:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
