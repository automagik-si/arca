//! Tenants: the scope a verb's `tenant` argument gives it, the address blocks, the caps, and the tenant verbs. A tenant is
//! the entry `tenant-<id>`; everything in it is an entry whose record names the tenant's project. Rules 61 to 66 of the
//! ownership document.
use super::*;
use crate::service::ServiceConfig;
use arca_api::limits::tenant_label_ok;
use arca_kernel::desired::Entry;
use arca_kernel::ownership::{tenant_entry, tenant_id_ok, tenant_of_project, tenant_project};
use arca_netproject::tenant::{
    self as block, CONTAINER_ROOT_SIZE, PROFILE_CPU, PROFILE_MEMORY, TenantCaps, TenantConfig,
};
use serde_json::Map;
use std::net::Ipv4Addr;

/// On a Firecracker-only node tenants own records and address reservations,
/// without an Incus project or profile to reconcile.
struct WorkloadTenant;

impl arca_kernel::plugin::Plugin for WorkloadTenant {
    const ID: &'static str = "arca.tenant";
    type Config = TenantConfig;

    fn manifest() -> arca_kernel::plugin::Manifest {
        arca_kernel::plugin::Manifest {
            id: arca_kernel::desired::PluginId(Self::ID.into()),
            version: "0.1.0".into(),
            provides: vec![],
            effects: vec![],
            projects: vec![],
            observes: false,
        }
    }

    fn apply(
        ctx: &mut arca_kernel::plugin::Ctx<'_>,
        cfg: &TenantConfig,
    ) -> Result<(), arca_kernel::plugin::PluginError> {
        if tenant_id_ok(&cfg.id)
            && ctx.entry().0 == tenant_entry(&cfg.id)
            && tenant_of_project(&cfg.project) == Some(cfg.id.as_str())
            && cfg.bridge.is_empty()
            && cfg.pool.is_empty()
            && !cfg.snapshots
            && block::caps_ok(&cfg.caps, crate::service::size_ok)
            && block::parse_block(&cfg.block, &cfg.cidr)
                .is_some_and(|block| block.addresses().len() >= cfg.caps.instances as usize)
        {
            return Ok(());
        }
        Err(arca_kernel::plugin::PluginError::Config(
            "invalid Firecracker tenant record".into(),
        ))
    }
}

pub fn register_tenant_plugin(
    plugins: &mut arca_reconcile::PluginSet,
    incus: bool,
) -> Result<(), arca_kernel::KernelError> {
    if incus {
        plugins.add::<block::Tenant>()
    } else {
        plugins.add::<WorkloadTenant>()
    }
}

/// The tenant a call acts in: its id, its project and the first address of its block.
#[derive(Clone)]
pub(super) struct TenantScope {
    pub id: String,
    pub project: String,
    pub block: block::Block,
    pub config: TenantConfig,
}

/// What every tenant verb, and every verb given a `tenant`, answers on a node without `kernel.tenants`.
pub(super) fn no_tenants() -> CallError {
    CallError::Refused {
        code: "no_tenants".into(),
        message: "this node has no tenants".into(),
    }
}

/// What a database verb answers for a call that names a tenant: the route that works inside one.
pub(super) fn database_route(verb: &str) -> CallError {
    service_refused(format!(
        "{verb}: inside a tenant, a database is the postgres service template, created with service_create and linked with service_connect; the postgres verbs act in the node's own project only"
    ))
}

fn tenant_not_found(id: &str) -> CallError {
    service_not_found(format!("tenant {id}: not found"))
}

/// Every tenant the desired state holds, with its record.
pub(super) fn tenants(entries: &[Entry]) -> Vec<(Entry, TenantConfig)> {
    entries
        .iter()
        .filter(|entry| entry.plugin.0 == "arca.tenant")
        .filter_map(|entry| {
            serde_json::from_value(entry.config.clone())
                .ok()
                .map(|config| (entry.clone(), config))
        })
        .collect()
}

/// The scope of tenant `id`, or "not found".
pub(super) fn scope_of(
    cfg: &NodeConfig,
    id: &str,
    entries: &[Entry],
) -> Result<TenantScope, CallError> {
    let service_cidr = cfg.kernel.service_cidr.as_deref().ok_or_else(no_tenants)?;
    tenants(entries)
        .into_iter()
        .find(|(entry, config)| entry.id.0 == tenant_entry(id) && config.id == id)
        .and_then(|(_, config)| {
            Some(TenantScope {
                id: id.to_string(),
                project: config.project.clone(),
                block: block::parse_block(&config.block, service_cidr)?,
                config,
            })
        })
        .ok_or_else(|| tenant_not_found(id))
}

/// The tenant a call's `tenant` argument names, or `None` when it names none. A node without `kernel.tenants` has no
/// tenants, whatever the argument says.
pub(super) fn tenant_arg(
    cfg: &NodeConfig,
    args: &Value,
    entries: &[Entry],
) -> Result<Option<TenantScope>, CallError> {
    let Some(value) = args.get("tenant") else {
        return Ok(None);
    };
    if cfg.kernel.tenants.is_none() {
        return Err(no_tenants());
    }
    let id = value
        .as_str()
        .filter(|id| tenant_id_ok(id))
        .ok_or_else(|| CallError::Invalid("tenant: expected a tenant id".into()))?;
    scope_of(cfg, id, entries).map(Some)
}

/// The service /24 and its gateway for a call in a tenant. A tenant sits on the node's managed bridge whether or not this
/// kernel also runs services of its own, so the node's own service project is not asked for.
pub(super) fn network(cfg: &NodeConfig) -> Result<(String, String), CallError> {
    let cidr = cfg.kernel.service_cidr.as_deref().ok_or_else(no_tenants)?;
    let gateway = crate::service::gateway(cidr)
        .map_err(|_| service_refused("the service CIDR is invalid"))?;
    Ok((cidr.to_string(), gateway.to_string()))
}

/// The project an entry's record names, for the kinds that live in a project: a service, a database and a consumer.
fn record_project(entry: &Entry) -> Option<&str> {
    matches!(
        entry.plugin.0.as_str(),
        "arca.service" | "arca.postgres" | "arca.consumer"
    )
    .then(|| entry.config["project"].as_str())
    .flatten()
}

/// The entries a call sees. In a tenant: the tenant's own records, and every entry that lives in no project. Outside one:
/// everything but the tenants' records. One tenant's records are never in another's view, nor in the node's own.
pub(super) fn scoped_entries(entries: &[Entry], scope: Option<&TenantScope>) -> Vec<Entry> {
    entries
        .iter()
        .filter(|entry| match (record_project(entry), scope) {
            (None, _) => true,
            (Some(project), Some(scope)) => project == scope.project,
            (Some(project), None) => tenant_of_project(project).is_none(),
        })
        .cloned()
        .collect()
}

/// The instance rows a call sees, by the same rule as [`scoped_entries`].
pub(super) fn scoped_rows(rows: &[Value], scope: Option<&TenantScope>) -> Vec<Value> {
    rows.iter()
        .filter(|row| {
            let project = row["project"].as_str().unwrap_or("");
            match scope {
                Some(scope) => project == scope.project,
                None => tenant_of_project(project).is_none(),
            }
        })
        .cloned()
        .collect()
}

/// Every block a tenant holds.
pub(super) fn held_blocks(cfg: &NodeConfig, entries: &[Entry]) -> Vec<block::Block> {
    let Some(cidr) = cfg.kernel.service_cidr.as_deref() else {
        return Vec::new();
    };
    tenants(entries)
        .iter()
        .filter_map(|(_, config)| block::parse_block(&config.block, cidr))
        .collect()
}

/// The addresses the node's own project may still take: `candidates` without every address inside a tenant's block.
pub(super) fn outside_blocks(candidates: Vec<Ipv4Addr>, blocks: &[block::Block]) -> Vec<Ipv4Addr> {
    candidates
        .into_iter()
        .filter(|ip| !blocks.iter().any(|held| held.holds(*ip)))
        .collect()
}

/// The free address a new instance of the tenant takes: the lowest of its block that nothing uses. A block with none
/// left is a `capacity` refusal of `scope` `node`, not `tenant`. The tenant's own caps are checked before an address is
/// looked for, and a block holds an address for every instance the caps allow, so a tenant that gets here is under its
/// instance cap: its block is full because something else holds addresses in it (a lease on the bridge that is not
/// one of its services). The tenant's plan is not what is full, and nothing the tenant removes makes room.
pub(super) fn free_address(
    scope: &TenantScope,
    used: &BTreeSet<Ipv4Addr>,
) -> Result<String, CallError> {
    let addresses = scope.block.addresses();
    let all = addresses.len() as u128;
    addresses
        .into_iter()
        .find(|ip| !used.contains(ip))
        .map(|ip| ip.to_string())
        .ok_or_else(|| {
            CallError::capacity(
                format!(
                    "tenant {}'s address block {} has no free address",
                    scope.id, scope.config.block
                ),
                Room::of(Whose::Node, Limit::Addresses, all, 1, all),
            )
        })
}

/// The address the node's front service holds, when the node names one and it exists (`kernel.tenants.front`).
pub(super) fn front_address(cfg: &NodeConfig, entries: &[Entry]) -> Option<String> {
    let front = cfg.kernel.tenants.as_ref()?.front.as_deref()?;
    service_entries(entries)
        .into_iter()
        .find(|(_, record)| {
            record.tenant.is_none()
                && record.name == front
                && record.project == arca_netproject::PROJECT
                && !record.on_host_bridge()
        })
        .map(|(_, record)| record.ipv4)
        // A kernel that holds no record of the front (a scratch run beside the node's own kernel) reads the address
        // the front's NIC reserves on the managed bridge.
        .or_else(|| {
            let row = UnixIncus::new(cfg.incus.as_ref()?.socket.clone())
                .get(&format!(
                    "/1.0/instances/{front}?project={}",
                    arca_netproject::PROJECT
                ))
                .ok()?;
            row["devices"]
                .as_object()?
                .values()
                .find(|device| device["network"].as_str() == Some(arca_netproject::BRIDGE))
                .and_then(|device| device["ipv4.address"].as_str())
                .map(str::to_string)
        })
        .filter(|ip| ip.parse::<Ipv4Addr>().is_ok())
}

/// The journal of deploys, in the state directory: one line for each create that named a deploy, each confirm and each
/// rollback, with the token that made it. A deploy's 15 minutes are counted from its first line, so a restart does not
/// reset them.
pub const DEPLOYS_FILE: &str = "tenant-deploys.jsonl";
/// How long a deploy stays provisional when nothing confirms it.
pub const PROVISIONAL_MS: u64 = 15 * 60 * 1000;

/// One deploy, as its journal lines state it.
#[derive(Clone, Debug)]
pub(super) struct Deploy {
    pub token: String,
    pub created: u64,
    pub confirmed: bool,
    pub rolled_back: bool,
}

impl Deploy {
    /// Whether the deploy's objects are still provisional at `now`: not confirmed, not rolled back, and under 15
    /// minutes old.
    pub fn provisional(&self, now: u64) -> bool {
        !self.confirmed && !self.rolled_back && now.saturating_sub(self.created) < PROVISIONAL_MS
    }
}

fn deploy_id_ok(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Every deploy the journal holds, by tenant and deploy id. A journal that is not there holds none; one that cannot be
/// read refuses the call.
pub(super) fn deploys(cfg: &NodeConfig) -> Result<BTreeMap<(String, String), Deploy>, CallError> {
    let path = cfg.state_dir.join(DEPLOYS_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
        Err(_) => return Err(internal()),
    };
    let mut found: BTreeMap<(String, String), Deploy> = BTreeMap::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        // A torn last line is the only one that does not parse: it recorded nothing.
        let Ok(row) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let (Some(tenant), Some(deploy), Some(token), Some(at)) = (
            row["tenant"].as_str(),
            row["deploy"].as_str(),
            row["token_id"].as_str(),
            row["at_ms"].as_u64(),
        ) else {
            continue;
        };
        let key = (tenant.to_string(), deploy.to_string());
        match row["kind"].as_str() {
            Some("create") => {
                found.entry(key).or_insert(Deploy {
                    token: token.to_string(),
                    created: at,
                    confirmed: false,
                    rolled_back: false,
                });
            }
            Some("confirm") => {
                if let Some(deploy) = found.get_mut(&key) {
                    deploy.confirmed = true;
                }
            }
            Some("rollback") if row["ok"] == json!(true) => {
                if let Some(deploy) = found.get_mut(&key) {
                    deploy.rolled_back = true;
                }
            }
            _ => {}
        }
    }
    Ok(found)
}

/// Appends one line to the deploy journal and makes it durable. Nothing is created, confirmed or rolled back unless its
/// line was written.
fn journal_deploy(cfg: &NodeConfig, row: Value) -> Result<(), CallError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let unavailable = || CallError::Refused {
        code: "DeployJournalUnavailable".into(),
        message: "the deploy journal could not be written, so nothing was changed".into(),
    };
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(cfg.state_dir.join(DEPLOYS_FILE))
        .map_err(|_| unavailable())?;
    let mut bytes = serde_json::to_vec(&row).map_err(|_| internal())?;
    bytes.push(b'\n');
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| unavailable())
}

/// The deploy a create in a tenant names, checked and journaled: `None` when it names none. A deploy is opened by its
/// first create and takes more creates only from the same token, while it is provisional. Outside a tenant no create
/// names a deploy.
pub(super) fn open_deploy(
    cfg: &NodeConfig,
    scope: Option<&TenantScope>,
    args: &Value,
    caller: &Caller,
    entry: &str,
    now: u64,
) -> Result<Option<String>, CallError> {
    let Some(id) = joinable_deploy(cfg, scope, args, &caller.token_id, now)? else {
        return Ok(None);
    };
    let scope = scope.ok_or_else(internal)?;
    journal_deploy(
        cfg,
        json!({ "kind": "create", "tenant": scope.id, "deploy": id, "token_id": caller.token_id,
            "entry": entry, "at_ms": now }),
    )?;
    Ok(Some(id))
}

/// The deploy a create names, when the token `token` may add to it now: a deploy nobody opened yet, or one this
/// token opened that is still provisional. `None` for a create that names none. Nothing is written. The create asks
/// here before it journals its part ([`open_deploy`]), and a proposal asks here when it is made, with the token its
/// approved create will run as.
pub(super) fn joinable_deploy(
    cfg: &NodeConfig,
    scope: Option<&TenantScope>,
    args: &Value,
    token: &str,
    now: u64,
) -> Result<Option<String>, CallError> {
    let Some(value) = args.get("deploy") else {
        return Ok(None);
    };
    let Some(scope) = scope else {
        return Err(CallError::Invalid(
            "deploy: only a create inside a tenant names a deploy".into(),
        ));
    };
    let id = value
        .as_str()
        .filter(|id| deploy_id_ok(id))
        .ok_or_else(|| {
            CallError::Invalid("deploy: expected 1 to 64 of a-z, 0-9 and \"-\"".into())
        })?;
    if let Some(open) = deploys(cfg)?.get(&(scope.id.clone(), id.to_string())) {
        if !same_caller(&open.token, token) {
            return Err(service_refused(deploy_of_another_caller(id)));
        }
        if !open.provisional(now) {
            return Err(service_refused(format!(
                "deploy {id} is closed: it was confirmed, rolled back, or opened more than 15 minutes ago. Use a new deploy id"
            )));
        }
    }
    Ok(Some(id.to_string()))
}

/// Why a create does not join a deploy another caller opened. One sentence for every reader of it: a token that
/// names a deploy another token opened, a token that names a deploy a card opened, and a card (when it is proposed
/// and when its approved create runs) that names a deploy a token opened, the proposing token's own included.
fn deploy_of_another_caller(id: &str) -> String {
    format!(
        "deploy {id} was opened by another caller: only the caller that opened a deploy adds to it, and an approved action runs as the owner's approval, never as the token that proposed it"
    )
}

/// The deploy an entry of a tenant was created in, when it names one.
fn entry_deploy(entry: &Entry) -> Option<&str> {
    entry.config["tenant"]["deploy"].as_str()
}

/// Brings the front rule of every tenant service to what the node says now: the address of the node's front service
/// for an ordinary service, and no rule for a provisional one or on a node that names no front. A front that was
/// recreated at another address, a deploy that was confirmed and one whose 15 minutes passed are each followed here, by
/// one desired-state change for the services that differ. Returns how many records changed.
pub fn sync_front(kernel: &Mutex<Kernel>, cfg: &NodeConfig, now: u64) -> Result<usize, CallError> {
    // The pass rewrites whole records: it holds the write gate, so it never writes over a change a handler is making.
    let gate = write_gate(kernel);
    let _write = gate.lock().map_err(|_| internal())?;
    sync_front_held(kernel, cfg, now)
}

/// [`sync_front`], for a caller that already holds the kernel's write gate.
pub(super) fn sync_front_held(
    kernel: &Mutex<Kernel>,
    cfg: &NodeConfig,
    now: u64,
) -> Result<usize, CallError> {
    if cfg.kernel.tenants.is_none() || cfg.incus.is_none() {
        return Ok(0);
    }
    let entries = lock(kernel)?.entries().to_vec();
    if !entries.iter().any(|entry| entry.plugin.0 == "arca.tenant") {
        return Ok(0);
    }
    let front = front_address(cfg, &entries);
    let edge = crate::workspace::edge(&entries);
    let open = deploys(cfg)?;
    let mut changes = Vec::new();
    for (entry, mut record) in service_entries(&entries) {
        if !record.runtime.is_incus() {
            continue;
        }
        let Some(tenant) = record.tenant.clone() else {
            continue;
        };
        let provisional = tenant.deploy.as_ref().is_some_and(|deploy| {
            open.get(&(tenant.id.clone(), deploy.clone()))
                .is_some_and(|deploy| deploy.provisional(now))
        });
        let unconfirmed_workspace = record.backend.is_some()
            && tenant.front.is_none()
            && tenant.deploy.as_ref().is_some_and(|id| {
                !open
                    .get(&(tenant.id.clone(), id.clone()))
                    .is_some_and(|deploy| deploy.confirmed)
            });
        let wanted = if provisional || unconfirmed_workspace {
            None
        } else {
            front.clone()
        };
        if tenant.front == wanted {
            continue;
        }
        record.tenant = Some(crate::service::TenantRef {
            front: wanted,
            ..tenant
        });
        if record.backend.is_some() {
            crate::workspace::sync_network(cfg, &record, edge.as_ref())?;
        }
        // Only the ACL follows: no environment value is rendered again.
        record.environment_patch = Some(BTreeSet::new());
        changes.push(crate::desired_store::EntryChange::Put(service_entry(
            &entry.id.0,
            "arca.service",
            serde_json::to_value(&record).map_err(|_| internal())?,
        )));
    }
    let changed = changes.len();
    if changed != 0 {
        lock(kernel)?
            .propose(changes, now)
            .map_err(|_| internal())?;
    }
    Ok(changed)
}

/// Follows the front on a thread of its own, every 30 seconds, for as long as the process runs.
pub fn spawn_front_sync(
    kernel: Arc<Mutex<Kernel>>,
    cfg: Arc<NodeConfig>,
    clock: Clock,
) -> io::Result<()> {
    std::thread::Builder::new()
        .name("arca-front-sync".into())
        .spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(30));
                if sync_front(&kernel, &cfg, clock()).is_err() {
                    eprintln!("arca: the tenants' front rules were not brought up to date");
                }
            }
        })
        .map(|_| ())
}

/// `snapshot_list` on a node that may hold tenants: a call that names a tenant is answered only for a tenant the node
/// holds, as every other verb answers it, and then lists that tenant's snapshots.
pub struct SnapshotListInTenant {
    pub inner: Arc<dyn ToolHandler>,
    pub kernel: Arc<Mutex<Kernel>>,
    pub cfg: Arc<NodeConfig>,
}

impl ToolHandler for SnapshotListInTenant {
    fn call(&self, args: Value, caller: &Caller) -> Result<Value, CallError> {
        if args.get("tenant").is_some() {
            let entries = lock(&self.kernel)?.entries().to_vec();
            tenant_arg(&self.cfg, &args, &entries)?;
        }
        self.inner.call(args, caller)
    }
}

/// What one instance counts against its tenant's caps.
#[derive(Clone, Copy, Default)]
pub(super) struct Use {
    containers: u128,
    pub(super) virtual_machines: u128,
    apps: u128,
    pub(super) cpu: u128,
    pub(super) memory: u128,
    pub(super) disk: u128,
}

impl Use {
    fn add(&mut self, other: Use) {
        self.containers += other.containers;
        self.virtual_machines += other.virtual_machines;
        self.apps += other.apps;
        self.cpu = self.cpu.saturating_add(other.cpu);
        self.memory = self.memory.saturating_add(other.memory);
        self.disk = self.disk.saturating_add(other.disk);
    }

    pub(super) fn instances(&self) -> u128 {
        self.containers + self.virtual_machines + self.apps
    }
}

fn bytes(text: &str) -> u128 {
    // A size that cannot be read counts as over every cap.
    crate::service::size_bytes(text).unwrap_or(u128::MAX)
}

/// What a container counts: its template's limits, or the tenant profile's, and its root disk with its data volume.
fn container_use(
    limits: &Option<crate::service::Limits>,
    root: Option<&str>,
    data: Option<&str>,
) -> Use {
    let cpu = limits
        .as_ref()
        .and_then(|limits| limits.cpu.as_deref())
        .map_or(u128::from(PROFILE_CPU), |cpu| {
            cpu.parse().unwrap_or(u128::MAX)
        });
    let memory = limits
        .as_ref()
        .and_then(|limits| limits.memory.as_deref())
        .map_or_else(|| bytes(PROFILE_MEMORY), bytes);
    Use {
        containers: 1,
        cpu,
        memory,
        disk: bytes(root.unwrap_or(CONTAINER_ROOT_SIZE)).saturating_add(data.map_or(0, bytes)),
        ..Use::default()
    }
}

fn vm_use(limits: &Option<crate::service::Limits>, root_size: &str) -> Use {
    let limit = |pick: fn(&crate::service::Limits) -> Option<&str>| limits.as_ref().and_then(pick);
    Use {
        virtual_machines: 1,
        cpu: limit(|l| l.cpu.as_deref()).map_or(u128::MAX, |cpu| cpu.parse().unwrap_or(u128::MAX)),
        memory: limit(|l| l.memory.as_deref()).map_or(u128::MAX, bytes),
        disk: bytes(root_size),
        ..Use::default()
    }
}

fn app_use(config: &ServiceConfig) -> Use {
    let resources = crate::workloads::resources(config);
    Use {
        apps: 1,
        cpu: u128::from(resources.cpu),
        memory: u128::from(resources.memory_mib) << 20,
        disk: crate::workloads::volume(config)
            .map_or(u128::MAX, |size| u128::from(size.unwrap_or(0))),
        ..Use::default()
    }
}

pub(super) fn app_caps_refusal(
    scope: &TenantScope,
    entries: &[Entry],
    config: &ServiceConfig,
) -> Option<CallError> {
    caps_exceeded(
        scope,
        used(scope, entries, None),
        app_use(config),
        &format!("creating {}", config.name),
    )
}

/// What the tenant's records use together: its services, whether or not they run.
pub(super) fn used(scope: &TenantScope, entries: &[Entry], except: Option<&str>) -> Use {
    let mut total = Use::default();
    for (_, record) in service_entries(entries) {
        if record.project != scope.project || except == Some(record.instance.as_str()) {
            continue;
        }
        total.add(match &record.vm {
            _ if record.runtime == crate::service::Runtime::Firecracker => {
                if record
                    .tenant
                    .as_ref()
                    .is_some_and(|tenant| tenant.id == scope.id)
                {
                    app_use(&record)
                } else {
                    continue;
                }
            }
            _ if record.backend.is_some() && scope.config.pool.is_empty() => workspace_use(&record),
            Some(vm) => vm_use(&record.limits, &vm.root_size),
            None => container_use(
                &record.limits,
                record.root_size.as_deref(),
                record.data.as_ref().and_then(|data| data.size.as_deref()),
            ),
        });
    }
    total
}

fn workspace_use(config: &ServiceConfig) -> Use {
    if let Some(crate::service::ServiceBackend::Imported {
        vcpu,
        mem_mib,
        bytes,
        ..
    }) = config.backend
    {
        return Use {
            virtual_machines: 1,
            cpu: vcpu.into(),
            memory: u128::from(mem_mib) << 20,
            disk: bytes.into(),
            ..Use::default()
        };
    }
    Use {
        virtual_machines: 1,
        cpu: u128::from(crate::workspace::CPUS),
        memory: bytes(crate::workspace::MEMORY),
        disk: bytes(crate::workspace::ROOT_DISK),
        ..Use::default()
    }
}

pub(super) fn workspace_caps_refusal(
    scope: &TenantScope,
    entries: &[Entry],
    config: &ServiceConfig,
) -> Option<CallError> {
    caps_exceeded(
        scope,
        used(scope, entries, None),
        workspace_use(config),
        &format!("creating {}", config.name),
    )
}

type CapCheck = (Limit, &'static str, &'static str, u128, u128, u128);

fn cap_checks(caps: &TenantCaps, held: Use, asked: Use) -> [CapCheck; 6] {
    [
        (
            Limit::Instances,
            "instances",
            "limits.instances",
            held.instances(),
            asked.instances(),
            u128::from(caps.instances),
        ),
        (
            Limit::Containers,
            "containers",
            "limits.containers",
            held.containers,
            asked.containers,
            u128::from(caps.containers),
        ),
        (
            Limit::VirtualMachines,
            "virtual machines",
            "limits.virtual-machines",
            held.virtual_machines,
            asked.virtual_machines,
            u128::from(caps.virtual_machines),
        ),
        (
            Limit::Cpu,
            "CPUs",
            "limits.cpu",
            held.cpu,
            asked.cpu,
            u128::from(caps.cpu),
        ),
        (
            Limit::Memory,
            "memory",
            "limits.memory",
            held.memory,
            asked.memory,
            crate::service::size_bytes(&caps.memory).unwrap_or(0),
        ),
        (
            Limit::Disk,
            "disk",
            "limits.disk",
            held.disk,
            asked.disk,
            crate::service::size_bytes(&caps.disk).unwrap_or(0),
        ),
    ]
}

/// Why adding the requested usage would pass a tenant cap. This check precedes the Incus write.
fn caps_exceeded(scope: &TenantScope, held: Use, asked: Use, operation: &str) -> Option<CallError> {
    for (limit, what, key, held, asked, cap) in cap_checks(&scope.config.caps, held, asked) {
        if asked != 0 && held.saturating_add(asked) > cap {
            let show = |amount: u128| match limit {
                Limit::Memory | Limit::Disk => {
                    format!("{:.1} GiB", amount as f64 / (1u64 << 30) as f64)
                }
                _ => amount.to_string(),
            };
            return Some(CallError::capacity(
                format!(
                    "{operation} would exceed tenant {}'s cap on {what} ({key}): {} in use, {} asked, {} allowed",
                    scope.id,
                    show(held),
                    if asked == u128::MAX {
                        "an unreadable amount".to_string()
                    } else {
                        show(asked)
                    },
                    show(cap)
                ),
                Room::of(Whose::Tenant, limit, held, asked, cap),
            ));
        }
    }
    None
}

/// Why creating the service `name` from `template` would pass a cap of the tenant, or `None`. A cap that would be
/// passed is a `capacity` refusal. A template whose data volume cannot be counted is a plain one: nothing ran out.
pub(super) fn service_caps_refusal(
    scope: &TenantScope,
    entries: &[Entry],
    name: &str,
    template: &crate::service::Template,
) -> Option<CallError> {
    let asked = if template.is_vm() {
        vm_use(
            &template.limits,
            template.root_size.as_deref().unwrap_or(""),
        )
    } else {
        if template
            .data
            .as_ref()
            .is_some_and(|data| data.size.is_none())
        {
            return Some(service_refused(format!(
                "template {}: its data volume states no size, so it cannot be counted against tenant {}'s cap on disk (limits.disk)",
                template.name, scope.id
            )));
        }
        container_use(
            &template.limits,
            template.root_size.as_deref(),
            template.data.as_ref().and_then(|data| data.size.as_deref()),
        )
    };
    caps_exceeded(
        scope,
        used(scope, entries, None),
        asked,
        &format!("creating {name}"),
    )
}

/// A reconfigure replaces one container's usage. When CPU, memory or disk increases, count the other services and
/// the replacement against the current tenant caps, including services that are stopped.
pub(super) fn reconfigure_caps_refusal(
    node: &NodeConfig,
    entries: &[Entry],
    old: &ServiceConfig,
    next: &ServiceConfig,
) -> Result<(), CallError> {
    let Some(tenant) = &old.tenant else {
        return Ok(());
    };
    let scope = scope_of(node, &tenant.id, entries)?;
    let usage = |config: &ServiceConfig| {
        container_use(
            &config.limits,
            config.root_size.as_deref(),
            config.data.as_ref().and_then(|data| data.size.as_deref()),
        )
    };
    let before = usage(old);
    let after = usage(next);
    if after.cpu > before.cpu || after.memory > before.memory || after.disk > before.disk {
        let held = used(&scope, entries, Some(&old.instance));
        if let Some(refusal) =
            caps_exceeded(&scope, held, after, &format!("reconfiguring {}", old.name))
        {
            return Err(refusal);
        }
    }
    Ok(())
}

/// The virtual machines every tenant may hold together: the sum of their caps. The node's own virtual-machine cap covers
/// them and the node's own machines (Rule 58).
pub(super) fn reserved_vms(entries: &[Entry]) -> u128 {
    tenants(entries)
        .iter()
        .map(|(_, config)| u128::from(config.caps.virtual_machines))
        .sum()
}

/// Whether every cap is at most the node's default for it.
fn within(caps: &TenantCaps, default: &TenantCaps) -> bool {
    caps.instances <= default.instances
        && caps.containers <= default.containers
        && caps.virtual_machines <= default.virtual_machines
        && caps.cpu <= default.cpu
        && bytes(&caps.memory) <= bytes(&default.memory)
        && bytes(&caps.disk) <= bytes(&default.disk)
}

/// Why one more tenant would pass `kernel.tenants.createRate`, or `None`. The count is read from durable state.
/// A journal that cannot be read refuses the create, as a plain refusal: no wait is known to end it. A rate that is
/// passed is a `rate` refusal, with the wait until the next create is allowed.
fn create_rate_refusal(cfg: &NodeConfig, now: u64) -> Option<CallError> {
    let rate = cfg.kernel.tenants.as_ref()?.create_rate;
    let window = rate.per_seconds.saturating_mul(1000);
    let mut times = match tenant_create_times(cfg, now, window) {
        Ok(times) => times,
        Err(refusal) => return Some(refusal),
    };
    if (times.len() as u64) < u64::from(rate.count) {
        return None;
    }
    // The next create is allowed once enough of the oldest ones have left the span.
    times.sort_unstable();
    let leaving = times[times.len() - rate.count as usize];
    let allowed_at = leaving.saturating_add(window);
    Some(CallError::rate(
        format!(
            "this node creates at most {} tenants in {} seconds (kernel.tenants.createRate), and {} were created in that time; the next create is allowed at {}",
            rate.count,
            rate.per_seconds,
            times.len(),
            iso_utc(allowed_at)
        ),
        Some(seconds_until(allowed_at, now)),
    ))
}

const TENANT_CREATES_FILE: &str = "tenant-creates";

fn workload_create_times(cfg: &NodeConfig) -> Result<Vec<u64>, CallError> {
    let unreadable = || service_refused("the tenant create rate journal could not be read");
    let text = match std::fs::read_to_string(cfg.state_dir.join(TENANT_CREATES_FILE)) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(unreadable()),
    };
    // A create is admitted only after its complete record is durable.
    text.split_inclusive('\n')
        .filter_map(|line| line.strip_suffix('\n'))
        .map(|line| line.parse::<u64>().map_err(|_| unreadable()))
        .collect()
}

fn tenant_create_times(cfg: &NodeConfig, now: u64, window: u64) -> Result<Vec<u64>, CallError> {
    if cfg.incus.is_none() {
        let mut times = workload_create_times(cfg)?;
        times.retain(|at| now.saturating_sub(*at) < window);
        return Ok(times);
    }
    let unavailable = || {
        service_refused(
            "the journal could not be read, so the tenant create rate (kernel.tenants.createRate) cannot be checked",
        )
    };
    let path = cfg.state_dir.join(crate::kernel::JOURNAL_FILE);
    let records = match arca_kernel::journal::read_journal(&path) {
        Ok((records, _)) => records,
        Err(_) if !path.exists() => Vec::new(),
        Err(_) => return Err(unavailable()),
    };
    let mut created: BTreeMap<u64, u64> = BTreeMap::new();
    for record in records {
        if record
            .plugin
            .as_ref()
            .is_some_and(|plugin| plugin.0 == "arca.tenant")
            && record.target.kind == arca_kernel::ownership::IncusKind::Project
            && record.pre_image.is_none()
            && record.intent.is_none()
            && record.state == arca_kernel::journal::EffectState::Applied
            && now.saturating_sub(record.at_ms) < window
        {
            created.insert(record.id, record.at_ms);
        }
    }
    Ok(created.into_values().collect())
}

/// Charge admission before the desired write so an interrupted create cannot
/// evade the rate limit. The shared write gate serializes this with other creates.
fn record_tenant_create(cfg: &NodeConfig, now: u64) -> Result<(), CallError> {
    use std::fmt::Write as _;
    let mut times = workload_create_times(cfg)?;
    times.push(now);
    let mut journal = String::new();
    for at in times {
        writeln!(&mut journal, "{at}").map_err(|_| internal())?;
    }
    crate::local_onboard::atomic_private(&cfg.state_dir, TENANT_CREATES_FILE, journal.as_bytes())
        .map_err(|_| service_refused("the tenant create rate journal could not be saved"))
}

fn caps_json(caps: &TenantCaps) -> Value {
    json!({
        "instances": caps.instances,
        "containers": caps.containers,
        "virtualMachines": caps.virtual_machines,
        "cpu": caps.cpu,
        "memory": caps.memory,
        "disk": caps.disk
    })
}

pub(super) fn fresh_id(taken: &[String]) -> Result<String, CallError> {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
    for _ in 0..16 {
        let mut raw = [0u8; 8];
        getrandom::fill(&mut raw).map_err(|_| internal())?;
        let id: String = raw
            .iter()
            .map(|byte| ALPHABET[usize::from(byte & 31)] as char)
            .collect();
        if !taken.contains(&id) {
            return Ok(id);
        }
    }
    Err(internal())
}

/// Why the caps of a new tenant do not fit the node, or `None`: inside `capacity` with every other tenant's, and its
/// virtual machines inside the node's own virtual-machine cap with theirs and the node's own machines. Each is a
/// `capacity` refusal of `scope` `node`, whose amounts are caps set aside, not use: `have` is what the tenants the node holds were
/// promised (with the node's own machines, for virtual machines) and `want` is what this tenant asks to be promised.
/// A node that sets no virtual-machine caps at all is a plain refusal: nothing ran out.
fn admission_refusal(
    cfg: &NodeConfig,
    entries: &[Entry],
    caps: &TenantCaps,
    replacing: Option<&str>,
) -> Option<CallError> {
    let tenants_cfg = cfg.kernel.tenants.as_ref()?;
    let mut held = tenants(entries);
    if replacing.is_none() && held.len() as u64 >= u64::from(tenants_cfg.max_tenants) {
        return Some(CallError::capacity(
            format!(
                "this node holds {} tenants, and kernel.tenants.maxTenants is {}",
                held.len(),
                tenants_cfg.max_tenants
            ),
            Room::of(
                Whose::Node,
                Limit::Tenants,
                held.len() as u128,
                1,
                u128::from(tenants_cfg.max_tenants),
            ),
        ));
    }
    held.retain(|(_, config)| Some(config.id.as_str()) != replacing);
    let capacity = &tenants_cfg.capacity;
    // What the tenants the node holds were promised, and what this one asks for.
    let promised = |pick: &dyn Fn(&TenantCaps) -> u128| -> (u128, u128) {
        let others = held
            .iter()
            .map(|(_, config)| pick(&config.caps))
            .fold(0, u128::saturating_add);
        (others, pick(caps))
    };
    let gib = |bytes: u128| format!("{:.1} GiB", bytes as f64 / (1u64 << 30) as f64);
    let plain = |n: u128| n.to_string();
    type Check<'a> = (
        Limit,
        &'a str,
        (u128, u128),
        u128,
        &'a dyn Fn(u128) -> String,
    );
    let checks: [Check<'_>; 4] = [
        (
            Limit::Instances,
            "instances",
            promised(&|caps| u128::from(caps.instances)),
            u128::from(capacity.instances),
            &plain,
        ),
        (
            Limit::Cpu,
            "cpu",
            promised(&|caps| u128::from(caps.cpu)),
            u128::from(capacity.cpu),
            &plain,
        ),
        (
            Limit::Memory,
            "memory",
            promised(&|caps| bytes(&caps.memory)),
            crate::service::size_bytes(&capacity.memory).unwrap_or(0),
            &gib,
        ),
        (
            Limit::Disk,
            "disk",
            promised(&|caps| bytes(&caps.disk)),
            crate::service::size_bytes(&capacity.disk).unwrap_or(0),
            &gib,
        ),
    ];
    for (limit, key, (others, asked), cap, show) in checks {
        let wanted = others.saturating_add(asked);
        if wanted > cap {
            return Some(CallError::capacity(
                format!(
                    "the tenants' caps together would exceed this node's capacity (kernel.tenants.capacity.{key}): {} with this tenant, {} allowed",
                    show(wanted),
                    show(cap)
                ),
                Room::of(Whose::Node, limit, others, asked, cap),
            ));
        }
    }
    if cfg.incus.is_some() && caps.virtual_machines != 0 {
        let Some(node) = cfg.kernel.vm_caps() else {
            return Some(service_refused(
                "the caps allow virtual machines (virtualMachines), and this node sets no virtual-machine caps (kernel.vmLimits, or kernel.bridged with its limits)",
            ));
        };
        let own = service_entries(entries)
            .iter()
            .filter(|(_, record)| record.vm.is_some() && record.tenant.is_none())
            .count() as u128;
        let taken = held
            .iter()
            .map(|(_, config)| u128::from(config.caps.virtual_machines))
            .sum::<u128>()
            + own;
        let wanted = taken + u128::from(caps.virtual_machines);
        if wanted > u128::from(node.virtual_machines) {
            return Some(CallError::capacity(
                format!(
                    "the tenants' virtual machines (virtualMachines) together with the node's own would exceed the node's virtual-machine cap: {wanted} with this tenant, {} allowed",
                    node.virtual_machines
                ),
                Room::of(
                    Whose::Node,
                    Limit::VirtualMachines,
                    taken,
                    u128::from(caps.virtual_machines),
                    u128::from(node.virtual_machines),
                ),
            ));
        }
    }
    None
}

/// The checks a proposed `tenant_create` passes before the owner is asked. The arguments are left exactly as proposed.
pub(super) fn check_create(
    cfg: &NodeConfig,
    entries: &[Entry],
    payload: &Value,
) -> Result<(), CallError> {
    create_args(cfg, entries, payload).map(|_| ())
}

/// The checks a proposed `deploy_remove` passes before the owner is asked: the tenant and the deploy exist, the deploy
/// is no longer provisional, and something of it is left.
pub(super) fn check_deploy_remove(
    cfg: &NodeConfig,
    entries: &[Entry],
    payload: &Value,
    now: u64,
) -> Result<(), CallError> {
    let scope = tenant_arg(cfg, payload, entries)?
        .ok_or_else(|| CallError::Invalid("tenant: expected a tenant id".into()))?;
    let id = payload["deploy"].as_str().unwrap_or_default();
    let open = deploys(cfg)?
        .remove(&(scope.id.clone(), id.to_string()))
        .ok_or_else(|| service_not_found(format!("deploy {id}: not found")))?;
    if open.rolled_back {
        return Err(service_refused(format!(
            "remove deploy {id}: it was rolled back"
        )));
    }
    if open.provisional(now) {
        return Err(service_refused(format!(
            "remove deploy {id}: it is still provisional; the token that opened it rolls it back with deploy_rollback, or confirms it first"
        )));
    }
    if !entries.iter().any(|entry| {
        record_project(entry) == Some(scope.project.as_str()) && entry_deploy(entry) == Some(id)
    }) {
        return Err(service_refused(format!(
            "remove deploy {id}: nothing of it is left in tenant {}",
            scope.id
        )));
    }
    Ok(())
}

/// The parts of a deploy as the owner's card names them: each service with its kind, in name order.
pub(super) fn deploy_parts(entries: &[Entry], payload: &Value) -> String {
    let (tenant, deploy) = (
        payload["tenant"].as_str().unwrap_or_default(),
        payload["deploy"].as_str().unwrap_or_default(),
    );
    let mut parts: Vec<String> = service_entries(entries)
        .into_iter()
        .filter(|(_, record)| {
            record
                .tenant
                .as_ref()
                .is_some_and(|found| found.id == tenant && found.deploy.as_deref() == Some(deploy))
        })
        .map(|(_, record)| {
            format!(
                "{} ({})",
                record.name,
                if record.vm.is_some() {
                    "virtual machine"
                } else {
                    "container"
                }
            )
        })
        .collect();
    parts.sort();
    parts.join(", ")
}

/// What tenant `id` holds as its removal is proposed, for the owner's card: its block, when it was made, and each of
/// its services, read from the desired state only at `now`. `None` when no record of the tenant is found, and the card then says
/// that what it holds is read when the removal runs.
pub(super) fn tenant_held(entries: &[Entry], payload: &Value, now: u64) -> Option<String> {
    let id = payload["id"].as_str()?;
    let (_, config) = tenants(entries)
        .into_iter()
        .find(|(entry, config)| entry.id.0 == tenant_entry(id) && config.id == id)?;
    let services = service_entries(entries)
        .into_iter()
        .filter(|(_, record)| record.tenant.as_ref().is_some_and(|found| found.id == id))
        .map(|(_, record)| crate::action_proposal::HeldService {
            database: record.template == crate::service::DATABASE_TEMPLATE,
            vm: record.vm.is_some(),
            name: record.name,
        })
        .collect();
    Some(
        crate::action_proposal::TenantHeld {
            block: config.block,
            made_ms: config.created,
            read_ms: now,
            services,
        }
        .fact(),
    )
}

/// The check a proposed `tenant_remove` passes before the owner is asked: the tenant exists.
pub(super) fn check_remove(
    cfg: &NodeConfig,
    entries: &[Entry],
    payload: &Value,
) -> Result<(), CallError> {
    if cfg.kernel.tenants.is_none() {
        return Err(no_tenants());
    }
    let scope = scope_of(cfg, id_arg(payload)?, entries)?;
    check_no_groups(entries, &scope.id)
}

fn check_no_groups(entries: &[Entry], tenant: &str) -> Result<(), CallError> {
    let prefix = format!("t-{tenant}-group-");
    if let Some(group) = entries.iter().find_map(|entry| {
        (entry.plugin.0 == "arca.group")
            .then(|| entry.id.0.strip_prefix(&prefix))
            .flatten()
    }) {
        return Err(service_refused(format!(
            "remove tenant {tenant}: remove membership of redundancy group {group} with group_remove first"
        )));
    }
    Ok(())
}

struct CreateArgs {
    id: Option<String>,
    label: Option<String>,
    caps: TenantCaps,
}

/// The arguments of `tenant_create`, checked against the node.
fn create_args(cfg: &NodeConfig, entries: &[Entry], args: &Value) -> Result<CreateArgs, CallError> {
    let tenants_cfg = cfg.kernel.tenants.as_ref().ok_or_else(no_tenants)?;
    let id = match args.get("id") {
        None => None,
        Some(value) => Some(
            value
                .as_str()
                .filter(|id| tenant_id_ok(id))
                .ok_or_else(|| {
                    CallError::Invalid(
                        "id: expected 8 lowercase base32 characters (a to z, 2 to 7)".into(),
                    )
                })?
                .to_string(),
        ),
    };
    if let Some(id) = &id
        && entries.iter().any(|entry| entry.id.0 == tenant_entry(id))
    {
        return Err(service_refused(format!("tenant {id} exists")));
    }
    let label = args
        .get("label")
        .map(label_arg)
        .transpose()?
        .map(str::to_string);
    let caps: TenantCaps = match args.get("caps") {
        None => tenants_cfg.default_caps.clone(),
        Some(value) => serde_json::from_value(value.clone()).map_err(|_| {
            CallError::Invalid(
                "caps: expected instances, containers, virtualMachines, cpu, memory and disk"
                    .into(),
            )
        })?,
    };
    if !block::caps_ok(&caps, crate::service::size_ok) {
        return Err(CallError::Invalid(
            "caps: instances of 1 to 16, containers and virtualMachines of at most that, cpu of at least 1, and memory and disk as sizes such as 8GiB".into(),
        ));
    }
    if let Some(refusal) = admission_refusal(cfg, entries, &caps, None) {
        return Err(refusal);
    }
    Ok(CreateArgs { id, label, caps })
}

/// The tenant's current record and the approved replacement for its caps.
struct CapsChange {
    entry: Entry,
    scope: TenantScope,
    caps: TenantCaps,
    changes: Value,
}

fn caps_change(
    cfg: &NodeConfig,
    entries: &[Entry],
    args: &Value,
    approved: bool,
) -> Result<CapsChange, CallError> {
    let id = id_arg(args)?;
    let scope = scope_of(cfg, id, entries)?;
    let entry = entries
        .iter()
        .find(|entry| entry.id.0 == tenant_entry(id) && entry.plugin.0 == "arca.tenant")
        .ok_or_else(|| tenant_not_found(id))?;
    if approved && args["previous"].as_str() != Some(entry.digest.to_hex().as_str()) {
        return Err(service_refused(format!(
            "tenant {id} changed since the owner's card was made; propose the caps again"
        )));
    }
    if entry.disabled {
        return Err(service_refused(format!(
            "tenant {id}'s desired record is disabled"
        )));
    }
    let patch = args["caps"]
        .as_object()
        .filter(|patch| !patch.is_empty())
        .ok_or_else(|| CallError::Invalid("caps: expected at least one cap to change".into()))?;
    let mut merged = serde_json::to_value(&scope.config.caps).map_err(|_| internal())?;
    let mut changes = Map::new();
    for (key, value) in patch {
        if merged[key] != *value {
            changes.insert(key.clone(), json!({ "from": merged[key], "to": value }));
            merged[key] = value.clone();
        }
    }
    let caps: TenantCaps = serde_json::from_value(merged).map_err(|_| {
        CallError::Invalid("caps: expected instances, containers, virtualMachines and cpu as nonnegative integers, and memory and disk as size strings".into())
    })?;
    if !block::caps_ok(&caps, |size| crate::service::size_bytes(size).is_some()) {
        return Err(CallError::Invalid(
            "caps: instances of 1 to 16, containers and virtualMachines of at most that, cpu of at least 1, and memory and disk as sizes such as 8GiB".into(),
        ));
    }
    if changes.is_empty() {
        return Err(CallError::Invalid(
            "caps: at least one cap must change".into(),
        ));
    }
    let changes = Value::Object(changes);
    if approved && args["changes"] != changes {
        return Err(service_refused(
            "the approved tenant cap changes do not match",
        ));
    }

    let held = used(&scope, entries, None);
    for (limit, what, key, held, _, cap) in cap_checks(&caps, held, Use::default()) {
        if held > cap {
            let unit = if matches!(limit, Limit::Memory | Limit::Disk) {
                " bytes"
            } else {
                ""
            };
            return Err(CallError::capacity(
                format!(
                    "tenant {id} holds {held}{unit} of {what} ({key}); the requested cap is {cap}{unit}"
                ),
                Room::of(Whose::Tenant, limit, held, 0, cap),
            ));
        }
    }
    if let Some(refusal) = admission_refusal(cfg, entries, &caps, Some(id)) {
        return Err(refusal);
    }
    let addresses = scope.block.addresses().len() as u128;
    if u128::from(caps.instances) > addresses {
        return Err(CallError::capacity(
            format!(
                "tenant {id}'s address block holds {addresses} addresses; the requested cap is {} instances",
                caps.instances
            ),
            Room::of(
                Whose::Node,
                Limit::Addresses,
                0,
                u128::from(caps.instances),
                addresses,
            ),
        ));
    }

    Ok(CapsChange {
        entry: entry.clone(),
        scope,
        caps,
        changes,
    })
}

/// The cap change is node-wide, including when reached through an action proposal.
pub(super) fn check_caps_caller(caller: &Caller) -> Result<(), CallError> {
    if caller.limits.tenant.is_some() {
        return Err(CallError::Refused {
            code: arca_api::tenant::OUTSIDE_TENANT.into(),
            message: "this verb is not available to a tenant-bound token".into(),
        });
    }
    if caller.limits.services.is_some() {
        return Err(CallError::Refused {
            code: arca_api::limits::OUTSIDE_SERVICES.into(),
            message: "this verb reaches the whole node".into(),
        });
    }
    Ok(())
}

pub(super) fn propose_caps(
    cfg: &NodeConfig,
    entries: &[Entry],
    mut args: Value,
) -> Result<Value, CallError> {
    if cfg.kernel.tenants.is_none() {
        return Err(no_tenants());
    }
    if let Some(object) = args.as_object_mut() {
        object.remove("previous");
        object.remove("changes");
    }
    let args = crate::action_proposal::ActionKind::TenantCapsSet
        .prepare(&args, None)
        .map_err(CallError::Invalid)?;
    let change = caps_change(cfg, entries, &args, false)?;
    let mut args = args;
    args["previous"] = json!(change.entry.digest.to_hex());
    args["changes"] = change.changes;
    Ok(args)
}

/// Tenant and deploy tools.
pub(super) struct TenantHandler {
    pub verb: &'static str,
    pub kernel: Arc<Mutex<Kernel>>,
    pub clock: Clock,
    pub cfg: Arc<NodeConfig>,
    pub writes: Arc<Mutex<()>>,
}

pub fn tenant_handlers(
    kernel: Arc<Mutex<Kernel>>,
    clock: Clock,
    cfg: Arc<NodeConfig>,
) -> Vec<(&'static str, Arc<dyn ToolHandler>)> {
    let writes = write_gate(&kernel);
    [
        "tenant_create",
        "tenant_caps_set",
        "tenant_label_set",
        "tenant_list",
        "tenant_status",
        "tenant_usage",
        "tenant_remove",
        "deploy_confirm",
        "deploy_rollback",
        "deploy_remove",
    ]
    .into_iter()
    .map(|verb| {
        (
            verb,
            Arc::new(TenantHandler {
                verb,
                kernel: kernel.clone(),
                clock: clock.clone(),
                cfg: cfg.clone(),
                writes: writes.clone(),
            }) as Arc<dyn ToolHandler>,
        )
    })
    .chain(std::iter::once((
        "tenant_image_import",
        Arc::new(super::tenant_images::Handler {
            kernel: kernel.clone(),
            cfg: cfg.clone(),
            writes: writes.clone(),
        }) as Arc<dyn ToolHandler>,
    )))
    .collect()
}

fn id_arg(args: &Value) -> Result<&str, CallError> {
    args["id"]
        .as_str()
        .filter(|id| tenant_id_ok(id))
        .ok_or_else(|| CallError::Invalid("id: expected a tenant id".into()))
}

fn label_arg(value: &Value) -> Result<&str, CallError> {
    value
        .as_str()
        .filter(|label| tenant_label_ok(label))
        .ok_or_else(|| CallError::Invalid("label: expected 1 to 63 characters on one line without surrounding whitespace or control characters".into()))
}

/// The tenant's instances as Incus lists them, with their status and expanded config, and without their live state.
fn tenant_rows(read: &UnixIncus, scope: &TenantScope) -> Result<Vec<Value>, CallError> {
    service_listing(
        read,
        Some(&scope.project),
        &format!("tenant {}", scope.id),
        "",
    )
}

fn tenant_instances(
    node: &NodeConfig,
    read: Option<&UnixIncus>,
    scope: &TenantScope,
    entries: &[Entry],
) -> Result<Vec<Value>, CallError> {
    let mut rows = read.map_or_else(|| Ok(Vec::new()), |read| tenant_rows(read, scope))?;
    for (_, config) in service_entries(entries) {
        if config.project == scope.project && config.backend.is_some() {
            rows.push(crate::workspace::live(node, &config)?);
        }
    }
    Ok(rows)
}

fn status_json(scope: &TenantScope, entries: &[Entry], instances: Option<usize>) -> Value {
    let held = used(scope, entries, None);
    let mut status = json!({
        "id": scope.id,
        "block": scope.config.block,
        "caps": caps_json(&scope.config.caps),
        "use": {
            "instances": held.instances() as u64,
            "containers": held.containers as u64,
            "virtualMachines": held.virtual_machines as u64,
            "cpu": held.cpu.min(u128::from(u64::MAX)) as u64,
            "memoryBytes": held.memory.min(u128::from(u64::MAX)) as u64,
            "diskBytes": held.disk.min(u128::from(u64::MAX)) as u64
        }
    });
    if let Some(label) = &scope.config.label {
        status["label"] = json!(label);
    }
    if let Some(instances) = instances {
        status["instances"] = json!(instances);
    }
    status
}

/// One instance as `tenant_usage` reports it: what it is allowed, never what it did or when.
fn usage_row(row: &Value) -> Option<Value> {
    let name = row["name"].as_str()?;
    let kind = if row["type"].as_str() == Some(crate::service::VM_KIND) {
        "vm"
    } else {
        "container"
    };
    let config = |key: &str| {
        row["expanded_config"][key]
            .as_str()
            .or_else(|| row["config"][key].as_str())
    };
    let root = ["expanded_devices", "devices"]
        .into_iter()
        .find_map(|field| {
            row[field]
                .as_object()?
                .values()
                .find(|device| device["type"] == "disk" && device["path"] == "/")
                .and_then(|device| device["size"].as_str())
        });
    Some(json!({
        "name": name,
        "kind": kind,
        "state": crate::service::state(row["status"].as_str()),
        "limitsCpu": config("limits.cpu"),
        "limitsMemory": config("limits.memory"),
        "rootDiskSize": root
    }))
}

impl ToolHandler for TenantHandler {
    fn call(&self, args: Value, caller: &Caller) -> Result<Value, CallError> {
        if self.verb != "tenant_label_set"
            && self.cfg.incus.is_none()
            && self.cfg.kernel.tenants.is_none()
        {
            crate::handlers::require_incus(&self.cfg, self.verb)?;
        }
        if self.verb == "tenant_caps_set" {
            check_caps_caller(caller)?;
        }
        let allowed: &[&str] = match self.verb {
            "tenant_create" => &["id", "label", "caps", "approval"],
            "tenant_caps_set" => &["id", "caps", "previous", "changes", "approval"],
            "tenant_label_set" => &["id", "label"],
            "tenant_remove" => &["id", "approval"],
            "tenant_status" | "tenant_usage" => &["id"],
            "deploy_confirm" | "deploy_rollback" => &["tenant", "deploy"],
            "deploy_remove" => &["tenant", "deploy", "approval"],
            _ => &[],
        };
        let object = args
            .as_object()
            .ok_or_else(|| CallError::Invalid("arguments: expected an object".into()))?;
        if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
            return Err(CallError::Invalid(arca_api::unknown_field(
                "", key, allowed,
            )));
        }
        // A node that only looks refuses every tenant verb that is not a read, before a grant is spent and before a
        // record is saved: a create, a removal or a deploy step saved now would be applied once changes are turned on.
        if super::node_only_looks(&self.cfg)
            && !matches!(self.verb, "tenant_list" | "tenant_status" | "tenant_usage")
        {
            return Err(super::only_looks());
        }
        // A node that was never set up for services or tenants, and whose desired state holds no tenant, has none: the
        // list is empty. A node that still holds tenant records, every other tenant verb, and a node set up for services
        // with no tenants policy still answer that the node has no tenants, which claims no list.
        if self.verb == "tenant_list"
            && self.cfg.kernel.tenants.is_none()
            && super::no_service_project_asked(&self.cfg)
            && tenants(lock(&self.kernel)?.entries()).is_empty()
        {
            return Ok(json!({ "tenants": [] }));
        }
        if self.cfg.kernel.tenants.is_none() {
            return Err(no_tenants());
        }
        let writing_with_approval = matches!(
            self.verb,
            "tenant_create" | "tenant_caps_set" | "tenant_remove"
        );
        let setting_label = self.verb == "tenant_label_set";
        if (writing_with_approval || setting_label) && caller.scope < Scope::Doctor {
            return Err(CallError::Forbidden {
                verb: self.verb.into(),
            });
        }
        if setting_label && caller.limits.tenant.is_some() {
            return Err(CallError::Refused {
                code: arca_api::tenant::OUTSIDE_TENANT.into(),
                message: "this verb is not available to a tenant-bound token".into(),
            });
        }
        if writing_with_approval {
            let approved = args
                .get("approval")
                .and_then(Value::as_str)
                .is_some_and(|grant| {
                    lock(&self.kernel)
                        .map(|mut kernel| kernel.consume_action_grant(self.verb, &args, grant))
                        .unwrap_or(false)
                });
            // A removal runs only with the one-shot grant of a proposal the owner approved. A create inside the node's
            // standing policy needs no approval, from a token whose tool allowlist names it; caps above the node's
            // defaults are the owner's to approve.
            let standing = self.verb == "tenant_create"
                && self.cfg.kernel.tenants.as_ref().is_some_and(|policy| {
                    args.get("caps").is_none_or(|caps| {
                        serde_json::from_value::<TenantCaps>(caps.clone())
                            .is_ok_and(|caps| within(&caps, &policy.default_caps))
                    })
                });
            if !approved {
                if !standing {
                    return Err(if self.verb == "tenant_create" {
                        CallError::Refused {
                            code: "NotApproved".into(),
                            message: "caps above this node's defaults (kernel.tenants.defaultCaps) need the owner's approval: propose the create with action_propose, and it runs once the owner approves it".into(),
                        }
                    } else {
                        import_not_approved()
                    });
                }
                if !caller
                    .tools
                    .as_ref()
                    .is_some_and(|tools| tools.iter().any(|tool| tool == self.verb))
                {
                    return Err(CallError::Refused {
                        code: "NotAllowed".into(),
                        message: "tenant_create without the owner's approval is for a token whose tool allowlist names tenant_create".into(),
                    });
                }
            }
        }
        let deploying = matches!(
            self.verb,
            "deploy_confirm" | "deploy_rollback" | "deploy_remove"
        );
        // The removal of a deploy runs only with the one-shot grant of a proposal the owner approved.
        if self.verb == "deploy_remove"
            && !args
                .get("approval")
                .and_then(Value::as_str)
                .is_some_and(|grant| {
                    lock(&self.kernel)
                        .map(|mut kernel| kernel.consume_action_grant(self.verb, &args, grant))
                        .unwrap_or(false)
                })
        {
            return Err(import_not_approved());
        }
        if deploying && caller.scope < Scope::Doctor {
            return Err(CallError::Forbidden {
                verb: self.verb.into(),
            });
        }
        let _write = (writing_with_approval || deploying || setting_label)
            .then(|| self.writes.lock().map_err(|_| internal()))
            .transpose()?;
        let now = (self.clock)();
        if setting_label {
            return self.set_label(&args, now);
        }
        if self.verb == "tenant_caps_set" {
            return self.set_caps(&args, now);
        }
        let (entries, workloads) = {
            let kernel = lock(&self.kernel)?;
            (kernel.entries().to_vec(), kernel.workloads.clone())
        };
        let read = self
            .cfg
            .incus
            .as_ref()
            .map(|cfg| UnixIncus::new(cfg.socket.clone()));
        match self.verb {
            "tenant_list" => {
                let mut rows: Vec<Value> = tenants(&entries)
                    .iter()
                    .filter_map(|(_, config)| scope_of(&self.cfg, &config.id, &entries).ok())
                    .map(|scope| status_json(&scope, &entries, None))
                    .collect();
                rows.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
                Ok(json!({ "tenants": rows }))
            }
            "tenant_status" => {
                let scope = scope_of(&self.cfg, id_arg(&args)?, &entries)?;
                let mut instances =
                    tenant_instances(&self.cfg, read.as_ref(), &scope, &entries)?.len();
                if let Some(node) = &workloads {
                    instances += tenant_apps(&entries, &scope)
                        .filter(|app| node.app_address(&app.entry_id()).is_some())
                        .count();
                }
                Ok(status_json(&scope, &entries, Some(instances)))
            }
            "tenant_usage" => {
                let scope = scope_of(&self.cfg, id_arg(&args)?, &entries)?;
                let open = deploys(&self.cfg)?;
                // Each instance's service, and the deploy it is still provisional in, from the tenant's own records.
                let records: BTreeMap<String, (String, Option<String>)> = entries
                    .iter()
                    .filter(|entry| record_project(entry) == Some(scope.project.as_str()))
                    .filter_map(|entry| {
                        let service = entry.config["name"].as_str()?;
                        let deploy = entry_deploy(entry).filter(|deploy| {
                            open.get(&(scope.id.clone(), deploy.to_string()))
                                .is_some_and(|deploy| deploy.provisional(now))
                        });
                        Some((
                            crate::service::instance_name(Some(&scope.id), service),
                            (service.to_string(), deploy.map(str::to_string)),
                        ))
                    })
                    .collect();
                let imported: std::collections::BTreeSet<_> = service_entries(&entries)
                    .into_iter()
                    .filter(|(_, c)| {
                        c.project == scope.project
                            && matches!(
                                c.backend,
                                Some(crate::service::ServiceBackend::Imported { .. })
                            )
                    })
                    .map(|(_, c)| c.instance)
                    .collect();
                let rows = tenant_instances(&self.cfg, read.as_ref(), &scope, &entries)?;
                let mut instances: Vec<Value> = rows
                    .iter()
                    .filter_map(usage_row)
                    .map(|mut row| {
                        let record = row["name"].as_str().and_then(|name| records.get(name));
                        if row["name"]
                            .as_str()
                            .is_some_and(|name| imported.contains(name))
                        {
                            row["provisional"] = json!(false);
                        }
                        row["service"] = json!(record.map(|(service, _)| service));
                        if let Some(deploy) = record.and_then(|(_, deploy)| deploy.as_ref()) {
                            row["provisional"] = json!(true);
                            row["deploy"] = json!(deploy);
                        }
                        row
                    })
                    .collect();
                instances.extend(tenant_apps(&entries, &scope).map(|app| {
                    let resource = crate::workloads::resources(&app);
                    let node = workloads.as_ref();
                    let address = node.and_then(|node| node.app_address(&app.entry_id()));
                    let without_node = if app.start { "idle" } else { "stopped" };
                    let mut row = json!({
                        "name": app.instance, "service": app.name, "kind": "vm",
                        "state": node.map_or(without_node, |node| node.app_state(&app)),
                        "limitsCpu": resource.cpu.to_string(),
                        "limitsMemory": format!("{}MiB", resource.memory_mib),
                        "rootDiskSize": app.data.as_ref().and_then(|data| data.size.as_deref())
                    });
                    if let Some(address) = address {
                        row["ipv4"] = json!(address.to_string());
                    }
                    if let Some((_, Some(deploy))) = records.get(&app.instance) {
                        row["provisional"] = json!(true);
                        row["deploy"] = json!(deploy);
                    }
                    row
                }));
                instances.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
                Ok(json!({ "id": scope.id, "instances": instances }))
            }
            "deploy_confirm" | "deploy_rollback" | "deploy_remove" => {
                self.deploy(&args, caller, &entries, now)
            }
            "tenant_create" => self.create(&args, &entries, read.as_ref(), now),
            "tenant_remove" => self.remove(&args, &entries, read.as_ref(), now),
            _ => Err(service_not_found("unknown tenant verb")),
        }
    }
}

fn tenant_apps<'a>(
    entries: &[Entry],
    scope: &'a TenantScope,
) -> impl Iterator<Item = ServiceConfig> + 'a {
    service_entries(entries)
        .into_iter()
        .map(|(_, config)| config)
        .filter(|config| {
            workload_handlers::in_scope(config, Some(&scope.id)) && config.workload_app.is_some()
        })
}

impl TenantHandler {
    fn set_caps(&self, args: &Value, now: u64) -> Result<Value, CallError> {
        use crate::desired_store::EntryChange;

        let mut kernel = lock(&self.kernel)?;
        let CapsChange {
            entry,
            mut scope,
            caps,
            ..
        } = caps_change(&self.cfg, kernel.entries(), args, true)?;
        scope.config.caps = caps;
        let mut next = entry.clone();
        next.config = serde_json::to_value(&scope.config).map_err(|_| internal())?;
        next.digest = Digest::of(
            arca_kernel::canon::canonical_json(&next.config)
                .map_err(|_| internal())?
                .as_bytes(),
        );
        let ids = [entry.id.0.as_str()];
        let why = match kernel.propose(vec![EntryChange::Put(next)], now) {
            Ok(outcomes) => service_wiring::failure_reason(&outcomes, &ids),
            Err(error) => {
                if kernel.entries().contains(&entry) {
                    eprintln!("arca: tenant_caps_set could not save desired state: {error}");
                    return Err(service_refused(
                        "the node could not save the new tenant caps",
                    ));
                }
                Some("the node could not finish saving the change".to_string())
            }
        };
        if let Some(why) = why {
            let restored = kernel
                .propose(vec![EntryChange::Put(entry.clone())], now)
                .is_ok_and(|outcomes| !service_wiring::failed_for(&outcomes, &ids));
            let state = if restored {
                "The previous caps were restored."
            } else {
                "The previous caps could not be restored; tenant_status shows the saved caps."
            };
            return Err(service_refused(format!(
                "tenant {}: {why}. {state}",
                scope.id
            )));
        }
        Ok(status_json(&scope, kernel.entries(), None))
    }

    fn set_label(&self, args: &Value, now: u64) -> Result<Value, CallError> {
        let id = id_arg(args)?;
        let label = match args.get("label") {
            Some(Value::Null) => None,
            Some(value) => Some(label_arg(value)?),
            None => {
                return Err(CallError::Invalid(
                    "label: expected a string or null".into(),
                ));
            }
        };
        let mut kernel = lock(&self.kernel)?;
        let mut scope = scope_of(&self.cfg, id, kernel.entries())?;
        kernel
            .set_tenant_label(id, label, now)
            .map_err(|_| internal())?;
        scope.config.label = label.map(str::to_string);
        Ok(status_json(&scope, kernel.entries(), None))
    }

    /// `deploy_confirm` and `deploy_rollback`: for the token that opened the deploy, while it is provisional.
    fn deploy(
        &self,
        args: &Value,
        caller: &Caller,
        entries: &[Entry],
        now: u64,
    ) -> Result<Value, CallError> {
        let scope = tenant_arg(&self.cfg, args, entries)?
            .ok_or_else(|| CallError::Invalid("tenant: expected a tenant id".into()))?;
        let id = args["deploy"]
            .as_str()
            .filter(|id| deploy_id_ok(id))
            .ok_or_else(|| {
                CallError::Invalid("deploy: expected 1 to 64 of a-z, 0-9 and \"-\"".into())
            })?;
        let open = deploys(&self.cfg)?
            .remove(&(scope.id.clone(), id.to_string()))
            .ok_or_else(|| service_not_found(format!("deploy {id}: not found")))?;
        let removing = self.verb == "deploy_remove";
        let word = match self.verb {
            "deploy_confirm" => "confirm",
            "deploy_remove" => "remove",
            _ => "roll back",
        };
        // A removal is the owner's, whatever token proposed it. A confirm and a rollback are the opening token's.
        if !removing && open.token != caller.token_id {
            return Err(service_refused(format!(
                "{word} deploy {id}: only the token that opened a deploy may {word} it"
            )));
        }
        if open.rolled_back {
            return Err(service_refused(format!(
                "{word} deploy {id}: it was rolled back"
            )));
        }
        if removing && open.provisional(now) {
            return Err(service_refused(format!(
                "remove deploy {id}: it is still provisional; the token that opened it rolls it back with deploy_rollback, or confirms it first"
            )));
        }
        if open.confirmed && !removing {
            if self.verb == "deploy_confirm" {
                sync_front_held(&self.kernel, &self.cfg, now)?;
                return Ok(json!({ "confirmed": true, "deploy": id }));
            }
            return Err(service_refused(format!(
                "roll back deploy {id}: it was confirmed, so its services are ordinary now and a removal needs the owner's approval"
            )));
        }
        if !removing && !open.provisional(now) {
            return Err(service_refused(format!(
                "{word} deploy {id}: its 15 minutes passed at {}, so its services are ordinary now{}",
                iso_utc(open.created.saturating_add(PROVISIONAL_MS)),
                if self.verb == "deploy_rollback" {
                    " and a removal needs the owner's approval"
                } else {
                    ""
                }
            )));
        }
        let row = |kind: &str, extra: Value| {
            let mut row = json!({ "kind": kind, "tenant": scope.id, "deploy": id,
                "token_id": caller.token_id, "at_ms": now });
            if let (Some(row), Some(extra)) = (row.as_object_mut(), extra.as_object()) {
                row.extend(extra.clone());
            }
            row
        };
        if self.verb == "deploy_confirm" {
            journal_deploy(&self.cfg, row("confirm", json!({})))?;
            // Its services are ordinary from here: the front reaches them. This call holds the write gate.
            sync_front_held(&self.kernel, &self.cfg, now)?;
            return Ok(json!({ "confirmed": true, "deploy": id }));
        }
        // The rollback removes exactly the entries this deploy created, in the one order: each instance is deleted and
        // read back absent before its ACL, then its secrets.
        let own: Vec<Entry> = entries
            .iter()
            .filter(|entry| {
                record_project(entry) == Some(scope.project.as_str())
                    && entry_deploy(entry) == Some(id)
            })
            .cloned()
            .collect();
        if removing && own.is_empty() {
            return Err(service_refused(format!(
                "remove deploy {id}: nothing of it is left in tenant {}",
                scope.id
            )));
        }
        let mut removed = Vec::new();
        let mut left = Vec::new();
        for entry in &own {
            let name = entry.config["name"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            if let Some(app) = tenant_apps(std::slice::from_ref(entry), &scope).next() {
                if workload_handlers::remove_tenant_app(&self.kernel, &app, self.verb, now).is_ok()
                {
                    removed.push(name);
                } else {
                    left.push(name);
                }
                continue;
            }
            if self.cfg.incus.is_none() {
                let workspace = service_entries(std::slice::from_ref(entry))
                    .into_iter()
                    .map(|(_, config)| config)
                    .find(|config| workspace_services::matches(config, Some(&scope)));
                if workspace.is_some_and(|config| {
                    workspace_services::remove(&self.cfg, &self.kernel, &config, now).is_ok()
                }) {
                    removed.push(name);
                } else {
                    left.push(name);
                }
                continue;
            }
            if let Some(config) = crate::workspace::record(
                entries,
                &scope.project,
                &crate::service::instance_name(Some(&scope.id), &name),
            ) && workspace_services::remove_storage_and_secrets(
                &self.cfg,
                &self.kernel,
                &config,
                now,
            )
            .is_err()
            {
                left.push(name);
                continue;
            }
            let mut kernel = lock(&self.kernel)?;
            let done = if entry.plugin.0 == "arca.service" {
                // A service's removal also revokes its links among the tenant's services.
                let spent = kernel.spend_service_removal_authorized(&entry.id);
                kernel
                    .remove_service_spent(spent, now)
                    .ok()
                    .is_some_and(|removal| {
                        let changed: Vec<&str> = removal
                            .changed
                            .iter()
                            .map(|entry| entry.0.as_str())
                            .collect();
                        !service_wiring::failed_for(&removal.outcomes, &changed)
                            && removal
                                .run
                                .as_ref()
                                .is_ok_and(|run| run.as_ref().is_none_or(|run| !run.partial))
                    })
            } else {
                let proposed = kernel.propose(
                    vec![crate::desired_store::EntryChange::Remove(entry.id.clone())],
                    now,
                );
                let plan = kernel
                    .pending_plans()
                    .into_iter()
                    .find(|plan| plan.entry == entry.id);
                proposed.is_ok_and(|outcomes| {
                    !service_wiring::failed_for(&outcomes, &[entry.id.0.as_str()])
                }) && plan.is_none_or(|plan| {
                    kernel
                        .run_plan_authorized(&plan.digest, now)
                        .is_ok_and(|run| !run.partial)
                })
            };
            drop(kernel);
            if done {
                let _ =
                    std::fs::remove_dir_all(self.cfg.state_dir.join("secrets").join(&entry.id.0));
                removed.push(name);
            } else {
                left.push(name);
            }
        }
        journal_deploy(
            &self.cfg,
            row(
                if removing { "remove" } else { "rollback" },
                json!({ "ok": left.is_empty(), "removed": removed, "left": left }),
            ),
        )?;
        if removing {
            if !left.is_empty() {
                return Err(service_refused(format!(
                    "remove deploy {id}: partial removal (removed: {}; not removed: {}); the owner's approval is spent, so another try needs a new one",
                    if removed.is_empty() {
                        "nothing".to_string()
                    } else {
                        removed.join(", ")
                    },
                    left.join(", ")
                )));
            }
            return Ok(json!({ "removed": true, "deploy": id, "parts": removed }));
        }
        if !left.is_empty() {
            return Err(service_refused(format!(
                "roll back deploy {id}: partial rollback (removed: {}; not removed: {}); it may be tried again while the deploy is provisional",
                if removed.is_empty() {
                    "nothing".to_string()
                } else {
                    removed.join(", ")
                },
                left.join(", ")
            )));
        }
        Ok(json!({ "rolledBack": true, "deploy": id, "removed": removed }))
    }

    fn create(
        &self,
        args: &Value,
        entries: &[Entry],
        read: Option<&UnixIncus>,
        now: u64,
    ) -> Result<Value, CallError> {
        let CreateArgs { id, label, caps } = create_args(&self.cfg, entries, args)?;
        if let Some(refusal) = create_rate_refusal(&self.cfg, now) {
            return Err(refusal);
        }
        let taken: Vec<String> = tenants(entries)
            .into_iter()
            .map(|(_, config)| config.id)
            .collect();
        let id = match id {
            Some(id) => id,
            None => fresh_id(&taken)?,
        };
        let (cidr, _) = network(&self.cfg)?;
        let project = tenant_project(&id, self.cfg.kernel.scratch);
        // A project of that name that this tenant's entry did not make is left alone.
        let (in_use, problem) = if let Some(read) = read {
            match read.get(&format!("/1.0/projects/{project}")) {
                Err(arca_incus::IncusError::Status { code: 404, .. }) => {}
                Ok(_) => {
                    return Err(service_refused(format!(
                        "the Incus project {project} already exists and Arca did not create it for this tenant; it is left alone"
                    )));
                }
                Err(error) => {
                    return Err(super::incus_read_refused(
                        &error,
                        "the Incus project a new tenant would take",
                        &format!("tenant {id}"),
                        "Nothing was created.",
                    ));
                }
            }
            // The block: the highest one of the tenant's size that overlaps no tenant's and holds no address in use.
            let subject = format!("tenant {id}");
            // A new tenant's block holds no address in use, and a live address is in no record: the state of each running
            // instance on the service network is read, and no other.
            let rows = service_listing(read, None, &subject, "Nothing was created.")?;
            let live = with_live_state(read, &rows, on_service_network);
            let problem = state_problem(&live.unread);
            let rows = live.rows;
            let leases = service_leases(read, &subject)?;
            (service_used(&rows, &leases, entries), problem)
        } else {
            (service_used(&[], &[], entries), None)
        };
        let held = held_blocks(&self.cfg, entries);
        let prefix = block::block_prefix(&caps);
        let block = block::blocks(&cidr, prefix)
            .map_err(|_| internal())?
            .into_iter()
            .find(|candidate| {
                // The subnet's top block lacks the broadcast address: a tenant that may fill a whole block skips it.
                candidate.addresses().len() >= caps.instances as usize
                    && !held.iter().any(|other| other.overlaps(*candidate))
                    && !in_use.iter().any(|ip| candidate.holds(*ip))
            })
            .ok_or_else(|| {
                // No amount is told: what ran out is whole blocks, and the caps count addresses.
                CallError::capacity(
                    format!(
                        "the service subnet {cidr} has no free /{prefix} block for a tenant: every block is held by a tenant or holds an address in use"
                    ),
                    Room {
                        scope: Whose::Node,
                        limit: Limit::Addresses,
                        have: None,
                        want: None,
                        max: None,
                    },
                )
            })?;
        let (pool, bridge) = if read.is_some() {
            (
                service_pool(&self.cfg).map_err(|_| {
                    service_refused("the default profile does not name a storage pool")
                })?,
                arca_netproject::BRIDGE.into(),
            )
        } else {
            (String::new(), String::new())
        };
        // A node that runs services of its own makes the managed bridge first. A scratch run never does: it joins the
        // bridge the node already has.
        let mut changes = if read.is_none() || self.cfg.kernel.scratch {
            Vec::new()
        } else {
            ensure_netproject(entries, &self.cfg).map_err(no_service_project)?
        };
        let entry_id = tenant_entry(&id);
        let config = TenantConfig {
            id: id.clone(),
            label,
            project: project.clone(),
            bridge,
            cidr,
            block: block.text(),
            pool,
            caps,
            created: now,
            snapshots: false,
        };
        changes.push(crate::desired_store::EntryChange::Put(service_entry(
            &entry_id,
            "arca.tenant",
            serde_json::to_value(&config).map_err(|_| internal())?,
        )));
        if read.is_none() {
            record_tenant_create(&self.cfg, now)?;
        }
        let outcomes = lock(&self.kernel)?
            .propose(changes, now)
            .map_err(|_| internal())?;
        if service_wiring::failed_for(&outcomes, &[entry_id.as_str()]) {
            let why = service_wiring::failure_reason(&outcomes, &[entry_id.as_str()])
                .unwrap_or_else(|| "the kernel recorded no reason".to_string());
            // A create that made no project leaves no record. One that made it keeps its record, so tenant_remove removes it.
            let made =
                read.is_some_and(|read| read.get(&format!("/1.0/projects/{project}")).is_ok());
            if !made {
                let _ = lock(&self.kernel)?.propose(
                    vec![crate::desired_store::EntryChange::Remove(EntryId(entry_id))],
                    now,
                );
                return Err(service_refused(format!(
                    "create tenant {id}: {why}; nothing was left behind"
                )));
            }
            return Err(service_refused(format!(
                "create tenant {id}: {why}. Its project exists: tenant_remove removes it"
            )));
        }
        let entries = lock(&self.kernel)?.entries().to_vec();
        let scope = scope_of(&self.cfg, &id, &entries)?;
        let mut status = status_json(&scope, &entries, Some(0));
        if let Some(problem) = problem {
            status["stateProblem"] = json!(problem);
        }
        Ok(status)
    }

    /// Removes a tenant in the one order Incus accepts: each instance is deleted and read back absent before its NIC
    /// ACL, then its secrets go, and only when nothing of the tenant is left do its profile and project go.
    fn remove(
        &self,
        args: &Value,
        entries: &[Entry],
        read: Option<&UnixIncus>,
        now: u64,
    ) -> Result<Value, CallError> {
        let scope = scope_of(&self.cfg, id_arg(args)?, entries)?;
        check_no_groups(entries, &scope.id)?;
        for (_, config) in service_entries(entries) {
            if workspace_services::matches(&config, Some(&scope)) {
                cold_move::refuse_moving(&self.cfg.state_dir, &config)?;
            }
        }
        for config in tenant_apps(entries, &scope) {
            workload_handlers::remove_tenant_app(&self.kernel, &config, self.verb, now)?;
        }
        if read.is_none() {
            for (_, config) in service_entries(entries) {
                if workspace_services::matches(&config, Some(&scope)) {
                    workspace_services::remove(&self.cfg, &self.kernel, &config, now)?;
                }
            }
        }
        let entries = lock(&self.kernel)?.entries().to_vec();
        let inside: Vec<EntryId> = entries
            .iter()
            .filter(|entry| record_project(entry) == Some(scope.project.as_str()))
            .map(|entry| entry.id.clone())
            .collect();
        let partial = |what: String| {
            service_refused(format!(
                "remove tenant {}: partial removal ({what}); the owner's approval is spent, so another try needs a new one",
                scope.id
            ))
        };
        let left = |read: &UnixIncus| -> Result<Vec<String>, CallError> {
            Ok(tenant_rows(read, &scope)?
                .iter()
                .filter_map(|row| row["name"].as_str().map(str::to_string))
                .collect())
        };
        let entry = EntryId(tenant_entry(&scope.id));
        let Some(read) = read else {
            if !inside.is_empty() {
                return Err(partial("services requiring Incus remain".into()));
            }
            let outcomes = lock(&self.kernel)?
                .propose(
                    vec![crate::desired_store::EntryChange::Remove(entry.clone())],
                    now,
                )
                .map_err(|_| internal())?;
            if service_wiring::failed_for(&outcomes, &[entry.0.as_str()]) {
                return Err(partial("the tenant record could not be removed".into()));
            }
            return Ok(json!({ "removed": true }));
        };
        for (_, config) in service_entries(&entries) {
            if config.project == scope.project && config.backend.is_some() {
                workspace_services::remove_storage_and_secrets(
                    &self.cfg,
                    &self.kernel,
                    &config,
                    now,
                )
                .map_err(|error| {
                    partial(
                        error
                            .refusal()
                            .map_or("workspace removal failed", |(_, message)| message)
                            .to_string(),
                    )
                })?;
            }
        }
        let mut kernel = lock(&self.kernel)?;
        let mut failed = false;
        if !inside.is_empty() {
            let outcomes = kernel
                .propose(
                    inside
                        .iter()
                        .cloned()
                        .map(crate::desired_store::EntryChange::Remove)
                        .collect(),
                    now,
                )
                .map_err(|_| internal())?;
            let ids: Vec<&str> = inside.iter().map(|id| id.0.as_str()).collect();
            failed = service_wiring::failed_for(&outcomes, &ids);
        }
        // Every plan that deletes something in the tenant's project runs under this one approval: the plans of the
        // entries removed just now, and those an earlier removal left waiting when it was cut short.
        for plan in kernel.pending_plans() {
            let ours = inside.contains(&plan.entry)
                || (plan.entry != entry
                    && plan
                        .objects
                        .iter()
                        .any(|object| object.project == scope.project));
            if !ours {
                continue;
            }
            match kernel.run_plan_authorized(&plan.digest, now) {
                Ok(run) if !run.partial => {}
                _ => failed = true,
            }
        }
        // What is said is what was read: the instances the project still holds, by name.
        let names = left(read)?;
        if failed || !names.is_empty() {
            return Err(partial(if names.is_empty() {
                "every instance is removed; a firewall rule set of the tenant remains, and its project stands".to_string()
            } else {
                format!("instances remain: {}; its project stands", names.join(", "))
            }));
        }
        for id in &inside {
            let _ = std::fs::remove_dir_all(self.cfg.state_dir.join("secrets").join(&id.0));
        }
        let outcomes = kernel
            .propose(
                vec![crate::desired_store::EntryChange::Remove(entry.clone())],
                now,
            )
            .map_err(|_| internal())?;
        let mut failed = service_wiring::failed_for(&outcomes, &[entry.0.as_str()]);
        if let Some(plan) = kernel
            .pending_plans()
            .into_iter()
            .find(|plan| plan.entry == entry)
        {
            match kernel.run_plan_authorized(&plan.digest, now) {
                Ok(run) if !run.partial => {}
                _ => failed = true,
            }
        }
        drop(kernel);
        let gone = matches!(
            read.get(&format!("/1.0/projects/{}", scope.project)),
            Err(arca_incus::IncusError::Status { code: 404, .. })
        );
        if failed || !gone {
            let names = left(read).unwrap_or_default();
            return Err(partial(if gone {
                "its project is removed".to_string()
            } else if names.is_empty() {
                "every instance is removed; its project remains".to_string()
            } else {
                format!(
                    "instances remain: {}; its project remains",
                    names.join(", ")
                )
            }));
        }
        Ok(json!({ "removed": true }))
    }
}

/// Whether two callers are one for a deploy: the same token, or both an approved run (the owner's card, or the admin
/// token's terminal), since a deploy an approved create opened is joined by another approved create whichever way it was
/// approved.
fn same_caller(opened: &str, token: &str) -> bool {
    let approved_run = |id: &str| {
        id == arca_mcp::auth::APPROVED_ACTION_ID || id.starts_with(crate::handlers::TERMINAL_CALLER)
    };
    opened == token || (approved_run(opened) && approved_run(token))
}

#[cfg(test)]
mod same_caller_tests {
    use super::same_caller;

    #[test]
    fn approved_runs_join_each_others_deploys_and_tokens_only_their_own() {
        assert!(same_caller("owner-approval", "terminal-approval:admin-1"));
        assert!(same_caller("terminal-approval:admin-1", "owner-approval"));
        assert!(same_caller("op-1", "op-1"));
        assert!(!same_caller("op-1", "owner-approval"));
        assert!(!same_caller("owner-approval", "op-2"));
    }
}
