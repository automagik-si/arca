//! Tenants against a fake Incus: two tenants beside the node's own project. Nothing here touches a live host.
mod common;
#[path = "tenants/status_fields.rs"]
mod status_fields;

#[path = "tenants/image_import.rs"]
mod image_import;

#[path = "tenants/container_options.rs"]
mod container_options;

#[path = "tenants/caps_and_limits.rs"]
mod caps_and_limits;

use arca::{
    config::NodeConfig,
    handlers::{
        ActionExecutor, ActionSlot, plan_handlers_served, postgres_handlers, service_handlers,
        tenant_handlers,
    },
    kernel::Kernel,
    service::Service,
};
use arca_api::Scope;
use arca_incus::{FakeIncus, FakeState, IncusRead, ProjectFamily, UnixIncus};
use arca_kernel::identity::NodeKey;
use arca_mcp::{CallError, Caller, ToolHandler};
use arca_netproject::PROJECT;
use arca_providers::incus::{Family, IncusProvider, TenantProjects};
use arca_reconcile::PluginSet;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

const NOW: u64 = 1_793_361_600_000;
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PG_IMAGE: &str = "docker.io/library/postgres@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const CIDR: &str = "192.0.2.0/24";
/// Two tenant ids, fixed so the tests can name them.
const A: &str = "aaaaaaaa";
const B: &str = "bbbbbbbb";
static SEQ: AtomicU64 = AtomicU64::new(0);

/// The `kernel.tenants` key the rigs use unless a test changes it.
fn policy() -> Value {
    json!({
        "capacity": { "instances": 40, "cpu": 64, "memory": "128GiB", "disk": "2TiB" },
        "maxTenants": 6,
        "defaultCaps": { "instances": 4, "containers": 4, "virtualMachines": 1, "cpu": 8,
            "memory": "16GiB", "disk": "100GiB" },
        "createRate": { "count": 20, "perSeconds": 3600 }
    })
}

struct Rig {
    dir: PathBuf,
    socket: PathBuf,
    fake: Option<FakeIncus>,
    kernel: Arc<Mutex<Kernel>>,
    handlers: HashMap<&'static str, Arc<dyn ToolHandler>>,
    key: common::SkKey,
    clock: Arc<AtomicU64>,
    kernel_config: Value,
    /// What the node's config holds beside the kernel key: `proxy` and `services` are its `listen.proxy` and
    /// `listen.services`, and `approvalOrigin` its own.
    node: Value,
    nonce: AtomicU64,
    cfg: Arc<NodeConfig>,
}

/// The config of a rig's node: the kernel key `kernel`, and what `node` adds ([`Rig::node`]).
fn node_config(
    dir: &std::path::Path,
    incus: &std::path::Path,
    kernel: &Value,
    node: &Value,
) -> NodeConfig {
    let mut config = json!({
        "stateDir": dir,
        "incus": {"socket": incus},
        "listen": {"unix": dir.join("arca.sock")},
        "tokens": {"hashDir": dir.join("tokens")},
        "kernel": kernel
    });
    for key in ["proxy", "services"] {
        if let Some(value) = node.get(key) {
            config["listen"][key] = value.clone();
        }
    }
    if let Some(runners) = node.get("runners") {
        config["runners"] = runners.clone();
    }
    if let Some(origin) = node.get("approvalOrigin") {
        config["approvalOrigin"] = origin.clone();
    }
    serde_json::from_value(config).expect("config")
}

impl Rig {
    /// A node with the managed network, virtual-machine caps and the tenants policy `tenants` (`None`: no tenants).
    fn new(tenants: Option<Value>) -> Self {
        let mut kernel = json!({
            "projects": [PROJECT],
            "droiddProjects": ["other"],
            "serviceCidr": CIDR,
            "postgresImage": PG_IMAGE,
            "vmLimits": { "virtualMachines": 4, "cpu": 16, "memory": "64GiB", "disk": "1TiB" }
        });
        if let Some(tenants) = tenants {
            kernel["tenants"] = tenants;
        }
        Self::with_kernel(kernel, empty_state())
    }

    fn with_kernel(kernel_config: Value, state: FakeState) -> Self {
        Self::with_node(kernel_config, json!({}), state)
    }

    /// A node whose config also holds what `node` names: its `listen.proxy` and `listen.services`, and its
    /// `approvalOrigin`.
    fn with_node(kernel_config: Value, node: Value, state: FakeState) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "arca-tenants-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir(&dir).expect("scratch");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("0700");
        let fake = FakeIncus::start(&dir, state).expect("fake");
        fake.add_profile(
            "default",
            json!({"name":"default","config":{},"devices":{"root":{"type":"disk","pool":"pool1","path":"/"}}}),
        );
        Self::open(
            dir,
            fake.socket().to_path_buf(),
            Some(fake),
            kernel_config,
            node,
            common::SkKey::from_seed(9),
            Arc::new(AtomicU64::new(NOW)),
        )
    }

    /// A kernel over a real Incus at `socket`, with its state in a fresh directory. Only the scratch probe uses it.
    fn real(socket: PathBuf, kernel_config: Value, now: u64) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "arca-tenant-probe-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir(&dir).expect("scratch");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("0700");
        Self::open(
            dir,
            socket,
            None,
            kernel_config,
            json!({}),
            common::SkKey::from_seed(9),
            Arc::new(AtomicU64::new(now)),
        )
    }

    /// Opens the kernel over `dir` and `fake`: the first start of a rig, or a restart of one.
    fn open(
        dir: PathBuf,
        incus: PathBuf,
        fake: Option<FakeIncus>,
        kernel_config: Value,
        node: Value,
        key: common::SkKey,
        clock: Arc<AtomicU64>,
    ) -> Self {
        let cfg = node_config(&dir, &incus, &kernel_config, &node);
        arca::config::check(&cfg).expect("the config is one serve accepts");
        let scratch = common::Scratch::new("tenant-owner");
        let verifier = common::verifier_for(&scratch, &[&key], "tenants");
        let mut plugins = PluginSet::new();
        plugins.add::<arca_netproject::NetProject>().expect("net");
        plugins.add::<Service>().expect("service");
        plugins.add::<arca_postgres::Postgres>().expect("postgres");
        plugins
            .add::<arca_postgres::consumer::Consumer>()
            .expect("consumer");
        plugins
            .add::<arca_netproject::tenant::Tenant>()
            .expect("tenant");
        let scratch_run = cfg.kernel.scratch;
        let family = Family {
            projects: cfg.kernel.projects.clone(),
            scratch: scratch_run,
            droidd_projects: cfg.kernel.droidd_projects.clone(),
            reserved_cidrs: vec![],
        };
        let tenants = TenantProjects::new(scratch_run);
        let socket = incus.clone();
        let secrets = dir.join("secrets");
        let provider_tenants = tenants.clone();
        let kernel = Arc::new(Mutex::new(
            Kernel::open_with_tenants(
                &dir,
                NodeKey::load_or_create(&dir.join("node.key")).expect("key"),
                plugins,
                verifier,
                "node1".into(),
                // As serve does: the image the node's config names, or none. The proposals that wait are checked
                // against it when the kernel opens.
                cfg.kernel.postgres_image.as_deref(),
                move |retained| {
                    Ok(Box::new(
                        IncusProvider::new(socket, family, secrets, retained)
                            .expect("provider")
                            .with_tenants(provider_tenants),
                    ))
                },
                tenants.clone(),
                clock.load(Ordering::SeqCst),
            )
            .expect("kernel"),
        ));
        let cfg = Arc::new(cfg);
        let now = Arc::clone(&clock);
        let time: arca::handlers::Clock = Arc::new(move || now.load(Ordering::SeqCst));
        let lifecycle_kernel = Arc::clone(&kernel);
        let lifecycle = Arc::new(
            arca::lifecycle::InstanceLifecycle::new(
                incus.clone(),
                ProjectFamily::new(
                    cfg.kernel.projects.iter().map(String::as_str),
                    cfg.kernel.droidd_projects.iter().map(String::as_str),
                )
                .expect("family"),
                move || {
                    lifecycle_kernel
                        .lock()
                        .map_err(|_| "poisoned".to_string())?
                        .retained_entries()
                        .map_err(|error| error.to_string())
                },
                &dir,
            )
            .with_tenants(tenants)
            .with_after_start({
                // As `arca serve` wires it: a start writes a virtual machine's stored secrets into its guest.
                let secrets =
                    arca::guest_secrets::GuestSecrets::new(Arc::clone(&cfg), Arc::clone(&kernel))
                        .with_wait(
                            std::time::Duration::from_millis(200),
                            std::time::Duration::from_millis(10),
                        );
                Arc::new(move |project, instance| secrets.deliver(project, instance))
            }),
        );
        let services = service_handlers(kernel.clone(), time.clone(), cfg.clone());
        let service_create = arca::handlers::service_create_handler(&services);
        let handlers = plan_handlers_served(
            kernel.clone(),
            time.clone(),
            // As serve does: the image the node's config names, or none.
            cfg.kernel.postgres_image.clone(),
            None,
            None,
            Some(lifecycle),
            ActionSlot::default(),
            Some(cfg.clone()),
        )
        .into_iter()
        .chain(services)
        .chain(postgres_handlers(
            kernel.clone(),
            time.clone(),
            cfg.clone(),
            service_create,
        ))
        .chain(tenant_handlers(kernel.clone(), time, cfg.clone()))
        .collect();
        Self {
            dir,
            socket: incus,
            fake,
            kernel,
            handlers,
            key,
            clock,
            kernel_config,
            node,
            nonce: AtomicU64::new(0),
            cfg,
        }
    }

    /// Stops the kernel and starts it again over the same state directory and the same Incus.
    fn restart(mut self) -> Self {
        let dir = self.dir.clone();
        let fake = self.fake.take().expect("the fake");
        let key = common::SkKey::from_seed(9);
        let clock = Arc::clone(&self.clock);
        let kernel_config = self.kernel_config.clone();
        let node = self.node.clone();
        self.handlers.clear();
        // The state directory's lock is the old kernel's until it is dropped.
        let old = std::mem::replace(&mut self.kernel, Arc::new(Mutex::new(placeholder_kernel())));
        drop(old);
        drop(self);
        let socket = fake.socket().to_path_buf();
        Self::open(dir, socket, Some(fake), kernel_config, node, key, clock)
    }

    fn fake(&self) -> &FakeIncus {
        self.fake.as_ref().expect("the fake")
    }

    fn now(&self) -> u64 {
        self.clock.load(Ordering::SeqCst)
    }

    /// A call from a doctor token with no tool allowlist.
    fn call(&self, verb: &str, args: Value) -> Result<Value, CallError> {
        self.call_as(verb, args, None)
    }

    /// A call from a doctor token whose tool allowlist is `tools`.
    fn call_as(&self, verb: &str, args: Value, tools: Option<&[&str]>) -> Result<Value, CallError> {
        self.handlers[verb].call(
            args,
            &Caller {
                token_id: "doctor".into(),
                scope: Scope::Doctor,
                tools: tools.map(|tools| tools.iter().map(|tool| tool.to_string()).collect()),
                limits: Default::default(),
            },
        )
    }

    /// A call from the doctor token `token`, whose tool allowlist is `tools`.
    fn call_token(
        &self,
        token: &str,
        verb: &str,
        args: Value,
        tools: &[&str],
    ) -> Result<Value, CallError> {
        self.handlers[verb].call(
            args,
            &Caller {
                token_id: token.into(),
                scope: Scope::Doctor,
                tools: Some(tools.iter().map(|tool| tool.to_string()).collect()),
                limits: Default::default(),
            },
        )
    }

    /// `tenant_create` from the token the node allows it for.
    fn create_tenant(&self, args: Value) -> Result<Value, CallError> {
        self.call_as("tenant_create", args, Some(&["tenant_create"]))
    }

    /// Proposes `action` through `action_propose`, approves it with the owner's passkey and runs it, as the approval
    /// page does.
    fn approved(&self, action: &str, args: Value) -> Result<Value, CallError> {
        let proposed = self.call("action_propose", json!({ "action": action, "args": args }))?;
        self.approve_proposed(action, &proposed)
    }

    fn approve_proposed(&self, action: &str, proposed: &Value) -> Result<Value, CallError> {
        let id = proposed["id"].as_str().expect("the proposal's id");
        let digest = proposed["argsDigest"].as_str().expect("its digest");
        let nonce = format!("{:064x}", self.nonce.fetch_add(1, Ordering::SeqCst) + 1);
        let statement =
            arca::handlers::action_statement("node1", id, action, digest, self.now(), &nonce)
                .expect("the statement");
        let approval = common::approve_statement(&self.key, &statement);
        let approved = arca::handlers::approve_action(
            &mut self.kernel.lock().expect("kernel"),
            &json!({ "plan": id, "approval": approval }),
            self.now(),
        )?;
        ActionExecutor::new(
            self.handlers
                .iter()
                .map(|(verb, handler)| (*verb, Arc::clone(handler))),
        )
        .run(&approved.action, &approved.args, &approved.grant)
    }

    /// Proposes `action`, approves it with the owner's passkey and runs it through `run_approved_action`, the path
    /// `action_approve` and the approval page share: what comes back is what the caller of either is told.
    fn approved_as_told(&self, action: &str, args: Value) -> Result<Value, CallError> {
        let proposed = self.call("action_propose", json!({ "action": action, "args": args }))?;
        let id = proposed["id"].as_str().expect("the proposal's id");
        let digest = proposed["argsDigest"].as_str().expect("its digest");
        let nonce = format!("{:064x}", self.nonce.fetch_add(1, Ordering::SeqCst) + 1);
        let statement =
            arca::handlers::action_statement("node1", id, action, digest, self.now(), &nonce)
                .expect("the statement");
        let approval = common::approve_statement(&self.key, &statement);
        let executor = ActionExecutor::new(
            self.handlers
                .iter()
                .map(|(verb, handler)| (*verb, Arc::clone(handler))),
        );
        arca::handlers::run_approved_action(
            &self.kernel,
            &executor,
            &json!({ "plan": id, "approval": approval }),
            self.now(),
        )
    }

    /// The node config the rig serves with.
    fn config(&self) -> NodeConfig {
        node_config(&self.dir, &self.socket, &self.kernel_config, &self.node)
    }

    fn template(&self, name: &str, value: Value) {
        let dir = self.dir.join("templates");
        fs::create_dir_all(&dir).expect("templates");
        fs::write(dir.join(format!("{name}.json")), value.to_string()).expect("template");
    }

    fn get(&self, path: &str) -> Option<Value> {
        UnixIncus::new(self.socket.clone()).get(path).ok()
    }

    fn entries(&self) -> Vec<arca_kernel::desired::Entry> {
        self.kernel.lock().expect("kernel").entries().to_vec()
    }

    fn entry(&self, id: &str) -> Value {
        self.entries()
            .into_iter()
            .find(|entry| entry.id.0 == id)
            .unwrap_or_else(|| panic!("entry {id}"))
            .config
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        if self.fake.is_some() || self.socket.starts_with("/var/lib/incus") {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

/// A kernel that only fills the rig's field while the real one is dropped for a restart.
fn placeholder_kernel() -> Kernel {
    let scratch = common::Scratch::new("tenant-placeholder");
    let fake = FakeIncus::start(&scratch.dir, empty_state()).expect("fake");
    let verifier = common::verifier_for(&scratch, &[], "placeholder");
    common::kernel(&scratch, &fake, verifier, NOW).expect("placeholder")
}

fn empty_state() -> FakeState {
    FakeState {
        server: json!({}),
        projects: vec![],
        instances: vec![],
        networks: vec![],
        pools: vec![("pool1".into(), json!({}))],
    }
}

/// A plain refusal: its code and its sentence. A refusal for want of room or for asking too often is not one, and is
/// read with [`listed`].
fn refusal(result: Result<Value, CallError>) -> (String, String) {
    match result {
        Err(CallError::Refused { code, message }) => (code, message),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// A `capacity` or `rate` refusal: its code, its sentence and its fields, checked against the document's list.
fn listed(result: Result<Value, CallError>) -> (String, String, Value) {
    common::listed_refusal(result)
}

/// A container template with two ports, the first of which a link opens.
fn app_template(name: &str) -> Value {
    json!({
        "name": name, "kind": "oci", "image": "docker.io/library/app", "digest": DIGEST,
        "ports": [8080, 9090], "env": {},
        "provides": { "env": { "APP_ADDR": "{{host}}:{{port}}" } },
        "publishable": false
    })
}

fn vm_template() -> Value {
    json!({
        "name": "vm", "kind": "virtual-machine", "image": "images:debian/13",
        "limits": { "cpu": "2", "memory": "4GiB" }, "rootSize": "20GiB", "ports": [22]
    })
}

/// A node with tenants `A` and `B`, each at the node's default caps, and the templates `app` and `vm`.
fn two_tenants(tenants: Value) -> Rig {
    let rig = Rig::new(Some(tenants));
    rig.template("app", app_template("app"));
    rig.template("vm", vm_template());
    for id in [A, B] {
        rig.create_tenant(json!({ "id": id })).expect("tenant");
    }
    rig
}

fn project(id: &str) -> String {
    format!("arcak-t-{id}")
}

#[path = "tenants/admission.rs"]
mod admission;
#[path = "tenants/approved_start.rs"]
mod approved_start;
#[path = "tenants/create_stopped.rs"]
mod create_stopped;
#[path = "tenants/databases.rs"]
mod databases;
#[path = "tenants/deploys.rs"]
mod deploys;
#[path = "tenants/destinations.rs"]
mod destinations;
#[path = "tenants/gate.rs"]
mod gate;
#[path = "tenants/isolation.rs"]
mod isolation;
#[path = "tenants/kernel_access.rs"]
mod kernel_access;
#[path = "tenants/labels.rs"]
mod labels;
#[path = "tenants/nats_pair.rs"]
mod nats_pair;
#[path = "tenants/no_new_privileges.rs"]
mod no_new_privileges;
#[path = "tenants/offered_templates.rs"]
mod offered_templates;
#[path = "tenants/private_port.rs"]
mod private_port;
#[path = "tenants/real_incus.rs"]
mod real_incus;
#[path = "tenants/refusal_codes.rs"]
mod refusal_codes;
#[path = "tenants/refused_at_propose.rs"]
mod refused_at_propose;
#[path = "tenants/remove_card.rs"]
mod remove_card;
#[path = "tenants/room_at_propose.rs"]
mod room_at_propose;
#[path = "tenants/run_tmpfs.rs"]
mod run_tmpfs;
#[path = "tenants/snapshots.rs"]
mod snapshots;
#[path = "tenants/template_binding.rs"]
mod template_binding;

/// The listings of instances with their live state the fake was asked for.
fn listings_with_state(fake: &FakeIncus) -> usize {
    fake.requests()
        .iter()
        .filter(|request| {
            request.method == "GET"
                && request.path.starts_with("/1.0/instances?")
                && request.path.contains("recursion=2")
        })
        .count()
}

#[test]
fn a_tenant_create_reads_the_live_state_of_the_instances_on_the_service_network_and_a_tenant_list_none()
 {
    let rig = Rig::new(Some(policy()));
    rig.template("app", app_template("app"));
    rig.create_tenant(json!({ "id": A })).expect("tenant");
    rig.call(
        "service_create",
        json!({ "name": "one", "template": "app", "tenant": A }),
    )
    .expect("a service in the tenant");
    let state_of_one = format!("/1.0/instances/one-{A}/state");
    let states = |fake: &FakeIncus| {
        fake.requests()
            .iter()
            .filter(|request| request.method == "GET" && request.path.starts_with(&state_of_one))
            .count()
    };
    let before = states(rig.fake());
    rig.create_tenant(json!({ "id": B })).expect("tenant");
    let after = states(rig.fake());
    assert!(after > before, "the create read no live state");
    rig.call_as("tenant_list", json!({}), Some(&["tenant_list"]))
        .expect("the list");
    assert_eq!(states(rig.fake()), after, "the list read live state");
    assert_eq!(
        listings_with_state(rig.fake()),
        0,
        "a listing with every instance's state"
    );
}

#[test]
fn a_tenant_create_does_not_wait_for_the_state_of_an_instance_elsewhere() {
    let rig = two_tenants(policy());
    // A large machine of another project, on a host bridge, whose state Incus never answers in time; and the listing of
    // every instance with its state, which waits for that machine, is never answered either.
    rig.fake().add_instance(json!({
        "name": "big", "project": "other", "type": "virtual-machine", "status": "Running",
        "devices": { "eth0": { "type": "nic", "nictype": "bridged", "parent": "br-lan" } }
    }));
    let with_state = "/1.0/instances?all-projects=true&recursion=2";
    rig.fake().unanswered_reads(with_state, 100);
    rig.fake()
        .unanswered_reads("/1.0/instances/big/state?project=other", 100);
    let began = std::time::Instant::now();
    rig.call(
        "service_create",
        json!({ "name": "one", "template": "app", "tenant": A }),
    )
    .expect("a create in the tenant");
    assert!(
        began.elapsed() < arca_incus::read::TIMEOUT,
        "the create took {:?}",
        began.elapsed()
    );
    let reads = |prefix: &str| {
        rig.fake()
            .requests()
            .iter()
            .filter(|request| request.method == "GET" && request.path.starts_with(prefix))
            .count()
    };
    assert_eq!(reads(with_state), 0);
    assert_eq!(reads("/1.0/instances/big/state"), 0);
}

/// Adds a running virtual machine `name` in `project` with a card on the managed service network, as one made by hand.
fn machine_on_the_service_network(rig: &Rig, project: &str, name: &str) {
    rig.fake().add_instance(json!({
        "name": name, "project": project, "type": "virtual-machine", "status": "Running",
        "devices": { "eth0": { "type": "nic", "network": arca_netproject::BRIDGE } }
    }));
}

/// The GETs whose path starts with `prefix` the fake was asked for.
fn gets(rig: &Rig, prefix: &str) -> usize {
    rig.fake()
        .requests()
        .iter()
        .filter(|request| request.method == "GET" && request.path.starts_with(prefix))
        .count()
}

#[test]
fn a_tenant_create_goes_on_when_the_state_of_a_machine_on_the_service_network_never_answers_and_names_it()
 {
    let rig = two_tenants(policy());
    machine_on_the_service_network(&rig, "other", "big");
    rig.fake()
        .unanswered_reads("/1.0/instances/big/state?project=other", 100);
    let began = std::time::Instant::now();
    let made = rig
        .call(
            "service_create",
            json!({ "name": "one", "template": "app", "tenant": A }),
        )
        .expect("a create in the tenant");
    // It waited for that machine's state as long as a create gives these reads, once, and no longer.
    assert!(began.elapsed() >= arca_incus::read::TIMEOUT);
    assert!(began.elapsed() < 2 * arca_incus::read::TIMEOUT);
    assert_eq!(gets(&rig, "/1.0/instances/big/state"), 1);
    assert_eq!(
        made["stateProblem"],
        "the live state of these instances was not read: big in project other (Incus did not answer within the 10 seconds a create gives these reads). The create went on and counted their records, leases and devices, so only an address or a MAC that one of their guests set by itself could be missed"
    );
}

#[test]
fn two_slow_machines_on_the_service_network_are_read_side_by_side_within_one_budget() {
    let rig = two_tenants(policy());
    for name in ["big1", "big2"] {
        machine_on_the_service_network(&rig, "other", name);
        // Each answers within the time one read is given; the two in a row would not.
        rig.fake().slow_reads(
            &format!("/1.0/instances/{name}/state?project=other"),
            1,
            std::time::Duration::from_secs(6),
        );
    }
    let began = std::time::Instant::now();
    let made = rig
        .call(
            "service_create",
            json!({ "name": "one", "template": "app", "tenant": A }),
        )
        .expect("a create in the tenant");
    assert!(
        began.elapsed() < arca_incus::read::TIMEOUT,
        "the create took {:?}",
        began.elapsed()
    );
    assert!(made.get("stateProblem").is_none(), "{made}");
    assert_eq!(gets(&rig, "/1.0/instances/big1/state"), 1);
    assert_eq!(gets(&rig, "/1.0/instances/big2/state"), 1);
}

#[test]
fn two_machines_whose_state_never_answers_cost_one_budget_and_are_both_named() {
    let rig = two_tenants(policy());
    for name in ["big1", "big2"] {
        machine_on_the_service_network(&rig, "other", name);
        rig.fake()
            .unanswered_reads(&format!("/1.0/instances/{name}/state?project=other"), 100);
    }
    let began = std::time::Instant::now();
    let made = rig
        .call(
            "service_create",
            json!({ "name": "one", "template": "app", "tenant": A }),
        )
        .expect("a create in the tenant");
    assert!(
        began.elapsed() < 2 * arca_incus::read::TIMEOUT,
        "the create took {:?}: the two reads were not given one budget",
        began.elapsed()
    );
    let problem = made["stateProblem"].as_str().expect("the problem");
    assert!(problem.contains("big1 in project other ("), "{problem}");
    assert!(problem.contains("big2 in project other ("), "{problem}");
}

#[test]
fn a_machine_gone_before_its_state_is_read_is_no_problem() {
    let rig = two_tenants(policy());
    machine_on_the_service_network(&rig, "other", "gone");
    rig.fake()
        .fail_reads("/1.0/instances/gone/state?project=other", 1, 404);
    let made = rig
        .call(
            "service_create",
            json!({ "name": "one", "template": "app", "tenant": A }),
        )
        .expect("a create in the tenant");
    assert!(made.get("stateProblem").is_none(), "{made}");
    assert_eq!(gets(&rig, "/1.0/instances/gone/state"), 1);
}

#[path = "tenants/token_binding.rs"]
mod token_binding;

const WORKSPACE_TEMPLATE: &str = "cloud-automagik-workspace";

fn workspace_rig() -> Rig {
    let mut caps = policy();
    caps["defaultCaps"]["virtualMachines"] = json!(2);
    let mut rig = two_tenants(caps);
    let inspection = rig.dir.join("inspection.json");
    fs::write(
        &inspection,
        json!({"root": rig.dir, "running": false}).to_string(),
    )
    .unwrap();
    rig.kernel_config["workspaceMicrovm"] = json!({"tenant": A, "rootfs": "workspace.ext4"});
    let subnet = format!("{}/28", std::net::Ipv4Addr::new(10, 0, 0, 0));
    rig.node["runners"] = json!({"pools": [{
        "name": "jobs", "binding": "test", "launcher": "firecracker",
        "budget": {"cpu": 2, "memory": "2GiB"},
        "classes": [{"labels": ["test"], "cpu": 2, "memory": "2GiB", "max": 1}],
        "firecracker": {
            "kernel": "vmlinux", "rootfs": "runner.ext4", "subnet": subnet,
            "helper": ["sh", "-c", "case \"$2 $3\" in 'workspace storage') printf '\"rbd\"';; 'workspace create') exit 0;; 'workspace inspect') cat \"$1\";; *) exit 1;; esac", "helper", inspection]
        }
    }]});
    let mut template = vm_template();
    template["name"] = json!(WORKSPACE_TEMPLATE);
    template["ports"] = json!([3082]);
    template["settings"] = json!({
        "reach": "cloud",
        "serverImage": format!("example/server@{DIGEST}"),
        "serverVersion": "3.1.0"
    });
    template["update"] = json!({"pin": "serverImage"});
    rig.template(WORKSPACE_TEMPLATE, template);
    rig.restart()
}

fn create_workspace(rig: &Rig, tenant: &str, name: &str) -> Result<Value, CallError> {
    rig.call_as(
        "service_create",
        json!({"tenant": tenant, "name": name, "template": WORKSPACE_TEMPLATE, "start": false}),
        Some(&["service_create"]),
    )
}

fn with_workspace_release_guest<T>(
    rig: &Rig,
    response: Option<Value>,
    query: impl FnOnce() -> T,
) -> T {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::time::Duration;

    fs::write(
        rig.dir.join("inspection.json"),
        json!({"root": rig.dir, "running": true}).to_string(),
    )
    .unwrap();
    let socket = rig
        .dir
        .join(arca_runners::firecracker::helper::VSOCK_SOCKET);
    let listener = UnixListener::bind(&socket).unwrap();
    let fake = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut input = BufReader::new(&mut stream);
        let mut line = String::new();
        input.read_line(&mut line).unwrap();
        assert_eq!(line, "CONNECT 52\n");
        input.get_mut().write_all(b"OK 52\n").unwrap();
        line.clear();
        input.read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            json!({"op": "workspaceRelease"})
        );
        if let Some(response) = response {
            writeln!(input.get_mut(), "{response}").unwrap();
        } else {
            // Keep the connection open until the node's deadline closes it.
            assert_eq!(input.read(&mut [0]).unwrap(), 0);
        }
    });
    let answer = query();
    fake.join().unwrap();
    fs::remove_file(&socket).unwrap();
    answer
}

#[test]
fn workspace_status_reads_the_guest_and_keeps_the_install_values_distinct() {
    use std::time::{Duration, Instant};

    let rig = workspace_rig();
    create_workspace(&rig, A, "workspace").unwrap();
    let status = || {
        let row = rig
            .call("service_status", json!({"tenant": A, "name": "workspace"}))
            .unwrap();
        let verb = arca_api::verb("service_status").unwrap();
        arca_api::conforms(&(verb.result)(), &row).unwrap();
        assert_eq!(row["settings"]["installServerVersion"], "3.1.0");
        let install_image = format!("example/server@{DIGEST}");
        assert_eq!(row["settings"]["installServerImage"], install_image);
        assert_eq!(row["update"]["installPin"], install_image);
        for key in ["serverVersion", "serverImage"] {
            assert!(row["settings"].get(key).is_none());
        }
        assert!(row["update"].get("pin").is_none());
        row
    };
    let stopped = status();
    assert_eq!(stopped["state"], "stopped");
    assert!(stopped.get("runningRelease").is_none());

    let query = |response: Option<Value>| {
        let began = Instant::now();
        let row = with_workspace_release_guest(&rig, response, status);
        assert!(began.elapsed() < Duration::from_secs(3));
        assert_eq!(row["state"], "running");
        assert!(row["runningRelease"].is_object());
        row["runningRelease"].clone()
    };

    let release = json!({
        "current": {"version": "3.2.0", "digest": format!("sha256:{}", "b".repeat(64))},
        "pending": {"version": "3.3.0", "digest": format!("sha256:{}", "c".repeat(64))}
    });
    assert_eq!(
        query(Some(json!({"ok": true, "runningRelease": release}))),
        release
    );
    let old = query(Some(json!({
        "ok": false,
        "error": "not a request: unknown variant `workspaceRelease`, expected `hello` at line 1 column 24"
    })));
    assert!(
        old["problem"]
            .as_str()
            .unwrap()
            .contains("older guest agent")
    );
    assert!(old.get("current").is_none());
    let silent = query(None);
    assert!(
        silent["problem"]
            .as_str()
            .unwrap()
            .contains("did not answer")
    );
    assert!(silent.get("current").is_none());
}

fn assert_workspace_status_rejects_release(release: Value) {
    let rig = workspace_rig();
    create_workspace(&rig, A, "workspace").unwrap();

    let tokens = rig.dir.join("tokens");
    fs::create_dir(&tokens).unwrap();
    fs::set_permissions(&tokens, fs::Permissions::from_mode(0o700)).unwrap();
    let server = Arc::new(
        arca_mcp::Server::new(
            arca_api::verbs(),
            arca_mcp::TokenStore::load(&tokens).unwrap(),
        )
        .handle("service_status", rig.handlers["service_status"].clone()),
    );
    let caller = Caller {
        token_id: "viewer".into(),
        scope: Scope::Viewer,
        tools: None,
        limits: Default::default(),
    };
    let request = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "service_status", "arguments": {"tenant": A, "name": "workspace"}}
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let reply = with_workspace_release_guest(
        &rig,
        Some(json!({"ok": true, "runningRelease": release})),
        || {
            runtime
                .block_on(arca_mcp::jsonrpc::dispatch(
                    &server,
                    &caller,
                    &arca_mcp::version::Mirrors::default(),
                    &serde_json::to_vec(&request).unwrap(),
                ))
                .unwrap()
                .unwrap()
                .body
        },
    );
    let result = &reply["result"];
    assert_eq!(result["isError"], false, "{reply}");
    // The door checked the answer against the result schema before it added its untrusted note.
    let mut row = result["structuredContent"].clone();
    assert!(row.as_object_mut().unwrap().remove("untrusted").is_some());
    let verb = arca_api::verb("service_status").unwrap();
    arca_api::conforms(&(verb.result)(), &row).unwrap();
    assert_eq!(row["state"], "running");
    assert_eq!(row["settings"]["installServerVersion"], "3.1.0");
    assert_eq!(
        row["update"]["installPin"],
        format!("example/server@{DIGEST}")
    );
    assert_eq!(
        row["runningRelease"],
        json!({"problem": "the workspace guest agent sent a release record the node does not accept"})
    );
}

#[test]
fn workspace_status_rejects_an_invalid_release_digest_through_mcp() {
    for release in [
        json!({"current": {"version": "3.2.0", "digest": "latest"}}),
        json!({"current": {"version": "3.2.0", "digest": DIGEST.to_uppercase()}}),
        json!({"current": {"version": "3.2.0", "digest": DIGEST}, "refused": "latest"}),
        json!({"current": {"version": "3.2.0", "digest": DIGEST}, "retryAfter": 60}),
    ] {
        assert_workspace_status_rejects_release(release);
    }
}

#[test]
fn workspace_status_rejects_an_invalid_release_version_through_mcp() {
    let schema = (arca_api::verb("service_status").unwrap().result)();
    for release in ["current", "previous", "pending"] {
        assert_eq!(
            schema["properties"]["runningRelease"]["anyOf"][0]["properties"][release]["properties"]
                ["version"]["pattern"],
            arca_fc_agent::VERSION_PATTERN
        );
    }
    for version in [
        "1234567890.2.0".to_string(),
        "3.2".to_string(),
        "03.2.0".to_string(),
        "3.2.0\nrunning Automagik 9.9.9".to_string(),
        "9".repeat(100_000),
    ] {
        assert_workspace_status_rejects_release(json!({
            "current": {"version": "3.2.0", "digest": DIGEST},
            "pending": {"version": version, "digest": DIGEST}
        }));
    }
}

#[test]
fn cloud_workspace_create_can_use_firecracker_in_both_tenants() {
    let mut rig = workspace_rig();
    let made = create_workspace(&rig, A, "workspace").unwrap();
    assert_eq!(made["state"], "stopped");
    assert!(made["ipv4"].is_string());
    assert_eq!(
        create_workspace(&rig, B, "workspace").unwrap()["state"],
        "stopped"
    );

    rig.kernel_config["workspaceMicrovm"] = json!({"rootfs": "workspace.ext4"});
    let mut rig = rig.restart();
    let second_a = create_workspace(&rig, A, "second").unwrap();
    let second_b = create_workspace(&rig, B, "second").unwrap();
    assert_eq!(second_a["state"], "stopped");
    assert_eq!(second_b["state"], "stopped");
    assert!(second_a["ipv4"].is_string() && second_b["ipv4"].is_string());
    assert_ne!(second_a["ipv4"], second_b["ipv4"]);
    assert_ne!(made["ipv4"], second_a["ipv4"]);
    let (code, _, room) = listed(create_workspace(&rig, A, "third"));
    assert_eq!(code, "capacity");
    assert_eq!(
        room,
        json!({"scope": "tenant", "limit": "virtualMachines", "have": 2, "want": 1, "max": 2})
    );

    let requests = rig.fake().service_requests();
    let created: Vec<Value> = requests
        .iter()
        .filter(|request| request.method == "POST" && request.path.starts_with("/1.0/instances?"))
        .map(|request| serde_json::from_slice(&request.body).unwrap())
        .collect();
    assert!(
        created
            .iter()
            .any(|body| body["name"] == format!("workspace-{B}"))
    );
    assert!(
        !created
            .iter()
            .any(|body| body["name"] == format!("workspace-{A}"))
    );
    assert!(!created.iter().any(|body| {
        body["name"] == format!("second-{A}") || body["name"] == format!("second-{B}")
    }));

    rig.kernel_config
        .as_object_mut()
        .unwrap()
        .remove("workspaceMicrovm");
    let rig = rig.restart();
    let usage = rig.call("tenant_usage", json!({"id": A})).unwrap();
    let workspace = usage["instances"]
        .as_array()
        .unwrap()
        .iter()
        .find(|instance| instance["service"] == "workspace")
        .unwrap();
    assert_eq!(workspace["service"], "workspace");
    assert_eq!(workspace["kind"], "vm");
    assert_eq!(workspace["limitsCpu"], "2");
    assert_eq!(workspace["limitsMemory"], "4GiB");
    assert_eq!(workspace["rootDiskSize"], "20GiB");
}

#[test]
fn update_now_checks_only_the_named_tenants_workspace() {
    let rig = workspace_rig();
    create_workspace(&rig, A, "workspace").unwrap();
    create_workspace(&rig, B, "workspace").unwrap();
    create_workspace(&rig, A, "other-workspace").unwrap();

    let refusal = |tenant: &str, name: &str| match rig.call(
        "service_update",
        json!({"name": name, "tenant": tenant, "updateNow": true}),
    ) {
        Err(CallError::Refused { code, message }) => (code, message),
        result => panic!("expected a refusal, got {result:?}"),
    };
    assert_eq!(refusal(B, "other-workspace").0, "not_found");
    assert_eq!(
        refusal(B, "workspace"),
        (
            "WorkspaceMicrovm".into(),
            "updateNow needs a Firecracker workspace".into()
        )
    );
    assert_eq!(
        refusal(A, "workspace"),
        (
            "WorkspaceMicrovm".into(),
            "start the workspace to check its server lane".into()
        )
    );

    let entry = rig
        .entries()
        .into_iter()
        .find(|entry| entry.id.0 == arca::service::entry_id(Some(A), "workspace"))
        .unwrap();
    fs::write(
        rig.dir
            .join(format!("workspace-import-{}.json", entry.id.0)),
        serde_json::to_vec(&json!({
            "id": entry.config["id"], "original": entry,
            "ticket": "copy", "uuid": "source", "autostart": "", "phase": "RollingBack"
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        refusal(A, "workspace"),
        (
            "WorkspaceMicrovm".into(),
            "a workspace import is in progress".into()
        )
    );
}

#[test]
fn update_now_rejects_other_options_and_incus_update_paths_refuse_firecracker() {
    let rig = workspace_rig();
    create_workspace(&rig, A, "workspace").unwrap();
    let initial = rig.entries();
    let writes = rig.fake().writes().len();
    for (key, value) in [
        ("digest", json!(DIGEST)),
        ("settings", json!({})),
        ("timeoutSeconds", json!(30)),
        ("follow", json!(true)),
        ("eraseData", json!(true)),
        ("noNewPrivileges", json!(true)),
        ("withTemplate", json!(true)),
        ("changes", json!({})),
        ("approval", json!("invalid")),
    ] {
        let mut args = json!({"name": "workspace", "tenant": A, "updateNow": true});
        args[key] = value;
        let result = rig.call("service_update", args);
        assert!(
            matches!(&result, Err(CallError::Invalid(message))
            if message.contains("without other update options")),
            "{key}: {result:?}"
        );
    }
    let digest = rig.call(
        "service_update",
        json!({"name": "workspace", "tenant": A, "digest": DIGEST}),
    );
    assert!(matches!(digest, Err(CallError::Refused { code, .. }) if code == "WorkspaceMicrovm"));
    let settings = rig.call(
        "action_propose",
        json!({
            "action": "service_update",
            "args": {"name": "workspace", "tenant": A, "settings": {}}
        }),
    );
    assert!(matches!(settings, Err(CallError::Refused { code, .. }) if code == "WorkspaceMicrovm"));
    assert_eq!(rig.entries(), initial);
    assert_eq!(rig.fake().writes().len(), writes);
}
