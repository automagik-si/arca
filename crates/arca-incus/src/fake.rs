//! A fake Incus for tests. It holds the objects of a [`FakeState`] in memory and serves them on a unix socket. It records every
//! request it receives.
//!
//! GET routes: `/1.0`, `/1.0/projects?recursion=1`, `/1.0/instances?all-projects=true&recursion=1`,
//! `/1.0/instances?all-projects=true&recursion=2`, `/1.0/storage-pools?recursion=1`, `/1.0/storage-pools/<pool>` (its driver set by
//! [`FakeIncus::set_pool_driver`], its config by [`FakeIncus::set_pool_config`]), `/1.0/storage-pools/<pool>/resources`,
//! `/1.0/networks?recursion=1` and `/1.0/networks/<name>/state` (the host's interfaces, set by
//! [`FakeIncus::set_host_interfaces`]), every object path, `/1.0/operations?all-projects=true&recursion=1`, and
//! `/1.0/operations/<id>` with its `/wait`. Any other GET is 404.
//!
//! The `recursion=2` instance listing is the `recursion=1` rows, each with a `state` object. A running instance's `state` holds
//! `cpu.usage` (nanoseconds) and `memory.usage` (bytes), set by [`FakeIncus::set_instance_usage`] and zero until a test sets them.
//! A running instance's cards are in its `state` only when [`FakeIncus::set_live_network`] set them. A stopped instance's `state` is `null`. [`FakeIncus::set_last_used`] sets an instance's `last_used_at`, as a start does (a start through the fake sets it too).
//!
//! Operations: the listing groups every operation the fake holds by its status in lower case, as Incus does. A held operation
//! ([`FakeIncus::hold_operation`], [`FakeIncus::hold_create`]) stays running (status code 103) and names its object in
//! `resources`, rendered as Incus renders it: the object's path, with `?project=<p>` unless the project is `default`. It ends
//! only when the test releases it ([`FakeIncus::release_operation`]) or fails it ([`FakeIncus::fail_operation`]). A held
//! operation is of class `task` unless the test gives it the class and the description Incus gives an operation of another type
//! ([`FakeIncus::hold_operation_as`]). A wait on a running operation is held until the operation ends or its `timeout` passes,
//! but never longer than a quarter second, so a test is not slowed; a caller loops on a wait anyway, since Incus answers a
//! timed-out wait with the operation still running. [`FakeIncus::answer_wait_ended`] makes a wait disagree with the listing.
//!
//! A network, a forward and an ACL are served from the default project unless their project enables `features.networks`, as Incus
//! 7.3 serves them: a create sent to such a project lands in the default project, and a read sent to it is answered from there.
//!
//! Images live in an image store: a project's own when its config sets `features.images` to `"true"`, and the default project's
//! otherwise. `/1.0/images?project=<p>&recursion=1` lists the store the project reads, and `/1.0/images/<fingerprint>` is read
//! and deleted there; an image's delete is answered with an operation. An instance whose source names a `server` pulls its image
//! into the store its project reads, as a cached image, and a local alias is not checked. A project that holds an image is not
//! empty, so its delete is refused, as Incus refuses it. [`FakeIncus::add_image`] puts an image in a store, as a copy by hand would. A restricted project refuses an instance whose NIC names a network that its `restricted.networks.access` does not list.
//!
//! Writes: a POST to a collection creates an object, a PATCH or DELETE changes or removes one. These cover projects and the
//! eight object kinds (instances, networks, ACLs, profiles, volumes, zones, forwards and buckets). An instance gets a uuid, in
//! its `volatile.uuid` key; no other kind has one, a volume included, as on Incus 7.3. Each object's ETag is a digest of its JSON. A PATCH whose
//! `If-Match` is not the current ETag is 412 and changes nothing. A DELETE ignores `If-Match`, as Incus does. An instance's or
//! a volume's create and delete are answered 202 with an operation, whose URL the caller waits on. Every other write, and
//! every PATCH, is answered sync: 201 for a create and 200 otherwise. A failed operation waits as a status error. A method a
//! route does not take is 405 with an `Allow` header.
//!
//! A PATCH merges the `config` of every kind but a project. A project's config is written as Incus 7.3 writes it
//! (`projectPatch` and `projectPut` in `cmd/incusd/api_project.go`): a PATCH that names `config` replaces the whole config with
//! the keys it sent, and a PUT replaces the config and the description, under `If-Match` like a PATCH. A project and an
//! instance are the objects that take a PUT: an instance's PUT replaces its writable fields whole, under `If-Match`, as an
//! operation. A project that holds an object is in use, and a PATCH or a PUT that would turn off one of its
//! features is refused with 400 and changes nothing, as Incus refuses it.
//!
//! Instances for adoption: an instance that names its `profiles` has its `expanded_devices` and `expanded_config` worked out
//! from those profiles and its own keys, as Incus expands them. A project reads its own profiles when its config sets
//! `features.profiles` to `"true"`, and the default project's otherwise; its `default` profile is empty until a test adds one
//! ([`FakeIncus::add_profile`]). `/1.0/instances/<i>/state` serves the status and each NIC's MAC and IPv4, and a PUT there starts,
//! stops or restarts the instance as an operation. An instance create with `start: true` starts it too. Any start, a restart's
//! included, is refused when the container's init would get other arguments than its `oci.entrypoint` names, by the chain
//! Incus 7.6 runs and the split of the node's liblxc ([`lxc_execute_argv`], [`FakeIncus::set_lxc_split`]), and when an
//! `environment.*` value holds a line break or a carriage return, as Incus 7.6 refuses either at start. A graceful stop can be made to
//! outlast its timeout ([`FakeIncus::hang_stop`]), and then only `force: true` stops it. A test can refuse a start
//! ([`FakeIncus::refuse_start`], [`FakeIncus::refuse_start_once`]), a restart's start half with it, which leaves the instance
//! stopped, and hold a stop or a restart past its caller's wait ([`FakeIncus::hold_state`]): a held restart's start half
//! is pending until the operation ends, and a start sent meanwhile joins it ([`FakeIncus::joined_starts`]). A NIC's MAC is its device's `hwaddr`,
//! else its `volatile.<dev>.hwaddr`, else one the start
//! generates and keeps there. Its IPv4 is its device's `ipv4.address`, else the lease its MAC holds in the DHCP lease table,
//! else a fresh one the start leases ([`FakeIncus::set_lease`]; `/1.0/networks/<n>/leases`). A lease a start pins, or one
//! [`FakeIncus::set_static_lease`] gives, is listed as static, as Incus lists the lease a NIC's `ipv4.address` names; any other
//! as dynamic. Snapshots and backups are
//! served under `/1.0/instances/<i>/snapshots` and `/1.0/instances/<i>/backups`, a custom volume's snapshots under
//! `/1.0/storage-pools/<p>/volumes/custom/<v>/snapshots`, restored by a PUT of the volume naming `restore`; a snapshot has
//! a `created_at`, and an instance or a volume is deleted with its snapshots. A migration push carries the object's
//! snapshots, their `created_at` in whole seconds as Incus's migration does; a refresh matches snapshots by name and that
//! second, deletes on the target the ones the source no longer holds and sends only what was written
//! ([`FakeIncus::write_data`]) since the newest snapshot both sides hold, or the whole object when they share none
//! ([`FakeIncus::streams`]). A POST to an instance moves it to the project
//! its body names: it must be stopped, the target project must exist, and, as on Incus 7.5, the move is a copy that gets a new
//! `volatile.uuid`. When a PATCH or a move takes a device out of the expanded devices, or changes it in more than its addresses, the fake clears that device's `volatile.<dev>.*` keys as Incus's `deviceVolatileReset`
//! does: every one when the device goes or changes type, and otherwise each one whose key the new device sets. A restricted
//! project refuses a snapshot unless `restricted.snapshots` is `allow`, and a backup unless `restricted.backups` is `allow`.
//! A moved-in instance is refused when a NIC names an ACL that the project serving its network lacks, and, in a restricted
//! project, by the restrictions as Incus 7.5's `checkRestrictions` applies them: the NIC grant, host-path disks and their
//! paths, the device types that need `allow`, privilege, nesting, interception and low-level keys.
//!
//! The fake records each request, and each write with the names of the config keys it carried. It never records a value.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use arca_kernel::canon::{Digest, canonical_json};
use arca_kernel::ownership::{IncusKind, ObjectRef};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::shim::{IO_TIMEOUT, drain, head_end, parse_request_line, respond};

/// The project a request names when its query has none, as Incus does.
const DEFAULT_PROJECT: &str = "default";
/// The largest request body the fake reads. A larger one is answered 400.
const MAX_REQUEST_BODY: usize = 1024 * 1024;
/// The largest request head the fake reads.
const MAX_REQUEST_HEAD: usize = 64 * 1024;
/// The longest the fake holds a wait on a running operation, whatever `timeout` the wait names.
const MAX_WAIT_HOLD: Duration = Duration::from_millis(250);
/// The pause between two looks at an operation a wait is held on.
const WAIT_POLL: Duration = Duration::from_millis(5);

/// The metadata the fake serves. The pools are `(name, resources)` pairs.
#[derive(Debug, Clone)]
pub struct FakeState {
    pub server: Value,
    pub projects: Vec<Value>,
    pub instances: Vec<Value>,
    pub pools: Vec<(String, Value)>,
    /// The networks Incus holds. Each names its project, which is `default` for a bridge the host keeps there.
    pub networks: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StateFile {
    server: Value,
    projects: Vec<Value>,
    instances: Vec<Value>,
    pools: Vec<PoolFile>,
    #[serde(default)]
    networks: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PoolFile {
    name: String,
    resources: Value,
}

impl FakeState {
    /// Reads a state file: `server`, `projects`, `instances`, `pools` as `{name, resources}` objects, and the optional `networks`.
    pub fn load(path: &Path) -> io::Result<FakeState> {
        let bytes = fs::read(path)?;
        let file: StateFile = serde_json::from_slice(&bytes).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "the fake state is not in the expected shape",
            )
        })?;
        Ok(FakeState {
            server: file.server,
            projects: file.projects,
            instances: file.instances,
            pools: file
                .pools
                .into_iter()
                .map(|pool| (pool.name, pool.resources))
                .collect(),
            networks: file.networks,
        })
    }
}

/// The id map the fake gives a new function's container, in the text Incus keeps it in.
const ID_MAP: &str = r#"[{"Isuid":true,"Isgid":false,"Hostid":1000000,"Nsid":0,"Maprange":1000000000},{"Isuid":false,"Isgid":true,"Hostid":1000000,"Nsid":0,"Maprange":1000000000}]"#;

/// One request the fake received: its method and target as sent, and the status it answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub status: u16,
}

/// One write the fake received: its method, its target as sent, the status it answered and the names of the config keys it
/// carried. A value is never recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteRecord {
    pub method: String,
    pub path: String,
    pub status: u16,
    pub config_keys: Vec<String>,
}

/// One host interface: its name and the addresses it holds.
type HostInterface = (String, Vec<IpAddr>);

/// The id of an operation the fake started for a test, in the shape of a uuid.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpId(pub String);

impl OpId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// When the object of a held create shows: at once, while its operation runs, or only once the operation is released.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Appears {
    WhileRunning,
    OnCompletion,
}

/// A running fake Incus. It serves until it is dropped.
pub struct FakeIncus {
    socket: PathBuf,
    shared: Arc<Shared>,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

/// What every connection shares: the objects, the logs and the switches.
#[path = "fake_images.rs"]
mod images;

/// One POST sent to a fake incus-osd OS update endpoint (`:check`, `:retry`, or `:reboot`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsUpdateCall {
    pub endpoint: String,
    pub body: Value,
}

#[derive(Default)]
struct OsUpdateFake {
    os: Option<Value>,
    update: Option<Value>,
    after_check: Option<Value>,
    after_retry: Option<Value>,
    check_error: Option<(u16, String)>,
    retry_error: Option<(u16, String)>,
    reboot_error: Option<(u16, String)>,
    calls: Vec<OsUpdateCall>,
}

struct Shared {
    service: Mutex<ServiceFake>,
    store: Mutex<Store>,
    requests: Mutex<Vec<RecordedRequest>>,
    writes: Mutex<Vec<WriteRecord>>,
    reject_config: Mutex<Vec<String>>,
    image_failure: Mutex<Option<String>>,
    image_races: Mutex<Vec<images::PropertyRace>>,
    reject_device_limits: AtomicBool,
    reject_patch: Mutex<Vec<String>>,
    dropped_patches: Mutex<Vec<(String, bool)>>,
    late_patches: Mutex<Vec<String>>,
    racing_patches: Mutex<Vec<(String, String, String)>>,
    pending_patches: Mutex<Vec<Request>>,
    reject_delete: Mutex<Vec<String>>,
    fail_create_start: AtomicBool,
    /// How the node's liblxc splits a container's command, which decides whether its entrypoint starts.
    lxc_split: Mutex<LxcSplit>,
    host_interfaces: Mutex<Vec<HostInterface>>,
    host_netmasks: Mutex<BTreeMap<IpAddr, u8>>,
    /// What `/os/1.0/system/network` answers, as incus-osd does on IncusOS; `None` answers 404, as any other host does.
    os_network: Mutex<Option<Value>>,
    /// Fake incus-osd OS update state (`/os/1.0`, `/os/1.0/system/update`, `:check`, `:retry`, `:reboot`).
    os_update: Mutex<OsUpdateFake>,
    operations_unreadable: AtomicBool,
    /// Reads the fake answers badly: each a path prefix, how many reads are left, and what happens to them.
    read_faults: Mutex<Vec<(String, u32, ReadFault)>>,
    /// The operations whose wait answers 404 while the listing still shows them running.
    waits_ended: Mutex<Vec<String>>,
    console: Mutex<BTreeMap<(String, String), String>>,
    /// What an instance's program does after each start, by project and name: how many reads of the instance it stays
    /// running for, and what it has written to its console when it exits by itself.
    exit_plans: Mutex<BTreeMap<(String, String), ExitPlan>>,
    /// The exits armed by a start that has not ended yet.
    exits: Mutex<BTreeMap<(String, String), (u32, String)>>,
    /// Instances something outside the kernel starts, by project and name: how many reads of the instance it still
    /// reads as it is before it reads Running.
    outside_starts: Mutex<BTreeMap<(String, String), u32>>,
    /// The rebuilds each instance took, in order: `store` for the store's copy, `registry` for a registry's.
    rebuilds: Mutex<BTreeMap<(String, String), Vec<String>>>,
    /// The instances whose rebuild from the store's copy is refused, and whether one from a registry is refused too.
    rebuild_refusals: Mutex<BTreeMap<(String, String), bool>>,
    /// The snapshots each instance was restored to, in order.
    restores: Mutex<BTreeMap<(String, String), Vec<String>>>,
    /// The snapshots each custom volume was restored to, in order, by project and `<pool>/<volume>`.
    volume_restores: Mutex<BTreeMap<(String, String), Vec<String>>>,
    /// The power changes each instance was asked for, in order: `start`, `stop` or `restart`, whatever Incus answered.
    state_actions: Mutex<BTreeMap<(String, String), Vec<String>>>,
    counter: AtomicU64,
    /// The `/1.0/resources` document the fake serves, when a test sets one.
    resources: Mutex<Option<Value>>,
    /// The driver each pool's own document names, by pool, set by [`FakeIncus::set_pool_driver`].
    pool_drivers: Mutex<BTreeMap<String, String>>,
    /// The config keys each pool's own document holds, by pool, set by [`FakeIncus::set_pool_config`].
    pool_configs: Mutex<BTreeMap<String, Map<String, Value>>>,
    /// The migrations this fake receives and sends ([`FakeIncus::link_migration`]).
    migration: Mutex<MigrationFake>,
    /// The fake a push from this one lands on, as a target daemon on the network would take it.
    peer: Mutex<Option<Arc<Shared>>>,
}

struct ExitPlan {
    reads: u32,
    output: String,
    once: bool,
}

/// The served state: the server document, the pools, every object and every operation.
struct Store {
    server: Value,
    pools: Vec<(String, Value)>,
    objects: Vec<Stored>,
    operations: BTreeMap<String, Value>,
    /// What each held operation does when it ends, by its id.
    held: BTreeMap<String, Held>,
    /// Creates a test armed with [`FakeIncus::hold_create`] that have not arrived yet.
    armed: Vec<Armed>,
    /// State changes a test armed with [`FakeIncus::hold_state`] that have not arrived yet: the operation id each runs as,
    /// by project and instance name.
    held_states: BTreeMap<(String, String), ArmedState>,
    /// The starts that joined a held restart's pending start half, as Incus hands a start the restart's lock: by project
    /// and instance name, how many.
    joined: BTreeMap<(String, String), u32>,
    /// The DHCP lease table, one lease per MAC.
    leases: Vec<Lease>,
    /// The instances whose graceful stop outlasts its timeout, by name, and whether a forced stop fails too.
    hung: BTreeMap<String, bool>,
    /// The CPU time (nanoseconds) and memory (bytes) a running instance reports, by project and name.
    usage: BTreeMap<(String, String), (u64, u64)>,
    /// The network cards a running instance reports in its live state, by project and name, set by
    /// [`FakeIncus::set_live_network`]: in place of the cards the fake makes from its devices and leases.
    live: BTreeMap<(String, String), Value>,
    /// The root disk usage, in bytes, an instance reports in its state, by project and name.
    disk_usage: BTreeMap<(String, String), u64>,
    /// The instances, by project and name, whose guest has no Incus agent: a running one reports `processes: -1`.
    agentless: BTreeSet<(String, String)>,
    /// The virtual machines, by project and name, whose Incus agent answers: a running one reports one process. Every
    /// other running virtual machine reports `processes: -1`, as Incus does without the agent.
    agents: BTreeSet<(String, String)>,
    /// What a container's image keeps under `/run`, put on its root at every create and rebuild: absolute paths, a
    /// directory's ending in `/`. Empty unless a test sets it with [`FakeIncus::set_image_run`].
    image_run: Vec<String>,
    /// The owner of an entry of `image_run` that is not root's, by its path in the same form.
    image_run_owners: BTreeMap<String, u32>,
    /// What each container's root disk holds under `/run`, by project and name, in the same form.
    run_disk: BTreeMap<(String, String), BTreeSet<String>>,
    /// What each snapshot's root held under `/run`, by project, instance and snapshot: a restore puts it back, as
    /// Incus restores the whole root.
    run_snapshots: BTreeMap<(String, String, String), BTreeSet<String>>,
    /// The running containers Incus gave a memory `/run`, by project and name: Incus mounts one on an OCI container's
    /// `/run` only when the root holds nothing there at its start.
    run_memory: BTreeSet<(String, String)>,
}

/// One DHCP lease: the network, the MAC that holds it and its address, and whether a device's `ipv4.address` pinned it.
#[derive(Debug, Clone)]
struct Lease {
    network: String,
    hwaddr: String,
    address: String,
    fixed: bool,
}

/// What a held operation does when it ends: an object that lands on success, an object that goes on failure, and what
/// else happens then (a held push lands on its peer), told whether it succeeded and given the operation to finish.
#[derive(Default)]
struct Held {
    lands: Option<Stored>,
    reverts: Option<Place>,
    then: Option<Then>,
    /// The instance, by project and name, a held restart starts when it succeeds: its start half, still pending.
    starts: Option<(String, String)>,
    /// When the operation ends by itself, and its `err` then (`None` for success).
    ends: Option<(Instant, Option<String>)>,
}

/// A state change a test armed with [`FakeIncus::hold_state`]: the operation id it runs as, and when it ends by itself
/// after it arrives, with what `err`.
type ArmedState = (String, Option<(Duration, Option<String>)>);

/// What else a held operation does when it ends, told whether it succeeded and given the operation to finish.
type Then = Box<dyn FnOnce(bool, &mut Value) + Send>;

/// An object's place: its kind, its project, its parent and its name, as [`Stored`] keeps them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Place {
    kind: String,
    project: String,
    parent: String,
    name: String,
}

/// A create that will run as a held operation with the id the test was given.
struct Armed {
    id: String,
    place: Place,
    appears: Appears,
}

/// One object: its kind, its project, its name, its parent (the storage pool for a volume or a bucket, the network for a
/// forward, empty otherwise) and its metadata. A project's project is its own name.
#[derive(Debug, Clone)]
struct Stored {
    kind: String,
    project: String,
    name: String,
    parent: String,
    body: Value,
}

/// An object address as a route names it.
#[derive(Debug, Clone)]
struct Address {
    kind: &'static str,
    project: String,
    parent: String,
    name: String,
}

enum Route {
    Server,
    Resources,
    ListProjects,
    ListImages(String),
    ImageAliases(String, Option<String>),
    ListInstances,
    /// Every network ACL of every project, each with its `project`: `/1.0/network-acls?all-projects=true&recursion=1`.
    ListAcls,
    /// Every managed network of every project, each with its `project`: `/1.0/networks?all-projects=true&recursion=1`.
    ListNetworks,
    ListInstancesWithState,
    ProjectInstancesWithState(String),
    /// One project's instances without their state: the `recursion=1` listing with a `project`.
    ProjectInstances(String),
    ListPools,
    HostInterfaces,
    HostInterfaceState(String),
    /// incus-osd's `/os/1.0/system/network`.
    OsNetwork,
    /// incus-osd's `/os/1.0`.
    OsRoot,
    /// incus-osd's `/os/1.0/system/update`.
    OsUpdate,
    /// incus-osd's `/os/1.0/system/update/:check`.
    OsUpdateCheck,
    /// incus-osd's `/os/1.0/system/update/:retry`.
    OsUpdateRetry,
    /// incus-osd's `/os/1.0/system/:reboot`.
    OsSystemReboot,
    PoolResources(String),
    PoolObject(String),
    /// A virtual machine's volume state, by its instance: Incus answers its total from the root device's size, else its own
    /// 10 GiB default, never from the pool's `volume.size`.
    VmVolumeState(Address),
    NetworkLeases(String),
    InstanceState(Address),
    InstanceRebuild(Address),
    Console(Address),
    InstanceSnapshots(Address),
    /// One custom volume's snapshots: `/1.0/storage-pools/<pool>/volumes/custom/<volume>/snapshots`; its address is a
    /// `volume-snapshot` whose parent is `<pool>/<volume>`.
    VolumeSnapshots(Address),
    InstanceBackups(Address),
    ListOperations,
    Operation(String),
    OperationWait(String),
    Collection(Address),
    Object(Address),
}

impl Route {
    fn methods(&self) -> &'static [&'static str] {
        match self {
            Route::Collection(_) => &["POST"],
            Route::Object(address) if address.kind == "project" => {
                &["GET", "PUT", "PATCH", "DELETE"]
            }
            Route::Object(address) if address.kind == "instance" => {
                &["GET", "POST", "PUT", "PATCH", "DELETE"]
            }
            Route::Object(address) if address.kind == "image" => &["GET", "PUT", "PATCH", "DELETE"],
            Route::ImageAliases(_, None) => &["POST"],
            Route::ImageAliases(_, Some(_)) => &["GET", "DELETE"],
            Route::Object(address) if address.kind == "volume" => {
                &["GET", "POST", "PUT", "PATCH", "DELETE"]
            }
            Route::Object(_) => &["GET", "PATCH", "DELETE"],
            Route::InstanceState(_) => &["GET", "PUT"],
            Route::InstanceRebuild(_) => &["POST"],
            Route::Console(_) => &["GET"],
            Route::InstanceSnapshots(_) => &["GET", "POST"],
            Route::InstanceBackups(_) => &["GET", "POST"],
            Route::VolumeSnapshots(_) => &["GET", "POST"],
            Route::OsUpdateCheck | Route::OsUpdateRetry | Route::OsSystemReboot => &["POST"],
            _ => &["GET"],
        }
    }
}

impl Shared {
    fn new(state: FakeState) -> Shared {
        let mut objects = Vec::new();
        for body in state.projects {
            let name = text_of(&body, "name");
            objects.push(Stored {
                kind: "project".to_string(),
                project: name.clone(),
                name,
                parent: String::new(),
                body,
            });
        }
        for body in state.instances {
            let project = text_of(&body, "project");
            let name = text_of(&body, "name");
            objects.push(Stored {
                kind: "instance".to_string(),
                project,
                name,
                parent: String::new(),
                body,
            });
        }
        for body in state.networks {
            let project = match text_of(&body, "project") {
                project if project.is_empty() => DEFAULT_PROJECT.to_string(),
                project => project,
            };
            let name = text_of(&body, "name");
            objects.push(Stored {
                kind: "network".to_string(),
                project,
                name,
                parent: String::new(),
                body,
            });
        }
        let mut store = Store {
            server: state.server,
            pools: state.pools,
            objects,
            operations: BTreeMap::new(),
            held: BTreeMap::new(),
            held_states: BTreeMap::new(),
            joined: BTreeMap::new(),
            armed: Vec::new(),
            leases: Vec::new(),
            hung: BTreeMap::new(),
            usage: BTreeMap::new(),
            live: BTreeMap::new(),
            disk_usage: BTreeMap::new(),
            agentless: BTreeSet::new(),
            agents: BTreeSet::new(),
            image_run: Vec::new(),
            image_run_owners: BTreeMap::new(),
            run_disk: BTreeMap::new(),
            run_snapshots: BTreeMap::new(),
            run_memory: BTreeSet::new(),
        };
        for index in 0..store.objects.len() {
            store.expand(index, false);
        }
        Shared {
            service: Mutex::new(ServiceFake::default()),
            store: Mutex::new(store),
            requests: Mutex::new(Vec::new()),
            writes: Mutex::new(Vec::new()),
            reject_config: Mutex::new(Vec::new()),
            image_failure: Mutex::new(None),
            image_races: Mutex::new(Vec::new()),
            reject_device_limits: AtomicBool::new(false),
            reject_patch: Mutex::new(Vec::new()),
            dropped_patches: Mutex::new(Vec::new()),
            late_patches: Mutex::new(Vec::new()),
            racing_patches: Mutex::new(Vec::new()),
            pending_patches: Mutex::new(Vec::new()),
            reject_delete: Mutex::new(Vec::new()),
            fail_create_start: AtomicBool::new(false),
            lxc_split: Mutex::new(LxcSplit::default()),
            host_interfaces: Mutex::new(Vec::new()),
            os_network: Mutex::new(None),
            os_update: Mutex::new(OsUpdateFake::default()),
            host_netmasks: Mutex::new(BTreeMap::new()),
            operations_unreadable: AtomicBool::new(false),
            read_faults: Mutex::new(Vec::new()),
            waits_ended: Mutex::new(Vec::new()),
            console: Mutex::new(BTreeMap::new()),
            exit_plans: Mutex::new(BTreeMap::new()),
            exits: Mutex::new(BTreeMap::new()),
            outside_starts: Mutex::new(BTreeMap::new()),
            rebuilds: Mutex::new(BTreeMap::new()),
            rebuild_refusals: Mutex::new(BTreeMap::new()),
            restores: Mutex::new(BTreeMap::new()),
            volume_restores: Mutex::new(BTreeMap::new()),
            state_actions: Mutex::new(BTreeMap::new()),
            counter: AtomicU64::new(1),
            resources: Mutex::new(None),
            pool_drivers: Mutex::new(BTreeMap::new()),
            pool_configs: Mutex::new(BTreeMap::new()),
            migration: Mutex::new(MigrationFake::default()),
            peer: Mutex::new(None),
        }
    }

    /// A fresh id in the shape of a uuid, used for an operation and for an object's uuid.
    fn next_id(&self) -> String {
        let n = self.counter.fetch_add(1, Ordering::SeqCst);
        format!("00000000-0000-4000-8000-{n:012x}")
    }

    /// A snapshot of the object `key` (`instance:<project>/<name>` or `volume:<project>/<pool>/<name>`) is taken now:
    /// answers its creation time, unique in this fake to the whole second and with a fraction as Incus gives, and marks
    /// how much had been written to the object by then, so a refresh from it sends what was written since.
    fn snapshot_taken(&self, key: &str) -> String {
        let n = self.counter.fetch_add(1, Ordering::SeqCst);
        let created = format!(
            "2026-01-01T{:02}:{:02}:{:02}.{:09}Z",
            n / 3600 % 24,
            n / 60 % 60,
            n % 60,
            n % 999_999_999 + 1
        );
        let mut migration = lock(&self.migration);
        let written = migration.written.get(key).copied().unwrap_or(0);
        migration.marks.insert(created.clone(), written);
        created
    }
}

/// A snapshot's creation time to the whole second: Incus's migration carries it in whole seconds, so the receiving
/// side holds `…:14Z` for the sender's `…:14.98582141Z`, and a refresh compares the two at that precision.
fn whole_second(created: &str) -> String {
    match created.split_once('.') {
        Some((second, rest)) => {
            let zone = rest.trim_start_matches(|c: char| c.is_ascii_digit());
            format!("{second}{zone}")
        }
        None => created.to_string(),
    }
}

/// Where the snapshots of an object are kept: an instance's as `snapshot`s under its name, a custom volume's as
/// `volume-snapshot`s under `<pool>/<volume>`.
fn snapshot_place(kind: &str, parent: &str, name: &str) -> (&'static str, String) {
    if kind == "volume" {
        ("volume-snapshot", format!("{parent}/{name}"))
    } else {
        ("snapshot", name.to_string())
    }
}

/// The snapshots of an object as `(name, created_at)`, oldest first.
fn snapshots_held(
    store: &Store,
    kind: &str,
    project: &str,
    parent: &str,
    name: &str,
) -> Vec<Value> {
    let (snapshot_kind, snapshot_parent) = snapshot_place(kind, parent, name);
    store
        .objects
        .iter()
        .filter(|object| {
            object.kind == snapshot_kind
                && object.project == project
                && object.parent == snapshot_parent
        })
        .map(|object| object.body.clone())
        .collect()
}

impl FakeIncus {
    /// Binds `incus.sock` under `dir` and serves `state` there.
    pub fn start(dir: &Path, state: FakeState) -> io::Result<FakeIncus> {
        let socket = dir.join("incus.sock");
        let listener = UnixListener::bind(&socket)?;
        listener.set_nonblocking(true)?;
        let shared = Arc::new(Shared::new(state));
        let stop = Arc::new(AtomicBool::new(false));
        let accept = {
            let shared = Arc::clone(&shared);
            let stop = Arc::clone(&stop);
            thread::spawn(move || accept_loop(&listener, &shared, &stop))
        };
        Ok(FakeIncus {
            socket,
            shared,
            stop,
            accept: Some(accept),
        })
    }

    /// The socket the fake serves on.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Every request received so far, in arrival order.
    pub fn requests(&self) -> Vec<RecordedRequest> {
        lock(&self.shared.requests).clone()
    }

    /// Makes the program of the instance `name` in `project` exit by itself after every start: the instance stays
    /// running for `reads` reads of it, then it is stopped and its console log is `output`. It records no write. A
    /// stop sent before the exit ends the run, and the console keeps what a test set.
    pub fn exit_after_start(&self, project: &str, name: &str, reads: u32, output: &str) {
        self.plan_exit(project, name, reads, output, false);
    }

    /// Like [`Self::exit_after_start`], but only for the next start or restart.
    pub fn exit_after_next_start(&self, project: &str, name: &str, reads: u32, output: &str) {
        self.plan_exit(project, name, reads, output, true);
    }

    fn plan_exit(&self, project: &str, name: &str, reads: u32, output: &str, once: bool) {
        lock(&self.shared.exit_plans).insert(
            (project.to_string(), name.to_string()),
            ExitPlan {
                reads,
                output: output.to_string(),
                once,
            },
        );
    }

    /// Makes the instance `name` in `project` read Running from its `reads`-th read on (0: the next read), as an
    /// owner's start from elsewhere does. It records no write.
    pub fn started_after_reads(&self, project: &str, name: &str, reads: u32) {
        lock(&self.shared.outside_starts).insert((project.to_string(), name.to_string()), reads);
    }

    /// Takes back [`FakeIncus::exit_after_start`]: the instance runs until it is stopped.
    pub fn run_until_stopped(&self, project: &str, name: &str) {
        lock(&self.shared.exit_plans).remove(&(project.to_string(), name.to_string()));
    }

    /// The rebuilds the instance `name` in `project` took, in order: `store:<fingerprint>` for one from the store's
    /// own copy of an image, `registry` for one that named a registry.
    pub fn rebuilds(&self, project: &str, name: &str) -> Vec<String> {
        lock(&self.shared.rebuilds)
            .get(&(project.to_string(), name.to_string()))
            .cloned()
            .unwrap_or_default()
    }

    /// The snapshots the instance `name` in `project` was restored to, in order. A restore puts back its saved
    /// config, devices, profiles and the root files the fake models.
    pub fn restores(&self, project: &str, name: &str) -> Vec<String> {
        lock(&self.shared.restores)
            .get(&(project.to_string(), name.to_string()))
            .cloned()
            .unwrap_or_default()
    }

    /// The snapshots the custom volume `volume` of the pool `pool` in `project` was restored to, in order.
    pub fn volume_restores(&self, project: &str, pool: &str, volume: &str) -> Vec<String> {
        lock(&self.shared.volume_restores)
            .get(&(project.to_string(), format!("{pool}/{volume}")))
            .cloned()
            .unwrap_or_default()
    }

    /// The power changes the instance `name` in `project` was asked for through a PUT of its state, in order: `start`,
    /// `stop` or `restart`, each as it was asked, whether or not it was done. Every interruption of a running
    /// service is a `stop` or a `restart` here.
    pub fn state_actions(&self, project: &str, name: &str) -> Vec<String> {
        lock(&self.shared.state_actions)
            .get(&(project.to_string(), name.to_string()))
            .cloned()
            .unwrap_or_default()
    }

    /// The store no longer holds the image of the instance `name` in `project`: a rebuild from its fingerprint is
    /// refused, and one that names a registry fetches it again.
    pub fn lose_image(&self, project: &str, name: &str) {
        lock(&self.shared.rebuild_refusals).insert((project.to_string(), name.to_string()), false);
    }

    /// Every rebuild of the instance `name` in `project` is refused: the store's copy is gone and the registry does
    /// not answer.
    pub fn refuse_rebuild(&self, project: &str, name: &str) {
        lock(&self.shared.rebuild_refusals).insert((project.to_string(), name.to_string()), true);
    }

    /// Takes back [`FakeIncus::lose_image`] and [`FakeIncus::refuse_rebuild`].
    pub fn allow_rebuild(&self, project: &str, name: &str) {
        lock(&self.shared.rebuild_refusals).remove(&(project.to_string(), name.to_string()));
    }

    /// What every container's image keeps under `/run` from now on: absolute paths under `/run`, a directory's ending
    /// in `/` (`/run/lock/`). Each later create and rebuild puts them on the container's root, as a Debian image's
    /// `/run/lock` is, and Incus then mounts no memory `/run` on it at its start.
    pub fn set_image_run(&self, paths: &[&str]) {
        lock(&self.shared.store).image_run = paths.iter().map(|path| path.to_string()).collect();
    }

    /// Makes one entry of the image's `/run` (a path in the form of [`FakeIncus::set_image_run`]) the user `uid`'s, as
    /// a non-root image's own directory there is. Every other entry is root's.
    pub fn set_image_run_owner(&self, path: &str, uid: u32) {
        lock(&self.shared.store)
            .image_run_owners
            .insert(path.to_string(), uid);
    }

    /// What the root disk of the container `name` in `project` holds under `/run` now, in the form of
    /// [`FakeIncus::set_image_run`].
    pub fn run_on_disk(&self, project: &str, name: &str) -> Vec<String> {
        lock(&self.shared.store)
            .run_disk
            .get(&(project.to_string(), name.to_string()))
            .map(|paths| paths.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Whether the container `name` in `project` runs with a memory `/run`: Incus gave it one at its last start.
    pub fn run_in_memory(&self, project: &str, name: &str) -> bool {
        lock(&self.shared.store)
            .run_memory
            .contains(&(project.to_string(), name.to_string()))
    }

    /// Sets the raw console log a project's instance serves from `/console`.
    pub fn set_console_log(&self, project: &str, name: &str, text: &str) {
        lock(&self.shared.console)
            .insert((project.to_string(), name.to_string()), text.to_string());
    }

    /// Every write received so far, in arrival order: each non-GET request, with the config keys it carried.
    pub fn writes(&self) -> Vec<WriteRecord> {
        lock(&self.shared.writes).clone()
    }

    /// Serves `document` at `/1.0/resources`. Until a test sets one, the fake answers 404, as an Incus without the endpoint.
    pub fn set_resources(&self, document: Value) {
        *lock(&self.shared.resources) = Some(document);
    }

    /// Names the driver of the pool `pool` in the pool's own document, `GET /1.0/storage-pools/<pool>`. A pool the state
    /// holds answers `dir` until a test names another; a pool it does not hold answers 404. It records no write.
    pub fn set_pool_driver(&self, pool: &str, driver: &str) {
        lock(&self.shared.pool_drivers).insert(pool.to_string(), driver.to_string());
    }

    /// Sets the config key `key` to `value` in the pool `pool`'s own document, `GET /1.0/storage-pools/<pool>`, which
    /// holds no key until a test sets one. It records no write.
    pub fn set_pool_config(&self, pool: &str, key: &str, value: &str) {
        lock(&self.shared.pool_configs)
            .entry(pool.to_string())
            .or_default()
            .insert(key.to_string(), Value::String(value.to_string()));
    }

    /// Puts a network ACL in `project`, as a create by hand would. It records no write.
    pub fn add_acl(&self, project: &str, body: Value) {
        let mut store = lock(&self.shared.store);
        let name = text_of(&body, "name");
        store.objects.retain(|object| {
            !(object.kind == "acl" && object.project == project && object.name == name)
        });
        store.objects.push(Stored {
            kind: "acl".to_string(),
            project: project.to_string(),
            name,
            parent: String::new(),
            body,
        });
    }

    /// Puts a network in `project`, as a create by hand would. It records no write.
    pub fn add_network(&self, project: &str, body: Value) {
        let mut store = lock(&self.shared.store);
        let name = text_of(&body, "name");
        store.objects.retain(|object| {
            !(object.kind == "network" && object.project == project && object.name == name)
        });
        store.objects.push(Stored {
            kind: "network".to_string(),
            project: project.to_string(),
            name,
            parent: String::new(),
            body,
        });
    }

    /// Sets the host's own interfaces: each name with the addresses it holds. The fake answers the listing of
    /// `/1.0/networks?recursion=1` and each `/1.0/networks/<name>/state` from them, and nothing else reads them.
    pub fn set_host_interfaces(&self, interfaces: Vec<(String, Vec<IpAddr>)>) {
        *lock(&self.shared.host_interfaces) = interfaces;
    }

    /// Makes the fake an IncusOS host: `/os/1.0/system/network` answers `body` (its `config` and `state`), as incus-osd
    /// does, and the listing of `/1.0/networks?recursion=1` shows the interfaces of [`Self::set_host_interfaces`] as
    /// managed bridges, the only networks IncusOS lists there. Without it that path answers 404.
    pub fn set_os_network(&self, body: Value) {
        *lock(&self.shared.os_network) = Some(body);
    }

    /// Sets what `GET /os/1.0` answers, as incus-osd does on Arca OS. Without it that path answers 404.
    pub fn set_os_document(&self, body: Value) {
        lock(&self.shared.os_update).os = Some(body);
    }

    /// Sets what `GET /os/1.0/system/update` answers, and enables the fake `:check`, `:retry`, and `:reboot` endpoints.
    /// Without it those paths answer 404, as on a non-Arca-OS Incus host.
    pub fn set_os_update(&self, body: Value) {
        lock(&self.shared.os_update).update = Some(body);
    }

    /// Clears the fake OS update document so `/os/1.0/system/update` and its mutations answer 404 again.
    pub fn clear_os_update(&self) {
        lock(&self.shared.os_update).update = None;
    }

    /// Replaces the `/os/1.0/system/update` document with `body` after a successful `POST /os/1.0/system/update/:check`.
    pub fn set_os_update_after_check(&self, body: Value) {
        lock(&self.shared.os_update).after_check = Some(body);
    }

    /// Replaces the `/os/1.0/system/update` document with `body` after a successful `POST /os/1.0/system/update/:retry`.
    pub fn set_os_update_after_retry(&self, body: Value) {
        lock(&self.shared.os_update).after_retry = Some(body);
    }

    /// Forces `POST /os/1.0/system/update/:check` to answer with an error envelope.
    pub fn fail_os_update_check(&self, code: u16, message: impl Into<String>) {
        lock(&self.shared.os_update).check_error = Some((code, message.into()));
    }

    /// Forces `POST /os/1.0/system/update/:retry` to answer with an error envelope.
    pub fn fail_os_update_retry(&self, code: u16, message: impl Into<String>) {
        lock(&self.shared.os_update).retry_error = Some((code, message.into()));
    }

    /// Forces `POST /os/1.0/system/:reboot` to answer with an error envelope.
    pub fn fail_os_system_reboot(&self, code: u16, message: impl Into<String>) {
        lock(&self.shared.os_update).reboot_error = Some((code, message.into()));
    }

    /// Returns all recorded POST calls to the fake incus-osd update/reboot endpoints, in order.
    pub fn os_update_calls(&self) -> Vec<OsUpdateCall> {
        lock(&self.shared.os_update).calls.clone()
    }

    /// Gives a host address its prefix length: the fake then answers it as `netmask` in the interface's state, as Incus
    /// does. An address without one is answered with no `netmask`.
    pub fn set_host_netmask(&self, address: IpAddr, length: u8) {
        lock(&self.shared.host_netmasks).insert(address, length);
    }

    /// Injects one image-copy (copy/copy_after) or alias POST failure, without changing other routes.
    pub fn fail_image_import_at(&self, step: &str) {
        *lock(&self.shared.image_failure) = Some(step.to_string());
    }

    /// Changes an image's properties just before the matching GET or PUT, after `skip` matching requests.
    /// Models one out-of-band writer; it records no request of its own.
    pub fn race_image_properties(
        &self,
        project: &str,
        fingerprint: &str,
        method: &str,
        skip: usize,
        properties: Value,
    ) {
        lock(&self.shared.image_races).push(images::PropertyRace {
            project: project.into(),
            fingerprint: fingerprint.into(),
            method: method.into(),
            skip,
            properties,
        });
    }

    /// Puts an image with the alias `alias` in the store `project` reads, as a copy by hand would, and returns its fingerprint.
    pub fn add_image(&self, project: &str, alias: &str) -> String {
        let fingerprint =
            Digest::of(format!("{}|{alias}", self.shared.next_id()).as_bytes()).to_hex();
        lock(&self.shared.store).put_image(project, fingerprint, alias, false)
    }

    /// Every image the fake holds, as the project whose store holds it and its fingerprint, in the order they were made.
    pub fn images(&self) -> Vec<(String, String)> {
        lock(&self.shared.store)
            .objects
            .iter()
            .filter(|object| object.kind == "image")
            .map(|object| (object.project.clone(), object.name.clone()))
            .collect()
    }

    /// Makes the fake answer 400 to a POST whose path starts with `kind_path_prefix` and whose body carries a `config`. The
    /// object is not created. A switch for the live probe's rejection case.
    pub fn set_reject_config_on_post(&self, kind_path_prefix: &str) {
        lock(&self.shared.reject_config).push(kind_path_prefix.to_string());
    }

    /// Accept disk/NIC limits at create, then refuse applying them at start, as an unsupported driver would.
    pub fn reject_device_limits_on_start(&self) {
        self.shared
            .reject_device_limits
            .store(true, Ordering::SeqCst);
    }

    /// Fail the start phase of create, leaving the new instance stopped.
    pub fn fail_instance_start_on_create(&self) {
        self.shared.fail_create_start.store(true, Ordering::SeqCst);
    }

    /// Makes the fake a node whose liblxc splits a container's command as `split` says, [`LxcSplit::Spaces`] until a
    /// test sets it. Every start after this, a create's with `start: true` among them, is refused when the container's
    /// init would get other arguments than its `oci.entrypoint` names ([`lxc_execute_argv`]).
    pub fn set_lxc_split(&self, split: LxcSplit) {
        *lock(&self.shared.lxc_split) = split;
    }

    /// Makes PATCH requests matching this path prefix fail with 400 before changing any object.
    /// Makes a DELETE of an object whose name starts with `prefix` answer 400.
    pub fn set_reject_delete(&self, prefix: &str) {
        lock(&self.shared.reject_delete).push(prefix.to_string());
    }

    /// Lifts every refusal [`FakeIncus::set_reject_delete`] armed.
    pub fn clear_reject_delete(&self) {
        lock(&self.shared.reject_delete).clear();
    }

    pub fn set_reject_patch(&self, path_prefix: &str) {
        lock(&self.shared.reject_patch).push(path_prefix.to_string());
    }

    /// Drops the next matching PATCH's answer, after applying it when `apply` is true. No retry is made by the fake.
    pub fn drop_patch_answer(&self, path_prefix: &str, apply: bool) {
        lock(&self.shared.dropped_patches).push((path_prefix.to_string(), apply));
    }

    /// Drops a PATCH answer and applies it only after computing the next GET of that object. That GET shows the old state.
    pub fn patch_after_next_get(&self, path_prefix: &str) {
        lock(&self.shared.late_patches).push(path_prefix.to_string());
    }

    /// Changes one config key immediately before the next matching PATCH checks its If-Match header.
    /// Multiple armed changes run one per PATCH, to model bounded conflict retries deterministically.
    pub fn race_patch_config(&self, path_prefix: &str, key: &str, value: &str) {
        lock(&self.shared.racing_patches).push((path_prefix.into(), key.into(), value.into()));
    }

    /// Starts an operation that names `target` and runs until the test releases or fails it. It changes no object. It shows in
    /// the operations listing at once, and a wait on it answers that it is still running.
    pub fn hold_operation(&self, target: &ObjectRef) -> OpId {
        self.hold_operation_as(target, "task", "Held by the test")
    }

    /// [`FakeIncus::hold_operation`] with the `class` and the `description` Incus gives an operation of some type, such as
    /// `websocket` and `Executing command` for an interactive exec.
    pub fn hold_operation_as(&self, target: &ObjectRef, class: &str, description: &str) -> OpId {
        let id = self.shared.next_id();
        let mut operation = running_operation(&id, &place_of(target));
        operation["class"] = json!(class);
        operation["description"] = json!(description);
        let mut store = lock(&self.shared.store);
        store.operations.insert(id.clone(), operation);
        store.held.insert(id.clone(), Held::default());
        OpId(id)
    }

    /// Makes every wait on operation `id` answer 404 at once, as for an operation the server no longer holds, while the listing
    /// still shows it as it is.
    pub fn answer_wait_ended(&self, id: &OpId) {
        lock(&self.shared.waits_ended).push(id.0.clone());
    }

    /// Makes the next create of `target` run as a held operation with the id returned here, whatever the kind. The create is
    /// answered 202 with the operation, which stays running until the test releases or fails it, and which is not listed before
    /// the create arrives. With [`Appears::WhileRunning`] the object shows at once and goes again if the operation fails, as
    /// Incus reverts a failed create. With [`Appears::OnCompletion`] it shows only when the operation is released.
    pub fn hold_create(&self, target: &ObjectRef, appears: Appears) -> OpId {
        let id = self.shared.next_id();
        lock(&self.shared.store).armed.push(Armed {
            id: id.clone(),
            place: place_of(target),
            appears,
        });
        OpId(id)
    }

    /// Makes the next graceful stop or restart of the instance `name` in `project` run as a held operation with the id
    /// returned here, as one slower than the caller's wait. Its stop half is done when it arrives. A restart's start half
    /// is then pending: the instance reads stopped, as Incus reports a restarting container whose start has not come up,
    /// until the operation ends. Released, the start half runs and the instance is running; failed, it stays stopped. A
    /// start sent while a restart's start half is pending joins it, as Incus hands it the restart's lock: it is counted
    /// ([`FakeIncus::joined_starts`]), answered as done and changes nothing by itself.
    pub fn hold_state(&self, project: &str, name: &str) -> OpId {
        let id = self.shared.next_id();
        lock(&self.shared.store)
            .held_states
            .insert((project.to_string(), name.to_string()), (id.clone(), None));
        OpId(id)
    }

    /// [`FakeIncus::hold_state`], and the operation ends by itself `after` from when the change arrives: with success, or
    /// with failure and `failure` as its `err`, as [`FakeIncus::release_operation`] and [`FakeIncus::fail_operation`] end
    /// it. The end is seen by a wait on the operation, which is how a caller learns of it.
    pub fn hold_state_ending(
        &self,
        project: &str,
        name: &str,
        after: Duration,
        failure: Option<&str>,
    ) -> OpId {
        let id = self.shared.next_id();
        lock(&self.shared.store).held_states.insert(
            (project.to_string(), name.to_string()),
            (id.clone(), Some((after, failure.map(str::to_string)))),
        );
        OpId(id)
    }

    /// How many starts of the instance `name` in `project` joined a held restart's pending start half.
    pub fn joined_starts(&self, project: &str, name: &str) -> u32 {
        lock(&self.shared.store)
            .joined
            .get(&(project.to_string(), name.to_string()))
            .copied()
            .unwrap_or(0)
    }

    /// Ends a held operation with success. A create held until completion lands now. An id whose create has not arrived yet is
    /// disarmed, and that create then runs as any other does.
    pub fn release_operation(&self, id: &OpId) {
        self.end_operation(id, None);
    }

    /// Ends a held operation with failure, with `message` as its `err`. A held create's object does not land, and one that
    /// showed while the operation ran is gone. An id whose create has not arrived yet is disarmed.
    pub fn fail_operation(&self, id: &OpId, message: &str) {
        self.end_operation(id, Some(message));
    }

    /// Makes the operations listing answer 500 while `unreadable` is true.
    /// Answers the next `times` GETs whose target starts with `path_prefix` with `status` and an error envelope, as an
    /// Incus that fails a read does. The reads after them are answered as usual.
    pub fn fail_reads(&self, path_prefix: &str, times: u32, status: u16) {
        lock(&self.shared.read_faults).push((
            path_prefix.to_string(),
            times,
            ReadFault::Status(status),
        ));
    }

    /// Serves the next matching GETs normally before subsequent scripted read faults.
    pub fn pass_reads(&self, path_prefix: &str, times: u32) {
        lock(&self.shared.read_faults).push((path_prefix.to_string(), times, ReadFault::Pass));
    }

    /// Answers the next matching GETs with a 200 success envelope containing `metadata`.
    pub fn answer_reads(&self, path_prefix: &str, times: u32, metadata: Value) {
        lock(&self.shared.read_faults).push((
            path_prefix.to_string(),
            times,
            ReadFault::Metadata(metadata),
        ));
    }

    /// Takes the next `times` GETs whose target starts with `path_prefix` and never answers them: each is held until the
    /// client hangs up, as an Incus that has stopped answering does. A client's deadline is then the only way out of the
    /// read, however late the client's thread gets to look. An answer sent some time after the deadline instead can
    /// still be read by a client that a loaded machine let run only after that answer had come.
    pub fn unanswered_reads(&self, path_prefix: &str, times: u32) {
        lock(&self.shared.read_faults).push((
            path_prefix.to_string(),
            times,
            ReadFault::Unanswered,
        ));
    }

    /// Holds the next `times` GETs whose target starts with `path_prefix` for `delay`, then answers them as usual, as an
    /// Incus that is slow to read a virtual machine's state does. Meant for an answer that comes within the client's
    /// deadline: a read that must miss its deadline is [`Self::unanswered_reads`], since an answer sent after the
    /// deadline can still be read by a client thread a loaded machine runs late.
    pub fn slow_reads(&self, path_prefix: &str, times: u32, delay: Duration) {
        lock(&self.shared.read_faults).push((
            path_prefix.to_string(),
            times,
            ReadFault::Slow(delay),
        ));
    }

    /// Closes the next `times` GETs whose target starts with `path_prefix` without an answer, as a reset connection.
    pub fn drop_reads(&self, path_prefix: &str, times: u32) {
        lock(&self.shared.read_faults).push((path_prefix.to_string(), times, ReadFault::Dropped));
    }

    /// Cuts the next `times` GETs whose target starts with `path_prefix` half way through the answer's body.
    pub fn cut_reads(&self, path_prefix: &str, times: u32) {
        lock(&self.shared.read_faults).push((path_prefix.to_string(), times, ReadFault::Cut));
    }

    pub fn set_operations_unreadable(&self, unreadable: bool) {
        self.shared
            .operations_unreadable
            .store(unreadable, Ordering::SeqCst);
    }

    /// Puts a profile in `project`, as a create by hand would, and expands again every instance that reads it. It records no
    /// write.
    pub fn add_profile(&self, project: &str, body: Value) {
        let mut store = lock(&self.shared.store);
        let name = text_of(&body, "name");
        store.objects.retain(|object| {
            !(object.kind == "profile" && object.project == project && object.name == name)
        });
        store.objects.push(Stored {
            kind: "profile".to_string(),
            project: project.to_string(),
            name,
            parent: String::new(),
            body,
        });
        for index in 0..store.objects.len() {
            store.expand(index, false);
        }
    }

    /// Gives `mac` the lease of `address` on `network`, replacing any lease the MAC held.
    pub fn set_lease(&self, network: &str, mac: &str, address: &str) {
        lock(&self.shared.store).lease(network, mac, address, false);
    }

    /// Gives `mac` the static lease of `address` on `network`, as Incus lists one for a NIC whose `ipv4.address` names the
    /// address, replacing any lease the MAC held. It shows as `"type": "static"` in the network's lease listing.
    pub fn set_static_lease(&self, network: &str, mac: &str, address: &str) {
        lock(&self.shared.store).lease(network, mac, address, true);
    }

    /// Every lease, as its network, its MAC and its address, in the order they were made.
    pub fn leases(&self) -> Vec<(String, String, String)> {
        lock(&self.shared.store)
            .leases
            .iter()
            .map(|lease| {
                (
                    lease.network.clone(),
                    lease.hwaddr.clone(),
                    lease.address.clone(),
                )
            })
            .collect()
    }

    /// Makes every graceful stop of the instance `name` outlast its timeout: its operation fails and the instance keeps
    /// running. A forced stop then stops it, unless `forced_too` is true, when it fails as well.
    pub fn hang_stop(&self, name: &str, forced_too: bool) {
        lock(&self.shared.store)
            .hung
            .insert(name.to_string(), forced_too);
    }

    /// Sets the CPU time, in nanoseconds, and the memory, in bytes, that the running instance `name` in `project` reports in
    /// its `state`, on its own `/state` and on the `recursion=2` listing. Panics when no such instance is held. It records no write.
    pub fn set_instance_usage(&self, project: &str, name: &str, cpu_ns: u64, memory_bytes: u64) {
        let mut store = lock(&self.shared.store);
        assert!(
            store.instance_held(project, name),
            "no instance {project}/{name} to set the usage of"
        );
        store.usage.insert(
            (project.to_string(), name.to_string()),
            (cpu_ns, memory_bytes),
        );
    }

    /// Sets the root disk usage, in bytes, the instance `name` in `project` reports in its `state` as `disk.root.usage`, as
    /// Incus reads it from the storage driver. Panics when no such instance is held. It records no write.
    pub fn set_root_disk_usage(&self, project: &str, name: &str, bytes: u64) {
        let mut store = lock(&self.shared.store);
        assert!(
            store.instance_held(project, name),
            "no instance {project}/{name} to set the disk usage of"
        );
        store
            .disk_usage
            .insert((project.to_string(), name.to_string()), bytes);
    }

    /// The instance `name` in `project`, held now or made later (a move's copy), has no Incus agent in its guest: running,
    /// its `state` reports `processes: -1`, as Incus does for a virtual machine whose agent does not answer, and each card
    /// on a network also reports the address Incus derives from its MAC (EUI-64, in `fd42:4242:4242:4242::/64`), as it does
    /// on a managed bridge with IPv6 whether or not the guest booted. A running virtual machine is so unless [`Self::agent`]
    /// named it; a running container reports one process unless this names it. It records no write.
    pub fn agentless(&self, project: &str, name: &str) {
        let mut store = lock(&self.shared.store);
        let key = (project.to_string(), name.to_string());
        store.agents.remove(&key);
        store.agentless.insert(key);
    }

    /// The virtual machine `name` in `project`, held now or made later (a move's copy), has an Incus agent that answers:
    /// running, its `state` reports one process. It records no write.
    pub fn agent(&self, project: &str, name: &str) {
        let mut store = lock(&self.shared.store);
        let key = (project.to_string(), name.to_string());
        store.agentless.remove(&key);
        store.agents.insert(key);
    }

    /// Sets the network cards the running instance `name` in `project` reports in its live state, as a guest's agent does:
    /// each card's name, its MAC, whether it is up, and its IPv4 addresses. They replace the cards the fake makes from the
    /// instance's devices and leases, on its `/state` and on the `recursion=2` listing, which otherwise has none. What a
    /// guest sets inside itself (an address no lease gave, a MAC no device carries) is only seen here. Panics when no such
    /// instance is held. It records no write.
    pub fn set_live_network(
        &self,
        project: &str,
        name: &str,
        cards: &[(&str, &str, bool, &[&str])],
    ) {
        let mut store = lock(&self.shared.store);
        assert!(
            store.instance_held(project, name),
            "no instance {project}/{name} to set the live network of"
        );
        let network: Map<String, Value> = cards
            .iter()
            .map(|(card, mac, up, addresses)| {
                let addresses: Vec<Value> = addresses
                    .iter()
                    .map(|address| json!({ "family": "inet", "address": address, "netmask": "24", "scope": "global" }))
                    .collect();
                let state = if *up { "up" } else { "down" };
                (
                    (*card).to_string(),
                    json!({ "hwaddr": mac, "addresses": addresses, "state": state, "type": "broadcast" }),
                )
            })
            .collect();
        store.live.insert(
            (project.to_string(), name.to_string()),
            Value::Object(network),
        );
    }

    /// Sets the `last_used_at` of the instance `name` in `project`, as a start does. Panics when no such instance is held. It
    /// records no write.
    pub fn set_last_used(&self, project: &str, name: &str, rfc3339: &str) {
        let mut store = lock(&self.shared.store);
        let object = store
            .objects
            .iter_mut()
            .find(|object| {
                object.kind == "instance" && object.project == project && object.name == name
            })
            .unwrap_or_else(|| panic!("no instance {project}/{name} to set last_used_at of"));
        if let Some(map) = object.body.as_object_mut() {
            map.insert("last_used_at".to_string(), json!(rfc3339));
        }
    }

    /// Sets one config key of the instance `name` in `project`, as Incus itself writes a `volatile.` key: no request is
    /// answered and no write is recorded. Panics when no such instance is held.
    pub fn set_instance_config(&self, project: &str, name: &str, key: &str, value: &str) {
        let mut store = lock(&self.shared.store);
        let object = store
            .objects
            .iter_mut()
            .find(|object| {
                object.kind == "instance" && object.project == project && object.name == name
            })
            .unwrap_or_else(|| panic!("no instance {project}/{name} to set {key} of"));
        if let Some(config) = object.body.get_mut("config").and_then(Value::as_object_mut) {
            config.insert(key.to_string(), json!(value));
        }
    }

    /// Sets the device `device` of the instance `name` in `project` to `body`, as an edit of its devices does. Panics when no
    /// such instance is held. It records no write.
    pub fn set_instance_device(&self, project: &str, name: &str, device: &str, body: Value) {
        let mut store = lock(&self.shared.store);
        let index = store
            .objects
            .iter()
            .position(|object| {
                object.kind == "instance" && object.project == project && object.name == name
            })
            .unwrap_or_else(|| panic!("no instance {project}/{name} to set {device} of"));
        store.objects[index].body["devices"][device] = body;
        store.expand(index, false);
    }

    /// Sets the status of the instance `name` in `project`, as Incus itself changes it (a freeze for a snapshot): no request
    /// is answered and no write is recorded. Panics when no such instance is held.
    pub fn set_instance_status(&self, project: &str, name: &str, status: &str) {
        let mut store = lock(&self.shared.store);
        let object = store
            .objects
            .iter_mut()
            .find(|object| {
                object.kind == "instance" && object.project == project && object.name == name
            })
            .unwrap_or_else(|| panic!("no instance {project}/{name} to set the status of"));
        object.body["status"] = json!(status);
    }

    /// Replaces the server document `GET /1.0` answers, as a change of the daemon's addresses or certificate does.
    pub fn set_server(&self, server: Value) {
        lock(&self.shared.store).server = server;
    }

    fn end_operation(&self, id: &OpId, failure: Option<&str>) {
        end_held(&self.shared, id, failure);
    }
}

/// Ends a held operation, with success or with failure and `failure` as its `err`: a held create lands or goes, a held
/// restart's start half runs on success, and what else the operation does then runs.
fn end_held(shared: &Shared, id: &OpId, failure: Option<&str>) {
    let mut guard = lock(&shared.store);
    let store: &mut Store = &mut guard;
    store.armed.retain(|armed| armed.id != id.0);
    let Some(held) = store.held.remove(&id.0) else {
        return;
    };
    if let Some(operation) = store.operations.get_mut(&id.0) {
        let (status, code, err) = match failure {
            None => ("Success", 200, ""),
            Some(message) => ("Failure", 400, message),
        };
        operation["status"] = json!(status);
        operation["status_code"] = json!(code);
        operation["err"] = json!(err);
        if let Some(then) = held.then {
            then(failure.is_none(), operation);
        }
    }
    lock(&shared.migration)
        .held_pushes
        .retain(|held| *held != id.0);
    match failure {
        None => {
            if let Some(object) = held.lands {
                store.objects.push(object);
            }
            if let Some((project, name)) = held.starts
                && let Some(index) = store.objects.iter().position(|object| {
                    object.kind == "instance" && object.project == project && object.name == name
                })
            {
                store.start(index, shared.counter.fetch_add(1, Ordering::SeqCst));
            }
        }
        Some(_) => {
            if let Some(place) = held.reverts {
                store
                    .objects
                    .retain(|object| place_of_stored(object) != place);
            }
        }
    }
}

/// The place of an object a test names, as the fake stores it.
fn place_of(target: &ObjectRef) -> Place {
    let kind = match target.kind {
        IncusKind::Project => "project",
        IncusKind::Instance => "instance",
        IncusKind::Network => "network",
        IncusKind::Acl => "acl",
        IncusKind::Profile => "profile",
        IncusKind::Volume => "volume",
        IncusKind::Zone => "zone",
        IncusKind::Forward => "forward",
        IncusKind::Bucket => "bucket",
    };
    Place {
        kind: kind.to_string(),
        project: target.project.clone(),
        parent: target.parent.clone().unwrap_or_default(),
        name: target.name.clone(),
    }
}

fn place_of_stored(object: &Stored) -> Place {
    Place {
        kind: object.kind.clone(),
        project: object.project.clone(),
        parent: object.parent.clone(),
        name: object.name.clone(),
    }
}

/// A running operation that names the object at `place`, as Incus renders one: its resource URL is the object's path, with
/// `?project=<p>` unless the project is `default`, under the key Incus gives the kind.
fn running_operation(id: &str, place: &Place) -> Value {
    let name = &place.name;
    let parent = &place.parent;
    let (key, path) = match place.kind.as_str() {
        "project" => ("projects", format!("/1.0/projects/{name}")),
        "instance" => ("instances", format!("/1.0/instances/{name}")),
        "network" => ("networks", format!("/1.0/networks/{name}")),
        "acl" => ("network_acls", format!("/1.0/network-acls/{name}")),
        "profile" => ("profiles", format!("/1.0/profiles/{name}")),
        "zone" => ("network_zones", format!("/1.0/network-zones/{name}")),
        "volume" => (
            "storage_volumes",
            format!("/1.0/storage-pools/{parent}/volumes/custom/{name}"),
        ),
        "bucket" => (
            "storage_buckets",
            format!("/1.0/storage-pools/{parent}/buckets/{name}"),
        ),
        _ => (
            "network_forwards",
            format!("/1.0/networks/{parent}/forwards/{name}"),
        ),
    };
    let url = if place.kind == "project" || place.project == DEFAULT_PROJECT {
        path
    } else {
        format!("{path}?project={}", place.project)
    };
    json!({
        "id": id, "class": "task", "description": "Held by the test", "status": "Running", "status_code": 103,
        "err": "", "resources": { key: [url] }, "metadata": null, "may_cancel": false,
    })
}

impl Drop for FakeIncus {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn accept_loop(listener: &UnixListener, shared: &Arc<Shared>, stop: &AtomicBool) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let shared = Arc::clone(shared);
                thread::spawn(move || serve(stream, &shared));
            }
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    }
}

/// One request as the fake reads it. A head that does not parse has an empty method and is answered 400.
#[derive(Clone)]
struct Request {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn bad() -> Request {
        Request {
            method: String::new(),
            target: String::new(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// The target without its query string.
    fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("")
    }
}

/// One connection: read the request, route it, record it, answer it.
fn serve(mut stream: UnixStream, shared: &Shared) {
    if stream.set_nonblocking(false).is_err()
        || stream.set_read_timeout(Some(IO_TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(IO_TIMEOUT)).is_err()
    {
        return;
    }
    let request = match read_request(&mut stream) {
        Ok(Some(request)) => request,
        Ok(None) => return,
        Err(_) => Request::bad(),
    };
    if let Some((status, body)) = service_response(shared, &request) {
        record(shared, &request, status);
        if std::mem::take(&mut lock(&shared.service).cut_answer) {
            respond_cut(&mut stream, status, &body);
            return;
        }
        let extra = file_headers(shared, &request, status);
        let _ = respond(&mut stream, status, reason(status), &extra, &body);
        drain(&mut stream);
        return;
    }
    if let Some(console) = console_body(shared, &request) {
        record(shared, &request, console.0);
        let _ = respond(&mut stream, console.0, reason(console.0), "", &console.1);
        drain(&mut stream);
        return;
    }
    let fault = if request.method == "GET" {
        take_read_fault(shared, &request.target)
    } else {
        None
    };
    if let Some(ReadFault::Unanswered) = fault {
        // Recorded with no status, as no answer was given.
        record(shared, &request, 0);
        hold_until_hung_up(&mut stream);
        return;
    }
    if let Some(ReadFault::Dropped) = fault {
        record(shared, &request, 0);
        drain(&mut stream);
        return;
    }
    if let Some(ReadFault::Cut) = fault {
        let (status, _, envelope) = handle(shared, &request, None);
        record(shared, &request, status);
        respond_cut(
            &mut stream,
            status,
            &serde_json::to_vec(&envelope).unwrap_or_default(),
        );
        return;
    }
    if request.method == "PATCH" {
        let late = {
            let mut paths = lock(&shared.late_patches);
            paths
                .iter()
                .position(|prefix| request.target.starts_with(prefix))
                .map(|index| paths.remove(index))
                .is_some()
        };
        if late {
            lock(&shared.pending_patches).push(request.clone());
            record(shared, &request, 0);
            return;
        }
        let apply = {
            let mut faults = lock(&shared.dropped_patches);
            faults
                .iter()
                .position(|(prefix, _)| request.target.starts_with(prefix))
                .map(|index| faults.remove(index).1)
        };
        if let Some(apply) = apply {
            if apply {
                handle(shared, &request, None);
            }
            record(shared, &request, 0);
            return;
        }
    }
    let (status, extra, envelope) = handle(shared, &request, fault);
    if request.method == "GET" {
        let pending = {
            let mut pending = lock(&shared.pending_patches);
            pending
                .iter()
                .position(|patch| patch.target == request.target)
                .map(|index| pending.remove(index))
        };
        if let Some(patch) = pending {
            handle(shared, &patch, None);
        }
    }
    record(shared, &request, status);
    let _ = respond(
        &mut stream,
        status,
        reason(status),
        &extra,
        &serde_json::to_vec(&envelope).unwrap_or_default(),
    );
    drain(&mut stream);
}

/// Reads one request: its head through the blank line, then a body of `Content-Length` bytes. A chunked request is refused.
fn read_request(stream: &mut UnixStream) -> io::Result<Option<Request>> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_len = loop {
        if let Some(end) = head_end(&buffer) {
            break end;
        }
        if buffer.len() >= MAX_REQUEST_HEAD {
            return Err(invalid("the request head is too large"));
        }
        match stream.read(&mut chunk) {
            Ok(0) if buffer.is_empty() => return Ok(None),
            Ok(0) => return Err(invalid("the request ended before its head")),
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) && buffer.is_empty() =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
    };
    let head =
        std::str::from_utf8(&buffer[..head_len]).map_err(|_| invalid("the head is not text"))?;
    let mut lines = head
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line));
    let (method, target) =
        parse_request_line(lines.next().unwrap_or("")).ok_or_else(|| invalid("no request line"))?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| invalid("a header without a colon"))?;
        headers.push((name.to_ascii_lowercase(), value.trim().to_string()));
    }
    if headers.iter().any(|(name, _)| name == "transfer-encoding") {
        return Err(invalid("a chunked request is not read"));
    }
    let length = match headers.iter().find(|(name, _)| name == "content-length") {
        Some((_, value)) => value
            .parse::<usize>()
            .map_err(|_| invalid("a content length that is not a number"))?,
        None => 0,
    };
    if length > MAX_REQUEST_BODY {
        return Err(invalid("the request body is too large"));
    }
    let mut body = buffer[head_len..].to_vec();
    while body.len() < length {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Err(invalid("the request ended before its body"));
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(length);
    Ok(Some(Request {
        method: method.to_string(),
        target: target.to_string(),
        headers,
        body,
    }))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

fn record(shared: &Shared, request: &Request, status: u16) {
    if !request.path().ends_with("/exec")
        && !request.path().ends_with("/files")
        && !request.path().contains("/logs/exec-output/")
    {
        lock(&shared.service).calls.push(ServiceRequest {
            method: request.method.clone(),
            path: request.target.clone(),
            headers: request.headers.clone(),
            body: request.body.clone(),
        });
    }
    lock(&shared.requests).push(RecordedRequest {
        method: request.method.clone(),
        path: request.target.clone(),
        status,
    });
    if !request.method.is_empty() && request.method != "GET" {
        lock(&shared.writes).push(WriteRecord {
            method: request.method.clone(),
            path: request.target.clone(),
            status,
            config_keys: config_keys(&request.body),
        });
    }
}

/// The names of the keys in a body's `config` object. Values never leave this function.
fn config_keys(body: &[u8]) -> Vec<String> {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("config")
                .and_then(Value::as_object)
                .map(|config| config.keys().cloned().collect())
        })
        .unwrap_or_default()
}

/// A console-log request's raw `(status, body)`, or `None` for every other route.
fn console_body(shared: &Shared, request: &Request) -> Option<(u16, Vec<u8>)> {
    let Some(Route::Console(address)) = parse(&request.target) else {
        return None;
    };
    // A DELETE clears the log, as Incus does: the next read finds none.
    if request.method == "DELETE" {
        let had = lock(&shared.console)
            .remove(&(address.project, address.name))
            .is_some();
        return Some(if had {
            (200, sync_envelope(json!({})).to_string().into_bytes())
        } else {
            (
                404,
                error_envelope(404, "not found").to_string().into_bytes(),
            )
        });
    }
    if request.method != "GET" {
        return Some((405, Vec::new()));
    }
    let body = lock(&shared.console)
        .get(&(address.project, address.name))
        .cloned();
    match body {
        Some(text) => Some((200, text.into_bytes())),
        None => Some((404, Vec::new())),
    }
}

/// What the fake does to a read it was told to answer badly.
#[derive(Debug, Clone)]
enum ReadFault {
    /// A normal read, used to place later faults at a particular read boundary.
    Pass,
    /// A success envelope with the supplied metadata, including wrong-typed bodies.
    Metadata(Value),
    /// It answers with this status and an error envelope.
    Status(u16),
    /// It never answers, and lets go of the request once the client has hung up.
    Unanswered,
    /// It waits this long, then answers as usual.
    Slow(Duration),
    /// It closes the connection without an answer, as a connection that was reset.
    Dropped,
    /// It sends the head of its usual answer and half of the body, then closes the connection.
    Cut,
}

/// Sends an answer's head, which names the whole body's length, and the first half of the body, then closes.
fn respond_cut(stream: &mut UnixStream, status: u16, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reason(status),
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&body[..body.len() / 2]);
    let _ = stream.flush();
    drain(stream);
}

/// The fault a GET of `target` meets, when one is left for it. One read is taken from the first fault that matches.
fn take_read_fault(shared: &Shared, target: &str) -> Option<ReadFault> {
    let mut faults = lock(&shared.read_faults);
    let index = faults
        .iter()
        .position(|(prefix, left, _)| *left > 0 && target.starts_with(prefix.as_str()))?;
    faults[index].1 -= 1;
    Some(faults[index].2.clone())
}

/// Reads from the client until it hangs up, or for a minute at most, and answers nothing.
fn hold_until_hung_up(stream: &mut UnixStream) {
    let until = Instant::now() + Duration::from_secs(60);
    let mut chunk = [0u8; 512];
    while Instant::now() < until {
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return,
        }
    }
}

/// The status, the extra header lines and the envelope for one request. `fault` is the read fault this request met.
fn handle(shared: &Shared, request: &Request, fault: Option<ReadFault>) -> (u16, String, Value) {
    if request.method.is_empty() {
        return (400, String::new(), error_envelope(400, "bad request"));
    }
    if request.method == "GET" {
        match fault {
            Some(ReadFault::Status(status)) => {
                return (
                    status,
                    String::new(),
                    error_envelope(status, "the fake was told to fail this read"),
                );
            }
            Some(ReadFault::Metadata(metadata)) => return sync(metadata),
            Some(ReadFault::Slow(delay)) => std::thread::sleep(delay),
            Some(ReadFault::Pass | ReadFault::Unanswered | ReadFault::Dropped | ReadFault::Cut)
            | None => {}
        }
    }
    let route = parse(&request.target);
    let allowed: &[&str] = route.as_ref().map_or(&["GET"][..], Route::methods);
    let method = request.method.as_str();
    if let (Some(Route::OperationWait(id)), "GET") = (&route, method) {
        if lock(&shared.waits_ended).contains(id) {
            return (404, String::new(), error_envelope(404, "not found"));
        }
        hold_wait(shared, id, &request.target);
    }
    match route {
        Some(route) if allowed.contains(&method) => dispatch(shared, request, route),
        _ if method == "GET" => (404, String::new(), error_envelope(404, "not found")),
        _ => (
            405,
            format!("Allow: {}\r\n", allowed.join(", ")),
            error_envelope(405, "method not allowed"),
        ),
    }
}

/// Holds a wait while its operation runs, for the `timeout` the wait names, at most [`MAX_WAIT_HOLD`]. The store is not locked
/// while the wait is held, so the test can end the operation meanwhile.
fn hold_wait(shared: &Shared, id: &str, target: &str) {
    let timeout = target
        .split_once('?')
        .and_then(|(_, query)| query_param(query, "timeout"))
        .and_then(|value| value.parse::<u64>().ok())
        .map_or(MAX_WAIT_HOLD, |seconds| {
            Duration::from_secs(seconds).min(MAX_WAIT_HOLD)
        });
    let started = Instant::now();
    loop {
        // A held operation whose time has come ends now, as it would have by itself.
        let due = lock(&shared.store)
            .held
            .get(id)
            .and_then(|held| held.ends.as_ref())
            .filter(|(at, _)| Instant::now() >= *at)
            .map(|(_, failure)| failure.clone());
        if let Some(failure) = due {
            end_held(shared, &OpId(id.to_string()), failure.as_deref());
        }
        let running = lock(&shared.store)
            .operations
            .get(id)
            .and_then(|operation| operation.get("status_code"))
            .and_then(Value::as_u64)
            .is_some_and(|code| (100..200).contains(&code));
        if !running || started.elapsed() >= timeout {
            return;
        }
        thread::sleep(WAIT_POLL);
    }
}

/// The route for a target, or `None` when no route serves it.
fn parse(target: &str) -> Option<Route> {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if query.is_empty() {
        match path {
            "/os/1.0/system/network" => return Some(Route::OsNetwork),
            "/os/1.0" => return Some(Route::OsRoot),
            "/os/1.0/system/update" => return Some(Route::OsUpdate),
            "/os/1.0/system/update/:check" => return Some(Route::OsUpdateCheck),
            "/os/1.0/system/update/:retry" => return Some(Route::OsUpdateRetry),
            "/os/1.0/system/:reboot" => return Some(Route::OsSystemReboot),
            _ => {}
        }
    }
    let rest = path.strip_prefix("/1.0")?;
    let segments: Vec<&str> = if rest.is_empty() {
        Vec::new()
    } else {
        rest.strip_prefix('/')?.split('/').collect()
    };
    let project = query_param(query, "project").unwrap_or(DEFAULT_PROJECT);
    let address = |kind: &'static str, parent: &str, name: &str| Address {
        kind,
        project: project.to_string(),
        parent: parent.to_string(),
        name: name.to_string(),
    };
    let route = match segments.as_slice() {
        [] if query.is_empty() => Route::Server,
        ["resources"] if query.is_empty() => Route::Resources,
        ["projects"] if query == "recursion=1" => Route::ListProjects,
        ["projects"] => Route::Collection(Address {
            kind: "project",
            project: String::new(),
            parent: String::new(),
            name: String::new(),
        }),
        ["projects", name] => Route::Object(Address {
            kind: "project",
            project: (*name).to_string(),
            parent: String::new(),
            name: (*name).to_string(),
        }),
        ["instances"] if query == "all-projects=true&recursion=1" => Route::ListInstances,
        ["instances"] if query == "all-projects=true&recursion=2" => Route::ListInstancesWithState,
        ["instances"] if query_param(query, "recursion") == Some("2") => {
            Route::ProjectInstancesWithState(project.into())
        }
        ["instances"] if query_param(query, "recursion") == Some("1") => {
            Route::ProjectInstances(project.into())
        }
        ["instances"] => Route::Collection(address("instance", "", "")),
        ["instances", name] => Route::Object(address("instance", "", name)),
        ["instances", name, "state"] => Route::InstanceState(address("instance", "", name)),
        ["instances", name, "rebuild"] => Route::InstanceRebuild(address("instance", "", name)),
        ["instances", name, "console"] => Route::Console(address("instance", "", name)),
        ["instances", name, "snapshots"] => Route::InstanceSnapshots(address("snapshot", name, "")),
        ["instances", name, "snapshots", snapshot] => {
            Route::Object(address("snapshot", name, snapshot))
        }
        ["instances", name, "backups"] => Route::InstanceBackups(address("backup", name, "")),
        ["networks", name, "leases"] => Route::NetworkLeases((*name).to_string()),
        ["networks"] if query == "recursion=1" => Route::HostInterfaces,
        ["networks"] if query == "all-projects=true&recursion=1" => Route::ListNetworks,
        ["networks"] => Route::Collection(address("network", "", "")),
        ["networks", name, "state"] if query.is_empty() => {
            Route::HostInterfaceState((*name).to_string())
        }
        ["networks", name] => Route::Object(address("network", "", name)),
        ["networks", network, "forwards"] => Route::Collection(address("forward", network, "")),
        ["networks", network, "forwards", name] => Route::Object(address("forward", network, name)),
        ["network-acls"] if query == "all-projects=true&recursion=1" => Route::ListAcls,
        ["network-acls"] => Route::Collection(address("acl", "", "")),
        ["network-acls", name] => Route::Object(address("acl", "", name)),
        ["profiles"] => Route::Collection(address("profile", "", "")),
        ["profiles", name] => Route::Object(address("profile", "", name)),
        ["network-zones"] => Route::Collection(address("zone", "", "")),
        ["network-zones", name] => Route::Object(address("zone", "", name)),
        ["images"] if query_param(query, "recursion") == Some("1") => {
            Route::ListImages(project.to_string())
        }
        ["images", "aliases"] => Route::ImageAliases(project.into(), None),
        ["images", "aliases", name] => Route::ImageAliases(project.into(), Some((*name).into())),
        ["images", fingerprint] => Route::Object(address("image", "", fingerprint)),
        ["images"] => Route::Collection(address("image", "", "")),
        ["storage-pools"] if query == "recursion=1" => Route::ListPools,
        ["storage-pools", pool] if query.is_empty() => Route::PoolObject((*pool).to_string()),
        ["storage-pools", pool, "resources"] if query.is_empty() => {
            Route::PoolResources((*pool).to_string())
        }
        [
            "storage-pools",
            _,
            "volumes",
            "virtual-machine",
            name,
            "state",
        ] => Route::VmVolumeState(address("instance", "", name)),
        ["storage-pools", pool, "volumes", "custom"] => {
            Route::Collection(address("volume", pool, ""))
        }
        ["storage-pools", pool, "volumes", "custom", name] => {
            Route::Object(address("volume", pool, name))
        }
        [
            "storage-pools",
            pool,
            "volumes",
            "custom",
            name,
            "snapshots",
        ] => Route::VolumeSnapshots(address("volume-snapshot", &format!("{pool}/{name}"), "")),
        [
            "storage-pools",
            pool,
            "volumes",
            "custom",
            name,
            "snapshots",
            snapshot,
        ] => Route::Object(address(
            "volume-snapshot",
            &format!("{pool}/{name}"),
            snapshot,
        )),
        ["storage-pools", pool, "buckets"] => Route::Collection(address("bucket", pool, "")),
        ["storage-pools", pool, "buckets", name] => Route::Object(address("bucket", pool, name)),
        ["operations"] if query == "all-projects=true&recursion=1" => Route::ListOperations,
        ["operations", id] => Route::Operation((*id).to_string()),
        ["operations", id, "wait"] => Route::OperationWait((*id).to_string()),
        _ => return None,
    };
    Some(route)
}

/// The value of `key` in a query string, when it is present.
fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(key)?.strip_prefix('='))
}

fn dispatch(shared: &Shared, request: &Request, route: Route) -> (u16, String, Value) {
    let mut guard = lock(&shared.store);
    let store: &mut Store = &mut guard;
    let route = match route {
        Route::Collection(address) => Route::Collection(store.served_from(address)),
        Route::Object(address) => Route::Object(store.served_from(address)),
        other => other,
    };
    if let Route::Object(address) = &route
        && address.kind == "image"
    {
        images::race(shared, store, request, address);
    }
    match (request.method.as_str(), route) {
        (_, Route::ImageAliases(project, name)) => {
            images::aliases(shared, store, request, &project, name.as_deref())
        }
        ("POST", Route::Collection(address)) if address.kind == "image" => {
            images::copy(shared, store, request, &address)
        }
        ("GET", Route::Server) => sync(store.server.clone()),
        ("GET", Route::Resources) => match lock(&shared.resources).clone() {
            Some(document) => sync(document),
            None => (404, String::new(), error_envelope(404, "not found")),
        },
        ("GET", Route::ListProjects) => sync(Value::Array(store.bodies("project"))),
        ("GET", Route::ListImages(project)) => match store.image_store(&project) {
            Some(home) => sync(Value::Array(
                store
                    .objects
                    .iter()
                    .filter(|object| object.kind == "image" && object.project == home)
                    .map(|object| object.body.clone())
                    .collect(),
            )),
            None => (
                404,
                String::new(),
                error_envelope(404, "the project is not found"),
            ),
        },
        ("GET", Route::ListInstances) => sync(Value::Array(store.bodies("instance"))),
        ("GET", Route::ListNetworks) => sync(Value::Array(
            store
                .objects
                .iter()
                .filter(|object| object.kind == "network")
                .map(|object| {
                    let mut body = object.body.clone();
                    body["project"] = json!(object.project);
                    body
                })
                .collect(),
        )),
        ("GET", Route::ListAcls) => sync(Value::Array(
            store
                .objects
                .iter()
                .filter(|object| object.kind == "acl")
                .map(|object| {
                    let mut body = object.body.clone();
                    body["project"] = json!(object.project);
                    body
                })
                .collect(),
        )),
        ("GET", Route::ListInstancesWithState) => sync(Value::Array(store.instances_with_state())),
        ("GET", Route::ProjectInstancesWithState(project)) => {
            if project != "default"
                && !store
                    .objects
                    .iter()
                    .any(|object| object.kind == "project" && object.name == project)
            {
                (
                    404,
                    String::new(),
                    error_envelope(404, "the project is not found"),
                )
            } else {
                sync(Value::Array(
                    store
                        .instances_with_state()
                        .into_iter()
                        .filter(|row| row["project"] == project)
                        .collect(),
                ))
            }
        }
        ("GET", Route::ProjectInstances(project)) => {
            if project != "default"
                && !store
                    .objects
                    .iter()
                    .any(|object| object.kind == "project" && object.name == project)
            {
                (
                    404,
                    String::new(),
                    error_envelope(404, "the project is not found"),
                )
            } else {
                sync(Value::Array(
                    store
                        .bodies("instance")
                        .into_iter()
                        .filter(|row| row["project"] == project)
                        .collect(),
                ))
            }
        }
        ("GET", Route::HostInterfaces) => {
            let interfaces = lock(&shared.host_interfaces);
            // IncusOS lists only the networks Incus manages; any other host lists its own interfaces unmanaged.
            let managed = lock(&shared.os_network).is_some();
            sync(Value::Array(
                interfaces
                    .iter()
                    .map(|(name, _)| json!({ "name": name, "managed": managed, "type": if managed { "bridge" } else { "broadcast" } }))
                    .collect(),
            ))
        }
        ("GET", Route::OsNetwork) => match lock(&shared.os_network).clone() {
            Some(body) => sync(body),
            None => (404, String::new(), error_envelope(404, "not found")),
        },
        ("GET", Route::OsRoot) => match lock(&shared.os_update).os.clone() {
            Some(body) => sync(body),
            None => (404, String::new(), error_envelope(404, "not found")),
        },
        ("GET", Route::OsUpdate) => match lock(&shared.os_update).update.clone() {
            Some(body) => sync(body),
            None => (404, String::new(), error_envelope(404, "not found")),
        },
        ("POST", Route::OsUpdateCheck) => {
            let mut os = lock(&shared.os_update);
            if os.update.is_none() {
                return (404, String::new(), error_envelope(404, "not found"));
            }
            let body = if request.body.is_empty() {
                json!({})
            } else {
                match serde_json::from_slice::<Value>(&request.body) {
                    Ok(v) if v.is_object() => v,
                    _ => return (400, String::new(), error_envelope(400, "invalid JSON body")),
                }
            };
            os.calls.push(OsUpdateCall {
                endpoint: "/os/1.0/system/update/:check".to_string(),
                body,
            });
            if let Some((code, msg)) = os.check_error.clone() {
                return (code, String::new(), error_envelope(code, &msg));
            }
            if let Some(next) = os.after_check.clone() {
                os.update = Some(next);
            }
            sync(json!({}))
        }
        ("POST", Route::OsUpdateRetry) => {
            let mut os = lock(&shared.os_update);
            if os.update.is_none() {
                return (404, String::new(), error_envelope(404, "not found"));
            }
            let body = match serde_json::from_slice::<Value>(&request.body) {
                Ok(v) if v.is_object() => v,
                _ => return (400, String::new(), error_envelope(400, "invalid JSON body")),
            };
            let version = match body.get("version").and_then(Value::as_str) {
                Some(v) if !v.is_empty() => v.to_string(),
                _ => {
                    return (
                        400,
                        String::new(),
                        error_envelope(400, "version is required"),
                    );
                }
            };
            os.calls.push(OsUpdateCall {
                endpoint: "/os/1.0/system/update/:retry".to_string(),
                body,
            });
            if let Some((code, msg)) = os.retry_error.clone() {
                return (code, String::new(), error_envelope(code, &msg));
            }
            if let Some(next) = os.after_retry.clone() {
                os.update = Some(next);
            } else if let Some(update) = os.update.as_mut() {
                let removed = update
                    .pointer_mut("/state/health/failed_versions")
                    .and_then(Value::as_object_mut)
                    .and_then(|map| map.remove(&version))
                    .is_some();
                if !removed {
                    return (
                        400,
                        String::new(),
                        error_envelope(400, "version is not marked failed"),
                    );
                }
            }
            sync(json!({}))
        }
        ("POST", Route::OsSystemReboot) => {
            let mut os = lock(&shared.os_update);
            if os.update.is_none() {
                return (404, String::new(), error_envelope(404, "not found"));
            }
            let body = if request.body.is_empty() {
                json!({})
            } else {
                match serde_json::from_slice::<Value>(&request.body) {
                    Ok(v) if v.is_object() => v,
                    _ => return (400, String::new(), error_envelope(400, "invalid JSON body")),
                }
            };
            if let Some(next_boot) = body.get("next_boot_version") {
                match next_boot.as_str() {
                    Some("" | "newest" | "oldest" | "current") => {}
                    _ => {
                        return (
                            400,
                            String::new(),
                            error_envelope(400, "invalid next_boot_version"),
                        );
                    }
                }
            }
            os.calls.push(OsUpdateCall {
                endpoint: "/os/1.0/system/:reboot".to_string(),
                body,
            });
            if let Some((code, msg)) = os.reboot_error.clone() {
                return (code, String::new(), error_envelope(code, &msg));
            }
            sync(json!({}))
        }
        ("GET", Route::HostInterfaceState(name)) => {
            let interfaces = lock(&shared.host_interfaces);
            match interfaces.iter().find(|(listed, _)| *listed == name) {
                Some((_, addresses)) => {
                    let netmasks = lock(&shared.host_netmasks);
                    sync(json!({
                        "addresses": addresses
                            .iter()
                            .map(|address| {
                                let mut row = json!({
                                    "family": if address.is_ipv4() { "inet" } else { "inet6" },
                                    "address": address.to_string(),
                                });
                                if let Some(length) = netmasks.get(address) {
                                    row["netmask"] = json!(length.to_string());
                                }
                                row
                            })
                            .collect::<Vec<Value>>(),
                    }))
                }
                None => (404, String::new(), error_envelope(404, "not found")),
            }
        }
        ("GET", Route::ListPools) => sync(Value::Array(
            store
                .pools
                .iter()
                .map(|(name, _)| json!({ "name": name }))
                .collect(),
        )),
        ("GET", Route::VmVolumeState(address)) => {
            let Some(index) = store.find(&address) else {
                return (404, String::new(), error_envelope(404, "not found"));
            };
            let body = &store.objects[index].body;
            let root = body
                .get("expanded_devices")
                .or_else(|| body.get("devices"))
                .and_then(Value::as_object)
                .and_then(|devices| {
                    devices.values().find(|device| {
                        device.get("type").and_then(Value::as_str) == Some("disk")
                            && device.get("path").and_then(Value::as_str) == Some("/")
                    })
                })
                .and_then(|device| device.get("size")?.as_str())
                .and_then(size_bytes);
            sync(json!({ "usage": { "used": 0, "total": root.unwrap_or(10 << 30) } }))
        }
        ("GET", Route::PoolResources(pool)) => {
            match store.pools.iter().find(|(name, _)| *name == pool) {
                Some((_, resources)) => sync(resources.clone()),
                None => (404, String::new(), error_envelope(404, "not found")),
            }
        }
        ("GET", Route::PoolObject(pool)) => {
            if store.pools.iter().any(|(name, _)| *name == pool) {
                let driver = lock(&shared.pool_drivers)
                    .get(&pool)
                    .cloned()
                    .unwrap_or_else(|| "dir".to_string());
                let config = lock(&shared.pool_configs)
                    .get(&pool)
                    .cloned()
                    .unwrap_or_default();
                sync(
                    json!({ "name": pool, "driver": driver, "status": "Created", "config": config }),
                )
            } else {
                (404, String::new(), error_envelope(404, "not found"))
            }
        }
        ("GET", Route::ListOperations) => {
            if shared.operations_unreadable.load(Ordering::SeqCst) {
                return (
                    500,
                    String::new(),
                    error_envelope(500, "the operations cannot be listed"),
                );
            }
            let mut groups = Map::new();
            for operation in store.operations.values() {
                let status = operation
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if let Value::Array(list) = groups.entry(status).or_insert_with(|| json!([])) {
                    list.push(operation.clone());
                }
            }
            sync(Value::Object(groups))
        }
        ("GET", Route::Operation(id) | Route::OperationWait(id))
            if lock(&shared.migration).lingering.contains_key(&id) =>
        {
            let mut migration = lock(&shared.migration);
            let ended = match migration.lingering.get_mut(&id) {
                Some((reads, _, _)) if *reads > 1 => {
                    *reads -= 1;
                    None
                }
                _ => migration
                    .lingering
                    .remove(&id)
                    .map(|(_, message, _)| message),
            };
            drop(migration);
            if let (Some(message), Some(operation)) = (ended, store.operations.get_mut(&id)) {
                operation["status"] = json!("Failure");
                operation["status_code"] = json!(400);
                operation["err"] = json!(message);
            }
            match store.operations.get(&id) {
                Some(operation) => sync(operation.clone()),
                None => (404, String::new(), error_envelope(404, "not found")),
            }
        }
        ("GET", Route::Operation(id) | Route::OperationWait(id)) => match store.operations.get(&id)
        {
            Some(operation) => sync(operation.clone()),
            None => (404, String::new(), error_envelope(404, "not found")),
        },
        ("GET", Route::Object(address)) => match store.find(&address) {
            Some(index) => {
                // A program armed to exit by itself does so at the read its plan names.
                if address.kind == "instance" {
                    let key = (address.project.clone(), address.name.clone());
                    let mut exits = lock(&shared.exits);
                    let left = exits.get(&key).map(|(reads, _)| *reads);
                    if left == Some(0) {
                        if let Some((_, output)) = exits.remove(&key) {
                            lock(&shared.console).insert(key.clone(), output);
                        }
                        if let Some(body) = store.objects[index].body.as_object_mut() {
                            body.insert("status".to_string(), json!("Stopped"));
                        }
                    } else if let Some((reads, _)) = exits.get_mut(&key) {
                        *reads -= 1;
                    }
                    let mut starts = lock(&shared.outside_starts);
                    match starts.get_mut(&key) {
                        Some(0) => {
                            starts.remove(&key);
                            if let Some(body) = store.objects[index].body.as_object_mut() {
                                body.insert("status".to_string(), json!("Running"));
                            }
                        }
                        Some(reads) => *reads -= 1,
                        None => {}
                    }
                }
                let mut body = store.objects[index].body.clone();
                // A custom volume that an instance mounts names it, as Incus's `used_by` does. The list is not part of
                // the ETag, which covers the object's own fields.
                let etag = etag_of(&body);
                if address.kind == "volume" {
                    let (pool, name) = (&store.objects[index].parent, &store.objects[index].name);
                    let users: Vec<Value> = store
                        .objects
                        .iter()
                        .filter(|object| object.kind == "instance")
                        .filter(|object| {
                            ["devices", "expanded_devices"].iter().any(|key| {
                                object.body[*key].as_object().is_some_and(|devices| {
                                    devices.values().any(|device| {
                                        device["type"] == "disk"
                                            && device["pool"].as_str() == Some(pool)
                                            && device["source"].as_str() == Some(name)
                                    })
                                })
                            })
                        })
                        .map(|object| {
                            json!(format!(
                                "/1.0/instances/{}?project={}",
                                object.name, object.project
                            ))
                        })
                        .collect();
                    if !users.is_empty() {
                        body["used_by"] = Value::Array(users);
                    }
                }
                let extra = format!("ETag: {etag}\r\n");
                (200, extra, sync_envelope(body))
            }
            None => (404, String::new(), error_envelope(404, "not found")),
        },
        ("GET", Route::NetworkLeases(network)) => sync(Value::Array(
            store
                .leases
                .iter()
                .filter(|lease| lease.network == network)
                .map(|lease| {
                    json!({
                        "hwaddr": lease.hwaddr, "address": lease.address,
                        "type": if lease.fixed { "static" } else { "dynamic" },
                    })
                })
                .collect(),
        )),
        ("GET", Route::InstanceState(address)) => instance_state(store, &address),
        ("PUT", Route::InstanceState(address)) => change_state(shared, store, request, &address),
        ("POST", Route::InstanceRebuild(address)) => rebuild(shared, store, request, &address),
        ("GET", Route::InstanceSnapshots(address) | Route::InstanceBackups(address)) => {
            let recursion = request
                .target
                .split_once('?')
                .and_then(|(_, query)| query_param(query, "recursion"))
                .and_then(|level| level.parse::<u8>().ok())
                .unwrap_or_default();
            let names_only = address.kind == "snapshot" && recursion == 0;
            sync(Value::Array(
                store
                    .objects
                    .iter()
                    .filter(|object| {
                        object.kind == address.kind
                            && object.project == address.project
                            && object.parent == address.parent
                    })
                    .map(|object| {
                        if !names_only {
                            return object.body.clone();
                        }
                        let path =
                            format!("/1.0/instances/{}/snapshots/{}", object.parent, object.name);
                        if object.project == DEFAULT_PROJECT {
                            json!(path)
                        } else {
                            json!(format!("{path}?project={}", object.project))
                        }
                    })
                    .collect(),
            ))
        }
        ("GET", Route::VolumeSnapshots(address)) => sync(Value::Array(
            store
                .objects
                .iter()
                .filter(|object| {
                    object.kind == address.kind
                        && object.project == address.project
                        && object.parent == address.parent
                })
                .map(|object| object.body.clone())
                .collect(),
        )),
        ("POST", Route::InstanceSnapshots(address)) => {
            snapshot_or_backup(shared, store, request, &address, "snapshot")
        }
        ("POST", Route::InstanceBackups(address)) => {
            snapshot_or_backup(shared, store, request, &address, "backup")
        }
        ("POST", Route::VolumeSnapshots(address)) => {
            volume_snapshot(shared, store, request, &address)
        }
        ("PUT", Route::Object(address)) if address.kind == "volume" => {
            restore_volume(shared, store, request, &address)
        }
        ("POST", Route::Object(address)) if address.kind == "volume" => {
            match serde_json::from_slice::<Value>(&request.body) {
                Ok(Value::Object(sent)) if sent.get("migration") == Some(&json!(true)) => {
                    push(shared, store, &address, &sent)
                }
                _ => (
                    400,
                    String::new(),
                    error_envelope(400, "the fake takes only a migration push of a volume"),
                ),
            }
        }
        ("POST", Route::Object(address)) => move_instance(shared, store, request, &address),
        ("POST", Route::Collection(address)) => create(shared, store, request, &address),
        ("PATCH", Route::Object(address)) => patch(shared, store, request, &address),
        ("PUT", Route::Object(address)) => put(shared, store, request, &address),
        ("DELETE", Route::Object(address)) => delete(shared, store, &address),
        _ => (
            405,
            String::new(),
            error_envelope(405, "method not allowed"),
        ),
    }
}

impl Store {
    /// The address a network, a forward or an ACL is served at. Incus serves a project that does not enable `features.networks`
    /// the networks and the ACLs of the default project, so such an address is moved there. An address whose project does not exist is kept, and
    /// answers as Incus answers a missing project.
    fn served_from(&self, mut address: Address) -> Address {
        if address.kind == "image" {
            if let Some(home) = self.image_store(&address.project) {
                address.project = home;
            }
            return address;
        }
        if !matches!(address.kind, "network" | "forward" | "acl")
            || address.project == DEFAULT_PROJECT
        {
            return address;
        }
        let Some(project) = self
            .objects
            .iter()
            .find(|object| object.kind == "project" && object.project == address.project)
        else {
            return address;
        };
        let enables = project
            .body
            .get("config")
            .and_then(|config| config.get("features.networks"))
            .and_then(Value::as_str)
            == Some("true");
        if !enables {
            address.project = DEFAULT_PROJECT.to_string();
        }
        address
    }

    /// The project whose image store `project` reads: its own when its config sets `features.images` to `"true"`, and the default
    /// project's otherwise. `None` when the project does not exist.
    fn image_store(&self, project: &str) -> Option<String> {
        if project == DEFAULT_PROJECT {
            return Some(DEFAULT_PROJECT.to_string());
        }
        let config = self
            .objects
            .iter()
            .find(|object| object.kind == "project" && object.project == project)?
            .body
            .get("config")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let own = config.get("features.images").and_then(Value::as_str) == Some("true");
        Some(if own { project } else { DEFAULT_PROJECT }.to_string())
    }

    /// Puts an image in the store `project` reads, unless one with that fingerprint is there already, and returns the fingerprint.
    fn put_image(
        &mut self,
        project: &str,
        fingerprint: String,
        alias: &str,
        cached: bool,
    ) -> String {
        self.put_image_from(project, fingerprint, alias, cached, None)
    }

    /// [`Store::put_image`], with the server a fetched image came from: Incus keeps it, and the alias it was asked
    /// for, in the image's own record.
    fn put_image_from(
        &mut self,
        project: &str,
        fingerprint: String,
        alias: &str,
        cached: bool,
        server: Option<&str>,
    ) -> String {
        let home = self
            .image_store(project)
            .unwrap_or_else(|| project.to_string());
        let held = self.objects.iter().any(|object| {
            object.kind == "image" && object.project == home && object.name == fingerprint
        });
        if !held {
            let aliases = if cached {
                json!([])
            } else {
                json!([{ "name": alias }])
            };
            self.objects.push(Stored {
                kind: "image".to_string(),
                project: home.clone(),
                name: fingerprint.clone(),
                parent: String::new(),
                body: json!({
                    "fingerprint": fingerprint, "project": home, "cached": cached,
                    "aliases": aliases, "type": "container",
                    "auto_update": cached,
                    "update_source": server.map(|server| json!({ "server": server, "alias": alias, "protocol": "oci" })),
                }),
            });
        }
        fingerprint
    }

    /// The project's own config, when the project exists.
    fn project_config(&self, name: &str) -> Option<&Map<String, Value>> {
        self.objects
            .iter()
            .find(|object| object.kind == "project" && object.project == name)
            .and_then(|object| object.body.get("config"))
            .and_then(Value::as_object)
    }

    /// Why a restricted project refuses `config`: a `raw.*` key, set to anything, while
    /// `restricted.containers.lowlevel` is not `allow` (Incus: `Use of low-level config "raw.lxc" ... is forbidden`).
    /// A project that is not restricted, or a key that is being removed, refuses nothing.
    fn restricted_low_level(&self, project: &str, config: &Map<String, Value>) -> Option<String> {
        let held = self.project_config(project)?;
        if held.get("restricted").and_then(Value::as_str) != Some("true")
            || held
                .get("restricted.containers.lowlevel")
                .and_then(Value::as_str)
                == Some("allow")
        {
            return None;
        }
        config
            .iter()
            .find(|(key, value)| {
                key.starts_with("raw.") && value.as_str().is_some_and(|value| !value.is_empty())
            })
            .map(|(key, _)| format!("Use of low-level config {key:?} is forbidden"))
    }

    /// The reason an instance body is refused by its project's restriction: a NIC names a network the project's
    /// `restricted.networks.access` does not list (an unset grant lists every network), or names no managed network
    /// while `restricted.devices.nic` is not `allow`.
    /// A project that is not restricted lists nothing and refuses nothing.
    fn restricted_nic(&self, project: &str, body: &Map<String, Value>) -> Option<&'static str> {
        let config = self.project_config(project)?;
        if config.get("restricted").and_then(Value::as_str) != Some("true") {
            return None;
        }
        // An unset or empty grant admits every network, as Incus's `NetworkAllowed` does.
        let granted: Option<Vec<&str>> = config
            .get("restricted.networks.access")
            .and_then(Value::as_str)
            .filter(|grant| !grant.is_empty())
            .map(|grant| grant.split(',').map(str::trim).collect());
        let devices = body.get("devices").and_then(Value::as_object)?;
        let nics = || {
            devices
                .values()
                .filter(|device| device.get("type").and_then(Value::as_str) == Some("nic"))
        };
        // A NIC that names no managed network (a host bridge as `parent`, say) needs `restricted.devices.nic=allow`:
        // Incus's default, `managed`, refuses it (`checkRestrictions`).
        if config.get("restricted.devices.nic").and_then(Value::as_str) != Some("allow")
            && nics().any(|device| device.get("network").and_then(Value::as_str).is_none())
        {
            return Some("Project restricted: only managed network devices are allowed");
        }
        let refused = nics().any(|device| {
            device
                .get("network")
                .and_then(Value::as_str)
                .is_some_and(|network| {
                    granted
                        .as_ref()
                        .is_some_and(|granted| !granted.contains(&network))
                })
        });
        refused.then_some("the project may not use the network")
    }

    fn find(&self, address: &Address) -> Option<usize> {
        self.objects.iter().position(|object| {
            object.kind == address.kind
                && object.project == address.project
                && object.parent == address.parent
                && object.name == address.name
        })
    }

    fn bodies(&self, kind: &str) -> Vec<Value> {
        self.objects
            .iter()
            .filter(|object| object.kind == kind)
            .map(|object| object.body.clone())
            .collect()
    }

    /// Whether the instance `name` in `project` is held.
    fn instance_held(&self, project: &str, name: &str) -> bool {
        self.objects.iter().any(|object| {
            object.kind == "instance" && object.project == project && object.name == name
        })
    }

    /// Every instance, as the `recursion=2` listing serves it: its body and a `state`. A running or frozen instance's `state` holds its
    /// usage, which is zero until a test sets it; a stopped instance's `state` is an object of zeros, as Incus 7.5.1 answers.
    fn instances_with_state(&self) -> Vec<Value> {
        self.objects
            .iter()
            .filter(|object| object.kind == "instance")
            .map(|object| {
                let mut body = object.body.clone();
                let (cpu_ns, memory) = if text_of(&body, "status") != "Stopped" {
                    self.usage
                        .get(&(object.project.clone(), object.name.clone()))
                        .copied()
                        .unwrap_or((0, 0))
                } else {
                    (0, 0)
                };
                let mut state =
                    json!({ "cpu": { "usage": cpu_ns }, "memory": { "usage": memory } });
                if text_of(&body, "status") == "Running"
                    && let Some(network) = self
                        .live
                        .get(&(object.project.clone(), object.name.clone()))
                {
                    state["network"] = network.clone();
                }
                if let Some(map) = body.as_object_mut() {
                    map.insert("state".to_string(), state);
                }
                body
            })
            .collect()
    }
}

/// How a node's liblxc splits `lxc.execute.cmd` (or `lxc.init.cmd`) into the argument list a container's init gets.
/// Incus 7.6 is built against either, and the fake starts an instance as a node with the one
/// [`FakeIncus::set_lxc_split`] chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LxcSplit {
    /// liblxc 5.0 and older, 4.0 among them (`split_init_cmd`, `strtok_r` on `" "`): on single spaces alone, every
    /// quote kept inside its word. The fake's default, since an entrypoint that starts here starts on 6.0 too.
    #[default]
    Spaces,
    /// liblxc 6.0 and later (`lxc_string_split_quoted`): on whitespace, and a word that starts with `'` or `"` runs to
    /// the same quote, which is dropped, with no escapes. A quote later in a word is a plain character.
    Quoted,
}

/// The whitespace `lxcEncodeCmd` quotes a word for, and what C's `isspace` is in liblxc's quoted split.
const LXC_WHITESPACE: [char; 6] = [' ', '\t', '\n', '\u{b}', '\u{c}', '\r'];

/// The argument list Incus means by an `oci.entrypoint`: the value split as go-shellquote's `Split` does it. Words
/// part at spaces, tabs and line breaks; `'...'` is literal; in `"..."` a backslash escapes only `$`, a backtick,
/// `"`, `\` and a line break, and stays before anything else; outside quotes a backslash escapes the next character.
/// A backslash before a line break goes with it. An unterminated quote or escape is an error, as in go-shellquote.
pub fn oci_entrypoint_args(entrypoint: &str) -> Result<Vec<String>, String> {
    let chars: Vec<char> = entrypoint.chars().collect();
    let separator = |c: char| matches!(c, ' ' | '\t' | '\n');
    let mut words = Vec::new();
    let mut at = 0;
    loop {
        match (chars.get(at), chars.get(at + 1)) {
            (None, _) => return Ok(words),
            (Some(&c), _) if separator(c) => at += 1,
            (Some('\\'), None) => return Err("Unterminated backslash-escape".to_string()),
            (Some('\\'), Some('\n')) => at += 2,
            _ => {
                let mut word = String::new();
                while let Some(&c) = chars.get(at) {
                    at += 1;
                    match c {
                        c if separator(c) => break,
                        '\'' => {
                            let close = chars[at..]
                                .iter()
                                .position(|&c| c == '\'')
                                .ok_or("Unterminated single-quoted string")?;
                            word.extend(&chars[at..at + close]);
                            at += close + 1;
                        }
                        '"' => loop {
                            let Some(&c) = chars.get(at) else {
                                return Err("Unterminated double-quoted string".to_string());
                            };
                            at += 1;
                            match (c, chars.get(at)) {
                                ('"', _) => break,
                                ('\\', Some('\n')) => at += 1,
                                ('\\', Some(&escaped @ ('$' | '`' | '"' | '\\'))) => {
                                    word.push(escaped);
                                    at += 1;
                                }
                                (c, _) => word.push(c),
                            }
                        },
                        '\\' => match chars.get(at) {
                            None => return Err("Unterminated backslash-escape".to_string()),
                            Some('\n') => at += 1,
                            Some(&escaped) => {
                                word.push(escaped);
                                at += 1;
                            }
                        },
                        c => word.push(c),
                    }
                }
                words.push(word);
            }
        }
    }
}

/// The argument list a container's init gets from its `oci.entrypoint` on a node whose liblxc splits as `split`
/// says, by the chain Incus 7.6 runs (`driver_lxc.go`): the value split by [`oci_entrypoint_args`], each argument
/// encoded again for LXC by `lxcEncodeCmd` (as it is when it is not empty, holds no whitespace and starts with no
/// quote; else inside `"` when it holds no `"`; else inside `'` when it holds no `'`), the words joined with spaces
/// into `lxc.execute.cmd`, and that split by liblxc. An argument with both quotes and whitespace, or with both quotes
/// and a quote at its start, cannot be encoded: the error is Incus's own, and the start fails with it.
pub fn lxc_execute_argv(entrypoint: &str, split: LxcSplit) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    for arg in oci_entrypoint_args(entrypoint)? {
        if !arg.is_empty() && !arg.contains(LXC_WHITESPACE) && !arg.starts_with(['\'', '"']) {
            words.push(arg);
        } else if !arg.contains('"') {
            words.push(format!("\"{arg}\""));
        } else if !arg.contains('\'') {
            words.push(format!("'{arg}'"));
        } else {
            return Err(format!("Unable to encode command argument: {arg:?}"));
        }
    }
    Ok(lxc_split_cmd(&words.join(" "), split))
}

/// The argument list liblxc makes of `lxc.execute.cmd`. [`LxcSplit::Spaces`] is `strtok_r` on `" "`, which skips
/// empty words. [`LxcSplit::Quoted`] is `lxc_string_split_quoted`: C's whitespace parts words, a word that starts
/// with a quote ends at the same quote (dropped, with no space needed after it), and one that never closes is dropped.
fn lxc_split_cmd(cmd: &str, split: LxcSplit) -> Vec<String> {
    if split == LxcSplit::Spaces {
        return cmd
            .split(' ')
            .filter(|word| !word.is_empty())
            .map(str::to_string)
            .collect();
    }
    let mut argv = Vec::new();
    let mut rest = cmd;
    loop {
        rest = rest.trim_start_matches(LXC_WHITESPACE);
        let Some(first) = rest.chars().next() else {
            return argv;
        };
        if first == '"' || first == '\'' {
            let body = &rest[1..];
            let Some(end) = body.find(first) else {
                return argv;
            };
            argv.push(body[..end].to_string());
            rest = &body[end + 1..];
        } else {
            let end = rest.find(LXC_WHITESPACE).unwrap_or(rest.len());
            argv.push(rest[..end].to_string());
            rest = &rest[end..];
        }
    }
}

/// Driver/cgroup/tc rejection happens at start, after Incus has accepted the instance devices.
fn device_limit_refusal(shared: &Shared, instance: &Value) -> Option<String> {
    (shared.reject_device_limits.load(Ordering::SeqCst)
        && instance
            .get("devices")
            .and_then(Value::as_object)
            .is_some_and(|devices| {
                devices.values().any(|device| {
                    device
                        .as_object()
                        .is_some_and(|device| device.keys().any(|key| key.starts_with("limits.")))
                })
            }))
    .then(|| "device I/O limits are not supported by this driver".to_string())
}

/// Why a container cannot start on a node whose liblxc splits as `split` says. Incus 7.6 refuses a line break or a
/// carriage return in any LXC config value at start, so in an `environment.*` value too, which its create lets a
/// carriage return through. Its `oci.entrypoint` may not split or encode, or init would get other arguments than it
/// names: a real node then fails the start with Incus's own error, or runs the program with the wrong arguments, so
/// it fails at once; the fake refuses the start in every case. `None` when the start works, and for a virtual machine,
/// which Incus does not start through LXC.
fn start_refusal(instance: &Value, split: LxcSplit) -> Option<String> {
    if instance.get("type").and_then(Value::as_str) == Some("virtual-machine") {
        return None;
    }
    let config = instance.get("config")?.as_object()?;
    if config.iter().any(|(key, value)| {
        key.starts_with("environment.") && value.as_str().is_some_and(|v| v.contains(['\r', '\n']))
    }) {
        return Some(
            "Failed to set LXC config: lxc.environment.runtime: Key and value cannot contain line breaks".to_string(),
        );
    }
    let entrypoint = config.get("oci.entrypoint")?.as_str()?;
    let meant = match oci_entrypoint_args(entrypoint) {
        Ok(args) => args,
        Err(reason) => return Some(reason),
    };
    let got = match lxc_execute_argv(entrypoint, split) {
        Ok(argv) => argv,
        Err(reason) => return Some(reason),
    };
    (got != meant).then(|| {
        let by = match split {
            LxcSplit::Spaces => {
                "liblxc 5.0 and older split lxc.execute.cmd on spaces and keep the quotes"
            }
            LxcSplit::Quoted => {
                "liblxc 6.0 and later split lxc.execute.cmd on whitespace and quotes"
            }
        };
        format!("the container's init would get {got:?} for oci.entrypoint {meant:?}: {by}")
    })
}

/// What Incus 7.6 refuses in an instance's config whatever the project: a line break in `oci.entrypoint` or `oci.cwd`
/// ("OCI configuration values cannot contain line breaks"), and in any `environment.*` value. Incus 7.5.1 had the
/// environment check only.
fn line_break_refusal(config: &Map<String, Value>) -> Option<&'static str> {
    config.iter().find_map(|(key, value)| {
        let text = value.as_str()?;
        if key.starts_with("environment.") && text.contains('\n') {
            Some("Environment variables cannot contain line breaks")
        } else if matches!(key.as_str(), "oci.entrypoint" | "oci.cwd")
            && text.contains(['\r', '\n'])
        {
            Some("OCI configuration values cannot contain line breaks")
        } else {
            None
        }
    })
}

/// Creates an object from a POST. A `config` is refused when the switch names this path.
fn create(
    shared: &Shared,
    store: &mut Store,
    request: &Request,
    address: &Address,
) -> (u16, String, Value) {
    let Ok(Value::Object(mut body)) = serde_json::from_slice::<Value>(&request.body) else {
        return (
            400,
            String::new(),
            error_envelope(400, "the body is not a JSON object"),
        );
    };
    let path = request.path();
    let rejected = body.contains_key("config")
        && lock(&shared.reject_config)
            .iter()
            .any(|prefix| path.starts_with(prefix.as_str()));
    if rejected {
        return (
            400,
            String::new(),
            error_envelope(400, "config is not accepted on create"),
        );
    }
    if body.get("config").is_some_and(|config| !config.is_object()) {
        return (
            400,
            String::new(),
            error_envelope(400, "config must be an object"),
        );
    }
    let kind = address.kind;
    if matches!(kind, "instance" | "volume")
        && body
            .get("source")
            .and_then(|source| source.get("type"))
            .and_then(Value::as_str)
            == Some("migration")
    {
        return receive(shared, store, address, body);
    }
    if kind == "acl" {
        for (field, empty) in [
            ("description", json!("")),
            ("ingress", json!([])),
            ("egress", json!([])),
        ] {
            body.entry(field).or_insert(empty);
        }
    }
    let name_key = if kind == "forward" {
        "listen_address"
    } else {
        "name"
    };
    let name = text_in(&body, name_key);
    if name.is_empty() || name.contains('/') {
        return (
            400,
            String::new(),
            error_envelope(400, "the object has no usable name"),
        );
    }
    let project = if kind == "project" {
        name.clone()
    } else {
        address.project.clone()
    };
    if kind == "instance"
        && let Some(reason) = store.restricted_nic(&project, &body)
    {
        return (403, String::new(), error_envelope(403, reason));
    }
    if kind == "instance"
        && let Some(config) = body.get("config").and_then(Value::as_object)
        && let Some(reason) = line_break_refusal(config)
    {
        return (400, String::new(), error_envelope(400, reason));
    }
    if kind == "instance"
        && let Some(config) = body.get("config").and_then(Value::as_object)
        && let Some(reason) = store.restricted_low_level(&project, config)
    {
        return (403, String::new(), error_envelope(403, &reason));
    }
    if kind == "instance"
        && let Some(source) = body.get("source").and_then(Value::as_object)
        && let Some(server) = source.get("server").and_then(Value::as_str)
    {
        // The image is pulled from the server into the store the project reads, and kept there as a cached image.
        let alias = source.get("alias").and_then(Value::as_str).unwrap_or("");
        let fingerprint = Digest::of(format!("{server}|{alias}").as_bytes()).to_hex();
        let (server, alias) = (server.to_string(), alias.to_string());
        store.put_image_from(&project, fingerprint.clone(), &alias, true, Some(&server));
        // A new instance says which image it was made from, as Incus writes it for every instance. The fake writes
        // it for a function's, and for an instance whose image was fetched with a registry's credential: a service's
        // view shows the key, and the suites that compare whole views were written without it. The id map Incus
        // gives a new container to start with is written for a function's alone, for the same reason.
        let credentialed = server
            .strip_prefix("https://")
            .is_some_and(|rest| rest.contains('@'));
        if let Some(config) = body.get_mut("config").and_then(Value::as_object_mut) {
            let function = config.contains_key("user.arca.function");
            if credentialed || function {
                config.insert("volatile.base_image".to_string(), json!(fingerprint));
            }
            if function {
                config.insert("volatile.idmap.base".to_string(), json!("0"));
                config.insert("volatile.idmap.next".to_string(), json!(ID_MAP));
                config.insert("volatile.last_state.idmap".to_string(), json!("[]"));
            }
        }
    }
    let parent = address.parent.clone();
    if matches!(kind, "volume" | "bucket") && !store.pools.iter().any(|(pool, _)| *pool == parent) {
        return (
            404,
            String::new(),
            error_envelope(404, "the storage pool is not found"),
        );
    }
    if kind == "forward"
        && store
            .find(&Address {
                kind: "network",
                project: project.clone(),
                parent: String::new(),
                name: parent.clone(),
            })
            .is_none()
    {
        return (
            404,
            String::new(),
            error_envelope(404, "the network is not found"),
        );
    }
    if store.objects.iter().any(|object| {
        object.kind == kind
            && object.project == project
            && object.parent == parent
            && object.name == name
    }) {
        return (
            409,
            String::new(),
            error_envelope(409, "the object already exists"),
        );
    }
    body.insert("name".to_string(), Value::String(name.clone()));
    if kind != "project" {
        body.insert("project".to_string(), Value::String(project.clone()));
    }
    body.entry("config").or_insert_with(|| json!({}));
    if kind == "instance" {
        // Incus gives an instance a uuid, in its `volatile.uuid` config key. No other kind has one: Incus 7.3 gives a custom
        // volume none.
        if let Some(config) = body.get_mut("config").and_then(Value::as_object_mut) {
            config.insert("volatile.uuid".to_string(), Value::String(shared.next_id()));
        }
    }
    match kind {
        "instance" => {
            let status = if body.get("start") == Some(&json!(true)) {
                "Running"
            } else {
                "Stopped"
            };
            body.entry("status").or_insert_with(|| json!(status));
        }
        "volume" => {
            body.insert("pool".to_string(), Value::String(parent.clone()));
            body.entry("type")
                .or_insert_with(|| Value::String("custom".to_string()));
        }
        _ => {}
    }
    let stored = Stored {
        kind: kind.to_string(),
        project,
        name,
        parent,
        body: Value::Object(body),
    };
    let place = place_of_stored(&stored);
    if let Some(at) = store.armed.iter().position(|armed| armed.place == place) {
        let armed = store.armed.remove(at);
        let held = match armed.appears {
            Appears::WhileRunning => {
                store.objects.push(stored);
                Held {
                    lands: None,
                    reverts: Some(place.clone()),
                    then: None,
                    starts: None,
                    ends: None,
                }
            }
            Appears::OnCompletion => Held {
                lands: Some(stored),
                reverts: None,
                then: None,
                starts: None,
                ends: None,
            },
        };
        let operation = running_operation(&armed.id, &place);
        store.operations.insert(armed.id.clone(), operation.clone());
        store.held.insert(armed.id.clone(), held);
        return (202, String::new(), async_envelope(&armed.id, operation));
    }
    store.objects.push(stored);
    if kind == "instance" {
        let at = store.objects.len() - 1;
        let key = (
            store.objects[at].project.clone(),
            store.objects[at].name.clone(),
        );
        let image_run = store.image_run.iter().cloned().collect();
        store.run_memory.remove(&key);
        store.run_disk.insert(key, image_run);
        if store.objects[at].body.get("start") == Some(&json!(true)) {
            if shared.fail_create_start.load(Ordering::SeqCst) {
                store.objects[at].body["status"] = json!("Stopped");
                store.expand(at, false);
                return answered(
                    shared,
                    store,
                    kind,
                    "POST",
                    Err((400, "Failed starting instance".into())),
                );
            }
            if let Some(reason) = start_refusal(&store.objects[at].body, *lock(&shared.lxc_split))
                .or_else(|| device_limit_refusal(shared, &store.objects[at].body))
            {
                store.objects[at].body["status"] = json!("Stopped");
                store.expand(at, false);
                return answered(shared, store, kind, "POST", Err((400, reason)));
            }
            store.start(at, shared.counter.fetch_add(1, Ordering::SeqCst));
        } else {
            store.expand(at, false);
        }
    }
    answered(shared, store, kind, "POST", Ok(()))
}

/// The project config keys that are features. Incus refuses a write that turns one off on a project in use.
const PROJECT_FEATURES: [&str; 6] = [
    "features.images",
    "features.networks",
    "features.networks.zones",
    "features.profiles",
    "features.storage.buckets",
    "features.storage.volumes",
];

/// A complete answer: the status, the extra header lines and the envelope.
type Answer = (u16, String, Value);

/// The object a write names and its body, after the `If-Match` check: 404 when it is not there, 412 when `If-Match` is not its
/// current ETag, and 400 when the body is not a JSON object.
fn written(
    store: &Store,
    request: &Request,
    address: &Address,
) -> Result<(usize, Map<String, Value>), Answer> {
    let Some(index) = store.find(address) else {
        return Err((404, String::new(), error_envelope(404, "not found")));
    };
    if let Some(sent) = request.header("if-match")
        && sent != etag_of(&store.objects[index].body)
    {
        return Err((
            412,
            String::new(),
            error_envelope(412, "the object changed after it was read"),
        ));
    }
    let Ok(Value::Object(changes)) = serde_json::from_slice::<Value>(&request.body) else {
        return Err((
            400,
            String::new(),
            error_envelope(400, "the body is not a JSON object"),
        ));
    };
    Ok((index, changes))
}

/// Replaces a project or an instance from a PUT. A project's config and description are the ones sent, and an absent one is
/// empty, as Incus's `projectPut` does. An instance's writable fields (`api.InstancePut`) are the ones sent, an absent one
/// empty, and its devices are expanded again with the volatile reset; it is answered with an operation, as `instancePut` is.
/// Only a project's and an instance's routes take a PUT.
fn put(
    shared: &Shared,
    store: &mut Store,
    request: &Request,
    address: &Address,
) -> (u16, String, Value) {
    let (index, body) = match written(store, request, address) {
        Ok(found) => found,
        Err(answer) => return answer,
    };
    if store.objects[index].kind == "project" {
        return write_project(shared, store, index, &body, true);
    }
    if store.objects[index].kind == "image" {
        if images::failure(shared, "properties") {
            return (
                500,
                String::new(),
                error_envelope(500, "property write failed"),
            );
        }
        let properties = body.get("properties").cloned().unwrap_or(json!({}));
        if !properties
            .as_object()
            .is_some_and(|p| p.values().all(Value::is_string))
        {
            return (
                400,
                String::new(),
                error_envelope(400, "image properties must be strings"),
            );
        }
        store.objects[index].body["properties"] = properties;
        for key in ["public", "auto_update"] {
            store.objects[index].body[key] = body.get(key).cloned().unwrap_or(json!(false));
        }
        store.objects[index].body["profiles"] = body.get("profiles").cloned().unwrap_or(json!([]));
        return sync(Value::Null);
    }
    let bad = |message: &str| (400, String::new(), error_envelope(400, message));
    // As Incus Restore without diskOnly, restore the saved configuration as well as the root.
    if let Some(Value::String(snapshot)) = body.get("restore") {
        let held = Address {
            kind: "snapshot",
            project: address.project.clone(),
            parent: address.name.clone(),
            name: snapshot.clone(),
        };
        let Some(snapshot_index) = store.find(&held) else {
            return (
                404,
                String::new(),
                error_envelope(404, "snapshot not found"),
            );
        };
        if text_of(&store.objects[index].body, "status") != "Stopped" {
            return bad("the fake restores only a stopped instance");
        }
        let saved = store.objects[snapshot_index].body.clone();
        for key in ["config", "devices", "profiles"] {
            if let Some(value) = saved.get(key) {
                store.objects[index].body[key] = value.clone();
            }
        }
        store.expand(index, false);
        let run = store
            .run_snapshots
            .get(&(
                address.project.clone(),
                address.name.clone(),
                snapshot.clone(),
            ))
            .cloned()
            .unwrap_or_default();
        store
            .run_disk
            .insert((address.project.clone(), address.name.clone()), run);
        lock(&shared.restores)
            .entry((address.project.clone(), address.name.clone()))
            .or_default()
            .push(snapshot.clone());
        return answered(shared, store, "instance", "PUT", Ok(()));
    }
    let text_map = |key: &str| match body.get(key) {
        None => Some(Map::new()),
        Some(Value::Object(map)) if map.values().all(Value::is_string) => Some(map.clone()),
        Some(_) => None,
    };
    let Some(config) = text_map("config") else {
        return bad("config must be a map of text");
    };
    if let Some(reason) = line_break_refusal(&config) {
        return bad(reason);
    }
    let devices = match body.get("devices") {
        None => Map::new(),
        Some(Value::Object(devices)) if devices.values().all(Value::is_object) => devices.clone(),
        Some(_) => return bad("devices must be a map of objects"),
    };
    let profiles = match body.get("profiles") {
        None => json!([]),
        Some(Value::Array(names)) if names.iter().all(Value::is_string) => json!(names),
        Some(_) => return bad("profiles must be a list of names"),
    };
    let Some(object) = store.objects[index].body.as_object_mut() else {
        return (
            500,
            String::new(),
            error_envelope(500, "the object is not an object"),
        );
    };
    object.insert("config".to_string(), Value::Object(config));
    object.insert("devices".to_string(), Value::Object(devices));
    object.insert("profiles".to_string(), profiles);
    for (field, empty) in [
        ("architecture", json!("")),
        ("description", json!("")),
        ("ephemeral", json!(false)),
        ("stateful", json!(false)),
    ] {
        object.insert(field.to_string(), body.get(field).cloned().unwrap_or(empty));
    }
    store.expand(index, true);
    answered(shared, store, "instance", "PUT", Ok(()))
}

/// Changes an object from a PATCH. A stale `If-Match` is 412 and changes nothing. An empty string in `config` removes its key.
/// A project's PATCH replaces its whole config (see [`write_project`]). An ACL's PATCH merges only config;
/// description and both rule arrays are replaced, including empty defaults for omitted fields (Incus v7.5.1/v7.6.0). A custom
/// volume's PATCH merges only config too: its description is the one sent, and an omitted one is stored as empty, as Incus
/// 7.6.0 decodes the body into an empty `StorageVolumePut` and stores the description it holds.
fn patch(
    shared: &Shared,
    store: &mut Store,
    request: &Request,
    address: &Address,
) -> (u16, String, Value) {
    if lock(&shared.reject_patch)
        .iter()
        .any(|prefix| request.path().starts_with(prefix))
    {
        return (
            400,
            String::new(),
            error_envelope(400, "patch rejected by test"),
        );
    }
    // An image takes one change here: whether Incus goes back to its registry for it by itself.
    if address.kind == "image" {
        let Some(index) = store.find(address) else {
            return (404, String::new(), error_envelope(404, "not found"));
        };
        if let Ok(sent) = serde_json::from_slice::<Value>(&request.body)
            && let Some(auto) = sent.get("auto_update").and_then(Value::as_bool)
            && let Some(body) = store.objects[index].body.as_object_mut()
        {
            body.insert("auto_update".to_string(), json!(auto));
        }
        return (200, String::new(), sync_envelope(Value::Null));
    }
    let race = {
        let mut races = lock(&shared.racing_patches);
        races
            .iter()
            .position(|(path, _, _)| request.path().starts_with(path))
            .map(|index| races.remove(index))
    };
    if let Some((_, key, value)) = race
        && let Some(index) = store.find(address)
    {
        store.objects[index].body["config"][&key] = json!(value);
    }
    let (index, changes) = match written(store, request, address) {
        Ok(found) => found,
        Err(answer) => return answer,
    };
    if store.objects[index].kind == "project" {
        return write_project(shared, store, index, &changes, false);
    }
    if store.objects[index].kind == "instance"
        && let Some(config) = changes.get("config").and_then(Value::as_object)
        && let Some(reason) =
            store.restricted_low_level(&store.objects[index].project.clone(), config)
    {
        return (403, String::new(), error_envelope(403, &reason));
    }
    if store.objects[index].kind == "instance"
        && let Some(config) = changes.get("config").and_then(Value::as_object)
        && let Some(reason) = line_break_refusal(config)
    {
        return (400, String::new(), error_envelope(400, reason));
    }
    let mut changes = changes;
    if store.objects[index].kind == "acl" {
        // networkACLPut writes existing config keys into req.Config. With no
        // config map and any existing key, upstream fails before applying it.
        if !changes.get("config").is_some_and(Value::is_object)
            && store.objects[index].body["config"]
                .as_object()
                .is_some_and(|config| !config.is_empty())
        {
            return (
                500,
                String::new(),
                error_envelope(500, "ACL PATCH requires a config map"),
            );
        }
        for (field, empty) in [
            ("description", json!("")),
            ("ingress", json!([])),
            ("egress", json!([])),
        ] {
            changes.entry(field).or_insert(empty);
        }
    }
    if store.objects[index].kind == "volume" {
        changes.entry("description").or_insert(json!(""));
    }
    let devices = (store.objects[index].kind == "instance")
        .then(|| changes.remove("devices"))
        .flatten();
    let Some(object) = store.objects[index].body.as_object_mut() else {
        return (
            500,
            String::new(),
            error_envelope(500, "the object is not an object"),
        );
    };
    if let Err(message) = merge(object, &changes) {
        return (400, String::new(), error_envelope(400, message));
    }
    if let Some(devices) = devices {
        // An instance's PATCH replaces each device it names, whole, and keeps the others, as Incus's `instancePatch` does.
        let Value::Object(devices) = devices else {
            return (
                400,
                String::new(),
                error_envelope(400, "devices must be an object"),
            );
        };
        let local = object
            .entry("devices")
            .or_insert_with(|| json!({}))
            .as_object_mut();
        let Some(local) = local else {
            return (
                400,
                String::new(),
                error_envelope(400, "devices must be an object"),
            );
        };
        for (name, device) in devices {
            if !device.is_object() {
                return (
                    400,
                    String::new(),
                    error_envelope(400, "a device must be an object"),
                );
            }
            local.insert(name, device);
        }
    }
    let kind = store.objects[index].kind.clone();
    if kind == "instance" {
        store.expand(index, true);
    }
    answered(shared, store, &kind, "PATCH", Ok(()))
}

/// Writes a project's config and description as Incus 7.3 does. A PUT sets both to what it sent, and an absent one is empty.
/// A PATCH that names `config` replaces the whole config with the keys it sent, and keeps the description unless it names one:
/// Incus's `projectPatch` copies the old keys into the raw request map, not into the request it applies, so every key the PATCH
/// did not name is dropped. An empty value is unset. A project in use (one that holds an object) refuses a write that turns off
/// one of its features, with 400, and nothing changes.
fn write_project(
    shared: &Shared,
    store: &mut Store,
    index: usize,
    sent: &Map<String, Value>,
    put: bool,
) -> (u16, String, Value) {
    let bad = |message: &str| (400, String::new(), error_envelope(400, message));
    let current = store.objects[index].body.clone();
    let config = match sent.get("config") {
        Some(Value::Object(config)) => {
            let mut kept = Map::new();
            for (key, value) in config {
                match value {
                    Value::String(text) if text.is_empty() => {}
                    Value::String(_) => {
                        kept.insert(key.clone(), value.clone());
                    }
                    Value::Null => {}
                    _ => return bad("a config value must be text"),
                }
            }
            kept
        }
        Some(_) => return bad("config must be an object"),
        None if put => Map::new(),
        None => current
            .get("config")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default(),
    };
    let description = match sent.get("description") {
        Some(Value::String(text)) => text.clone(),
        Some(_) => return bad("description must be text"),
        None if put => String::new(),
        None => text_of(&current, "description"),
    };
    let name = store.objects[index].name.clone();
    let in_use = store
        .objects
        .iter()
        .any(|object| object.kind != "project" && object.project == name);
    if in_use {
        let was = |key: &str| current.get("config").and_then(|config| config.get(key));
        for feature in PROJECT_FEATURES {
            if was(feature).and_then(Value::as_str) == Some("true")
                && was(feature) != config.get(feature)
            {
                return bad(&format!(
                    "Project feature \"{feature}\" cannot be disabled on non-empty projects"
                ));
            }
        }
    }
    // Incus refuses a limit below what the project already holds (`checkRestrictionsAndAggregateLimits`). The fake
    // models the one count the kernel writes: virtual machines.
    if let Some(limit) = config
        .get("limits.virtual-machines")
        .and_then(Value::as_str)
        .and_then(|limit| limit.parse::<usize>().ok())
    {
        let held = store
            .objects
            .iter()
            .filter(|object| {
                object.kind == "instance"
                    && object.project == name
                    && object.body.get("type").and_then(Value::as_str) == Some("virtual-machine")
            })
            .count();
        if limit < held {
            return bad(&format!(
                "\"limits.virtual-machines\" is too low: there currently are {held} total instances of type virtual-machine in project \"{name}\""
            ));
        }
    }
    let Some(object) = store.objects[index].body.as_object_mut() else {
        return (
            500,
            String::new(),
            error_envelope(500, "the object is not an object"),
        );
    };
    object.insert("config".to_string(), Value::Object(config));
    object.insert("description".to_string(), Value::String(description));
    let method = if put { "PUT" } else { "PATCH" };
    answered(shared, store, "project", method, Ok(()))
}

/// Applies a PATCH body to an object. Top-level keys replace; `config` keys merge, and an empty or null value removes a key.
fn merge(
    object: &mut Map<String, Value>,
    changes: &Map<String, Value>,
) -> Result<(), &'static str> {
    for (key, value) in changes {
        if key != "config" {
            object.insert(key.clone(), value.clone());
            continue;
        }
        let Some(edits) = value.as_object() else {
            return Err("config must be an object");
        };
        let config = object
            .entry("config")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or("config must be an object")?;
        for (name, edit) in edits {
            match edit {
                Value::Null => {
                    config.remove(name);
                }
                Value::String(text) if text.is_empty() => {
                    config.remove(name);
                }
                Value::String(_) => {
                    config.insert(name.clone(), edit.clone());
                }
                _ => return Err("a config value must be text"),
            }
        }
    }
    Ok(())
}

/// Removes an object. A non-empty project is refused at once. A running instance's delete fails inside its operation.
fn delete(shared: &Shared, store: &mut Store, address: &Address) -> (u16, String, Value) {
    if lock(&shared.reject_delete)
        .iter()
        .any(|prefix| address.name.starts_with(prefix))
    {
        return (
            400,
            String::new(),
            error_envelope(400, "the delete was refused"),
        );
    }
    let Some(index) = store.find(address) else {
        return (404, String::new(), error_envelope(404, "not found"));
    };
    let kind = store.objects[index].kind.clone();
    if kind == "project"
        && store
            .objects
            .iter()
            .any(|object| object.kind != "project" && object.project == address.name)
    {
        return (
            400,
            String::new(),
            error_envelope(400, "the project is not empty"),
        );
    }
    let held = place_of_stored(&store.objects[index]);
    // A delete answered busy counts as time passing for the operation that holds the object: it ends after as many
    // answers, reads and busy deletes together, as `receive_lingers` gave it.
    let busy = {
        let mut migration = lock(&shared.migration);
        let holding = migration
            .lingering
            .iter()
            .find(|(_, (_, _, place))| *place == held)
            .map(|(id, _)| id.clone());
        match holding {
            Some(id) => {
                if let Some((reads, _, _)) = migration.lingering.get_mut(&id) {
                    *reads = reads.saturating_sub(1);
                }
                if migration
                    .lingering
                    .get(&id)
                    .is_some_and(|(reads, _, _)| *reads == 0)
                {
                    let ended = migration
                        .lingering
                        .remove(&id)
                        .map(|(_, message, _)| message);
                    if let (Some(message), Some(operation)) = (ended, store.operations.get_mut(&id))
                    {
                        operation["status"] = json!("Failure");
                        operation["status_code"] = json!(400);
                        operation["err"] = json!(message);
                    }
                }
                true
            }
            None => false,
        }
    };
    if busy {
        return answered(
            shared,
            store,
            &kind,
            "DELETE",
            Err((
                400,
                "Instance is busy running a create operation".to_string(),
            )),
        );
    }
    if kind == "instance" && store.objects[index].body.get("status") == Some(&json!("Running")) {
        return answered(
            shared,
            store,
            &kind,
            "DELETE",
            Err((400, "The instance is running".to_string())),
        );
    }
    // Incus refuses to delete an ACL that an instance's NIC still names.
    if kind == "acl" && store.acl_in_use(&address.name) {
        return (
            400,
            String::new(),
            error_envelope(400, "Cannot delete an ACL that is in use"),
        );
    }
    let gone = store.objects.remove(index);
    // Incus deletes an instance's snapshots with it, and a custom volume's.
    let (snapshot_kind, snapshot_parent) = match kind.as_str() {
        "instance" => ("snapshot", gone.name.clone()),
        "volume" => ("volume-snapshot", format!("{}/{}", gone.parent, gone.name)),
        _ => ("", String::new()),
    };
    if !snapshot_kind.is_empty() {
        store.objects.retain(|object| {
            !(object.kind == snapshot_kind
                && object.project == gone.project
                && object.parent == snapshot_parent)
        });
    }
    answered(shared, store, &kind, "DELETE", Ok(()))
}

/// Whether Incus answers a write to this kind and method with an operation. An instance's and a volume's create and delete
/// are, and so is an image's delete. Their config update is sync, as every other write is.
fn is_async(kind: &str, method: &str) -> bool {
    matches!(
        kind,
        "instance" | "volume" | "image" | "snapshot" | "backup" | "volume-snapshot"
    ) && method != "PATCH"
}

/// Answers a write. An async write records its operation and answers 202 with the operation's URL; the operation's own status
/// carries the outcome. A sync write answers with its result: 201 for a create, 200 for a change or a delete.
fn answered(
    shared: &Shared,
    store: &mut Store,
    kind: &str,
    method: &str,
    outcome: Result<(), (u16, String)>,
) -> (u16, String, Value) {
    if !is_async(kind, method) {
        return match outcome {
            Ok(()) if method == "POST" => (201, String::new(), sync_envelope(Value::Null)),
            Ok(()) => (200, String::new(), sync_envelope(Value::Null)),
            Err((code, message)) => (code, String::new(), error_envelope(code, &message)),
        };
    }
    let id = shared.next_id();
    let operation = match outcome {
        Ok(()) => json!({
            "id": id, "class": "task", "status": "Success", "status_code": 200,
            "err": "", "resources": {}, "metadata": null,
        }),
        Err((code, message)) => json!({
            "id": id, "class": "task", "status": "Failure", "status_code": code,
            "err": message, "resources": {}, "metadata": null,
        }),
    };
    let envelope = async_envelope(&id, operation.clone());
    store.operations.insert(id, operation);
    (202, String::new(), envelope)
}

/// The envelope of a write Incus accepted as operation `id`.
fn async_envelope(id: &str, operation: Value) -> Value {
    json!({
        "type": "async", "status": "Operation created", "status_code": 100,
        "operation": format!("/1.0/operations/{id}"), "error_code": 0, "error": "", "metadata": operation,
    })
}

/// The ETag of an object: a digest of its canonical JSON, quoted as HTTP has it.
fn etag_of(body: &Value) -> String {
    let text = canonical_json(body).unwrap_or_default();
    format!("\"{}\"", Digest::of(text.as_bytes()).to_hex())
}

fn text_of(body: &Value, key: &str) -> String {
    body.get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn text_in(body: &Map<String, Value>, key: &str) -> String {
    body.get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn sync(metadata: Value) -> (u16, String, Value) {
    (200, String::new(), sync_envelope(metadata))
}

fn sync_envelope(metadata: Value) -> Value {
    json!({
        "type": "sync",
        "status": "Success",
        "status_code": 200,
        "operation": "",
        "error_code": 0,
        "error": "",
        "metadata": metadata,
    })
}

fn error_envelope(status: u16, message: &str) -> Value {
    json!({
        "type": "error",
        "status": reason(status),
        "status_code": status,
        "operation": "",
        "error_code": status,
        "error": message,
        "metadata": null,
    })
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        412 => "Precondition Failed",
        500 => "Internal Server Error",
        _ => "Bad Request",
    }
}

/// The NIC keys Incus changes in place. A device that changes only in these keeps its volatile keys.
const UPDATABLE_NIC_KEYS: [&str; 2] = ["ipv4.address", "ipv6.address"];

impl Store {
    /// The project whose profiles `project` reads: its own when its config sets `features.profiles` to `"true"`, and the
    /// default project's otherwise.
    fn profile_home(&self, project: &str) -> String {
        let own = self
            .project_config(project)
            .and_then(|config| config.get("features.profiles"))
            .and_then(Value::as_str)
            == Some("true");
        if own { project } else { DEFAULT_PROJECT }.to_string()
    }

    /// The expanded devices and config of an instance body in `project`: each profile it names, in order, then its own keys.
    /// `None` when the body names no profiles. A profile that is not there adds nothing, as an empty `default` profile does.
    fn expansion(
        &self,
        project: &str,
        body: &Value,
    ) -> Option<(Map<String, Value>, Map<String, Value>)> {
        let profiles = body.get("profiles")?.as_array()?;
        let home = self.profile_home(project);
        let mut devices = Map::new();
        let mut config = Map::new();
        let layers = profiles
            .iter()
            .filter_map(Value::as_str)
            .filter_map(|name| {
                self.objects
                    .iter()
                    .find(|object| {
                        object.kind == "profile" && object.project == home && object.name == name
                    })
                    .map(|object| &object.body)
            })
            .chain(std::iter::once(body));
        for layer in layers {
            for (key, into) in [("devices", &mut devices), ("config", &mut config)] {
                if let Some(Value::Object(map)) = layer.get(key) {
                    into.extend(map.clone());
                }
            }
        }
        Some((devices, config))
    }

    /// The devices and config an instance body has in `project`: its expansion, or its own keys when it names no profiles.
    /// Whether a NIC of any instance names the ACL `name` in its `security.acls`, on a device of its own or of a profile.
    fn acl_in_use(&self, name: &str) -> bool {
        self.objects
            .iter()
            .filter(|object| object.kind == "instance")
            .any(|object| {
                let (devices, _) = self.effective(&object.project, &object.body);
                devices.values().any(|device| {
                    device
                        .get("security.acls")
                        .and_then(Value::as_str)
                        .is_some_and(|acls| acls.split(',').any(|acl| acl.trim() == name))
                })
            })
    }

    fn effective(&self, project: &str, body: &Value) -> (Map<String, Value>, Map<String, Value>) {
        self.expansion(project, body).unwrap_or_else(|| {
            let own = |key: &str| {
                body.get(key)
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default()
            };
            (own("devices"), own("config"))
        })
    }

    /// Works out the expanded devices and config of the instance at `index` again. With `reset`, the volatile keys of each
    /// device the new expansion drops or changes are cleared first (see [`reset_keys`]).
    fn expand(&mut self, index: usize, reset: bool) {
        let object = &self.objects[index];
        if object.kind != "instance" {
            return;
        }
        let Some((devices, _)) = self.expansion(&object.project, &object.body) else {
            return;
        };
        let cleared = if reset {
            let old = object
                .body
                .get("expanded_devices")
                .and_then(Value::as_object);
            let config = object.body.get("config").and_then(Value::as_object);
            reset_keys(
                old.cloned().unwrap_or_default(),
                &devices,
                config.cloned().unwrap_or_default(),
            )
        } else {
            Vec::new()
        };
        let project = object.project.clone();
        if let Some(config) = self.objects[index]
            .body
            .get_mut("config")
            .and_then(Value::as_object_mut)
        {
            for key in &cleared {
                config.remove(key);
            }
        }
        let Some((devices, config)) = self.expansion(&project, &self.objects[index].body) else {
            return;
        };
        if let Some(body) = self.objects[index].body.as_object_mut() {
            body.insert("expanded_devices".to_string(), Value::Object(devices));
            body.insert("expanded_config".to_string(), Value::Object(config));
        }
    }

    /// Gives `mac` the lease of `address` on `network`, in place of any lease it held.
    fn lease(&mut self, network: &str, mac: &str, address: &str, fixed: bool) {
        self.leases.retain(|lease| lease.hwaddr != mac);
        self.leases.push(Lease {
            network: network.to_string(),
            hwaddr: mac.to_string(),
            address: address.to_string(),
            fixed,
        });
    }

    /// The first host address from .100 in the network's own /24 that no lease holds.
    fn free_address(&self, network: &str) -> Option<String> {
        let own = self
            .objects
            .iter()
            .find(|object| object.kind == "network" && object.name == network)?
            .body
            .get("config")?
            .get("ipv4.address")?
            .as_str()?;
        let gateway: std::net::Ipv4Addr = own.split_once('/')?.0.parse().ok()?;
        let [a, b, c, _] = gateway.octets();
        (100..=250)
            .map(|d| std::net::Ipv4Addr::new(a, b, c, d))
            .filter(|candidate| *candidate != gateway)
            .map(|candidate| candidate.to_string())
            .find(|candidate| !self.leases.iter().any(|lease| lease.address == *candidate))
    }

    /// Starts the instance at `index`. Each NIC on a network gets its MAC (a new one is kept in `volatile.<dev>.hwaddr`) and
    /// its IPv4: a device's `ipv4.address` pins its lease, and a MAC without a lease is leased a free address.
    fn start(&mut self, index: usize, seed: u64) {
        // Incus records when the instance last started, at every start.
        if let Some(body) = self.objects[index].body.as_object_mut() {
            body.insert(
                "last_used_at".to_string(),
                json!(format!("2000-01-01T00:00:00.{seed:09}Z")),
            );
        }
        // Incus mounts a memory `/run` on a container whose root holds nothing there at its start, and on no other.
        let key = (
            self.objects[index].project.clone(),
            self.objects[index].name.clone(),
        );
        let container = self.objects[index].body["type"]
            .as_str()
            .is_none_or(|kind| kind == "container");
        if container && self.run_disk.get(&key).is_none_or(BTreeSet::is_empty) {
            self.run_memory.insert(key);
        } else {
            self.run_memory.remove(&key);
        }
        // Incus records that the instance has run, as it does at every start.
        if let Some(config) = self.objects[index]
            .body
            .get_mut("config")
            .and_then(Value::as_object_mut)
        {
            config
                .entry("volatile.last_state.power")
                .or_insert_with(|| json!("RUNNING"));
        }
        for (name, device) in nics(&self.objects[index].body) {
            let Some(network) = device.get("network").and_then(Value::as_str) else {
                continue;
            };
            let mac = match nic_mac(&self.objects[index].body, &name, &device) {
                Some(mac) => mac,
                None => {
                    let mac = format!(
                        "10:66:6a:{:02x}:{:02x}:{:02x}",
                        (seed >> 16) & 0xff,
                        (seed >> 8) & 0xff,
                        seed & 0xff
                    );
                    if let Some(config) = self.objects[index]
                        .body
                        .get_mut("config")
                        .and_then(Value::as_object_mut)
                    {
                        config.insert(format!("volatile.{name}.hwaddr"), json!(mac));
                    }
                    mac
                }
            };
            match device.get("ipv4.address").and_then(Value::as_str) {
                Some(fixed) => self.lease(network, &mac, fixed, true),
                None if self.leases.iter().any(|lease| lease.hwaddr == mac) => {}
                None => {
                    if let Some(address) = self.free_address(network) {
                        self.lease(network, &mac, &address, false);
                    }
                }
            }
        }
        if let Some(body) = self.objects[index].body.as_object_mut() {
            body.insert("status".to_string(), json!("Running"));
        }
        self.expand(index, false);
    }

    /// Whether `project` sets `restricted` to `"true"`.
    fn restricted(&self, project: &str) -> bool {
        self.project_config(project)
            .and_then(|config| config.get("restricted"))
            .and_then(Value::as_str)
            == Some("true")
    }

    /// Whether a restricted project's key `key` is `"allow"`.
    fn allows(&self, project: &str, key: &str) -> bool {
        self.project_config(project)
            .and_then(|config| config.get(key))
            .and_then(Value::as_str)
            == Some("allow")
    }

    /// Why the instance body moved into `project` is refused, when it is, as Incus 7.5 checks a moved-in instance's devices
    /// and config in the project, expanded with that project's profiles. A NIC's ACL must exist in the project that serves
    /// its network: its own when `features.networks` is on, and `default` otherwise. A restricted project then checks its
    /// restrictions as `checkRestrictions` does (`internal/server/project/permissions.go`), each `restricted.*` key at the
    /// value it is set to, or at Incus's default. This model is the fake's own, written from that source apart from the
    /// adoption writer's table, so a test of the writer against it is not the table checked against itself.
    fn moved_in_refusal(&self, project: &str, body: &Value) -> Option<String> {
        let (devices, config) = self.effective(project, body);
        let device_field = |device: &Value, key: &str| {
            device
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let acl_home = if self
            .project_config(project)
            .and_then(|config| config.get("features.networks"))
            .and_then(Value::as_str)
            == Some("true")
        {
            project.to_string()
        } else {
            DEFAULT_PROJECT.to_string()
        };
        for (name, device) in &devices {
            if device_field(device, "type") != "nic" {
                continue;
            }
            let acls = device_field(device, "security.acls");
            for acl in acls.split(',').map(str::trim).filter(|acl| !acl.is_empty()) {
                let found = self.objects.iter().any(|object| {
                    object.kind == "acl" && object.project == acl_home && object.name == acl
                });
                if !found {
                    return Some(format!(
                        "Invalid device {name:?}: network ACL {acl:?} not found in project {acl_home:?}"
                    ));
                }
            }
        }
        if !self.restricted(project) {
            return None;
        }
        let restriction = |key: &str| -> String {
            self.project_config(project)
                .and_then(|config| config.get(key))
                .and_then(Value::as_str)
                .map_or_else(
                    || {
                        match key {
                            "restricted.containers.privilege" => "unprivileged",
                            "restricted.devices.nic" | "restricted.devices.disk" => "managed",
                            "restricted.devices.disk.paths" | "restricted.networks.access" => "",
                            _ => "block",
                        }
                        .to_string()
                    },
                    str::to_string,
                )
        };
        let forbidden = |what: &str| Some(format!("Project restricted: {what} are forbidden"));
        for (name, device) in &devices {
            let field = |key: &str| device_field(device, key);
            match field("type").as_str() {
                "nic" => {
                    let nic = restriction("restricted.devices.nic");
                    if nic == "block" || (nic == "managed" && field("network").is_empty()) {
                        return forbidden(&format!("the network device {name}"));
                    }
                    let grant = restriction("restricted.networks.access");
                    let network = field("network");
                    if !network.is_empty()
                        && !grant.is_empty()
                        && !grant
                            .split(',')
                            .map(str::trim)
                            .any(|listed| listed == network)
                    {
                        return Some(format!(
                            "Invalid device {name:?}: Network not allowed in project"
                        ));
                    }
                }
                "disk" if field("path") == "/" && !field("pool").is_empty() => {}
                // Incus always admits the agent and cloud-init config drives (`checkRestrictions`).
                "disk"
                    if field("path").is_empty()
                        && matches!(
                            field("source").as_str(),
                            "agent:config" | "cloud-init:config"
                        ) => {}
                "disk" if field("pool").is_empty() => {
                    let paths = restriction("restricted.devices.disk.paths");
                    let source = format!("{}/", field("source").trim_end_matches('/'));
                    let under = |parent: &str| {
                        source.starts_with(&format!("{}/", parent.trim_end_matches('/')))
                    };
                    let listed = paths.is_empty() || paths.split(',').any(under);
                    if restriction("restricted.devices.disk") != "allow" || !listed {
                        return forbidden(&format!("the host path disk {name}"));
                    }
                }
                "disk" if restriction("restricted.devices.disk") == "block" => {
                    return forbidden(&format!("the disk {name}"));
                }
                kind @ ("unix-char" | "unix-block" | "unix-hotplug" | "infiniband" | "gpu"
                | "usb" | "pci" | "proxy")
                    if restriction(&format!("restricted.devices.{kind}")) != "allow" =>
                {
                    return forbidden(&format!("{kind} devices"));
                }
                _ => {}
            }
        }
        let truthy = |value: &str| {
            matches!(
                value.to_ascii_lowercase().as_str(),
                "true" | "1" | "yes" | "on"
            )
        };
        let falsy = |value: &str| {
            value.is_empty()
                || matches!(
                    value.to_ascii_lowercase().as_str(),
                    "false" | "0" | "no" | "off"
                )
        };
        let lowlevel = restriction("restricted.containers.lowlevel") == "allow";
        for (key, value) in &config {
            let value = value.as_str().unwrap_or("");
            if FAKE_INTERCEPT.contains(&key.as_str()) {
                if !falsy(value) && restriction("restricted.containers.interception") != "allow" {
                    return forbidden("container syscall interceptions");
                }
            } else if (key.starts_with("security.syscalls.intercept")
                || key.starts_with("security.bpffs")
                || key.starts_with("raw.")
                || FAKE_LOW_LEVEL.contains(&key.as_str()))
                && !lowlevel
            {
                return Some(format!("Use of low-level config {key:?} is forbidden"));
            }
            match key.as_str() {
                "security.privileged"
                    if truthy(value)
                        && restriction("restricted.containers.privilege") != "allow" =>
                {
                    return forbidden("privileged containers");
                }
                "security.nesting"
                    if truthy(value) && restriction("restricted.containers.nesting") == "block" =>
                {
                    return forbidden("nested containers");
                }
                _ => {}
            }
        }
        None
    }
}

/// The interception keys Incus 7.5 lets `restricted.containers.interception` allow (`allowableIntercept`).
const FAKE_INTERCEPT: [&str; 7] = [
    "security.syscalls.intercept.bpf",
    "security.syscalls.intercept.bpf.devices",
    "security.syscalls.intercept.mknod",
    "security.syscalls.intercept.mount",
    "security.syscalls.intercept.mount.fuse",
    "security.syscalls.intercept.setxattr",
    "security.syscalls.intercept.sysinfo",
];

/// The container keys Incus 7.5 counts as low level (`isContainerLowLevelOptionForbidden`), beside every
/// `security.syscalls.intercept*` key not in [`FAKE_INTERCEPT`], every `raw.*` key and every `security.bpffs*` key.
const FAKE_LOW_LEVEL: [&str; 12] = [
    "boot.host_shutdown_action",
    "boot.host_shutdown_timeout",
    "linux.kernel_modules",
    "limits.memory.swap",
    "limits.memory.oom_priority",
    "security.guestapi.images",
    "security.idmap.base",
    "security.idmap.size",
    "security.selinux.domain",
    "security.selinux.label_rootfs",
    "security.selinux.level",
    "security.selinux.type",
];

/// The volatile keys `deviceVolatileReset` clears when an instance's expanded devices go from `old` to `new`. A device that is
/// gone, or whose type changes, loses every `volatile.<dev>.*` key. A device that changes in more than its addresses loses each
/// `volatile.<dev>.<key>` whose `<key>` the new device sets. A device that does not change keeps them all.
fn reset_keys(
    old: Map<String, Value>,
    new: &Map<String, Value>,
    config: Map<String, Value>,
) -> Vec<String> {
    let strip = |device: &Value| -> Option<Map<String, Value>> {
        device.as_object().map(|map| {
            map.iter()
                .filter(|(key, _)| !UPDATABLE_NIC_KEYS.contains(&key.as_str()))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect()
        })
    };
    let mut cleared = Vec::new();
    for (name, before) in &old {
        let after = new.get(name);
        if after.is_some_and(|after| strip(after) == strip(before)) {
            continue;
        }
        let prefix = format!("volatile.{name}.");
        let retyped = after.is_none_or(|after| after.get("type") != before.get("type"));
        for key in config.keys().filter(|key| key.starts_with(&prefix)) {
            let field = &key[prefix.len()..];
            if retyped || after.is_some_and(|after| after.get(field).is_some()) {
                cleared.push(key.clone());
            }
        }
    }
    cleared
}

/// The NIC devices an instance has: its expanded devices when it has them, and its own otherwise.
fn nics(body: &Value) -> Vec<(String, Map<String, Value>)> {
    body.get("expanded_devices")
        .or_else(|| body.get("devices"))
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(name, device)| {
            device
                .as_object()
                .filter(|device| device.get("type").and_then(Value::as_str) == Some("nic"))
                .map(|device| (name.clone(), device.clone()))
        })
        .collect()
}

/// A NIC's MAC: its device's `hwaddr`, else its `volatile.<dev>.hwaddr`.
fn nic_mac(body: &Value, name: &str, device: &Map<String, Value>) -> Option<String> {
    device
        .get("hwaddr")
        .and_then(Value::as_str)
        .filter(|mac| !mac.is_empty())
        .or_else(|| {
            body.get("config")?
                .get(format!("volatile.{name}.hwaddr"))?
                .as_str()
        })
        .map(str::to_string)
}

/// An instance's state: its status and, while it runs, each NIC's MAC and the IPv4 its device pins or its MAC leases.
/// A size as Incus takes one: plain bytes, or a number with a unit Arca's own parser ([`crate::size::incus_size_bytes`])
/// reads, never above `i64::MAX` bytes, as Incus 7.6.0 holds a size as signed 64-bit bytes.
fn size_bytes(text: &str) -> Option<u64> {
    match text.parse::<i64>() {
        Ok(bytes) => u64::try_from(bytes).ok(),
        Err(_) => u64::try_from(crate::size::incus_size_bytes(text)?).ok(),
    }
}

/// The EUI-64 address of `mac` in the /64 `prefix` (four groups), as Incus derives it on a bridge with SLAAC.
fn eui64(prefix: &str, mac: &str) -> Option<String> {
    let bytes: Vec<u8> = mac
        .split(':')
        .map(|part| u8::from_str_radix(part, 16).ok())
        .collect::<Option<_>>()?;
    let [a, b, c, d, e, f] = bytes[..] else {
        return None;
    };
    Some(format!(
        "{prefix}:{:x}:{:x}:{:x}:{:x}",
        u16::from_be_bytes([a ^ 0x02, b]),
        u16::from_be_bytes([c, 0xff]),
        u16::from_be_bytes([0xfe, d]),
        u16::from_be_bytes([e, f])
    ))
}

/// The processes a held instance's state counts: none when it is stopped; for a running virtual machine one when its agent
/// answers ([`FakeIncus::agent`]), else `-1`; for a running container one, unless [`FakeIncus::agentless`] named it.
fn processes_of(store: &Store, index: usize) -> i64 {
    let object = &store.objects[index];
    let key = (object.project.clone(), object.name.clone());
    if text_of(&object.body, "status") != "Running" {
        0
    } else if text_of(&object.body, "type") == "virtual-machine" {
        if store.agents.contains(&key) { 1 } else { -1 }
    } else if store.agentless.contains(&key) {
        -1
    } else {
        1
    }
}

fn instance_state(store: &Store, address: &Address) -> Answer {
    let Some(index) = store.find(address) else {
        return (404, String::new(), error_envelope(404, "not found"));
    };
    let body = &store.objects[index].body;
    let status = text_of(body, "status");
    let running = status == "Running";
    let mut network = Map::new();
    for (name, device) in nics(body).into_iter().filter(|_| running) {
        let mac = nic_mac(body, &name, &device).unwrap_or_default();
        let address = device
            .get("ipv4.address")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                store
                    .leases
                    .iter()
                    .find(|lease| lease.hwaddr == mac)
                    .map(|lease| lease.address.clone())
            });
        let mut addresses: Vec<Value> = address
            .into_iter()
            .map(|address| json!({ "family": "inet", "address": address, "netmask": "24", "scope": "global" }))
            .collect();
        // Without a guest agent Incus still lists, for a card on a managed bridge with IPv6, the address it derives from
        // the card's MAC (EUI-64), whether or not the guest booted.
        if processes_of(store, index) < 0
            && device.contains_key("network")
            && let Some(derived) = eui64("fd42:4242:4242:4242", &mac)
        {
            addresses.push(json!({ "family": "inet6", "address": derived, "netmask": "64", "scope": "global" }));
        }
        network.insert(
            name,
            json!({ "hwaddr": mac, "addresses": addresses, "state": "up", "type": "broadcast" }),
        );
    }
    let object = &store.objects[index];
    let live = store
        .live
        .get(&(object.project.clone(), object.name.clone()))
        .filter(|_| running);
    let network = live.cloned().unwrap_or(Value::Object(network));
    let (cpu_ns, memory) = store
        .usage
        .get(&(object.project.clone(), object.name.clone()))
        .copied()
        .filter(|_| running)
        .unwrap_or((0, 0));
    let processes = processes_of(store, index);
    let mut state = json!({
        "status": status,
        "status_code": if running { 103 } else { 102 },
        "processes": processes,
        "network": network,
        "cpu": { "usage": cpu_ns },
        "memory": { "usage": memory },
    });
    if let Some(bytes) = store
        .disk_usage
        .get(&(object.project.clone(), object.name.clone()))
    {
        state["disk"] = json!({ "root": { "usage": bytes } });
    }
    sync(state)
}

/// Rebuilds a stopped instance's root from an image, as an operation, and records which image the request named: the
/// store's copy by fingerprint (`store`) or a registry's by alias (`registry`). A running instance or an instance
/// with snapshots is refused, as is what a test set with [`FakeIncus::lose_image`] or [`FakeIncus::refuse_rebuild`]. A
/// rebuild from a registry leaves the image's record in the store, as a fetch does.
fn rebuild(shared: &Shared, store: &mut Store, request: &Request, address: &Address) -> Answer {
    let bad = |message: &str| (400, String::new(), error_envelope(400, message));
    let Some(index) = store.find(address) else {
        return (404, String::new(), error_envelope(404, "not found"));
    };
    let Ok(Value::Object(sent)) = serde_json::from_slice::<Value>(&request.body) else {
        return bad("the body is not a JSON object");
    };
    if text_of(&store.objects[index].body, "status") != "Stopped" {
        return bad("Instance must be stopped to be rebuilt");
    }
    if store.objects.iter().any(|object| {
        object.kind == "snapshot"
            && object.project == address.project
            && object.parent == address.name
    }) {
        return answered(
            shared,
            store,
            "instance",
            "POST",
            Err((
                400,
                "Cannot remove an instance volume that has snapshots".to_string(),
            )),
        );
    }
    let key = (address.project.clone(), address.name.clone());
    let local = sent
        .get("source")
        .and_then(|source| source.get("fingerprint"))
        .is_some();
    let refusal = lock(&shared.rebuild_refusals).get(&key).copied();
    match (local, refusal) {
        (true, Some(_)) => {
            return answered(
                shared,
                store,
                "instance",
                "PUT",
                Err((400, "Image not provided for instance rebuild".to_string())),
            );
        }
        (false, Some(true)) => {
            return answered(
                shared,
                store,
                "instance",
                "PUT",
                Err((400, "Failed getting remote image info".to_string())),
            );
        }
        _ => {}
    }
    let named = sent
        .get("source")
        .and_then(|source| source.get("fingerprint"))
        .and_then(Value::as_str)
        .map_or_else(
            || {
                // A registry named with a credential in its address is told from one named without.
                let with_credential = sent
                    .get("source")
                    .and_then(|source| source.get("server"))
                    .and_then(Value::as_str)
                    .is_some_and(|server| server.contains('@'));
                if with_credential {
                    "registry+credential".to_string()
                } else {
                    "registry".to_string()
                }
            },
            |fingerprint| format!("store:{fingerprint}"),
        );
    // The new root holds what the image keeps under `/run`, as a created one does.
    let image_run = store.image_run.iter().cloned().collect();
    store.run_disk.insert(key.clone(), image_run);
    lock(&shared.rebuilds).entry(key).or_default().push(named);
    // A rebuild takes away the id map the container would start with next, as Incus does: one that has run starts
    // from the map it last ran with, and one that never ran has none left.
    if let Some(config) = store.objects[index]
        .body
        .get_mut("config")
        .and_then(Value::as_object_mut)
    {
        config.remove("volatile.idmap.next");
        config.remove("volatile.last_state.idmap");
    }
    // A rebuild that names a registry fetches the image again: Incus makes its record anew, with the address it was
    // asked at and `auto_update` on, and the instance names it.
    if let Some(source) = sent.get("source").filter(|_| !local)
        && let Some(server) = source.get("server").and_then(Value::as_str)
    {
        let alias = source.get("alias").and_then(Value::as_str).unwrap_or("");
        let fingerprint = Digest::of(format!("{server}|{alias}").as_bytes()).to_hex();
        store.put_image_from(
            &address.project,
            fingerprint.clone(),
            alias,
            true,
            Some(server),
        );
        if let Some(config) = store.objects[index]
            .body
            .get_mut("config")
            .and_then(Value::as_object_mut)
            && config.contains_key("volatile.base_image")
        {
            config.insert("volatile.base_image".to_string(), json!(fingerprint));
        }
    }
    answered(shared, store, "instance", "PUT", Ok(()))
}

fn arm_exit(shared: &Shared, address: &Address) {
    let key = (address.project.clone(), address.name.clone());
    let mut plans = lock(&shared.exit_plans);
    if let Some(plan) = plans.get(&key) {
        lock(&shared.exits).insert(key.clone(), (plan.reads, plan.output.clone()));
        if plan.once {
            plans.remove(&key);
        }
    }
}

/// Starts, stops or restarts an instance from a PUT of its state, as an operation. A stop or a restart of a hung instance fails
/// inside its operation and leaves it running, unless it is forced and only the graceful stop hangs.
fn change_state(
    shared: &Shared,
    store: &mut Store,
    request: &Request,
    address: &Address,
) -> Answer {
    let bad = |message: &str| (400, String::new(), error_envelope(400, message));
    let Some(index) = store.find(address) else {
        return (404, String::new(), error_envelope(404, "not found"));
    };
    let Ok(Value::Object(sent)) = serde_json::from_slice::<Value>(&request.body) else {
        return bad("the body is not a JSON object");
    };
    let force = sent.get("force").and_then(Value::as_bool) == Some(true);
    let running = text_of(&store.objects[index].body, "status") == "Running";
    lock(&shared.state_actions)
        .entry((address.project.clone(), address.name.clone()))
        .or_default()
        .push(text_in(&sent, "action"));
    match text_in(&sent, "action").as_str() {
        "start" if running => bad("The instance is already running"),
        // A held restart's start half is pending: the start gets the restart's lock and changes nothing by itself.
        "start" if restart_pending(store, address) => {
            *store
                .joined
                .entry((address.project.clone(), address.name.clone()))
                .or_default() += 1;
            answered(shared, store, "instance", "PUT", Ok(()))
        }
        "start" if start_refused_by_test(shared, address) => answered(
            shared,
            store,
            "instance",
            "PUT",
            Err((
                400,
                "Failed to start the instance (refused by the test)".to_string(),
            )),
        ),
        "start" => {
            if let Some(reason) =
                start_refusal(&store.objects[index].body, *lock(&shared.lxc_split))
                    .or_else(|| device_limit_refusal(shared, &store.objects[index].body))
            {
                return answered(shared, store, "instance", "PUT", Err((400, reason)));
            }
            // A create's start fails too when the writer sends it as a state change right after the create: the first
            // start of a container that empties its image's `/run` before it.
            let config = &store.objects[index].body["config"];
            let creates_start = config.get("volatile.last_state.power").is_none()
                && config[arca_kernel::ownership::RUN_TMPFS_KEY] == "true";
            if creates_start && shared.fail_create_start.load(Ordering::SeqCst) {
                let failure = Err((400, "Failed starting instance".to_string()));
                return answered(shared, store, "instance", "PUT", failure);
            }
            // A container the fake gave an id map starts from the next one, or from the one it last ran with. A
            // rebuild takes the next one away, so a container that was rebuilt before it ever started has neither:
            // Incus refuses its start, and leaves an empty map behind.
            if let Some(config) = store.objects[index]
                .body
                .get_mut("config")
                .and_then(Value::as_object_mut)
                && config.contains_key("volatile.idmap.base")
            {
                let map = ["volatile.idmap.next", "volatile.idmap.current"]
                    .into_iter()
                    .filter_map(|key| config.get(key).and_then(Value::as_str))
                    .find(|map| *map != "[]")
                    .map(str::to_string);
                let Some(map) = map else {
                    config.insert("volatile.idmap.current".to_string(), json!("[]"));
                    let failure = Err((
                        400,
                        "No ID map found for unprivileged container".to_string(),
                    ));
                    return answered(shared, store, "instance", "PUT", failure);
                };
                config.insert("volatile.idmap.current".to_string(), json!(map));
                config.insert("volatile.last_state.power".to_string(), json!("RUNNING"));
            }
            store.start(index, shared.counter.fetch_add(1, Ordering::SeqCst));
            arm_exit(shared, address);
            answered(shared, store, "instance", "PUT", Ok(()))
        }
        "stop" if !running => bad("The instance is already stopped"),
        "stop" => {
            let hung = store.hung.get(&store.objects[index].name).copied();
            if hung.is_some_and(|forced_too| forced_too || !force) {
                let failure = Err((400, "Failed shutting down instance".to_string()));
                return answered(shared, store, "instance", "PUT", failure);
            }
            stop_half(shared, store, index, address);
            if let Some(held) = held_state(store, address, false) {
                return held;
            }
            answered(shared, store, "instance", "PUT", Ok(()))
        }
        "restart" if !running => bad("The instance is already stopped"),
        "restart" => {
            // A restart is a stop and a start in one operation: a hung instance fails its stop half and stays running.
            let hung = store.hung.get(&store.objects[index].name).copied();
            if hung.is_some_and(|forced_too| forced_too || !force) {
                let failure = Err((400, "Failed shutting down instance".to_string()));
                return answered(shared, store, "instance", "PUT", failure);
            }
            // A slow one has done its stop half and is still running when the caller looks.
            if store
                .held_states
                .contains_key(&(address.project.clone(), address.name.clone()))
            {
                stop_half(shared, store, index, address);
                if let Some(held) = held_state(store, address, true) {
                    return held;
                }
            }
            // Its stop half is done when its start half cannot start the entrypoint, or is refused: it ends stopped.
            if let Some(reason) =
                start_refusal(&store.objects[index].body, *lock(&shared.lxc_split))
                    .or_else(|| device_limit_refusal(shared, &store.objects[index].body))
                    .or_else(|| {
                        start_refused_by_test(shared, address).then(|| {
                            "Failed to start the instance (refused by the test)".to_string()
                        })
                    })
            {
                store.objects[index].body["status"] = json!("Stopped");
                lock(&shared.exits).remove(&(address.project.clone(), address.name.clone()));
                return answered(shared, store, "instance", "PUT", Err((400, reason)));
            }
            store.start(index, shared.counter.fetch_add(1, Ordering::SeqCst));
            arm_exit(shared, address);
            answered(shared, store, "instance", "PUT", Ok(()))
        }
        _ => bad("the fake takes only a start, a stop or a restart"),
    }
}

/// Whether a held restart of the instance at `address` has its start half still pending.
fn restart_pending(store: &Store, address: &Address) -> bool {
    store.held.values().any(|held| {
        held.starts
            .as_ref()
            .is_some_and(|(project, name)| *project == address.project && *name == address.name)
    })
}

/// Whether a test refused the next start of the instance at `address`: every start ([`FakeIncus::refuse_start`]), or this
/// one alone ([`FakeIncus::refuse_start_once`]), which it uses up.
fn start_refused_by_test(shared: &Shared, address: &Address) -> bool {
    let key = (address.project.clone(), address.name.clone());
    let mut migration = lock(&shared.migration);
    migration.refuse_start.contains(&key) || migration.refuse_start_once.remove(&key)
}

/// A graceful stop's effect on the instance at `index`: it is stopped, its memory `/run` is gone and a planned exit with it.
fn stop_half(shared: &Shared, store: &mut Store, index: usize, address: &Address) {
    if let Some(body) = store.objects[index].body.as_object_mut() {
        body.insert("status".to_string(), json!("Stopped"));
    }
    store
        .run_memory
        .remove(&(address.project.clone(), address.name.clone()));
    if let Some(config) = store.objects[index]
        .body
        .get_mut("config")
        .and_then(Value::as_object_mut)
        && config.contains_key("volatile.last_state.power")
    {
        config.insert("volatile.last_state.power".to_string(), json!("STOPPED"));
    }
    lock(&shared.exits).remove(&(address.project.clone(), address.name.clone()));
}

/// The answer of a state change a test armed with [`FakeIncus::hold_state`]: its operation, running until the test ends it.
fn held_state(store: &mut Store, address: &Address, restart: bool) -> Option<Answer> {
    let (id, ending) = store
        .held_states
        .remove(&(address.project.clone(), address.name.clone()))?;
    let place = Place {
        kind: "instance".to_string(),
        project: address.project.clone(),
        parent: String::new(),
        name: address.name.clone(),
    };
    let operation = running_operation(&id, &place);
    store.operations.insert(id.clone(), operation.clone());
    let held = Held {
        starts: restart.then(|| (address.project.clone(), address.name.clone())),
        ends: ending.map(|(after, failure)| (Instant::now() + after, failure)),
        ..Held::default()
    };
    store.held.insert(id.clone(), held);
    Some((202, String::new(), async_envelope(&id, operation)))
}

/// Takes a snapshot of one custom volume. Its body is exactly `{"name": <snapshot>}`, kept as sent with its creation time,
/// as Incus gives one. A restricted project
/// refuses it unless its `restricted.snapshots` is `allow`, as Incus refuses a volume snapshot there.
fn volume_snapshot(
    shared: &Shared,
    store: &mut Store,
    request: &Request,
    address: &Address,
) -> Answer {
    let (pool, volume) = address.parent.split_once('/').unwrap_or_default();
    let held = Address {
        kind: "volume",
        project: address.project.clone(),
        parent: pool.to_string(),
        name: volume.to_string(),
    };
    if store.find(&held).is_none() {
        return (404, String::new(), error_envelope(404, "not found"));
    }
    if store.restricted(&address.project) && !store.allows(&address.project, "restricted.snapshots")
    {
        let message = format!(
            "Project \"{}\" doesn't allow for snapshot creation",
            address.project
        );
        return (500, String::new(), error_envelope(500, &message));
    }
    let sent = serde_json::from_slice::<Value>(&request.body).unwrap_or(Value::Null);
    let name = sent["name"].as_str().unwrap_or_default().to_string();
    if sent.as_object().is_none_or(|fields| fields.len() != 1)
        || name.is_empty()
        || name.contains('/')
    {
        return (
            400,
            String::new(),
            error_envelope(
                400,
                "the fake takes a volume snapshot body of its name alone",
            ),
        );
    }
    let place = Address {
        name: name.clone(),
        ..address.clone()
    };
    if store.find(&place).is_some() {
        return (
            409,
            String::new(),
            error_envelope(409, "the snapshot already exists"),
        );
    }
    let key = format!("volume:{}/{pool}/{volume}", address.project);
    let mut body = sent;
    body["created_at"] = json!(shared.snapshot_taken(&key));
    store.objects.push(Stored {
        kind: "volume-snapshot".to_string(),
        project: address.project.clone(),
        name,
        parent: address.parent.clone(),
        body,
    });
    answered(shared, store, "volume-snapshot", "POST", Ok(()))
}

/// Puts one custom volume back to a snapshot it holds, for a PUT whose body is exactly `{"restore": <snapshot>}`. Any
/// other PUT of a volume is answered 405, as before.
fn restore_volume(
    shared: &Shared,
    store: &mut Store,
    request: &Request,
    address: &Address,
) -> Answer {
    let sent = serde_json::from_slice::<Value>(&request.body).unwrap_or(Value::Null);
    if sent.get("restore").is_none() {
        return (
            405,
            String::new(),
            error_envelope(405, "method not allowed"),
        );
    }
    let snapshot = sent["restore"].as_str().unwrap_or_default().to_string();
    if sent.as_object().is_none_or(|fields| fields.len() != 1) || snapshot.is_empty() {
        return (
            400,
            String::new(),
            error_envelope(
                400,
                "the fake restores a volume from a body of the snapshot's name alone",
            ),
        );
    }
    let parent = format!("{}/{}", address.parent, address.name);
    let held = Address {
        kind: "volume-snapshot",
        project: address.project.clone(),
        parent: parent.clone(),
        name: snapshot.clone(),
    };
    if store.find(address).is_none() || store.find(&held).is_none() {
        return (404, String::new(), error_envelope(404, "not found"));
    }
    lock(&shared.volume_restores)
        .entry((address.project.clone(), parent))
        .or_default()
        .push(snapshot);
    answered(shared, store, "volume", "PUT", Ok(()))
}

/// Takes a snapshot of an instance, or a backup, which the fake does not keep. A restricted project refuses either unless its
/// `restricted.snapshots` or `restricted.backups` is `allow`.
fn snapshot_or_backup(
    shared: &Shared,
    store: &mut Store,
    request: &Request,
    address: &Address,
    kind: &str,
) -> Answer {
    let instance = Address {
        kind: "instance",
        project: address.project.clone(),
        parent: String::new(),
        name: address.parent.clone(),
    };
    if store.find(&instance).is_none() {
        return (404, String::new(), error_envelope(404, "not found"));
    }
    if store.restricted(&address.project)
        && !store.allows(&address.project, &format!("restricted.{kind}s"))
    {
        // As Incus answers it: a plain error, which its handler turns into a 500.
        let message = if kind == "snapshot" {
            format!(
                "Project \"{}\" doesn't allow for snapshot creation",
                address.project
            )
        } else {
            format!(
                "Project \"{}\" doesn't allow for backup creation",
                address.project
            )
        };
        return (500, String::new(), error_envelope(500, &message));
    }
    let Ok(Value::Object(sent)) = serde_json::from_slice::<Value>(&request.body) else {
        return (
            400,
            String::new(),
            error_envelope(400, "the body is not a JSON object"),
        );
    };
    let mut name = text_in(&sent, "name");
    if kind == "backup" && name.is_empty() {
        // Incus names an unnamed backup after the count of the instance's backups.
        let count = store
            .objects
            .iter()
            .filter(|object| {
                object.kind == kind
                    && object.project == address.project
                    && object.parent == address.parent
            })
            .count();
        name = format!("backup{count}");
    }
    if name.is_empty() || name.contains('/') {
        return (
            400,
            String::new(),
            error_envelope(400, "the snapshot has no usable name"),
        );
    }
    let place = Address {
        name: name.clone(),
        ..address.clone()
    };
    if store.find(&place).is_some() {
        return (
            409,
            String::new(),
            error_envelope(409, "the snapshot already exists"),
        );
    }
    if kind == "snapshot" {
        let held = store
            .run_disk
            .get(&(address.project.clone(), address.parent.clone()))
            .cloned()
            .unwrap_or_default();
        store.run_snapshots.insert(
            (
                address.project.clone(),
                address.parent.clone(),
                name.clone(),
            ),
            held,
        );
    }
    let mut body =
        json!({ "name": name, "stateful": sent.get("stateful").cloned().unwrap_or(json!(false)) });
    if kind == "snapshot" {
        let source = &store.objects[store.find(&instance).expect("instance exists")].body;
        for key in ["config", "devices", "profiles"] {
            if let Some(value) = source.get(key) {
                body[key] = value.clone();
            }
        }
        let key = format!("instance:{}/{}", address.project, address.parent);
        body["created_at"] = json!(shared.snapshot_taken(&key));
    }
    store.objects.push(Stored {
        kind: kind.to_string(),
        project: address.project.clone(),
        name: name.clone(),
        parent: address.parent.clone(),
        body,
    });
    answered(shared, store, kind, "POST", Ok(()))
}

/// Moves a stopped instance to the project its POST names, under its own name, with its snapshots, as an operation. As Incus
/// 7.5 does, the move is a copy: the instance gets a new `volatile.uuid` and `volatile.apply_template` is `copy`. Its devices
/// are expanded in the new project with the volatile reset. A rename, a migration or any other POST is refused.
fn move_instance(
    shared: &Shared,
    store: &mut Store,
    request: &Request,
    address: &Address,
) -> Answer {
    let bad = |code: u16, message: &str| (code, String::new(), error_envelope(code, message));
    let Some(index) = store.find(address) else {
        return bad(404, "not found");
    };
    let Ok(Value::Object(sent)) = serde_json::from_slice::<Value>(&request.body) else {
        return bad(400, "the body is not a JSON object");
    };
    if sent.get("migration") == Some(&json!(true)) {
        return push(shared, store, address, &sent);
    }
    let name = text_in(&sent, "name");
    let to = text_in(&sent, "project");
    let plain = sent.keys().all(|key| key == "name" || key == "project");
    if !plain || name != address.name || to.is_empty() || to == address.project {
        return bad(
            400,
            "the fake only moves an instance to another project under its own name",
        );
    }
    if text_of(&store.objects[index].body, "status") == "Running" {
        return bad(400, "Instance must be stopped to be moved");
    }
    if store.project_config(&to).is_none() {
        return bad(404, "Project not found");
    }
    let taken = Address {
        project: to.clone(),
        ..address.clone()
    };
    if store.find(&taken).is_some() {
        return bad(409, "the name is taken in the target project");
    }
    if let Some(reason) = store.moved_in_refusal(&to, &store.objects[index].body) {
        return bad(403, &reason);
    }
    let from = std::mem::replace(&mut store.objects[index].project, to.clone());
    if let Some(body) = store.objects[index].body.as_object_mut() {
        body.insert("project".to_string(), json!(to));
        if let Some(config) = body.get_mut("config").and_then(Value::as_object_mut) {
            config.insert("volatile.uuid".to_string(), json!(shared.next_id()));
            config.insert("volatile.apply_template".to_string(), json!("copy"));
        }
    }
    for object in &mut store.objects {
        if object.kind == "snapshot" && object.project == from && object.parent == name {
            object.project = to.clone();
        }
    }
    store.expand(index, true);
    answered(shared, store, "instance", "POST", Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(list: &[&str]) -> Vec<String> {
        list.iter().map(|word| word.to_string()).collect()
    }

    /// go-shellquote's `Split`, as Incus reads `oci.entrypoint`: quotes, escapes, an escaped line break, an empty word.
    #[test]
    fn an_entrypoint_splits_as_go_shellquote_splits_it() {
        assert_eq!(
            oci_entrypoint_args(" /bin/sh  -ec 'a b'\t\"c \\\"d\\\" \\x\" e\\ f ''").unwrap(),
            words(&["/bin/sh", "-ec", "a b", "c \"d\" \\x", "e f", ""])
        );
        assert_eq!(
            oci_entrypoint_args("one\\\n two\\\nthree").unwrap(),
            words(&["one", "twothree"])
        );
        assert_eq!(oci_entrypoint_args("a\rb").unwrap(), words(&["a\rb"]));
        for broken in ["'open", "\"open", "end\\", "\"a\\"] {
            assert!(oci_entrypoint_args(broken).is_err(), "{broken:?}");
        }
    }

    /// The form a script word had before it lost its spaces, as a node logged it in `lxc.execute.cmd`: liblxc 6.0 and
    /// later give init the entrypoint's words, liblxc 5.0 and older split the script on its spaces, so `sh -c` gets
    /// `'__arca_script=$(printf` and `$0` is `%s`.
    #[test]
    fn a_script_word_with_spaces_reaches_init_whole_only_on_liblxc_6() {
        let entrypoint = "/bin/sh -ec '__arca_script=$(printf %s QUJD | base64 -d) && eval \"$__arca_script\"' nats";
        let meant = oci_entrypoint_args(entrypoint).unwrap();
        assert_eq!(meant.len(), 4);
        assert_eq!(
            lxc_execute_argv(entrypoint, LxcSplit::Quoted).unwrap(),
            meant
        );
        let old = lxc_execute_argv(entrypoint, LxcSplit::Spaces).unwrap();
        assert_eq!(old[2], "'__arca_script=$(printf");
        assert_eq!(old[3], "%s");
    }

    /// A word with no whitespace that starts with no quote is written bare, so both liblxc splits give it back, a
    /// quote later in it included; an empty word or one that starts with a quote is quoted, and only liblxc 6.0 and
    /// later take the quotes off again.
    #[test]
    fn only_a_bare_word_reaches_init_alike_on_both_liblxc_splits() {
        let bare = "/bin/sh -ec '__arca_script=$(echo${IFS}QUJD|base64${IFS}-d)&&eval${IFS}\"$__arca_script\"' nats";
        let meant = oci_entrypoint_args(bare).unwrap();
        assert_eq!(
            meant[2],
            "__arca_script=$(echo${IFS}QUJD|base64${IFS}-d)&&eval${IFS}\"$__arca_script\""
        );
        for split in [LxcSplit::Spaces, LxcSplit::Quoted] {
            assert_eq!(lxc_execute_argv(bare, split).unwrap(), meant, "{split:?}");
        }
        for (entrypoint, quoted) in [
            ("/x ''", words(&["/x", ""])),
            ("/x \"'a'\"", words(&["/x", "'a'"])),
            ("/x '\"a'", words(&["/x", "\"a"])),
            ("/x 'a\tb'", words(&["/x", "a\tb"])),
        ] {
            assert_eq!(
                oci_entrypoint_args(entrypoint).unwrap(),
                quoted,
                "{entrypoint}"
            );
            assert_eq!(
                lxc_execute_argv(entrypoint, LxcSplit::Quoted).unwrap(),
                quoted,
                "{entrypoint}"
            );
            assert_ne!(
                lxc_execute_argv(entrypoint, LxcSplit::Spaces).unwrap(),
                quoted,
                "{entrypoint}"
            );
        }
    }

    /// A word with whitespace and both kinds of quote cannot be encoded, as postgres-autopg's raw script could not:
    /// Incus fails the start with its own error, on either liblxc.
    #[test]
    fn a_word_with_both_quotes_and_a_space_cannot_be_encoded() {
        let entrypoint = "/bin/sh -ec 'RULE='\\''host app'\\''; echo \"$X\"' x";
        for split in [LxcSplit::Spaces, LxcSplit::Quoted] {
            let error = lxc_execute_argv(entrypoint, split).unwrap_err();
            assert!(
                error.starts_with("Unable to encode command argument"),
                "{error}"
            );
        }
        assert!(
            start_refusal(
                &json!({ "config": { "oci.entrypoint": entrypoint } }),
                LxcSplit::Quoted
            )
            .is_some_and(|reason| reason.starts_with("Unable to encode command argument"))
        );
    }

    /// liblxc's two splits. 4.0 and 5.0: single spaces alone, empty words skipped, quotes and tabs kept. 6.0 and
    /// later: C's whitespace only (not a no-break space), a closing quote ends its word with no space after it, a
    /// quote later in a word is plain, and a quoted word that never closes is dropped.
    #[test]
    fn each_liblxc_split_is_liblxcs_own() {
        assert_eq!(
            lxc_split_cmd("a  \"b c\"\tx'y", LxcSplit::Spaces),
            words(&["a", "\"b", "c\"\tx'y"])
        );
        assert_eq!(
            lxc_split_cmd("a \"b c\"d x'y 'e", LxcSplit::Quoted),
            words(&["a", "b c", "d", "x'y"])
        );
        assert_eq!(
            lxc_split_cmd("a\u{a0}b\u{b}c", LxcSplit::Quoted),
            words(&["a\u{a0}b", "c"])
        );
    }

    /// Incus 7.6 refuses a line break or a carriage return in any LXC config value at start, an environment value's too.
    #[test]
    fn a_start_is_refused_for_a_carriage_return_in_the_environment() {
        let instance = json!({ "config": { "environment.A": "one\rtwo" } });
        assert!(start_refusal(&instance, LxcSplit::Quoted).is_some());
        let instance =
            json!({ "config": { "environment.A": "one two", "oci.entrypoint": "/x y" } });
        assert_eq!(start_refusal(&instance, LxcSplit::Spaces), None);
        let machine =
            json!({ "type": "virtual-machine", "config": { "environment.A": "one\rtwo" } });
        assert_eq!(start_refusal(&machine, LxcSplit::Spaces), None);
    }

    #[test]
    fn a_query_parameter_is_found_by_its_exact_key() {
        assert_eq!(query_param("project=svc&x=1", "project"), Some("svc"));
        assert_eq!(query_param("xproject=svc", "project"), None);
        assert_eq!(query_param("", "project"), None);
    }

    #[test]
    fn the_instance_listing_is_served_at_recursion_one_and_two_only() {
        assert!(matches!(
            parse("/1.0/instances?all-projects=true&recursion=1"),
            Some(Route::ListInstances)
        ));
        assert!(matches!(
            parse("/1.0/instances?all-projects=true&recursion=2"),
            Some(Route::ListInstancesWithState)
        ));
        assert_eq!(
            parse("/1.0/instances?all-projects=true&recursion=2").map(|r| r.methods()),
            Some(&["GET"][..])
        );
    }

    #[test]
    fn an_unknown_path_has_no_route_and_a_known_collection_takes_only_post() {
        assert!(parse("/1.0/nope").is_none());
        assert!(matches!(parse("/1.0/projects"), Some(Route::Collection(_))));
        assert!(matches!(
            parse("/1.0/projects?recursion=1"),
            Some(Route::ListProjects)
        ));
        assert_eq!(
            parse("/1.0/instances").map(|r| r.methods()),
            Some(&["POST"][..])
        );
        assert_eq!(
            parse("/1.0/instances/a").map(|r| r.methods()),
            Some(&["GET", "POST", "PUT", "PATCH", "DELETE"][..])
        );
        assert_eq!(
            parse("/1.0/instances/a/state").map(|r| r.methods()),
            Some(&["GET", "PUT"][..])
        );
    }

    #[test]
    fn a_merge_removes_a_key_set_to_empty_and_replaces_top_level_keys() {
        let mut object = json!({"config": {"a": "1", "b": "2"}, "description": "x"})
            .as_object()
            .cloned()
            .unwrap_or_default();
        let changes = json!({"config": {"a": "", "c": "3"}, "description": "y"})
            .as_object()
            .cloned()
            .unwrap_or_default();
        merge(&mut object, &changes).expect("a valid merge");
        assert_eq!(object["config"], json!({"b": "2", "c": "3"}));
        assert_eq!(object["description"], json!("y"));
    }

    #[test]
    fn a_config_value_that_is_not_text_is_refused_by_the_merge() {
        let mut object = Map::new();
        let changes = json!({"config": {"a": 1}})
            .as_object()
            .cloned()
            .unwrap_or_default();
        assert!(merge(&mut object, &changes).is_err());
    }

    #[test]
    fn the_etag_changes_with_the_object_and_is_quoted() {
        let first = etag_of(&json!({"config": {"a": "1"}}));
        let second = etag_of(&json!({"config": {"a": "2"}}));
        assert_ne!(first, second);
        assert!(first.starts_with('"') && first.ends_with('"'));
    }
}

/// Hermetic scripts for the closed service seam. Unscripted commands exit 127.
#[derive(Default)]
struct ServiceFake {
    scripts: std::collections::VecDeque<ExecScript>,
    calls: Vec<ServiceRequest>,
    recordings: BTreeMap<String, Vec<u8>>,
    files: BTreeMap<String, Vec<u8>>,
    /// How many file requests to a virtual machine still fail, as they do until its guest agent runs.
    agent_unready: u32,
    /// The type, mode, uid and gid each file was written with, as the request's headers gave them.
    file_meta: BTreeMap<String, [String; 4]>,
    /// The paths whose next writes fail, with how many still do.
    refused_writes: BTreeMap<String, u32>,
    /// Whether a directory request for a path that exists is refused. Incus 7.6 answers it with success.
    refuse_existing_directory: bool,
    /// Whether the answer to the exec just started is cut half way ([`ExecScript::cut_answer`]).
    cut_answer: bool,
}

/// Request evidence for tests only; bodies may contain test secrets, so this has no Debug implementation.
#[derive(Clone)]
pub struct ServiceRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub struct ExecScript {
    pub argv: Vec<String>,
    pub exit: i64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub held: bool,
    pub swap_uuid: bool,
    pub post_status: u16,
    /// The command starts, but the answer to its request is cut half way.
    pub cut_answer: bool,
    /// The command's operation fails, as one whose program could not be run does.
    pub op_failed: bool,
}
impl ExecScript {
    pub fn new(argv: Vec<String>, exit: i64, stdout: &str) -> Self {
        Self {
            argv,
            exit,
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
            held: false,
            swap_uuid: false,
            post_status: 200,
            cut_answer: false,
            op_failed: false,
        }
    }
}
impl FakeIncus {
    pub fn script_exec(&self, script: ExecScript) {
        lock(&self.shared.service).scripts.push_back(script);
    }
    pub fn service_requests(&self) -> Vec<ServiceRequest> {
        lock(&self.shared.service).calls.clone()
    }
    pub fn recordings(&self) -> usize {
        lock(&self.shared.service).recordings.len()
    }
    pub fn service_files(&self) -> BTreeMap<String, Vec<u8>> {
        lock(&self.shared.service).files.clone()
    }
    /// Puts `bytes` at `path` in the instance as its image put it there: what a rebuilt root holds, since the fake keeps
    /// no root of its own.
    pub fn set_service_file(&self, project: &str, instance: &str, path: &str, bytes: &[u8]) {
        lock(&self.shared.service)
            .files
            .insert(format!("{project}/{instance}:{path}"), bytes.to_vec());
    }
    /// Makes the next `times` writes of a file at `path` fail, in any instance.
    pub fn refuse_file_writes(&self, path: &str, times: u32) {
        lock(&self.shared.service)
            .refused_writes
            .insert(path.to_string(), times);
    }
    /// Makes the next `times` file requests to a virtual machine fail, as Incus fails them while the guest agent has
    /// not started yet.
    pub fn set_guest_agent_unready(&self, times: u32) {
        lock(&self.shared.service).agent_unready = times;
    }
    /// Makes a directory request for a path that already exists fail. Incus 7.6 answers one with success; this is a
    /// server that does not.
    pub fn set_refuse_existing_directory(&self, refuse: bool) {
        lock(&self.shared.service).refuse_existing_directory = refuse;
    }
    /// Puts a file or a directory into an instance's guest as something inside the guest made it: `kind` is `file` or
    /// `directory`, and `mode` and `owner` (its uid; its group is root's) are what a read of it then reports.
    pub fn put_guest_file(
        &self,
        project: &str,
        name: &str,
        path: &str,
        kind: &str,
        mode: &str,
        owner: u32,
    ) {
        let mut service = lock(&self.shared.service);
        let key = format!("{project}/{name}:{path}");
        service.files.insert(key.clone(), Vec::new());
        service.file_meta.insert(
            key,
            [
                kind.to_string(),
                mode.to_string(),
                owner.to_string(),
                "0".to_string(),
            ],
        );
    }
}

/// The headers Incus answers a file read with: the file's type, mode and owner. Empty for every other answer.
fn file_headers(shared: &Shared, request: &Request, status: u16) -> String {
    if request.method != "GET" || status != 200 || !request.path().ends_with("/files") {
        return String::new();
    }
    let segments: Vec<&str> = request.path().split('/').collect();
    let ["", "1.0", "instances", name, "files"] = segments.as_slice() else {
        return String::new();
    };
    let query = request.target.split_once('?').map_or("", |(_, q)| q);
    let project = query_param(query, "project").unwrap_or(DEFAULT_PROJECT);
    let path = crate::read::percent_decode(query_param(query, "path").unwrap_or(""));
    let service = lock(&shared.service);
    match service.file_meta.get(&format!("{project}/{name}:{path}")) {
        Some([kind, mode, uid, gid]) => format!(
            "X-Incus-type: {kind}\r\nX-Incus-mode: {mode}\r\nX-Incus-uid: {uid}\r\nX-Incus-gid: {gid}\r\n"
        ),
        None => {
            let store = lock(&shared.store);
            let owner = |form: &str| store.image_run_owners.get(form).copied().unwrap_or(0);
            match run_on_disk_entry(&store, &service, project, name, &path) {
                Some(RunEntry::Directory(_)) => {
                    let uid = owner(&format!("{path}/"));
                    format!(
                        "X-Incus-type: directory\r\nX-Incus-mode: 0755\r\nX-Incus-uid: {uid}\r\nX-Incus-gid: {uid}\r\n"
                    )
                }
                Some(RunEntry::File) => {
                    let uid = owner(&path);
                    format!(
                        "X-Incus-type: file\r\nX-Incus-mode: 0644\r\nX-Incus-uid: {uid}\r\nX-Incus-gid: {uid}\r\n"
                    )
                }
                None => String::new(),
            }
        }
    }
}

/// What is at `path` under `/run` on a container's root disk, when its `/run` is not a memory one: what its image put
/// there and what was written since. `None` for a path elsewhere, one with nothing there, and any path of a container
/// that runs with a memory `/run`.
enum RunEntry {
    /// A directory, with the names in it.
    Directory(Vec<String>),
    File,
}

fn run_on_disk_entry(
    store: &Store,
    service: &ServiceFake,
    project: &str,
    name: &str,
    path: &str,
) -> Option<RunEntry> {
    let key = (project.to_string(), name.to_string());
    if (path != "/run" && !path.starts_with("/run/")) || store.run_memory.contains(&key) {
        return None;
    }
    let prefix = format!("{path}/");
    let written = format!("{project}/{name}:");
    let paths = store
        .run_disk
        .get(&key)
        .into_iter()
        .flatten()
        .map(String::as_str)
        .chain(
            service
                .files
                .keys()
                .filter_map(|file| file.strip_prefix(written.as_str())),
        );
    let mut names = BTreeSet::new();
    let mut directory = path == "/run";
    let mut file = false;
    for found in paths {
        if found == prefix {
            directory = true;
        } else if found == path {
            file = true;
        } else if let Some(rest) = found.strip_prefix(prefix.as_str()) {
            directory = true;
            if let Some(first) = rest.split('/').next().filter(|first| !first.is_empty()) {
                names.insert(first.to_string());
            }
        }
    }
    if directory {
        Some(RunEntry::Directory(names.into_iter().collect()))
    } else if file {
        Some(RunEntry::File)
    } else {
        None
    }
}

fn service_response(shared: &Shared, request: &Request) -> Option<(u16, Vec<u8>)> {
    let segments: Vec<&str> = request.path().split('/').collect();
    let ["", "1.0", "instances", name, rest @ ..] = segments.as_slice() else {
        return None;
    };
    if !matches!(rest, ["exec"] | ["files"] | ["logs", "exec-output", _]) {
        return None;
    }
    let query = request.target.split_once('?').map_or("", |(_, q)| q);
    let project = query_param(query, "project").unwrap_or(DEFAULT_PROJECT);
    let mut service = lock(&shared.service);
    service.calls.push(ServiceRequest {
        method: request.method.clone(),
        path: request.target.clone(),
        headers: request.headers.clone(),
        body: request.body.clone(),
    });
    let encoded = |code, message| {
        (
            code,
            serde_json::to_vec(&error_envelope(code, message)).unwrap(),
        )
    };
    let mut store = lock(&shared.store);
    let Some(index) = store
        .objects
        .iter()
        .position(|o| o.kind == "instance" && o.project == project && o.name == *name)
    else {
        return Some(encoded(404, "not found"));
    };
    if let ["logs", "exec-output", _] = rest {
        let key = format!("{project}:{}", request.path());
        return Some(match request.method.as_str() {
            "GET" => service
                .recordings
                .get(&key)
                .cloned()
                .map_or_else(|| encoded(404, "not found"), |bytes| (200, bytes)),
            "DELETE" => {
                if service.recordings.remove(&key).is_some() {
                    (200, b"{}".to_vec())
                } else {
                    encoded(404, "not found")
                }
            }
            _ => encoded(405, "method"),
        });
    }
    if rest == ["files"] {
        let path = crate::read::percent_decode(query_param(query, "path").unwrap_or(""));
        let key = format!("{project}/{name}:{path}");
        // A virtual machine takes or gives a file through its guest agent only: not while it is stopped, and not
        // before the agent runs.
        if matches!(request.method.as_str(), "POST" | "GET")
            && store.objects[index].body["type"] == "virtual-machine"
        {
            if store.objects[index].body["status"] != "Running" {
                return Some(encoded(500, "Instance is not running"));
            }
            if service.agent_unready > 0 {
                service.agent_unready -= 1;
                return Some(encoded(500, "Failed to connect to the agent"));
            }
        }
        // `/run` on the root disk: a directory reads as the list of its names, and only an empty one is removed.
        if matches!(request.method.as_str(), "GET" | "DELETE")
            && let Some(entry) = run_on_disk_entry(&store, &service, project, name, &path)
        {
            if request.method == "GET" {
                if let RunEntry::Directory(names) = entry {
                    let listing = json!({
                        "type": "sync", "status": "Success", "status_code": 200,
                        "operation": "", "error_code": 0, "error": "", "metadata": names,
                    });
                    return Some((200, serde_json::to_vec(&listing).unwrap()));
                }
                return Some((200, service.files.get(&key).cloned().unwrap_or_default()));
            }
            if matches!(&entry, RunEntry::Directory(names) if !names.is_empty()) {
                return Some(encoded(
                    500,
                    &format!("remove {path}: sftp: \"remove {path}: directory not empty\""),
                ));
            }
            let run_key = (project.to_string(), name.to_string());
            if let Some(disk) = store.run_disk.get_mut(&run_key) {
                disk.remove(&path);
                disk.remove(&format!("{path}/"));
            }
            service.files.remove(&key);
            service.file_meta.remove(&key);
            return Some((200, b"{}".to_vec()));
        }
        return Some(match request.method.as_str() {
            "POST" => {
                let header = |name: &str| request.header(name).unwrap_or("").to_string();
                let directory = header("x-incus-type") == "directory";
                if let Some(left) = service.refused_writes.get_mut(&path)
                    && *left > 0
                {
                    *left -= 1;
                    return Some(encoded(500, "no space left on device"));
                }
                if directory && service.files.contains_key(&key) {
                    // Incus leaves a directory that exists as it is and answers with success.
                    return Some(if service.refuse_existing_directory {
                        encoded(500, "file exists")
                    } else {
                        (200, b"{}".to_vec())
                    });
                }
                // Incus sets the mode and the owner of a file it creates, and leaves those of one that exists.
                if !service.files.contains_key(&key) {
                    service.file_meta.insert(
                        key.clone(),
                        [
                            header("x-incus-type"),
                            header("x-incus-mode"),
                            header("x-incus-uid"),
                            header("x-incus-gid"),
                        ],
                    );
                }
                service.files.insert(key, request.body.clone());
                (200, b"{}".to_vec())
            }
            "GET" => service
                .files
                .get(&key)
                .cloned()
                .map_or_else(|| encoded(404, "not found"), |bytes| (200, bytes)),
            "DELETE" => {
                service.files.remove(&key);
                service.file_meta.remove(&key);
                (200, b"{}".to_vec())
            }
            _ => encoded(405, "method"),
        });
    }
    if request.method != "POST" {
        return Some(encoded(405, "method"));
    }
    if store.objects[index].body["status"] != "Running" {
        return Some(encoded(400, "instance is stopped"));
    }
    let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
    let argv: Vec<String> = body["command"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    let script = if service.scripts.front().is_some_and(|s| s.argv == argv) {
        service.scripts.pop_front().unwrap()
    } else {
        ExecScript::new(argv, 127, "")
    };
    if script.post_status != 200 {
        return Some(encoded(script.post_status, "scripted failure"));
    }
    let id = shared.next_id();
    let mut op = running_operation(&id, &place_of_stored(&store.objects[index]));
    op["description"] = json!("Executing command");
    op["metadata"] = json!({"return":script.exit});
    if script.op_failed {
        op["status"] = json!("Failure");
        op["status_code"] = json!(400);
        op["err"] = json!("the command could not be run");
    } else if !script.held {
        op["status"] = json!("Success");
        op["status_code"] = json!(200);
    } else {
        store.held.insert(id.clone(), Held::default());
    }
    if script.swap_uuid {
        store.objects[index].body["config"]["volatile.uuid"] = json!(shared.next_id());
    }
    if body["command"]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v == "/usr/bin/rm"))
    {
        service
            .files
            .retain(|key, _| !key.starts_with(&format!("{project}/{name}:/run/arca-ts/")));
    }
    for (extension, bytes) in [("stdout", script.stdout), ("stderr", script.stderr)] {
        service.recordings.insert(
            format!("{project}:/1.0/instances/{name}/logs/exec-output/exec_{id}.{extension}"),
            bytes,
        );
    }
    store.operations.insert(id, op.clone());
    service.cut_answer = script.cut_answer;
    Some((200, serde_json::to_vec(&op).unwrap()))
}

/// What a push from this fake does, taken in order, one per push: by default it lands on the peer at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushPlan {
    /// The push lands on the peer at once and its operation succeeds.
    Pass,
    /// The push fails with this message, and the peer's receiving operation fails with it: nothing lands.
    Fail(String),
    /// The push runs until the test ends it ([`FakeIncus::held_pushes`]), showing `processed` bytes moved at `speed`
    /// bytes a second meanwhile. Released, it lands; failed, nothing lands.
    Hold { processed: u64, speed: u64 },
}

/// The migrations a fake receives and sends.
#[derive(Default)]
struct MigrationFake {
    /// Each receiving operation by its id: what lands when the push arrives, and the secrets it must carry.
    receiving: BTreeMap<String, Receiving>,
    /// The bytes a push of an object reports, by `instance:<project>/<name>` or `volume:<project>/<pool>/<name>`.
    sizes: BTreeMap<String, u64>,
    /// What the next pushes do, in order.
    plans: std::collections::VecDeque<PushPlan>,
    /// Every push this fake sent, as `<key> -> <operation url>`.
    pushes: Vec<String>,
    /// The held pushes still running, by operation id.
    held_pushes: Vec<String>,
    /// The instances whose start is refused, by project and name.
    refuse_start: BTreeSet<(String, String)>,
    /// The instances whose next start alone is refused, by project and name.
    refuse_start_once: BTreeSet<(String, String)>,
    /// The `host:port` addresses this fake, as a target, does not answer a push on.
    unreachable: std::collections::BTreeSet<String>,
    /// Whether this fake's pushes leave the guest files behind (a copy whose files differ from the source's).
    skip_files: bool,
    /// How many reads a receiving operation whose push failed stays running, holding its instance, before it fails.
    linger: u32,
    /// The receiving operations that failed and still run: their reads left, their error, and the object they hold.
    lingering: BTreeMap<String, (u32, String, Place)>,
    /// The bytes written to each object so far ([`FakeIncus::write_data`]), by the key of [`MigrationFake::sizes`].
    written: BTreeMap<String, u64>,
    /// How much had been written to its object when each snapshot was taken, by the snapshot's creation time.
    marks: BTreeMap<String, u64>,
    /// Every stream a push sent: `{key, refresh, base, bytes}`, `base` the snapshot it sent the difference from.
    streams: Vec<Value>,
    /// How many of the next objects this fake receives land without their snapshots.
    drop_snapshots: u32,
    /// How many of the next pushes this fake sends report no progress.
    silent_pushes: u32,
}

/// A receiving operation: the object it lands, and its two secrets.
struct Receiving {
    place: Place,
    body: Value,
    control: String,
    fs: String,
    refresh: bool,
}

impl FakeIncus {
    /// Makes this fake the source of migrations to `target`: a push names one of `target`'s receiving operations, and
    /// what it carries lands there, as a target daemon on the network would take it. Guest files go with an instance.
    pub fn link_migration(&self, target: &FakeIncus) {
        *lock(&self.shared.peer) = Some(Arc::clone(&target.shared));
    }

    /// The bytes a push of `key` (`instance:<project>/<name>` or `volume:<project>/<pool>/<name>`) reports moving.
    pub fn set_push_bytes(&self, key: &str, bytes: u64) {
        lock(&self.shared.migration)
            .sizes
            .insert(key.to_string(), bytes);
    }

    /// What the next push does; plans are taken in the order they were given.
    pub fn plan_push(&self, plan: PushPlan) {
        lock(&self.shared.migration).plans.push_back(plan);
    }

    /// Every push this fake sent so far, as `<key> -> <the receiving operation's URL>`.
    pub fn pushes(&self) -> Vec<String> {
        lock(&self.shared.migration).pushes.clone()
    }

    /// The held pushes still running.
    pub fn held_pushes(&self) -> Vec<OpId> {
        lock(&self.shared.migration)
            .held_pushes
            .iter()
            .cloned()
            .map(OpId)
            .collect()
    }

    /// Does not answer a push sent to `address` (`host:port`): the push fails to connect, and the receiving operation
    /// keeps waiting for one on another address.
    pub fn unreachable_at(&self, address: &str) {
        lock(&self.shared.migration)
            .unreachable
            .insert(address.to_string());
    }

    /// Pushes from now on land without the instance's guest files: the copy's files are not the source's.
    pub fn push_without_files(&self) {
        lock(&self.shared.migration).skip_files = true;
    }

    /// A receiving operation whose push fails stays running for `reads` more reads of it or busy deletes of its object,
    /// holding its object: a delete of that instance meanwhile is refused as busy, as Incus refuses it while the create
    /// operation still runs.
    pub fn receive_lingers(&self, reads: u32) {
        lock(&self.shared.migration).linger = reads;
    }

    /// Adds an instance as one created on this host by someone else: `body` names it, its project and its config; it
    /// is given a uuid of its own.
    pub fn add_instance(&self, body: Value) {
        let mut body = body;
        let uuid = self.shared.next_id();
        if let Some(object) = body.as_object_mut() {
            object.entry("config").or_insert_with(|| json!({}));
            object.entry("status").or_insert_with(|| json!("Stopped"));
            object.entry("devices").or_insert_with(|| json!({}));
        }
        body["config"]["volatile.uuid"] = json!(uuid);
        let project = body["project"].as_str().unwrap_or("default").to_string();
        let name = body["name"].as_str().unwrap_or_default().to_string();
        lock(&self.shared.store).objects.push(Stored {
            kind: "instance".to_string(),
            project,
            name,
            parent: String::new(),
            body,
        });
    }

    /// Refuses every start of the instance, a restart's start half included, as Incus refuses one that cannot start here.
    pub fn refuse_start(&self, project: &str, name: &str) {
        lock(&self.shared.migration)
            .refuse_start
            .insert((project.to_string(), name.to_string()));
    }

    /// Refuses the next start of the instance alone, a restart's start half included: a restart then ends stopped, as one
    /// whose start half Incus failed after its stop half. The start after it is served as usual.
    pub fn refuse_start_once(&self, project: &str, name: &str) {
        lock(&self.shared.migration)
            .refuse_start_once
            .insert((project.to_string(), name.to_string()));
    }

    /// Sets the used and total bytes the pool's resources answer.
    pub fn set_pool_space(&self, pool: &str, used: u64, total: u64) {
        let mut store = lock(&self.shared.store);
        if let Some((_, resources)) = store.pools.iter_mut().find(|(name, _)| name == pool) {
            *resources = json!({ "space": { "used": used, "total": total } });
        }
    }

    /// Adds a custom volume on `pool` in `project` with `body` as its config and description, as one made earlier.
    pub fn add_volume(&self, project: &str, pool: &str, name: &str, body: Value) {
        let mut body = body;
        if let Some(object) = body.as_object_mut() {
            object.insert("name".to_string(), json!(name));
            object.insert("project".to_string(), json!(project));
            object.insert("pool".to_string(), json!(pool));
            object.entry("type").or_insert_with(|| json!("custom"));
            object.entry("config").or_insert_with(|| json!({}));
        }
        lock(&self.shared.store).objects.push(Stored {
            kind: "volume".to_string(),
            project: project.to_string(),
            name: name.to_string(),
            parent: pool.to_string(),
            body,
        });
    }

    /// Writes a file into an instance's guest, as the guest wrote it: a read through the file API answers `bytes`.
    pub fn write_guest_file(&self, project: &str, name: &str, path: &str, bytes: &[u8]) {
        lock(&self.shared.service)
            .files
            .insert(format!("{project}/{name}:{path}"), bytes.to_vec());
    }

    /// Records `bytes` written to the object `key` (`instance:<project>/<name>` or `volume:<project>/<pool>/<name>`): a
    /// refresh from a snapshot taken before sends them.
    pub fn write_data(&self, key: &str, bytes: u64) {
        *lock(&self.shared.migration)
            .written
            .entry(key.to_string())
            .or_insert(0) += bytes;
    }

    /// Every stream a push of this fake sent, in order: `{key, refresh, base, bytes}`, `base` the snapshot both sides
    /// held that it sent the difference from (`null` for a whole copy).
    pub fn streams(&self) -> Vec<Value> {
        lock(&self.shared.migration).streams.clone()
    }

    /// The names of the instance's snapshots, oldest first.
    pub fn snapshot_names(&self, project: &str, name: &str) -> Vec<String> {
        snapshots_held(&lock(&self.shared.store), "instance", project, "", name)
            .iter()
            .map(|snapshot| text_of(snapshot, "name"))
            .collect()
    }

    /// The names of the custom volume's snapshots, oldest first.
    pub fn volume_snapshot_names(&self, project: &str, pool: &str, name: &str) -> Vec<String> {
        snapshots_held(&lock(&self.shared.store), "volume", project, pool, name)
            .iter()
            .map(|snapshot| text_of(snapshot, "name"))
            .collect()
    }

    /// Takes a snapshot `snapshot` of the instance, as its owner would.
    pub fn add_snapshot(&self, project: &str, name: &str, snapshot: &str) {
        let created = self
            .shared
            .snapshot_taken(&format!("instance:{project}/{name}"));
        lock(&self.shared.store).objects.push(Stored {
            kind: "snapshot".to_string(),
            project: project.to_string(),
            name: snapshot.to_string(),
            parent: name.to_string(),
            body: json!({ "name": snapshot, "stateful": false, "created_at": created }),
        });
    }

    /// The next `count` objects this fake receives land without their snapshots, as a target that cannot keep them.
    pub fn receive_without_snapshots(&self, count: u32) {
        lock(&self.shared.migration).drop_snapshots = count;
    }

    /// The next `count` pushes this fake sends report no `fs_progress`, as Incus's push of a small difference that ends
    /// before its first progress report.
    pub fn push_without_progress(&self, count: u32) {
        lock(&self.shared.migration).silent_pushes = count;
    }

    /// Loses the instance's snapshot `snapshot` without an API call, as a target that no longer holds it.
    pub fn lose_snapshot(&self, project: &str, name: &str, snapshot: &str) {
        lock(&self.shared.store).objects.retain(|object| {
            !(object.kind == "snapshot"
                && object.project == project
                && object.parent == name
                && object.name == snapshot)
        });
    }

    /// Removes a file from an instance's guest, as the guest removed it: a read through the file API is then 404.
    pub fn remove_guest_file(&self, project: &str, name: &str, path: &str) {
        lock(&self.shared.service)
            .files
            .remove(&format!("{project}/{name}:{path}"));
    }

    /// Whether an object of `kind` (`instance` or `volume`) is held under that name.
    pub fn holds(&self, kind: &str, project: &str, name: &str) -> bool {
        lock(&self.shared.store)
            .objects
            .iter()
            .any(|object| object.kind == kind && object.project == project && object.name == name)
    }

    /// The status of the instance, `None` when there is none.
    pub fn instance_status(&self, project: &str, name: &str) -> Option<String> {
        lock(&self.shared.store)
            .objects
            .iter()
            .find(|object| {
                object.kind == "instance" && object.project == project && object.name == name
            })
            .map(|object| text_of(&object.body, "status"))
    }
}

/// A create whose source is a migration: the receiving side of a push. The object lands only when the push arrives,
/// through the operation answered here, which holds the secrets the push must carry. A refresh of an object already
/// held keeps its uuid.
fn receive(
    shared: &Shared,
    store: &mut Store,
    address: &Address,
    mut body: Map<String, Value>,
) -> Answer {
    let bad = |code: u16, message: &str| (code, String::new(), error_envelope(code, message));
    let source = body.remove("source").unwrap_or(Value::Null);
    if source.get("mode").and_then(Value::as_str) != Some("push") {
        return bad(400, "the fake receives a migration by push only");
    }
    let refresh = source.get("refresh") == Some(&json!(true));
    let name = text_in(&body, "name");
    if name.is_empty() || name.contains('/') {
        return bad(400, "the object has no usable name");
    }
    let parent = address.parent.clone();
    if address.kind == "volume" && !store.pools.iter().any(|(pool, _)| *pool == parent) {
        return bad(404, "the storage pool is not found");
    }
    if address.kind == "instance" && store.project_config(&address.project).is_none() {
        return bad(404, "Project not found");
    }
    let place = Place {
        kind: address.kind.to_string(),
        project: address.project.clone(),
        parent: parent.clone(),
        name: name.clone(),
    };
    if !refresh
        && store
            .objects
            .iter()
            .any(|object| place_of_stored(object) == place)
    {
        return bad(409, "the object already exists");
    }
    body.insert("project".to_string(), json!(address.project));
    body.entry("config").or_insert_with(|| json!({}));
    if address.kind == "instance" {
        body.insert("status".to_string(), json!("Stopped"));
    } else {
        body.insert("pool".to_string(), json!(parent));
    }
    let id = shared.next_id();
    let (control, fs) = (shared.next_id(), shared.next_id());
    let mut operation = running_operation(&id, &place);
    operation["class"] = json!("websocket");
    operation["description"] = json!("Receiving a migration");
    operation["metadata"] = json!({ "control": control, "fs": fs });
    store.operations.insert(id.clone(), operation.clone());
    store.held.insert(id.clone(), Held::default());
    lock(&shared.migration).receiving.insert(
        id.clone(),
        Receiving {
            place,
            body: Value::Object(body),
            control,
            fs,
            refresh,
        },
    );
    (202, String::new(), async_envelope(&id, operation))
}

/// A push from this fake: `sent` names the peer's receiving operation and its secrets. What the next [`PushPlan`] says
/// happens: by default the object lands on the peer at once, with the guest files of an instance.
fn push(
    shared: &Shared,
    store: &mut Store,
    address: &Address,
    sent: &Map<String, Value>,
) -> Answer {
    let bad = |code: u16, message: &str| (code, String::new(), error_envelope(code, message));
    let Some(index) = store.find(address) else {
        return bad(404, "not found");
    };
    let target = sent.get("target").cloned().unwrap_or(Value::Null);
    let url = target
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if !url.starts_with("https://") || !url.contains("/1.0/operations/") {
        return bad(400, "a push names the target's operation by its https URL");
    }
    if target
        .get("certificate")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        return bad(400, "a push names the target's certificate");
    }
    let receiving = url.rsplit('/').next().unwrap_or("").to_string();
    let secrets = target
        .get("secrets")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let object = &store.objects[index];
    let key = if object.kind == "volume" {
        format!(
            "volume:{}/{}/{}",
            object.project, object.parent, object.name
        )
    } else {
        format!("instance:{}/{}", object.project, object.name)
    };
    let prefix = format!("{}/{}:", object.project, object.name);
    let place = place_of_stored(object);
    let instance = object.kind == "instance";
    // The snapshots go with the object unless the push says it sends the object only.
    let only = sent.get("instance_only") == Some(&json!(true))
        || sent.get("volume_only") == Some(&json!(true));
    let snapshots = if only {
        Vec::new()
    } else {
        snapshots_held(
            store,
            &object.kind,
            &object.project,
            &object.parent,
            &object.name,
        )
    };
    let peer = lock(&shared.peer).clone();
    // A refresh sends only what was written since the newest snapshot both sides hold (same name, same creation time),
    // as Incus's btrfs refresh sends the difference from the last snapshot the target has; without one it resends all.
    let base: Option<(String, String)> = peer.as_ref().and_then(|peer| {
        let (there, refresh) = lock(&peer.migration)
            .receiving
            .get(&receiving)
            .map(|receiving| (receiving.place.clone(), receiving.refresh))?;
        if !refresh {
            return None;
        }
        let theirs = snapshots_held(
            &lock(&peer.store),
            &there.kind,
            &there.project,
            &there.parent,
            &there.name,
        );
        snapshots.iter().rev().find_map(|snapshot| {
            let named = (text_of(snapshot, "name"), text_of(snapshot, "created_at"));
            theirs
                .iter()
                .any(|held| {
                    text_of(held, "name") == named.0
                        && whole_second(&text_of(held, "created_at")) == whole_second(&named.1)
                })
                .then_some(named)
        })
    });
    let (bytes, plan) = {
        let mut migration = lock(&shared.migration);
        let inconsistent = if sent.get("allow_inconsistent") == Some(&json!(true)) {
            " (inconsistent)"
        } else {
            ""
        };
        migration
            .pushes
            .push(format!("{key} -> {url}{inconsistent}"));
        let full = migration.sizes.get(&key).copied().unwrap_or(1024 * 1024);
        let bytes = match &base {
            Some((_, created)) => {
                let now = migration.written.get(&key).copied().unwrap_or(0);
                let then = migration.marks.get(created).copied().unwrap_or(0);
                now.saturating_sub(then).min(full)
            }
            None => full,
        };
        let refresh = peer.as_ref().is_some_and(|peer| {
            lock(&peer.migration)
                .receiving
                .get(&receiving)
                .is_some_and(|receiving| receiving.refresh)
        });
        migration.streams.push(json!({
            "key": key, "refresh": refresh, "bytes": bytes,
            "base": base.as_ref().map(|(name, _)| name.clone()),
        }));
        (bytes, migration.plans.pop_front().unwrap_or(PushPlan::Pass))
    };
    let files: Vec<(String, Vec<u8>)> = if instance && !lock(&shared.migration).skip_files {
        lock(&shared.service)
            .files
            .iter()
            .filter(|(path, _)| path.starts_with(&prefix))
            .map(|(path, bytes)| (path.clone(), bytes.clone()))
            .collect()
    } else {
        Vec::new()
    };
    // An address the target does not answer on: the push fails to connect, and the receiving operation keeps waiting
    // for a push on another address, as Incus's does.
    let host = url
        .strip_prefix("https://")
        .and_then(|rest| rest.split('/').next())
        .unwrap_or("")
        .to_string();
    let unreachable = peer
        .as_ref()
        .is_some_and(|peer| lock(&peer.migration).unreachable.contains(&host));
    let plan = if unreachable {
        lock(&shared.migration).plans.push_front(plan);
        None
    } else {
        Some(plan)
    };
    let id = shared.next_id();
    let mut operation = running_operation(&id, &place);
    operation["description"] = json!("Migrating");
    // Incus 7.6 writes the progress of a stream as one text, `fs_progress`: "<volume>: 1.20GB (3.00MB/s)".
    let stream = object.name.clone();
    let silent = {
        let mut migration = lock(&shared.migration);
        let silent = migration.silent_pushes > 0;
        migration.silent_pushes = migration.silent_pushes.saturating_sub(1);
        silent
    };
    let progress = move |processed: u64, speed: u64| -> Value {
        if silent {
            return json!({});
        }
        json!({ "fs_progress": format!("{stream}: {} ({}/s)", incus_bytes(processed), incus_bytes(speed)) })
    };
    let held_progress = progress.clone();
    let finish = move |operation: &mut Value, outcome: Result<(), String>| match outcome {
        Ok(()) => {
            operation["status"] = json!("Success");
            operation["status_code"] = json!(200);
            operation["metadata"] = progress(bytes, bytes);
        }
        Err(message) => {
            operation["status"] = json!("Failure");
            operation["status_code"] = json!(400);
            operation["err"] = json!(message);
        }
    };
    let land_on = move |peer: Option<Arc<Shared>>, ok: bool, message: &str| -> Result<(), String> {
        let Some(peer) = peer else {
            return Err("the target could not be reached".to_string());
        };
        land(&peer, &receiving, &secrets, (files, snapshots), ok, message)
    };
    match plan {
        None => {
            finish(&mut operation, Err(format!("Unable to connect to: {host}")));
        }
        Some(PushPlan::Pass) => {
            let outcome = land_on(peer, true, "");
            finish(&mut operation, outcome);
        }
        Some(PushPlan::Fail(message)) => {
            let _ = land_on(peer, false, &message);
            finish(&mut operation, Err(message));
        }
        Some(PushPlan::Hold { processed, speed }) => {
            operation["metadata"] = held_progress(processed, speed);
            store.held.insert(
                id.clone(),
                Held {
                    then: Some(Box::new(move |ok, operation: &mut Value| {
                        let outcome = land_on(peer, ok, "the push was failed by the test");
                        if ok {
                            finish(operation, outcome);
                        }
                    })),
                    ..Held::default()
                },
            );
            lock(&shared.migration).held_pushes.push(id.clone());
        }
    }
    store.operations.insert(id.clone(), operation.clone());
    (202, String::new(), async_envelope(&id, operation))
}

/// Bytes as Incus prints them (`units.GetByteSizeString(n, 2)`): "512B", "1.20GB", in decimal units.
fn incus_bytes(bytes: u64) -> String {
    if bytes < 1000 {
        return format!("{bytes}B");
    }
    let mut value = bytes as f64;
    for unit in ["kB", "MB", "GB", "TB", "PB", "EB"] {
        value /= 1000.0;
        if value < 1000.0 {
            return format!("{value:.2}{unit}");
        }
    }
    format!("{value:.2}EB")
}

/// Ends the peer's receiving operation `id`: with `ok` the object lands (a refresh of one it holds keeps its uuid and
/// its state) and the guest files are written; without, nothing lands. Secrets that are not the operation's land nothing.
fn land(
    peer: &Shared,
    id: &str,
    secrets: &Map<String, Value>,
    (files, snapshots): (Vec<(String, Vec<u8>)>, Vec<Value>),
    ok: bool,
    message: &str,
) -> Result<(), String> {
    let mut guard = lock(&peer.store);
    let store: &mut Store = &mut guard;
    let receiving = lock(&peer.migration)
        .receiving
        .remove(id)
        .ok_or_else(|| "the target holds no receiving operation by that id".to_string())?;
    let matches = secrets.get("fs").and_then(Value::as_str) == Some(receiving.fs.as_str())
        && secrets.get("control").and_then(Value::as_str) == Some(receiving.control.as_str());
    let outcome = if !matches {
        Err("the websocket secrets are not the operation's".to_string())
    } else if !ok {
        Err(message.to_string())
    } else {
        Ok(())
    };
    store.held.remove(id);
    if let Err(message) = &outcome {
        let mut migration = lock(&peer.migration);
        if migration.linger > 0 {
            let reads = migration.linger;
            migration.lingering.insert(
                id.to_string(),
                (reads, message.clone(), receiving.place.clone()),
            );
            return outcome;
        }
    }
    if let Some(operation) = store.operations.get_mut(id) {
        match &outcome {
            Ok(()) => {
                operation["status"] = json!("Success");
                operation["status_code"] = json!(200);
            }
            Err(message) => {
                operation["status"] = json!("Failure");
                operation["status_code"] = json!(400);
                operation["err"] = json!(message);
            }
        }
    }
    outcome.as_ref().map_err(Clone::clone)?;
    let place = receiving.place;
    let at = match store
        .objects
        .iter()
        .position(|object| place_of_stored(object) == place)
    {
        Some(at) => {
            let held = &mut store.objects[at].body;
            let uuid = held.pointer("/config/volatile.uuid").cloned();
            let status = held.get("status").cloned();
            for key in [
                "config",
                "devices",
                "profiles",
                "description",
                "architecture",
            ] {
                if let Some(value) = receiving.body.get(key) {
                    held[key] = value.clone();
                }
            }
            if let (Some(uuid), Some(config)) =
                (uuid, held.get_mut("config").and_then(Value::as_object_mut))
            {
                config.insert("volatile.uuid".to_string(), uuid);
            }
            if let Some(status) = status {
                held["status"] = status;
            }
            at
        }
        None => {
            let mut body = receiving.body;
            if place.kind == "instance"
                && let Some(config) = body.get_mut("config").and_then(Value::as_object_mut)
            {
                config.insert("volatile.uuid".to_string(), json!(peer.next_id()));
            }
            store.objects.push(Stored {
                kind: place.kind.clone(),
                project: place.project.clone(),
                name: place.name.clone(),
                parent: place.parent.clone(),
                body,
            });
            store.objects.len() - 1
        }
    };
    store.expand(at, false);
    // The snapshots land with the object. A refresh first deletes the ones the source no longer holds (or holds with
    // another creation time), as Incus's refresh does, then takes the ones it lacks.
    let (snapshot_kind, snapshot_parent) = snapshot_place(&place.kind, &place.parent, &place.name);
    let snapshots = {
        let mut migration = lock(&peer.migration);
        if migration.drop_snapshots > 0 {
            migration.drop_snapshots -= 1;
            Vec::new()
        } else {
            snapshots
        }
    };
    let sent: Vec<(String, String)> = snapshots
        .iter()
        .map(|snapshot| {
            (
                text_of(snapshot, "name"),
                whole_second(&text_of(snapshot, "created_at")),
            )
        })
        .collect();
    store.objects.retain(|object| {
        !(object.kind == snapshot_kind
            && object.project == place.project
            && object.parent == snapshot_parent
            && !sent.contains(&(
                text_of(&object.body, "name"),
                whole_second(&text_of(&object.body, "created_at")),
            )))
    });
    for mut snapshot in snapshots {
        let name = text_of(&snapshot, "name");
        let created = whole_second(&text_of(&snapshot, "created_at"));
        snapshot["created_at"] = json!(created);
        let held = store.objects.iter().any(|object| {
            object.kind == snapshot_kind
                && object.project == place.project
                && object.parent == snapshot_parent
                && object.name == name
        });
        if !held {
            store.objects.push(Stored {
                kind: snapshot_kind.to_string(),
                project: place.project.clone(),
                name,
                parent: snapshot_parent.clone(),
                body: snapshot,
            });
        }
    }
    drop(guard);
    let mut service = lock(&peer.service);
    for (path, bytes) in files {
        service.files.insert(path, bytes);
    }
    Ok(())
}
