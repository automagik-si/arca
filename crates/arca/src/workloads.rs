//! Node-local Firecracker apps and functions. The desired record selects the
//! runtime. Its image and command are bound by the create or runtime-change card.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use arca_fc_agent::{AppStart, FunctionStart, Request, Response};
use arca_mvm_engine::api::WorkloadRole;
use arca_mvm_engine::helper::{ExecHelper, Subnet, pool_tag};
use arca_mvm_engine::image::{BuiltImage, ImageConfig, Platform};
use arca_mvm_engine::workload::{
    Instance, OrphanToken, Pool, Resources, Settings, Until, remaining,
};
use arca_router::{Activator, Operation, RouteEntry, Router, ServiceBackend};
use axum::body::{Body, Bytes};
use serde::Deserialize;
use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::{AbortOnDropHandle, TaskTracker};

use crate::config::NodeConfig;
use crate::kernel::Kernel;
use crate::service::{self, Runtime, ServiceConfig};

const CONTROL: Duration = Duration::from_secs(15);

/// How long each part of a stop may take. A part never takes time from the next one.
#[derive(Clone, Copy)]
pub(crate) struct Grace {
    /// Open requests and streams end by themselves, or are cut.
    pub(crate) streams: Duration,
    /// The guest's app stops by itself for 10 seconds (`TimeoutStopSec` in `arca_fc_agent`) and is killed after them.
    /// The rest is for writing its volume out.
    guest: Duration,
    /// The helper ends the VM.
    end: Duration,
}

pub(crate) const STOP: Grace = Grace {
    streams: Duration::from_secs(10),
    guest: Duration::from_secs(15),
    end: Duration::from_secs(10),
};

impl Grace {
    pub(crate) fn whole(self) -> Duration {
        self.streams + self.guest + self.end
    }
}

pub(crate) const APP_IDLE: Duration = Duration::from_secs(30);
/// How often [`Workloads::keep_apps`] looks for an app that should run and does not, and its first wait after a start
/// that failed. Each further failure doubles the wait, up to [`KEEP_MAX`].
const KEEP: Duration = Duration::from_millis(if cfg!(test) { 20 } else { 5_000 });
const KEEP_MAX: Duration = Duration::from_secs(300);
/// How long a request's wake of an idle app may take, image fetch and boot together, so a client never waits longer.
pub(crate) const ACTIVATION: Duration = Duration::from_secs(60);
/// How long an explicit app start has for boot and health checks after the image is ready.
pub(crate) const EXPLICIT_BOOT: Duration = Duration::from_secs(180);
/// How long an explicit start (instance_start, service_update) may spend fetching and building a cold image. Its boot
/// and health check get their own time after that, so a large image on a slow link does not eat the boot's.
pub(crate) const IMAGE_BUILD: Duration = Duration::from_secs(300);

/// An app's root image, fetched and built, with the OCI config its start reads.
pub(crate) type Prepared = (BuiltImage, ImageConfig);
pub(crate) type ImageBuild = Pin<Box<dyn Future<Output = Result<Prepared, String>> + Send>>;
/// Where a workload's root image comes from: the registry build, a local OCI layout, or a test's fixture.
pub(crate) type ImageSource = Arc<dyn Fn(String, PathBuf, Instant) -> ImageBuild + Send + Sync>;

pub(crate) fn registry_images() -> ImageSource {
    Arc::new(|reference, dir, deadline| {
        Box::pin(async move {
            let builder = arca_mvm_engine::image::FilesystemBuilder::default();
            crate::oci_image::build_registry_workload(
                &reference,
                platform(),
                dir,
                builder,
                deadline,
            )
            .await
            .map_err(|err| err.0)
        })
    })
}

fn local_images(layout_dir: PathBuf) -> ImageSource {
    Arc::new(move |reference, dir, deadline| {
        let layout_dir = layout_dir.clone();
        Box::pin(async move {
            crate::oci_image::build_local_workload(
                &layout_dir,
                &reference,
                platform(),
                dir,
                deadline,
            )
            .await
            .map_err(|err| err.0)
        })
    })
}

/// The time an app wake has. A request's wake shares one deadline between the image and the boot. An explicit start
/// gives the image [`IMAGE_BUILD`], and only then starts the boot's own countdown.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Budget {
    Shared(Instant),
    Split { image: Instant, boot: Duration },
}

impl Budget {
    /// An explicit start whose boot and health check have `boot` once the image is ready.
    pub(crate) fn explicit(boot: Duration) -> Self {
        Self::Split {
            image: Instant::now() + IMAGE_BUILD,
            boot,
        }
    }

    pub(crate) fn image(self) -> Instant {
        match self {
            Self::Shared(deadline)
            | Self::Split {
                image: deadline, ..
            } => deadline,
        }
    }

    /// The boot's deadline, read once the image is ready.
    pub(crate) fn boot(self) -> Instant {
        match self {
            Self::Shared(deadline) => deadline,
            Self::Split { boot, .. } => Instant::now() + boot,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    #[serde(default)]
    pub edge_peers: BTreeSet<IpAddr>,
    #[serde(default)]
    pub local_oci_dir: Option<PathBuf>,
    pub app: Option<ConfiguredPool>,
    pub function: Option<ConfiguredPool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfiguredPool {
    pub name: String,
    pub settings: Settings,
}

impl ConfiguredPool {
    fn open(&self, role: WorkloadRole) -> Result<Pool, String> {
        let helper = ExecHelper::new(self.settings.helper.clone()).map_err(|err| err.0)?;
        Pool::new(
            self.name.clone(),
            self.settings.clone(),
            role,
            Arc::new(helper),
        )
        .map_err(|err| err.0)
    }
}

impl Config {
    pub(crate) fn check(&self, cfg: &NodeConfig) -> Result<(), String> {
        if crate::handlers::node_only_looks(cfg) {
            return Err("Firecracker workloads require a kernel-mode node".into());
        }
        if self.listen.port() == 0 || (self.app.is_none() && self.function.is_none()) {
            return Err("a listen address and at least one workload pool are required".into());
        }
        if let Some(dir) = &self.local_oci_dir
            && (!dir.is_absolute()
                || dir
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir)))
        {
            return Err("workloads.localOciDir must be an absolute path without '..'".into());
        }
        let mut used = runner_and_cx_pools(cfg)?;
        for (pool, role) in self.app.iter().map(|pool| (pool, WorkloadRole::App)).chain(
            self.function
                .iter()
                .map(|pool| (pool, WorkloadRole::Function)),
        ) {
            pool.open(role)?;
            let subnet = Subnet::parse(&pool.settings.subnet)?;
            let tag = pool_tag(&pool.name);
            let range = pool.settings.uid_range;
            if collides(&used, &tag, range, subnet) {
                return Err(
                    "Firecracker workload pool names, UID ranges and subnets must be disjoint"
                        .into(),
                );
            }
            used.push((tag, range, subnet));
        }
        if cfg.incus.is_none()
            && cfg.kernel.workspace_microvm.is_some()
            && let Some(cidr) = &cfg.kernel.service_cidr
            && let Ok(gateway) = arca_netproject::check_cidr(cidr, &[])
            && used.iter().any(|(_, _, pool)| {
                let mask = u32::MAX << (32 - pool.prefix.min(24));
                u32::from(pool.base) & mask == u32::from(gateway) & mask
            })
        {
            return Err("the workspace service subnet overlaps a Firecracker pool subnet".into());
        }
        if let Some(pool) = &self.function
            && pool
                .settings
                .egress
                .iter()
                .any(|ip| !pool.settings.dns.contains(ip))
        {
            return Err("the function pool may only reach its configured DNS servers".into());
        }
        Ok(())
    }
}

/// A pool's tag, its UID range and its subnet: no two pools on a node share any of them.
pub(crate) type PoolPlace = (String, u32, Subnet);

pub(crate) fn runner_and_cx_pools(cfg: &NodeConfig) -> Result<Vec<PoolPlace>, String> {
    let runners = cfg
        .runners
        .iter()
        .flat_map(|runners| &runners.pools)
        .filter_map(|pool| {
            Some((
                pool.name.as_str(),
                pool.firecracker.as_ref()?.uid_range,
                pool.firecracker.as_ref()?.subnet.as_str(),
            ))
        });
    let cx = cfg.cx.iter().flat_map(|cx| &cx.pools).map(|(name, pool)| {
        (
            name.as_str(),
            pool.backend.uid_range,
            pool.backend.subnet.as_str(),
        )
    });
    runners
        .chain(cx)
        .map(|(name, range, subnet)| Ok((pool_tag(name), range, Subnet::parse(subnet)?)))
        .collect()
}

pub(crate) fn collides(used: &[PoolPlace], tag: &str, range: u32, subnet: Subnet) -> bool {
    used.iter().any(|(other, uid, net)| {
        let mask = u32::MAX << (32 - subnet.prefix.min(net.prefix));
        other == tag || *uid == range || u32::from(net.base) & mask == u32::from(subnet.base) & mask
    })
}

pub(crate) struct Workloads {
    kernel: Weak<Mutex<Kernel>>,
    pub(crate) handle: Handle,
    app: Option<Arc<Pool>>,
    function: Option<Arc<Pool>>,
    state: PathBuf,
    live: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<Live>>>>,
    // Independent of the guest I/O mutex, which End may hold past the caller's deadline.
    stops: Mutex<BTreeMap<String, StopState>>,
    // An app without an entry has no guest, and nothing uses its volume. Readers never take the guest I/O lock.
    observed_apps: Arc<Mutex<BTreeMap<String, Guest>>>,
    keeper: Keeper,
    registered: Mutex<BTreeSet<String>>,
    /// Apps whose routes stay off whatever their record says: an update of the app is under way, or one could not
    /// confirm the record its rollback wrote, so the kernel may hold one that would wake an image that did not come up.
    /// Each has a marker under `<state>/suppressed-routes`, written before the update changes anything, so a restart
    /// keeps the routes off too; it is cleared once a later write of the record is confirmed.
    suppressed: Mutex<BTreeSet<String>>,
    ingress_streams: Mutex<BTreeMap<String, CancellationToken>>,
    listen: SocketAddr,
    pub(crate) router: Router,
    images: ImageSource,
}

/// The VM of an app, from before it is made until it is gone.
#[derive(Clone, Copy, PartialEq)]
enum Guest {
    Starting(Wake),
    Running(Ipv4Addr),
    /// Told to stop, or left behind by a teardown that failed.
    Stopping,
}

/// Marks an app's guest as starting. Dropped, it takes the mark back, unless there is a guest to speak for.
struct GuestMark {
    observed: Arc<Mutex<BTreeMap<String, Guest>>>,
    id: String,
    guest: Option<Guest>,
}

impl GuestMark {
    fn new(node: &Workloads, id: &str, wake: Wake) -> Self {
        let observed = node.observed_apps.clone();
        observed
            .lock()
            .expect("observed app lock")
            .insert(id.into(), Guest::Starting(wake));
        Self {
            observed,
            id: id.into(),
            guest: None,
        }
    }
}

impl Drop for GuestMark {
    fn drop(&mut self) {
        let Ok(mut observed) = self.observed.lock() else {
            return;
        };
        match self.guest {
            Some(guest) => observed.insert(self.id.clone(), guest),
            None => observed.remove(&self.id),
        };
    }
}

/// What [`Workloads::keep_apps`] shares with the calls that must not wait for it.
#[derive(Default)]
struct Keeper {
    apps: Mutex<BTreeMap<String, KeptApp>>,
    /// The keeper's blocking work: its starts, and its reads of the kernel.
    tasks: TaskTracker,
    /// Arca itself is stopping: only an update already under way may still start an app.
    closing: CancellationToken,
    /// In a test, the host's free memory in MiB. Without it, a test does not depend on its host's.
    #[cfg(test)]
    free_memory: Mutex<Option<u64>>,
}

#[derive(Default)]
struct KeptApp {
    holds: usize,
    start: CancellationToken,
    restarting: bool,
    /// Why the keeper did not even try to start the app the last time it was due.
    refused: Option<String>,
}

impl Keeper {
    /// What the next start of the app runs under, or nothing while the app is held.
    fn start_of(&self, id: &str) -> Option<CancellationToken> {
        let mut apps = self.apps.lock().expect("kept app lock");
        let app = apps.entry(id.into()).or_default();
        if app.holds != 0 {
            return None;
        }
        app.start = self.closing.child_token();
        app.refused = None;
        Some(app.start.clone())
    }

    fn refuse(&self, id: &str, why: &str) {
        let mut apps = self.apps.lock().expect("kept app lock");
        apps.entry(id.into()).or_default().refused = Some(why.into());
    }

    fn restarting(&self, id: &str) -> bool {
        let apps = self.apps.lock().expect("kept app lock");
        apps.get(id).is_some_and(|app| app.restarting)
    }

    fn mark_restarting(&self, id: &str, restarting: bool) {
        let mut apps = self.apps.lock().expect("kept app lock");
        apps.entry(id.into()).or_default().restarting = restarting;
    }

    #[cfg(not(test))]
    #[allow(clippy::unused_self)]
    fn free_memory(&self) -> Option<u64> {
        host_free_memory()
    }

    #[cfg(test)]
    fn free_memory(&self) -> Option<u64> {
        *self.free_memory.lock().expect("test memory lock")
    }
}

/// What the host can give to new processes without swapping, in MiB, when that can be read.
fn host_free_memory() -> Option<u64> {
    arca_metrics::read_memory(Path::new("/proc"))
        .available_bytes
        .map(|bytes| bytes >> 20)
}

/// While this lives, the keeper does not start the app. See [`Workloads::hold`].
pub(crate) struct Hold {
    node: Arc<Workloads>,
    id: String,
}

impl Drop for Hold {
    fn drop(&mut self) {
        if let Ok(mut apps) = self.node.keeper.apps.lock()
            && let Some(app) = apps.get_mut(&self.id)
        {
            app.holds -= 1;
        }
    }
}

/// A restart under way. See [`Workloads::restart`].
pub(crate) struct Restart {
    node: Arc<Workloads>,
    id: String,
    _hold: Hold,
}

impl Drop for Restart {
    fn drop(&mut self) {
        self.node.keeper.mark_restarting(&self.id, false);
        self.node.sync();
    }
}

enum StopState {
    Running(tokio::sync::watch::Receiver<Result<(), String>>),
    Failed(String),
}

#[derive(Default)]
struct Live {
    app: Option<Instance>,
    leases: usize,
    pinned: bool,
    retiring: bool,
    /// An explicit stop owns retirement. Lease releases only update the count.
    stopping: bool,
    ingress_idle_until: Option<tokio::time::Instant>,
    /// The runs of boots that failed and whose teardown failed too: no handle was kept, so [`Workloads::stop_app`] ends
    /// each before it says the app is stopped, and no boot of the app is admitted while one is left.
    orphans: Vec<OrphanToken>,
}

/// Who asks for an app to run.
#[derive(Clone, Copy, PartialEq)]
enum Wake {
    /// A request, or a lease for one: the app runs while it is used.
    Request,
    /// `instance_start` or `instance_restart`, which answers for the record itself: the app stays up, pinned.
    Explicit,
    /// An update, which does the same. Refused, it would roll back, so it goes on even as Arca ends.
    Update,
    /// [`Workloads::keep_apps`]: the app stays up, pinned, as long as its record still asks for that.
    Kept,
}

/// The starts [`Workloads::keep_apps`] makes of one app.
struct KeptStart {
    running: Option<Running>,
    /// No start before this, and the wait the next failure sets.
    not_before: tokio::time::Instant,
    wait: Duration,
}

struct Running {
    task: tokio::task::JoinHandle<Result<IpAddr, String>>,
    cancel: CancellationToken,
    /// What the guest may use, in MiB. The host counts it only once the guest does use it.
    memory: u64,
}

impl KeptStart {
    fn failed(&mut self, id: &str, error: &str) {
        eprintln!(
            "arca: workloads: app {id} should run and could not be started: {error}. The next try is in {} seconds",
            self.wait.as_secs()
        );
        self.not_before = tokio::time::Instant::now() + self.wait;
        self.wait = next_wait(self.wait);
    }
}

fn next_wait(wait: Duration) -> Duration {
    (wait * 2).min(KEEP_MAX)
}

struct Activate(Weak<Workloads>);

pub(crate) struct IngressAppLease {
    node: Arc<Workloads>,
    id: String,
    pub(crate) address: std::net::Ipv4Addr,
    pub(crate) cancel: CancellationToken,
}

impl Drop for IngressAppLease {
    fn drop(&mut self) {
        let node = self.node.clone();
        let id = std::mem::take(&mut self.id);
        self.node.handle.spawn(async move {
            if let Err(error) = node.release_ingress_app(&id).await {
                eprintln!("arca: could not release an HTTP ingress app: {error}");
            }
        });
    }
}

/// The directory under the state directory that holds one marker per app whose routes are kept off.
pub(crate) const SUPPRESSED_ROUTES_DIR: &str = "suppressed-routes";

/// The app `id` as the name of its marker: one path component, never `.` or `..`, and never a name beginning with a
/// dot, which marks a temporary file.
fn marker_name(id: &str) -> Result<&str, String> {
    if id.is_empty() || id.starts_with('.') || id.contains(['/', '\0']) || id.contains("..") {
        return Err(format!("{id:?} cannot name a route suppression marker"));
    }
    Ok(id)
}

/// Syncs the directory `dir`, so the entries made or removed in it are on disk.
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

/// A failure a test arms for this thread's next [`Workloads::unsuppress_routes`].
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnsuppressFault {
    /// The marker cannot be removed: it stays on disk.
    Remove,
    /// The marker is removed, then its directory cannot be synced: it is gone from the live filesystem, and may come
    /// back after a crash.
    SyncAfterRemove,
}

#[cfg(test)]
thread_local! {
    static UNSUPPRESS_FAULT: std::cell::Cell<Option<UnsuppressFault>> = const { std::cell::Cell::new(None) };
}

/// Arms `fault` for this thread's next [`Workloads::unsuppress_routes`].
#[cfg(test)]
pub(crate) fn unsuppress_fault(fault: UnsuppressFault) {
    UNSUPPRESS_FAULT.with(|armed| armed.set(Some(fault)));
}

/// A failure a test arms for one of this thread's [`Workloads::suppress_routes`].
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SuppressFault {
    /// The marker cannot be written: nothing reaches its directory.
    Write,
    /// The marker is renamed into place, then its directory cannot be synced: it is on the live filesystem, and the
    /// app suppressed in memory.
    SyncAfterRename,
}

#[cfg(test)]
thread_local! {
    static SUPPRESS_FAULT: std::cell::Cell<Option<(u32, SuppressFault)>> = const { std::cell::Cell::new(None) };
}

/// Arms `fault` for this thread's [`Workloads::suppress_routes`] after the next `after` succeed.
#[cfg(test)]
pub(crate) fn suppress_fault(after: u32, fault: SuppressFault) {
    SUPPRESS_FAULT.with(|armed| armed.set(Some((after, fault))));
}

impl Workloads {
    pub(crate) fn open(
        cfg: &NodeConfig,
        kernel: &Arc<Mutex<Kernel>>,
        handle: Handle,
    ) -> Result<Option<Arc<Self>>, String> {
        let Some(config) = &cfg.workloads else {
            return Ok(None);
        };
        let open = |configured: &ConfiguredPool, role| {
            let pool = configured.open(role)?;
            pool.start(matches!(role, WorkloadRole::Function))
                .map_err(|err| err.0)?;
            Ok::<_, String>(Arc::new(pool))
        };
        let app = config
            .app
            .as_ref()
            .map(|pool| open(pool, WorkloadRole::App))
            .transpose()?;
        let function = config
            .function
            .as_ref()
            .map(|pool| open(pool, WorkloadRole::Function))
            .transpose()?;
        let service = Arc::new_cyclic(|weak| Self {
            kernel: Arc::downgrade(kernel),
            handle,
            app,
            function,
            state: cfg.state_dir.clone(),
            live: Mutex::default(),
            stops: Mutex::default(),
            observed_apps: Arc::default(),
            keeper: Keeper::default(),
            registered: Mutex::default(),
            suppressed: Mutex::default(),
            ingress_streams: Mutex::default(),
            listen: config.listen,
            router: Router::new(Arc::new(Activate(weak.clone())))
                .with_edge_peers(config.edge_peers.clone()),
            images: config
                .local_oci_dir
                .as_ref()
                .map_or_else(registry_images, |dir| local_images(dir.clone())),
        });
        service.load_suppressed();
        service.sync();
        Ok(Some(service))
    }

    #[cfg(test)]
    pub(crate) fn with_test_router(
        kernel: &Arc<Mutex<Kernel>>,
        app: Arc<Pool>,
        listen: SocketAddr,
        router: Router,
        state: PathBuf,
    ) -> Arc<Self> {
        Arc::new(Self {
            kernel: Arc::downgrade(kernel),
            handle: Handle::current(),
            app: Some(app),
            function: None,
            state,
            live: Mutex::default(),
            stops: Mutex::default(),
            observed_apps: Arc::default(),
            keeper: Keeper::default(),
            registered: Mutex::default(),
            suppressed: Mutex::default(),
            ingress_streams: Mutex::default(),
            listen,
            router,
            images: registry_images(),
        })
    }

    /// A node whose app pool is `app` (a fake helper's) and whose images come from `images`, with the real activator.
    #[cfg(test)]
    pub(crate) fn with_test_pool(
        kernel: &Arc<Mutex<Kernel>>,
        app: Arc<Pool>,
        images: ImageSource,
        state: PathBuf,
        listen: SocketAddr,
    ) -> Arc<Self> {
        let node = Arc::new_cyclic(|weak| Self {
            kernel: Arc::downgrade(kernel),
            handle: Handle::current(),
            app: Some(app),
            function: None,
            state,
            live: Mutex::default(),
            stops: Mutex::default(),
            observed_apps: Arc::default(),
            keeper: Keeper::default(),
            registered: Mutex::default(),
            suppressed: Mutex::default(),
            ingress_streams: Mutex::default(),
            listen,
            router: Router::new(Arc::new(Activate(weak.clone()))),
            images,
        });
        node.load_suppressed();
        node
    }

    pub(crate) fn supports(&self, function: bool) -> bool {
        if function {
            self.function.is_some()
        } else {
            self.app.is_some()
        }
    }

    pub(crate) fn listen(&self) -> SocketAddr {
        self.listen
    }

    pub(crate) fn edge_upstream(&self, edge: &ServiceConfig) -> Result<SocketAddrV4, String> {
        let gateway = edge
            .gateway
            .parse::<Ipv4Addr>()
            .map_err(|_| "the edge has no bridge gateway")?;
        let SocketAddr::V4(listen) = self.listen else {
            return Err("the router needs an IPv4 listener on the edge bridge".into());
        };
        if !listen.ip().is_unspecified() && *listen.ip() != gateway {
            return Err("bind the router to the edge bridge gateway or an IPv4 wildcard".into());
        }
        if !edge
            .ipv4
            .parse()
            .is_ok_and(|ip| self.router.is_edge_peer(ip))
        {
            return Err("add the edge service IPv4 address to workloads.edgePeers".into());
        }
        Ok(SocketAddrV4::new(gateway, listen.port()))
    }

    /// Refresh from the signed desired state after a mutation or daemon restart.
    pub(crate) fn sync(&self) {
        let Some(kernel) = self.kernel.upgrade() else {
            return;
        };
        let Ok(kernel) = kernel.lock() else { return };
        let mut registered = self.registered.lock().expect("router registration lock");
        let suppressed = self.suppressed.lock().expect("route suppression lock");
        let mut current = BTreeSet::new();
        for (_, service) in crate::handlers::service_entries(kernel.entries()) {
            if service.runtime != Runtime::Firecracker
                || service.tenant.is_some()
                || service.removing
                || (service.function.is_none() && !service.start)
                || suppressed.contains(&service.entry_id())
                || self.keeper.restarting(&service.entry_id())
            {
                continue;
            }
            let pool = if service.function.is_some() {
                &self.function
            } else {
                &self.app
            };
            let Some(pool) = pool else { continue };
            for (host, route) in &service.workload_routes {
                if self
                    .router
                    .register(route.entry(host, &service, pool.name()))
                    .is_ok()
                {
                    current.insert(host.clone());
                }
            }
        }
        for id in registered.difference(&current) {
            self.router.unregister(id);
        }
        *registered = current;
    }

    /// At startup, before the first [`Workloads::sync`]: keeps off the routes of every app with a marker under
    /// `<state>/suppressed-routes`. An update writes the app's marker before it changes anything and clears it only once
    /// the app's record is confirmed on disk, as a confirmed start, stop or removal does; so a restart in the middle of
    /// an update, or after a rollback that could not confirm its record, keeps off routes that could wake an image that
    /// did not come up. The markers are apart from the update journal, so neither its rotation nor a line in it that
    /// cannot be read changes which apps they hold. A directory that is there and cannot be read keeps every app's
    /// routes off.
    fn load_suppressed(&self) {
        let dir = self.state.join(SUPPRESSED_ROUTES_DIR);
        let mut suppressed = self.suppressed.lock().expect("route suppression lock");
        let listed = match std::fs::symlink_metadata(&dir) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Ok(meta) if meta.is_dir() => std::fs::read_dir(&dir).and_then(|entries| {
                entries
                    .map(|entry| entry.map(|entry| entry.file_name()))
                    .collect::<std::io::Result<Vec<_>>>()
            }),
            _ => Err(std::io::Error::other("not a directory")),
        };
        match listed {
            Ok(names) => suppressed.extend(
                names
                    .iter()
                    .filter_map(|name| name.to_str())
                    .filter(|name| marker_name(name).is_ok())
                    .map(String::from),
            ),
            Err(_) => {
                let Some(kernel) = self.kernel.upgrade() else {
                    return;
                };
                let Ok(kernel) = kernel.lock() else { return };
                suppressed.extend(
                    crate::handlers::service_entries(kernel.entries())
                        .into_iter()
                        .filter(|(_, service)| {
                            service.runtime == Runtime::Firecracker && service.function.is_none()
                        })
                        .map(|(_, service)| service.entry_id()),
                );
            }
        }
    }

    /// Whether the app `id`'s routes are kept off whatever its record says.
    pub(crate) fn is_suppressed(&self, id: &str) -> bool {
        self.suppressed
            .lock()
            .expect("route suppression lock")
            .contains(id)
    }

    /// Whether the last [`Workloads::sync`] registered any of `service`'s routes with the router.
    pub(crate) fn has_live_routes(&self, service: &ServiceConfig) -> bool {
        let registered = self.registered.lock().expect("router registration lock");
        service
            .workload_routes
            .keys()
            .any(|host| registered.contains(host))
    }

    /// The state directory, where the update journal lives.
    pub(crate) fn state_dir(&self) -> &Path {
        &self.state
    }

    /// Keeps the app `id`'s routes off, from the next [`Workloads::sync`] on and across restarts, whatever its record
    /// says: its marker is written (to a temporary file, synced, renamed, and its directory synced) before the app is
    /// suppressed in memory. An error means the marker may not be on disk; the app is suppressed in memory once the
    /// marker's rename has happened, as it may then be on disk.
    pub(crate) fn suppress_routes(&self, id: &str) -> Result<(), String> {
        use std::io::Write;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

        let name = marker_name(id)?;
        let failed = |error: std::io::Error| {
            format!("the route suppression marker could not be written: {error}")
        };
        let dir = self.state.join(SUPPRESSED_ROUTES_DIR);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(failed)?;
        #[cfg(test)]
        let fault = SUPPRESS_FAULT.with(|armed| match armed.get() {
            Some((0, fault)) => {
                armed.set(None);
                Some(fault)
            }
            Some((after, fault)) => {
                armed.set(Some((after - 1, fault)));
                None
            }
            None => None,
        });
        #[cfg(test)]
        if fault == Some(SuppressFault::Write) {
            return Err(failed(std::io::Error::other("injected write failure")));
        }
        let temporary = dir.join(format!(".{name}.tmp"));
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&temporary)
            .and_then(|mut file| {
                file.write_all(format!("{id}\n").as_bytes())?;
                file.sync_all()
            })
            .and_then(|()| std::fs::rename(&temporary, dir.join(name)));
        if let Err(error) = written {
            let _ = std::fs::remove_file(&temporary);
            return Err(failed(error));
        }
        {
            let mut suppressed = self.suppressed.lock().expect("route suppression lock");
            suppressed.insert(id.into());
            self.cancel_ingress(id);
        }
        #[cfg(test)]
        if fault == Some(SuppressFault::SyncAfterRename) {
            return Err(failed(std::io::Error::other("injected sync failure")));
        }
        sync_dir(&dir)
            .and_then(|()| sync_dir(&self.state))
            .map_err(failed)
    }

    /// Lets the app `id`'s routes follow its record again, from the next [`Workloads::sync`] on: its marker is removed
    /// and its directory synced, and only then is the app let go in memory. An error leaves it suppressed.
    pub(crate) fn unsuppress_routes(&self, id: &str) -> Result<(), String> {
        let name = marker_name(id)?;
        let failed = |error: std::io::Error| {
            format!("the route suppression marker could not be removed: {error}")
        };
        let dir = self.state.join(SUPPRESSED_ROUTES_DIR);
        #[cfg(test)]
        let fault = UNSUPPRESS_FAULT.with(std::cell::Cell::take);
        #[cfg(test)]
        if fault == Some(UnsuppressFault::Remove) {
            return Err(failed(std::io::Error::other("injected remove failure")));
        }
        match std::fs::remove_file(dir.join(name)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(failed(error));
            }
            _ => {}
        }
        #[cfg(test)]
        if fault == Some(UnsuppressFault::SyncAfterRemove) {
            return Err(failed(std::io::Error::other("injected sync failure")));
        }
        match sync_dir(&dir) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(failed(error));
            }
            _ => {}
        }
        self.suppressed
            .lock()
            .expect("route suppression lock")
            .remove(id);
        Ok(())
    }

    pub(crate) async fn serve(self: &Arc<Self>) -> std::io::Result<()> {
        let listener = tokio::net::TcpListener::bind(self.listen).await?;
        let reaper = self.router.clone();
        let sweep = async move {
            let mut ticks = tokio::time::interval(Duration::from_millis(250));
            loop {
                ticks.tick().await;
                reaper.reap().await;
            }
        };
        // A task of its own: the caller accepts every listener's connections in the task that polls this.
        let node = self.clone();
        let _keeper = AbortOnDropHandle::new(tokio::spawn(async move { node.keep_apps().await }));
        tokio::select! {
            outcome = self.router.serve(listener) => outcome,
            () = sweep => unreachable!("reaper runs with the listener"),
        }
    }

    /// The apps that run without a request: the template sets `autostart`, and the owner has not stopped them. An app
    /// being removed is left out, and so is one whose routes an update keeps off, since its image may not come up.
    ///
    /// So is an app moved from Incus ([`ServiceConfig::made_for_incus`]). Its `autostart` was asked of Incus, and as a
    /// Firecracker app it has only ever run on request, so an update of Arca does not start it by itself.
    fn always_on(&self) -> BTreeMap<String, ServiceConfig> {
        let Some(kernel) = self.kernel.upgrade() else {
            return BTreeMap::new();
        };
        let Ok(kernel) = kernel.lock() else {
            return BTreeMap::new();
        };
        crate::handlers::service_entries(kernel.entries())
            .into_iter()
            .map(|(_, service)| (service.entry_id(), service))
            .filter(|(id, service)| {
                service.runtime == Runtime::Firecracker
                    && service.workload_app.is_some()
                    && service.autostart
                    && service.start
                    && !service.removing
                    && !service.made_for_incus()
                    && !self.is_suppressed(id)
            })
            .collect()
    }

    /// Starts and pins each app of [`Workloads::always_on`] that does not run pinned. A start of Arca ends every guest,
    /// and an app that fails to answer a request is retired: nothing else brings either back. An app that is starting
    /// or stopping, whoever asked for it, is looked at again on the next pass.
    ///
    /// A call may hold the kernel for minutes, so only blocking threads wait for it here.
    pub(crate) async fn keep_apps(self: &Arc<Self>) {
        let mut starts: BTreeMap<String, KeptStart> = BTreeMap::new();
        let mut passes = tokio::time::interval(KEEP);
        passes.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            passes.tick().await;
            let node = self.clone();
            let read = move || (node.always_on(), node.keeper.free_memory());
            let Ok((wanted, free)) = self.keeper.tasks.spawn_blocking(read).await else {
                continue;
            };
            starts.retain(|id, _| wanted.contains_key(id));
            for (id, config) in wanted {
                let promised: u64 = starts
                    .values()
                    .filter_map(|start| start.running.as_ref())
                    .map(|running| running.memory)
                    .sum();
                let start = starts.entry(id.clone()).or_insert_with(|| KeptStart {
                    running: None,
                    not_before: tokio::time::Instant::now(),
                    wait: KEEP,
                });
                if let Some(ended) = start.running.take_if(|start| start.task.is_finished()) {
                    match ended
                        .task
                        .await
                        .unwrap_or_else(|error| Err(error.to_string()))
                    {
                        Ok(_) => start.wait = KEEP,
                        Err(_) if ended.cancel.is_cancelled() => {}
                        Err(error) => start.failed(&id, &error),
                    }
                }
                let down = self
                    .live(&id)
                    .try_lock()
                    .is_ok_and(|state| state.app.is_none() || !state.pinned);
                if !down
                    || start.running.is_some()
                    || start.not_before > tokio::time::Instant::now()
                {
                    continue;
                }
                let memory = resources(&config).memory_mib;
                if self.app_address(&id).is_none()
                    && let Some(free) = free
                    && free < promised + memory
                {
                    let why = format!(
                        "it may use {memory} MiB of memory, and the host has {} MiB free",
                        free.saturating_sub(promised)
                    );
                    self.keeper.refuse(&id, &why);
                    start.failed(&id, &why);
                    continue;
                }
                let Some(cancel) = self.keeper.start_of(&id) else {
                    continue;
                };
                let (node, token) = (self.clone(), cancel.clone());
                let task = self.keeper.tasks.spawn_blocking(move || {
                    let budget = Budget::explicit(EXPLICIT_BOOT);
                    let woken = node.wake_app(config, budget, Wake::Kept, None, Some(&token));
                    node.handle.block_on(woken)
                });
                start.running = Some(Running {
                    task,
                    cancel,
                    memory,
                });
            }
        }
    }

    /// Cancels the start the keeper is making of the app, if it is making one, and lets it make no other until the
    /// answer is dropped. The keeper alone would try for minutes, and a call that needs the app would wait for it.
    pub(crate) fn hold(self: &Arc<Self>, id: &str) -> Hold {
        let mut apps = self.keeper.apps.lock().expect("kept app lock");
        let app = apps.entry(id.into()).or_default();
        app.holds += 1;
        app.start.cancel();
        Hold {
            node: self.clone(),
            id: id.into(),
        }
    }

    #[cfg(test)]
    pub(crate) fn is_ending(&self) -> bool {
        self.keeper.closing.is_cancelled()
    }

    #[cfg(test)]
    pub(crate) fn set_free_memory(&self, mib: Option<u64>) {
        *self.keeper.free_memory.lock().expect("test memory lock") = mib;
    }

    /// While the answer lives, a call restarts the app: its routes are off, so its streams can end, and the keeper
    /// leaves the app to the call. The record goes on saying that it runs, so a restart that fails, or that Arca ends
    /// in, leaves the app to the keeper or to its next request.
    pub(crate) fn restart(self: &Arc<Self>, id: &str) -> Restart {
        let _hold = self.hold(id);
        self.keeper.mark_restarting(id, true);
        self.sync();
        Restart {
            node: self.clone(),
            id: id.into(),
            _hold,
        }
    }

    /// Stops every app as a stop of it would, for the end of Arca itself: its next start ends each guest it finds at
    /// once. Open streams are cut, and a start under way is cancelled, but for an update's.
    ///
    /// The records are left as they are. The next Arca starts the apps of [`Workloads::always_on`], and only those: any
    /// other app that ran, one moved from Incus too, stays idle until a request or `instance_start`.
    pub(crate) async fn shutdown(self: &Arc<Self>) {
        let grace = Grace {
            streams: Duration::ZERO,
            ..STOP
        };
        self.keeper.closing.cancel();
        self.keeper.tasks.close();
        let stop_guests = async || {
            let guests: Vec<String> = self
                .observed_apps
                .lock()
                .expect("observed app lock")
                .iter()
                .filter(|(_, guest)| **guest != Guest::Starting(Wake::Update))
                .map(|(id, _)| id.clone())
                .collect();
            let mut stops = tokio::task::JoinSet::new();
            for id in guests {
                let node = self.clone();
                stops.spawn(async move {
                    if let Err(error) = node.join_stop(&id, grace).await {
                        eprintln!("arca: workloads: app {id} did not stop with Arca: {error}");
                    }
                });
            }
            while stops.join_next().await.is_some() {}
        };
        let _ = tokio::time::timeout(grace.whole(), async {
            tokio::join!(stop_guests(), self.keeper.tasks.wait());
            // An update that got its app up meanwhile.
            stop_guests().await;
        })
        .await;
    }

    fn record(&self, id: &str) -> Result<ServiceConfig, String> {
        let kernel = self.kernel.upgrade().ok_or("the node is shutting down")?;
        let kernel = kernel.lock().map_err(|_| "the node is shutting down")?;
        crate::handlers::service_entries(kernel.entries())
            .into_iter()
            .find_map(|(entry, service)| {
                (entry.id.0 == id && service.runtime == Runtime::Firecracker).then_some(service)
            })
            .ok_or_else(|| "the Firecracker service no longer exists".into())
    }

    fn live(&self, id: &str) -> Arc<tokio::sync::Mutex<Live>> {
        self.live
            .lock()
            .expect("workload state lock")
            .entry(id.into())
            .or_default()
            .clone()
    }

    /// Fetches and builds `reference`'s root by `deadline`.
    async fn image(
        &self,
        reference: &str,
        deadline: Instant,
    ) -> Result<(BuiltImage, ImageConfig), String> {
        let build = (self.images)(
            reference.to_owned(),
            self.state.join("workload-images"),
            deadline,
        );
        tokio::time::timeout_at(deadline.into(), build)
            .await
            .map_err(|_| "the image build deadline expired".to_string())?
    }

    /// Fetches and builds an app's image ahead of a start, so an update learns that the image cannot be had before it
    /// stops anything. The answer is what [`Workloads::start_app_prepared`] starts without asking the registry again.
    pub(crate) fn prepare_app_image(
        &self,
        reference: &str,
        within: Duration,
    ) -> Result<Prepared, String> {
        self.handle
            .block_on(self.image(reference, Instant::now() + within))
    }

    /// Whether the app runs pinned: started explicitly (instance_start, or an update of a pinned app), so it keeps its
    /// slot with no request. An app a request woke, or one that is not running, is not.
    pub(crate) fn app_pinned(&self, id: &str) -> bool {
        let live = self.live(id);
        self.handle.block_on(async move {
            let state = live.lock().await;
            state.app.is_some() && state.pinned
        })
    }

    /// Wakes the app as a request's activation does (not pinned), then gives the request's lease back as the router does
    /// once the response ends and before its reaper retires the app: an app a request woke, running unpinned.
    #[cfg(test)]
    pub(crate) fn wake_for_request(&self, config: ServiceConfig) -> Result<IpAddr, String> {
        let id = config.entry_id();
        let ip = self.handle.block_on(self.wake_app(
            config,
            Budget::Shared(Instant::now() + ACTIVATION),
            Wake::Request,
            None,
            None,
        ))?;
        let live = self.live(&id);
        self.handle
            .block_on(async move { live.lock().await.leases = 0 });
        Ok(ip)
    }

    async fn wake_app(
        &self,
        config: ServiceConfig,
        budget: Budget,
        wake: Wake,
        prepared: Option<Prepared>,
        cancel: Option<&CancellationToken>,
    ) -> Result<IpAddr, String> {
        let id = config.entry_id();
        let pinned = wake != Wake::Request;
        self.check_stop(&id, false)?;
        let cancel = cancel.cloned().unwrap_or_default();
        let cancelled = {
            let (cancel, closing) = (cancel.clone(), self.keeper.closing.clone());
            move || cancel.is_cancelled() || (wake != Wake::Update && closing.is_cancelled())
        };
        let live = self.live(&id);
        let mut state = live.lock_owned().await;
        // The keeper may have waited for the lock while an update moved the record.
        let config = match wake {
            Wake::Kept => self.record(&id)?,
            Wake::Request | Wake::Explicit | Wake::Update => config,
        };
        config.ensure_not_removing()?;
        let pool = self.app_pool_for(&config)?.clone();
        let stable_id = config.id.clone();
        let admitted = || {
            let mut wanted = !cancelled();
            if matches!(wake, Wake::Request | Wake::Kept) {
                let current = self.record(&id)?;
                current.ensure_not_removing()?;
                wanted &= current.id == stable_id && current.start && !self.is_suppressed(&id);
            }
            if wanted {
                Ok(())
            } else {
                Err("the Firecracker app is stopped or draining".to_string())
            }
        };
        admitted()?;
        if state.retiring {
            return Err("the Firecracker app is stopped or draining".into());
        }
        if let Some(app) = &state.app {
            let ip = app.address();
            state.pinned |= pinned;
            state.leases += usize::from(!pinned);
            return Ok(ip.into());
        }
        // A run an earlier boot left behind is ended first: a new boot never takes another slot while one is left.
        self.end_orphans(&id, &mut state)
            .await
            .map_err(|why| format!("{why}, so the app is not started"))?;
        let spec = config
            .workload_app
            .as_ref()
            .ok_or("the app has no approved workload settings")?;
        let (image, oci) = match prepared {
            Some(prepared) => prepared,
            None => tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Err("the Firecracker app is stopped or draining".into());
                }
                () = self.keeper.closing.cancelled(), if wake != Wake::Update => {
                    return Err("Arca is stopping".into());
                }
                image = self.image(&spec.image, budget.image()) => image?,
            },
        };
        // Before the record is read again: whoever stops the app after that sees that a guest may be on its way.
        let mut mark = GuestMark::new(self, &id, wake);
        admitted()?;
        // The boot's countdown starts once the image is ready.
        let deadline = budget.boot();
        #[cfg(test)]
        tests::BOOT_DEADLINE.set(Some(deadline));
        let secrets = read_secrets(
            &self.state,
            &config.entry_id(),
            &spec.secrets,
            &spec.optional_secrets,
        )?;
        let size = volume(&config)?;
        let volume_name = format!(
            "{}.ext4",
            config.id.as_ref().ok_or("the app has no stable ID")?
        );
        let resources = resources(&config);
        // The blocking task is awaited by the router's activation task, which
        // outlives a client whose activation deadline passes.
        let stop = cancelled.clone();
        let slot = tokio::task::spawn_blocking(move || {
            let instance = pool
                .activate(
                    &image,
                    WorkloadRole::App,
                    resources,
                    size.map(|bytes| (volume_name.as_str(), bytes)),
                    Until {
                        deadline,
                        cancelled: &stop,
                    },
                )
                .map_err(|err| (err.error.0, err.orphan))?;
            let started = (|| {
                let settings = app_settings(&config, oci, secrets, instance.address())?;
                instance
                    .call(&Request::AppStart(settings), deadline)
                    .map_err(|err| err.0)?;
                loop {
                    let (answer, _) = instance
                        .call(&Request::Health {}, deadline)
                        .map_err(|err| err.0)?;
                    // A cancelled start is retired below as any app is, so its app gets its time to stop.
                    if answer.ready == Some(true) || stop() {
                        return Ok(());
                    }
                    std::thread::sleep(
                        remaining(deadline)
                            .map_err(|err| err.0)?
                            .min(Duration::from_millis(100)),
                    );
                }
            })();
            if let Err(err) = started {
                // A teardown that fails leaves the slot orphaned in the pool: the app keeps its number, so a stop
                // retries it rather than finding no instance and calling the app stopped.
                let run = instance.token();
                let orphan = pool.discard(instance).is_err().then_some(run);
                return Err((err, orphan));
            }
            Ok::<_, (String, Option<OrphanToken>)>(instance)
        })
        .await
        .map_err(|err| err.to_string())?;
        let slot = match slot {
            Ok(slot) => slot,
            Err((err, orphan)) => {
                mark.guest = orphan.map(|_| Guest::Stopping);
                state.orphans.extend(orphan);
                return Err(err);
            }
        };
        let ip = slot.address();
        state.app = Some(slot);
        if let Err(refusal) = admitted() {
            mark.guest = Some(Guest::Stopping);
            drop(mark);
            state.retiring = true;
            self.retire_app(&id, state, STOP.guest).await?;
            return Err(refusal);
        }
        mark.guest = Some(Guest::Running(ip));
        drop(mark);
        state.pinned |= pinned;
        state.leases = usize::from(!pinned);
        Ok(ip.into())
    }

    async fn release_app(&self, id: &str, route: bool, failed: bool) -> Result<(), String> {
        let live = self.live(id);
        let mut state = live.lock_owned().await;
        if route {
            state.leases = state.leases.saturating_sub(1);
        }
        if !route {
            state.pinned = false;
        }
        state.retiring |= !route || failed;
        self.retire_app(id, state, STOP.guest).await
    }

    async fn release_ingress_app(&self, id: &str) -> Result<(), String> {
        let live = self.live(id);
        let mut state = live.clone().lock_owned().await;
        state.leases = state.leases.saturating_sub(1);
        if state.retiring {
            return self.retire_app(id, state, STOP.guest).await;
        }
        if state.leases != 0 || state.pinned {
            return Ok(());
        }
        let mut until = tokio::time::Instant::now() + APP_IDLE;
        if state.ingress_idle_until.replace(until).is_some() {
            return Ok(());
        }
        loop {
            drop(state);
            tokio::time::sleep_until(until).await;
            state = live.clone().lock_owned().await;
            until = state
                .ingress_idle_until
                .expect("this task owns the idle timer");
            if tokio::time::Instant::now() >= until {
                state.ingress_idle_until = None;
                if state.leases == 0 && !state.pinned {
                    return self.retire_app(id, state, STOP.guest).await;
                }
                return Ok(());
            }
        }
    }

    async fn retire_app(
        &self,
        id: &str,
        mut state: tokio::sync::OwnedMutexGuard<Live>,
        guest: Duration,
    ) -> Result<(), String> {
        if state.stopping || state.leases != 0 || (state.pinned && !state.retiring) {
            return Ok(());
        }
        if state.app.is_none() {
            state.retiring = false;
            return Ok(());
        }
        state.retiring = true;
        let pool = self.app.clone().ok_or("the node has no app pool")?;
        let observed = self.observed_apps.clone();
        let id = id.to_owned();
        tokio::task::spawn_blocking(move || {
            if let Some(app) = state.app.as_ref() {
                observed
                    .lock()
                    .expect("observed app lock")
                    .insert(id.clone(), Guest::Stopping);
                if let Err(error) = app.call(&Request::Drain {}, Instant::now() + guest) {
                    eprintln!("arca: workloads: app {id} drain failed before teardown: {error}");
                }
                pool.release(app).map_err(|error| error.0)?;
                state.app = None;
                if state.orphans.is_empty() {
                    observed.lock().expect("observed app lock").remove(&id);
                }
            }
            state.retiring = false;
            Ok(())
        })
        .await
        .map_err(|err| err.to_string())?
    }

    pub(crate) fn start_app(&self, config: ServiceConfig) -> Result<IpAddr, String> {
        self.start_app_with_timeout(config, EXPLICIT_BOOT)
    }

    /// Starts and pins the app: its image has [`IMAGE_BUILD`], then its boot and health check have `boot`.
    pub(crate) fn start_app_with_timeout(
        &self,
        config: ServiceConfig,
        boot: Duration,
    ) -> Result<IpAddr, String> {
        self.handle.block_on(self.wake_app(
            config,
            Budget::explicit(boot),
            Wake::Explicit,
            None,
            None,
        ))
    }

    /// Starts and pins the app from `prepared`, its image as [`Workloads::prepare_app_image`] built it: the registry is not
    /// asked again, and the boot and health check have `boot`.
    pub(crate) fn start_app_prepared(
        &self,
        config: ServiceConfig,
        prepared: Prepared,
        boot: Duration,
    ) -> Result<IpAddr, String> {
        self.handle.block_on(self.wake_app(
            config,
            Budget::explicit(boot),
            Wake::Update,
            Some(prepared),
            None,
        ))
    }

    pub(crate) fn check_stop(&self, id: &str, can_retry: bool) -> Result<(), String> {
        match self.stops.lock().expect("app stops lock").get(id) {
            Some(StopState::Running(_)) => Err("the app is already stopping".into()),
            Some(StopState::Failed(error)) if !can_retry => {
                Err(format!("app teardown failed ({error}); retry the stop"))
            }
            _ => Ok(()),
        }
    }

    pub(crate) fn stop_app(self: &Arc<Self>, id: &str) -> Result<(), String> {
        self.handle.block_on(self.stop_app_after(id, STOP))
    }

    /// The update still holds the service claim. Its rollback can join the stop it timed out on.
    pub(crate) fn stop_app_for_rollback(self: &Arc<Self>, id: &str) -> Result<(), String> {
        self.handle.block_on(self.join_stop(id, STOP))
    }

    /// Stops the app, or waits for the stop of it that is under way.
    async fn join_stop(self: &Arc<Self>, id: &str, grace: Grace) -> Result<(), String> {
        let pending = match self.stops.lock().expect("app stops lock").get(id) {
            Some(StopState::Running(done)) => Some(done.clone()),
            _ => None,
        };
        let Some(mut done) = pending else {
            return self.stop_app_after(id, grace).await;
        };
        tokio::time::timeout(grace.whole(), done.changed())
            .await
            .map_err(|_| {
                "the app was still busy when its second stop deadline expired".to_string()
            })?
            .map_err(|_| "the app stop ended without a result".to_string())?;
        done.borrow().clone()
    }

    /// Stops the app's instance, then ends every run failed boots of it left orphaned: an app is stopped only once all
    /// are torn down.
    async fn stop_app_after(self: &Arc<Self>, id: &str, grace: Grace) -> Result<(), String> {
        let force_at = tokio::time::Instant::now() + grace.streams;
        let until = force_at + grace.guest + grace.end;
        let (finished, done) = tokio::sync::watch::channel(Ok(()));
        {
            let mut stops = self.stops.lock().expect("app stops lock");
            if matches!(stops.get(id), Some(StopState::Running(_))) {
                return Err("the app is already stopping".into());
            }
            stops.insert(id.into(), StopState::Running(done));
        }
        let hold = self.hold(id);
        let live = self.live(id);
        let node = self.clone();
        let app_id = id.to_owned();
        let mut stop = self.handle.spawn(async move {
            let _hold = hold;
            let mut state = live.clone().lock_owned().await;
            state.pinned = false;
            state.retiring = true;
            state.stopping = true;
            while state.leases != 0 {
                drop(state);
                node.router.reap_app(&app_id).await;
                state = live.clone().lock_owned().await;
                if state.leases != 0 {
                    drop(state);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    state = live.clone().lock_owned().await;
                }
            }
            state.stopping = false;
            let stopped = node.retire_app(&app_id, state, grace.guest).await;
            let orphans = node.end_orphans(&app_id, &mut *live.lock().await).await;
            let result = stopped.and(orphans);
            let mut stops = node.stops.lock().expect("app stops lock");
            if let Err(error) = &result {
                stops.insert(app_id, StopState::Failed(error.clone()));
            } else {
                stops.remove(&app_id);
            }
            let _ = finished.send(result.clone());
            result
        });
        if let Ok(result) = tokio::time::timeout_at(force_at, &mut stop).await {
            return result.map_err(|error| error.to_string())?;
        }
        self.cancel_ingress(id);
        self.router.force_drain_app(id);
        tokio::time::timeout_at(until, stop)
            .await
            .map_err(|_| "the app was still busy when its stop deadline expired".to_string())?
            .map_err(|error| error.to_string())?
    }

    /// Ends each run in `state.orphans`. A run ended is dropped from it, and so is one already ended by a later
    /// activation's cleanup; one whose end fails again is kept, and the answer says so.
    async fn end_orphans(&self, id: &str, state: &mut Live) -> Result<(), String> {
        if state.orphans.is_empty() {
            return Ok(());
        }
        let pool = self.app.clone().ok_or("the node has no app pool")?;
        let orphans = state.orphans.clone();
        let (left, failed) = tokio::task::spawn_blocking(move || {
            let (mut left, mut failed) = (Vec::new(), None);
            for run in orphans {
                if let Err(error) = pool.end_orphan(run) {
                    failed.get_or_insert(error.0);
                    left.push(run);
                }
            }
            (left, failed)
        })
        .await
        .map_err(|err| err.to_string())?;
        state.orphans = left;
        if state.orphans.is_empty() && state.app.is_none() {
            self.observed_apps
                .lock()
                .expect("observed app lock")
                .remove(id);
        }
        match failed {
            None => Ok(()),
            Some(error) => Err(format!(
                "the instance a failed start left behind could not be torn down ({error})"
            )),
        }
    }

    fn guest(&self, id: &str) -> Option<Guest> {
        self.observed_apps
            .lock()
            .expect("observed app lock")
            .get(id)
            .copied()
    }

    pub(crate) fn app_address(&self, id: &str) -> Option<std::net::Ipv4Addr> {
        match self.guest(id) {
            Some(Guest::Running(address)) => Some(address),
            _ => None,
        }
    }

    /// The app's state as its views show it. `stopped` and `idle` promise that no guest is left to use its volume, so
    /// a stop that is under way or that failed is `stopping`. `config` is read before this is called.
    pub(crate) fn app_state(&self, config: &ServiceConfig) -> &'static str {
        let id = config.entry_id();
        let stopping = self.stops.lock().expect("app stops lock").contains_key(&id);
        match self.guest(&id) {
            _ if stopping => "stopping",
            Some(Guest::Stopping) => "stopping",
            Some(Guest::Starting(_)) => "starting",
            Some(Guest::Running(_)) => "running",
            None if config.start => "idle",
            None => "stopped",
        }
    }

    /// Why the keeper leaves an app that should run idle, if it is for want of memory.
    pub(crate) fn start_refusal(&self, config: &ServiceConfig) -> Option<String> {
        if self.app_state(config) != "idle" {
            return None;
        }
        let apps = self.keeper.apps.lock().expect("kept app lock");
        apps.get(&config.entry_id())?.refused.clone()
    }

    pub(crate) fn ingress_app_address(&self, id: &str) -> Option<std::net::Ipv4Addr> {
        self.app_address(id).filter(|_| !self.is_suppressed(id))
    }

    fn cancel_ingress(&self, id: &str) {
        if let Some(token) = self
            .ingress_streams
            .lock()
            .expect("ingress stream lock")
            .remove(id)
        {
            token.cancel();
        }
    }

    pub(crate) async fn lease_ingress_app(
        self: &Arc<Self>,
        expected: &ServiceConfig,
    ) -> Option<IngressAppLease> {
        let node = self.clone();
        let id = expected.entry_id();
        let current = node.record(&id).ok()?;
        if current.id != expected.id || !current.start {
            return None;
        }
        let cancel = {
            let suppressed = node.suppressed.lock().expect("route suppression lock");
            if suppressed.contains(&id) {
                return None;
            }
            node.ingress_streams
                .lock()
                .expect("ingress stream lock")
                .entry(id.clone())
                .or_default()
                .clone()
        };
        let caller_cancel = cancel.clone();
        // The activation owns any completed boot and lease even after its caller leaves.
        let activation = tokio::spawn(async move {
            let IpAddr::V4(address) = node
                .wake_app(
                    current,
                    Budget::Shared(Instant::now() + ACTIVATION),
                    Wake::Request,
                    None,
                    Some(&cancel),
                )
                .await
                .ok()?
            else {
                unreachable!("Firecracker apps have IPv4 addresses");
            };
            let lease = IngressAppLease {
                node,
                id,
                address,
                cancel,
            };
            Some(lease)
        });
        tokio::select! {
            biased;
            () = caller_cancel.cancelled() => None,
            result = activation => result.ok().flatten(),
        }
    }

    #[cfg(test)]
    pub(crate) async fn with_app_io_held<T>(&self, id: &str, f: impl FnOnce() -> T) -> T {
        let live = self.live(id);
        let _io = live.lock().await;
        f()
    }

    pub(crate) fn app_pool_for(&self, config: &ServiceConfig) -> Result<&Arc<Pool>, String> {
        let pool = self.app.as_ref().ok_or("the node has no app pool")?;
        if let Some(recorded) = config
            .workload_pool
            .as_deref()
            .filter(|name| !name.is_empty())
            && recorded != pool.name()
        {
            return Err(format!(
                "the app belongs to workload pool {recorded}, but the configured app pool is {}",
                pool.name()
            ));
        }
        Ok(pool)
    }

    pub(crate) fn delete_app_volume(&self, config: &ServiceConfig) -> Result<(), String> {
        let pool = self.app_pool_for(config)?;
        if config.data.is_some() {
            let id = config.id.as_ref().ok_or("the app has no stable ID")?;
            pool.remove_volume(format!("{id}.ext4"))
                .map_err(|err| err.to_string())?;
        }
        Ok(())
    }

    pub(crate) fn app_call(
        &self,
        id: &str,
        request: Request,
    ) -> Result<(Response, Option<Vec<u8>>), String> {
        let app = self.live(id);
        self.handle.block_on(async move {
            let state = tokio::time::timeout(CONTROL, app.lock_owned())
                .await
                .map_err(|_| "the app is starting or stopping. Try again once it runs")?;
            tokio::task::spawn_blocking(move || {
                let instance = state
                    .app
                    .as_ref()
                    .ok_or("the Firecracker app has no active instance")?;
                instance
                    .call(&request, Instant::now() + CONTROL)
                    .map_err(|err| err.0)
            })
            .await
            .map_err(|err| err.to_string())?
        })
    }

    pub(crate) async fn run_function(
        &self,
        config: ServiceConfig,
        payload: Vec<u8>,
        deadline: Instant,
        cancelled: Arc<AtomicBool>,
        started: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> Result<FunctionOutput, String> {
        let function = config
            .function
            .as_ref()
            .ok_or("the workload is not a function")?;
        if payload.len() > arca_fc_agent::MAX_INVOKE_PAYLOAD {
            return Err("function payload exceeds its size limit".into());
        }
        let running = self
            .live(&config.entry_id())
            .try_lock_owned()
            .map_err(|_| "the function is already running")?;
        let pool = self
            .function
            .clone()
            .ok_or("the node has no function pool")?;
        let secrets = read_secrets(&self.state, &config.entry_id(), &function.secrets, &[])?;
        let reference = format!("{}@{}", function.image, function.digest);
        let (image, oci) = self.image(&reference, deadline).await?;
        let (entrypoint, args) = command(&function.command, &oci)?;
        let (uid, gid) = image_ids(&oci.user)?;
        let mut env = image_env(&oci);
        env.extend(function.env.clone());
        let settings = FunctionStart {
            entrypoint,
            args,
            env,
            workdir: workdir(&oci),
            uid,
            gid,
            secrets: secrets.clone(),
        };
        let seconds = function.seconds;
        let resources = resources(&config);
        tokio::task::spawn_blocking(move || {
            let _running = running;
            if cancelled.load(Ordering::Acquire) {
                return Err("function was cancelled".into());
            }
            let vm = pool
                .activate(
                    &image,
                    WorkloadRole::Function,
                    resources,
                    None,
                    deadline.into(),
                )
                .map_err(|err| err.error.0)?;
            let result = execute_function(
                &vm, settings, payload, deadline, seconds, &cancelled, started,
            )
            .map(|(exit, logs)| FunctionOutput {
                exit,
                logs,
                secrets: secrets.into_values().collect(),
            });
            let released = pool.discard(vm).map_err(|err| err.0);
            result.and_then(|result| released.map(|()| result))
        })
        .await
        .map_err(|err| err.to_string())?
    }
}

pub(crate) struct FunctionOutput {
    pub exit: Option<i64>,
    pub logs: Vec<u8>,
    pub secrets: Vec<String>,
}

fn execute_function(
    vm: &Instance,
    settings: FunctionStart,
    payload: Vec<u8>,
    deadline: Instant,
    seconds: u64,
    cancelled: &AtomicBool,
    started: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<(Option<i64>, Vec<u8>), String> {
    if cancelled.load(Ordering::Acquire) {
        return Err("function was cancelled before invocation".into());
    }
    vm.call(
        &Request::Invoke {
            payload,
            settings: Some(settings),
        },
        deadline,
    )
    .map_err(|err| err.0)?;
    if let Some(started) = started {
        started
            .send(())
            .map_err(|_| "function activation deadline expired")?;
    }
    let until = Instant::now() + Duration::from_secs(seconds);
    let exit = loop {
        if cancelled.load(Ordering::Acquire) || Instant::now() >= until {
            break None;
        }
        let (answer, _) = vm
            .call(
                &Request::Wait { ms: 100 },
                until.max(Instant::now() + Duration::from_millis(200)),
            )
            .map_err(|err| err.0)?;
        if answer.exit.is_some() {
            break answer.exit;
        }
    };
    let (_, logs) = vm
        .call(&Request::Logs, Instant::now() + CONTROL)
        .map_err(|err| err.0)?;
    Ok((exit, logs.unwrap_or_default()))
}

impl Activator for Activate {
    fn activate<'a>(
        &'a self,
        route: &'a RouteEntry,
        deadline: tokio::time::Instant,
    ) -> Operation<'a, arca_router::Instance> {
        Box::pin(async move {
            let node = self.0.upgrade().ok_or("the node is shutting down")?;
            match &route.backend {
                ServiceBackend::App(id) => {
                    let app = node.record(id)?;
                    node.wake_app(
                        app,
                        Budget::Shared(deadline.into_std()),
                        Wake::Request,
                        None,
                        None,
                    )
                    .await
                    .map(arca_router::Instance::App)
                }
                ServiceBackend::Function(id) => {
                    node.record(id)?;
                    Ok(arca_router::Instance::Function)
                }
            }
        })
    }

    fn drain_and_release<'a>(
        &'a self,
        route: &'a RouteEntry,
        _: &'a arca_router::Instance,
        failed: bool,
    ) -> Operation<'a, ()> {
        Box::pin(async move {
            let node = self.0.upgrade().ok_or("the node is shutting down")?;
            if let ServiceBackend::App(id) = &route.backend {
                node.release_app(id, true, failed).await?;
            }
            Ok(())
        })
    }

    fn invoke<'a>(
        &'a self,
        route: &'a RouteEntry,
        payload: Bytes,
        deadline: tokio::time::Instant,
    ) -> Operation<'a, axum::http::Response<Body>> {
        Box::pin(async move {
            let node = self.0.upgrade().ok_or("the node is shutting down")?;
            let ServiceBackend::Function(id) = &route.backend else {
                return Err("the route is not a function".into());
            };
            let config = node.record(id)?;
            let cancelled = Arc::new(AtomicBool::new(false));
            let cancel = cancelled.clone();
            let (started, activated) = tokio::sync::oneshot::channel();
            let running = tokio::spawn(async move {
                node.run_function(
                    config,
                    payload.to_vec(),
                    deadline.into_std(),
                    cancel,
                    Some(started),
                )
                .await
            });
            match tokio::time::timeout_at(deadline, activated).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err("function did not start".into()),
                Err(_) => {
                    cancelled.store(true, Ordering::Release);
                    return Err("function activation deadline expired".into());
                }
            }
            let output = running.await.map_err(|err| err.to_string())??;
            let clean = crate::function_run::workload_output(&output.logs, &output.secrets);
            let status = if output.exit == Some(0) { 200 } else { 502 };
            axum::http::Response::builder()
                .status(status)
                .header("content-type", "text/plain; charset=utf-8")
                .body(Body::from(clean))
                .map_err(|err| err.to_string())
        })
    }
}

pub(crate) fn platform() -> Platform<'static> {
    Platform {
        os: "linux",
        architecture: if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "amd64"
        },
        variant: None,
    }
}

pub(crate) fn resources(config: &ServiceConfig) -> Resources {
    let cpu = config
        .limits
        .as_ref()
        .and_then(|limits| limits.cpu.as_deref())
        .and_then(|cpu| cpu.parse().ok())
        .unwrap_or(1);
    Resources::new(cpu, service::app_memory_mib(config.limits.as_ref()))
}

pub(crate) fn volume(config: &ServiceConfig) -> Result<Option<u64>, String> {
    config
        .data
        .as_ref()
        .map(|data| {
            let size = data
                .size
                .as_deref()
                .and_then(service::size_bytes)
                .ok_or("the workload data volume needs a size")?;
            if !(16 << 20..=1 << 40).contains(&size) || size % 4096 != 0 {
                return Err("invalid workload data volume size".into());
            }
            u64::try_from(size).map_err(|_| "invalid workload data volume size".into())
        })
        .transpose()
}

pub(crate) fn read_secrets(
    state: &Path,
    entry: &str,
    names: &[String],
    optional: &[String],
) -> Result<BTreeMap<String, String>, String> {
    let mut secrets = BTreeMap::new();
    for name in names {
        let path = service::secret_file(&state.join("secrets"), entry, name)
            .ok_or("invalid workload secret name")?;
        if optional.contains(name) && !path.exists() {
            continue;
        }
        let value = crate::cx::read_secret(&path)
            .map_err(|_| format!("workload secret {name} is unavailable"))?;
        secrets.insert(
            name.clone(),
            value.strip_suffix('\n').unwrap_or(&value).into(),
        );
    }
    Ok(secrets)
}

pub(crate) fn command(
    configured: &[String],
    oci: &ImageConfig,
) -> Result<(String, Vec<String>), String> {
    let mut argv = if configured.is_empty() {
        let mut argv = oci.entrypoint.clone().unwrap_or_default();
        argv.extend(oci.cmd.clone().unwrap_or_default());
        argv
    } else {
        configured.to_vec()
    };
    if argv
        .first()
        .is_none_or(|program| !program.starts_with('/') || program == "/")
    {
        return Err("the OCI workload needs an absolute entrypoint".into());
    }
    let args = argv.split_off(1);
    Ok((argv.remove(0), args))
}

fn image_env(oci: &ImageConfig) -> BTreeMap<String, String> {
    oci.env
        .iter()
        .flatten()
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            Some((key.to_string(), value.to_string()))
        })
        .collect()
}

pub(crate) fn workdir(oci: &ImageConfig) -> String {
    if oci.working_dir.is_empty() {
        "/".into()
    } else {
        oci.working_dir.clone()
    }
}

fn image_ids(user: &str) -> Result<(u32, u32), String> {
    if user.is_empty() || user == "root" {
        return Ok((0, 0));
    }
    let (user, group) = user.split_once(':').unwrap_or((user, user));
    let parse = |id: &str| {
        id.parse::<u32>()
            .map_err(|_| "the OCI image must name numeric user and group IDs".to_string())
    };
    Ok((parse(user)?, parse(group)?))
}

/// An app's variables: the image's, then the template's with this service's address in them, and apart from both the
/// variables whose value is a secret, by the secret's name.
pub(crate) fn environment(
    config: &ServiceConfig,
    spec: &service::WorkloadApp,
    oci: &ImageConfig,
    secrets: &BTreeMap<String, String>,
    address: Ipv4Addr,
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut env = image_env(oci);
    let mut secret_env = BTreeMap::new();
    for (key, value) in &spec.env {
        if let Some(secret) = value
            .strip_prefix("{{secret:")
            .and_then(|value| value.strip_suffix("}}"))
        {
            if secrets.contains_key(secret) {
                secret_env.insert(key.clone(), secret.into());
            }
        } else if let Some(value) = service::render(
            value,
            &config.name,
            &address.to_string(),
            "",
            config.ports.first().copied(),
            &BTreeMap::new(),
        ) {
            env.insert(key.clone(), value);
        }
    }
    (env, secret_env)
}

fn app_settings(
    config: &ServiceConfig,
    oci: ImageConfig,
    secrets: BTreeMap<String, String>,
    address: std::net::Ipv4Addr,
) -> Result<AppStart, String> {
    config.validate_ephemeral_mounts()?;
    let spec = config
        .workload_app
        .as_ref()
        .ok_or("the app has no approved workload settings")?;
    let (entrypoint, args) = command(&spec.command, &oci)?;
    let (env, secret_env) = environment(config, spec, &oci, &secrets, address);
    let health = config.health.as_ref();
    Ok(AppStart {
        entrypoint,
        args,
        env,
        secret_env,
        secrets,
        workdir: workdir(&oci),
        uid: spec.engine.uid,
        gid: spec.engine.gid,
        health_path: health
            .and_then(|health| health.http_path.clone())
            .unwrap_or_default(),
        health_port: health.map_or(0, |health| health.port),
        ephemeral_mounts: config.ephemeral_mounts.clone(),
        data_mount: config
            .data
            .as_ref()
            .map(|data| data.path.clone())
            .unwrap_or_default(),
        exec: spec.engine.exec.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use arca_mvm_engine::{
        fake::FakeHelper,
        helper::Command,
        image::{BuiltImage, ImageFormat},
    };
    use serde_json::{Value, json};

    thread_local! {
        pub(super) static BOOT_DEADLINE: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
    }

    fn pool_settings(subnet: &str) -> Settings {
        serde_json::from_value(json!({
            "subnet":subnet, "uidRange":21, "dns":["192.0.2.53"], "egress":["192.0.2.53"],
            "kernel":"vmlinux","supervisor":"workload.ext4","scratch":"empty.ext4",
            "helper":["true"],"maxInstances":2
        }))
        .unwrap()
    }

    fn template_record(content: &service::TemplateContent) -> ServiceConfig {
        let template = &content.template;
        serde_json::from_value(json!({
            "name":template.name, "template":template.name, "instance":template.name, "ipv4":"",
            "ports":template.ports, "health":template.health, "data":template.data,
            "ephemeralMounts":template.ephemeral_mounts, "limits":template.limits,
            "created":0, "source":null, "pool":"apps", "project":"arca-services", "bridge":"", "gateway":"",
            "runtime":"firecracker", "workloadApp":content.workload_app(template).unwrap(),
        })).unwrap()
    }

    #[test]
    fn function_pool_rejects_non_dns_destinations() {
        let cfg: NodeConfig = serde_json::from_value(json!({
            "stateDir":"/tmp/arca-workload-config","kernel":{"projects":[],"droiddProjects":[]},
            "listen":{"unix":"/tmp/arca-workload-config/sock"},
            "tokens":{"hashDir":"/tmp/arca-workload-config/tokens"}
        }))
        .unwrap();
        let mut config = Config {
            listen: "127.0.0.1:8088".parse().unwrap(),
            edge_peers: BTreeSet::new(),
            local_oci_dir: None,
            app: None,
            function: Some(ConfiguredPool {
                name: "functions".into(),
                settings: pool_settings("10.218.0.0/28"),
            }),
        };
        assert!(config.check(&cfg).is_ok());
        config
            .function
            .as_mut()
            .unwrap()
            .settings
            .egress
            .push("198.51.100.22".parse().unwrap());
        assert_eq!(
            config.check(&cfg).unwrap_err(),
            "the function pool may only reach its configured DNS servers"
        );
        let settings = &mut config.function.as_mut().unwrap().settings;
        settings.public_egress = true;
        settings.egress.clear();
        settings.dns = vec!["1.1.1.1".parse().unwrap()];
        assert_eq!(
            config.check(&cfg).unwrap_err(),
            "publicEgress is only available for workload apps"
        );

        config.app = config.function.take();
        assert!(config.check(&cfg).is_ok());
        let settings = &mut config.app.as_mut().unwrap().settings;
        settings.dns = vec!["10.0.0.1".parse().unwrap()];
        assert!(config.check(&cfg).is_err());
    }

    fn templates() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates")
    }

    #[test]
    fn firecracker_variants_keep_the_shipped_incus_contracts() {
        let legacy: BTreeMap<String, Value> = serde_json::from_str(include_str!(
            "../tests/fixtures/workload-template-parity.json"
        ))
        .unwrap();
        assert_eq!(legacy.len(), 4);
        for (name, fields) in legacy {
            let path = templates().join(format!("{name}.json"));
            let shipped: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            let content = service::load_template_content(&templates(), &name).unwrap();
            assert_eq!(content.template.runtime, Runtime::Incus);
            assert!(content.template.firecracker.is_some());
            let app = content.workload_app(&content.template).unwrap();
            assert_eq!(
                app.image,
                format!(
                    "{}@{}",
                    fields["image"].as_str().unwrap(),
                    fields["digest"].as_str().unwrap()
                )
            );
            for (key, value) in fields.as_object().unwrap() {
                assert_eq!(&shipped[key], value, "{name}.{key}");
            }
            let template = &content.template;
            let record = template_record(&content);
            let address = "192.0.2.3";
            let secrets: BTreeMap<_, _> = template
                .secrets
                .iter()
                .map(|key| (key.clone(), format!("fixture-{key}")))
                .collect();
            let start = app_settings(
                &record,
                ImageConfig {
                    entrypoint: Some(vec!["/fixture-image-entrypoint".into()]),
                    ..ImageConfig::default()
                },
                secrets.clone(),
                address.parse().unwrap(),
            )
            .unwrap();
            let environment = template
                .env
                .iter()
                .map(|(key, value)| {
                    (
                        key.clone(),
                        service::render(
                            value,
                            &name,
                            address,
                            "",
                            template.ports.first().copied(),
                            &secrets,
                        )
                        .unwrap(),
                    )
                })
                .collect::<BTreeMap<_, _>>();
            let mut guest_env = start.env;
            for (variable, key) in start.secret_env {
                guest_env.insert(variable, start.secrets[&key].clone());
            }
            assert_eq!(guest_env, environment, "{name} environment");
            assert_eq!(start.secrets, secrets, "{name} secret files");
            assert_eq!(
                app.secrets, template.secrets,
                "{name} required and optional secret names"
            );
            assert_eq!(
                app.optional_secrets, template.optional_secrets,
                "{name} optional secrets"
            );
            assert_eq!(
                (start.health_port, start.health_path.as_str()),
                template.health.as_ref().map_or((0, ""), |health| (
                    health.port,
                    health.http_path.as_deref().unwrap_or("")
                )),
                "{name} health"
            );
            assert_eq!(
                (start.data_mount.as_str(), start.uid, start.gid),
                template
                    .data
                    .as_ref()
                    .map_or(("", app.engine.uid, app.engine.gid), |data| (
                        data.path.as_str(),
                        data.uid.unwrap_or_default(),
                        data.gid.unwrap_or_default()
                    )),
                "{name} storage and user"
            );
            assert_eq!(
                volume(&record).unwrap(),
                template.data.as_ref().map(|data| {
                    let size = data
                        .size
                        .as_deref()
                        .unwrap()
                        .trim_end_matches("GiB")
                        .parse::<u64>()
                        .unwrap();
                    size << 30
                })
            );
        }
    }

    struct StreamingApp {
        node: Weak<Workloads>,
        address: IpAddr,
    }

    impl Activator for StreamingApp {
        fn activate<'a>(
            &'a self,
            _: &'a RouteEntry,
            _: tokio::time::Instant,
        ) -> Operation<'a, arca_router::Instance> {
            Box::pin(async { Ok(arca_router::Instance::App(self.address)) })
        }
        fn drain_and_release<'a>(
            &'a self,
            route: &'a RouteEntry,
            _: &'a arca_router::Instance,
            failed: bool,
        ) -> Operation<'a, ()> {
            Box::pin(async move {
                let node = self.node.upgrade().unwrap();
                let ServiceBackend::App(id) = &route.backend else {
                    unreachable!()
                };
                node.release_app(id, true, failed).await
            })
        }
    }

    async fn running_app_fixture(state: &Path) -> (Arc<Pool>, Arc<FakeHelper>, Instance) {
        let helper = Arc::new(FakeHelper::new(state));
        let pool = Arc::new(
            Pool::new(
                "apps".into(),
                pool_settings("10.218.0.0/28"),
                WorkloadRole::App,
                helper.clone(),
            )
            .unwrap(),
        );
        let image = BuiltImage {
            path: state.join(format!("{}.v1.erofs", "a".repeat(64))),
            format: ImageFormat::Erofs,
        };
        std::fs::write(&image.path, "").unwrap();
        let instance = {
            let pool = pool.clone();
            tokio::task::spawn_blocking(move || {
                pool.activate(
                    &image,
                    WorkloadRole::App,
                    Resources::new(1, 128),
                    None,
                    (Instant::now() + Duration::from_secs(5)).into(),
                )
            })
            .await
            .unwrap()
            .unwrap()
        };
        assert_eq!(helper.jails().len(), 1);
        (pool, helper, instance)
    }

    /// The app `service-workit`, running, with one stream open to it that ends only when the router drops it.
    async fn open_stream(
        state: &Path,
    ) -> (
        Arc<Workloads>,
        Arc<FakeHelper>,
        Body,
        tokio::task::JoinHandle<()>,
    ) {
        use axum::body::HttpBody;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (pool, helper, instance) = running_app_fixture(state).await;
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = backend.local_addr().unwrap();
        let stream = tokio::spawn(async move {
            let (mut connection, _) = backend.accept().await.unwrap();
            let mut request = [0; 1024];
            assert!(connection.read(&mut request).await.unwrap() > 0);
            connection.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n").await.unwrap();
            // Keep the upstream open until the router drops its socket.
            assert_eq!(connection.read(&mut request).await.unwrap(), 0);
        });
        let node = streaming_node(state, pool, address);
        *node.live("service-workit").lock().await = Live {
            app: Some(instance),
            leases: 1,
            pinned: true,
            ..Live::default()
        };
        let route = RouteEntry {
            id: "workit.example.com".into(),
            host: "workit.example.com".into(),
            path_prefix: "/".into(),
            backend: ServiceBackend::App("service-workit".into()),
            pool_id: "apps".into(),
            target_port: address.port(),
            edge_only: false,
            activation_deadline: Duration::from_secs(2),
            idle_timeout: Duration::from_secs(60),
            max_queue_depth: 1,
            max_concurrent: 1,
        };
        node.router.register(route.clone()).unwrap();
        let request = axum::http::Request::builder()
            .header("host", &route.host)
            .body(Body::empty())
            .unwrap();
        let reply = node
            .router
            .handle(request, Ipv4Addr::LOCALHOST.into())
            .await;
        assert_eq!(reply.status(), 200);
        let mut body = reply.into_body();
        let frame = std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame.into_data().unwrap(), "hello");
        assert!(node.router.unregister(&route.id));
        (node, helper, body, stream)
    }

    #[tokio::test]
    async fn stop_app_releases_the_vm_and_interrupts_a_stream_after_grace() {
        use axum::body::HttpBody;

        let state = std::env::temp_dir().join(format!("arca-stop-app-{}", std::process::id()));
        let (node, helper, mut body, stream) = open_stream(&state).await;
        let part = Duration::from_millis(10);
        let grace = Grace {
            streams: part,
            guest: part,
            end: part,
        };
        let (_reached, resume) = helper.gate("end");
        let started = Instant::now();
        let error = tokio::time::timeout(
            Duration::from_millis(500),
            node.stop_app_after("service-workit", grace),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(error.contains("stop deadline"));
        assert!(started.elapsed() >= Duration::from_millis(30));
        drop(resume);
        tokio::time::timeout(Duration::from_secs(2), async {
            while node.live("service-workit").lock().await.app.is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert!(node.app_address("service-workit").is_none());
        assert!(helper.jails().is_empty());
        assert!(matches!(
            helper.commands().last(),
            Some(Command::End { .. })
        ));
        let frame = std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx))
            .await
            .unwrap();
        assert!(
            frame
                .unwrap_err()
                .to_string()
                .contains("workload was drained")
        );
        stream.await.unwrap();
        std::fs::remove_dir_all(state).unwrap();
    }

    #[tokio::test]
    async fn an_app_with_an_open_stream_has_its_whole_time_to_stop() {
        let state = std::env::temp_dir().join(format!("arca-stop-time-{}", std::process::id()));
        let (node, helper, body, stream) = open_stream(&state).await;
        let (draining, stopped) = helper.pause_app_drain();
        let stop = tokio::spawn({
            let node = node.clone();
            async move { node.stop_app_after("service-workit", GRACE).await }
        });
        tokio::task::spawn_blocking(move || draining.recv().unwrap())
            .await
            .unwrap();
        // The app takes most of its own time, which the stream before it has not shortened.
        tokio::time::sleep(GRACE.guest * 3 / 4).await;
        assert_eq!(
            helper.jails().len(),
            1,
            "the guest ended before its app had stopped"
        );
        drop(stopped);
        stop.await.unwrap().unwrap();
        assert!(helper.jails().is_empty());
        drop(body);
        stream.await.unwrap();
        std::fs::remove_dir_all(state).unwrap();
    }

    fn streaming_node(state: &Path, pool: Arc<Pool>, address: SocketAddr) -> Arc<Workloads> {
        Arc::new_cyclic(|node| Workloads {
            kernel: Weak::new(),
            handle: Handle::current(),
            app: Some(pool),
            function: None,
            state: state.to_owned(),
            live: Mutex::default(),
            stops: Mutex::default(),
            observed_apps: Arc::default(),
            keeper: Keeper::default(),
            registered: Mutex::default(),
            suppressed: Mutex::default(),
            ingress_streams: Mutex::default(),
            listen: address,
            router: Router::new(Arc::new(StreamingApp {
                node: node.clone(),
                address: address.ip(),
            })),
            images: registry_images(),
        })
    }

    #[tokio::test]
    async fn retire_app_releases_the_jail_even_when_drain_times_out() {
        let state = std::env::temp_dir().join(format!("arca-drain-{}", std::process::id()));
        let (pool, helper, instance) = running_app_fixture(&state).await;
        let node = streaming_node(&state, pool, SocketAddr::new(instance.address().into(), 0));
        let id = "service-workit";
        let live = node.live(id);
        let mut guard = live.clone().lock_owned().await;
        guard.app = Some(instance);

        // An expired deadline makes the agent call fail before any guest I/O.
        node.retire_app(id, guard, Duration::ZERO).await.unwrap();

        let guard = live.lock().await;
        assert!(guard.app.is_none());
        assert!(!guard.retiring);
        assert!(helper.jails().is_empty());
        assert!(matches!(
            helper.commands().last(),
            Some(Command::End { .. })
        ));
        std::fs::remove_dir_all(state).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_backend_release_retires_an_app_pinned_by_instance_start() {
        use crate::{
            action_proposal::ActionKind,
            desired_store::EntryChange,
            handlers::{NoIncusProvider, service_entry},
            lifecycle::LifecycleHandler,
        };
        use arca_api::Scope;
        use arca_approval::{
            ApprovalRefusal, ApprovalVerifier, FileNonces, OwnerKeys, PasskeyVerifier,
            SshSigVerifier,
        };
        use arca_kernel::identity::NodeKey;
        use arca_mcp::{Caller, ToolHandler};
        use arca_reconcile::PluginSet;

        let state =
            std::env::temp_dir().join(format!("arca-dead-pinned-app-{}", std::process::id()));
        let (pool, helper, instance) = running_app_fixture(&state).await;
        let mut plugins = PluginSet::new();
        plugins.add::<service::Service>().unwrap();
        let kernel = Arc::new(Mutex::new(
            Kernel::open(
                &state,
                NodeKey::load_or_create(&state.join("key")).unwrap(),
                plugins,
                ApprovalVerifier::new(
                    "node".into(),
                    OwnerKeys::new(
                        SshSigVerifier::new(vec![]),
                        PasskeyVerifier::refusing(ApprovalRefusal::NoVerifier),
                    ),
                    FileNonces::open(&state.join("nonces")).unwrap(),
                ),
                "node".into(),
                None,
                |_| Ok(Box::new(NoIncusProvider)),
                0,
            )
            .unwrap(),
        ));
        let address = instance.address();
        let node = Arc::new_cyclic(|weak| Workloads {
            kernel: Arc::downgrade(&kernel),
            handle: Handle::current(),
            app: Some(pool),
            function: None,
            state: state.clone(),
            live: Mutex::default(),
            stops: Mutex::default(),
            observed_apps: Arc::default(),
            keeper: Keeper::default(),
            registered: Mutex::default(),
            suppressed: Mutex::default(),
            ingress_streams: Mutex::default(),
            listen: "127.0.0.1:8088".parse().unwrap(),
            router: Router::new(Arc::new(Activate(weak.clone()))),
            images: registry_images(),
        });
        let content = service::load_template_content(&templates(), "workit").unwrap();
        let mut config = template_record(&content);
        config.project = arca_netproject::PROJECT.into();
        config.id = Some(service::fresh_id().unwrap());
        let id = config.entry_id();
        {
            let mut kernel = kernel.lock().unwrap();
            let entry = service_entry(&id, "arca.service", serde_json::to_value(&config).unwrap());
            kernel.propose(vec![EntryChange::Put(entry)], 0).unwrap();
            kernel.workloads = Some(node.clone());
        }
        // Supply a running guest so instance_start can pin it without pulling an image.
        node.live(&id).lock().await.app = Some(instance);
        node.observed_apps
            .lock()
            .unwrap()
            .insert(id.clone(), Guest::Running(address));
        let caller = Caller {
            token_id: "doctor".into(),
            scope: Scope::Doctor,
            tools: None,
            limits: Default::default(),
        };
        let handler = LifecycleHandler {
            action: ActionKind::InstanceStart,
            kernel,
            clock: Arc::new(|| 0),
            lifecycle: Some(Arc::new(
                crate::lifecycle::InstanceLifecycle::without_incus(&state),
            )),
        };
        let started = tokio::task::block_in_place(|| {
            handler.call(
                json!({"project":config.project,"instance":config.instance}),
                &caller,
            )
        })
        .unwrap();
        assert_eq!(started["status"], "running");
        assert!(node.live(&id).lock().await.pinned);

        let deadline = Budget::Shared(Instant::now() + Duration::from_secs(5));
        // An ordinary route lease leaves the pinned app running after release.
        assert_eq!(
            node.wake_app(config.clone(), deadline, Wake::Request, None, None)
                .await
                .unwrap(),
            IpAddr::V4(address)
        );
        node.release_app(&id, true, false).await.unwrap();
        assert_eq!(node.app_address(&id), Some(address));

        node.wake_app(config.clone(), deadline, Wake::Request, None, None)
            .await
            .unwrap();
        node.release_app(&id, true, true).await.unwrap();
        assert!(node.app_address(&id).is_none());
        assert!(helper.jails().is_empty());
        assert!(matches!(
            helper.commands().last(),
            Some(Command::End { .. })
        ));

        // A subsequent activation must start from the image settings instead of returning the stale IP.
        config.workload_app = None;
        assert_eq!(
            node.wake_app(config, deadline, Wake::Request, None, None)
                .await
                .unwrap_err(),
            "the app has no approved workload settings"
        );
        std::fs::remove_dir_all(state).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_explicit_start_gives_a_cold_image_its_own_budget_and_a_request_wake_does_not() {
        use crate::{
            desired_store::EntryChange, handlers::NoIncusProvider, handlers::service_entry,
        };
        use arca_approval::{
            ApprovalRefusal, ApprovalVerifier, FileNonces, OwnerKeys, PasskeyVerifier,
            SshSigVerifier,
        };
        use arca_kernel::identity::NodeKey;
        use arca_mvm_engine::image::{BuiltImage, ImageFormat};
        use arca_reconcile::PluginSet;

        // The fixture registry takes longer than the boot's own budget below.
        const FETCH: Duration = Duration::from_millis(2000);
        const BOOT: Duration = Duration::from_millis(1500);
        // Short: the fake helper's sockets live under it.
        let state = std::env::temp_dir().join(format!("arca-ib-{}", std::process::id()));
        std::fs::create_dir_all(&state).unwrap();
        let helper = Arc::new(FakeHelper::new(&state.join("fc")));
        let pool = Arc::new(
            Pool::new(
                "apps".into(),
                pool_settings("10.218.0.0/28"),
                WorkloadRole::App,
                helper.clone(),
            )
            .unwrap(),
        );
        let mut plugins = PluginSet::new();
        plugins.add::<service::Service>().unwrap();
        let kernel = Arc::new(Mutex::new(
            Kernel::open(
                &state,
                NodeKey::load_or_create(&state.join("key")).unwrap(),
                plugins,
                ApprovalVerifier::new(
                    "node".into(),
                    OwnerKeys::new(
                        SshSigVerifier::new(vec![]),
                        PasskeyVerifier::refusing(ApprovalRefusal::NoVerifier),
                    ),
                    FileNonces::open(&state.join("nonces")).unwrap(),
                ),
                "node".into(),
                None,
                |_| Ok(Box::new(NoIncusProvider)),
                0,
            )
            .unwrap(),
        ));
        let deadlines = Arc::new(Mutex::new(Vec::new()));
        let images: ImageSource = {
            let (deadlines, store) = (deadlines.clone(), state.join("built"));
            Arc::new(move |reference: String, _, deadline| {
                let (deadlines, store) = (deadlines.clone(), store.clone());
                Box::pin(async move {
                    deadlines.lock().unwrap().push(deadline);
                    tokio::time::sleep(FETCH).await;
                    let hex = reference.rsplit_once("@sha256:").unwrap().1;
                    std::fs::create_dir_all(&store).unwrap();
                    let path = store.join(format!("{hex}.v1.erofs"));
                    std::fs::write(&path, "").unwrap();
                    Ok((
                        BuiltImage {
                            path,
                            format: ImageFormat::Erofs,
                        },
                        ImageConfig::default(),
                    ))
                })
            })
        };
        let node = Workloads::with_test_pool(
            &kernel,
            pool,
            images,
            state.clone(),
            "127.0.0.1:0".parse().unwrap(),
        );
        let content = service::load_template_content(&templates(), "workit").unwrap();
        let mut config = template_record(&content);
        config.project = arca_netproject::PROJECT.into();
        config.id = Some(service::fresh_id().unwrap());
        config.start = true;
        let app = config.workload_app.as_mut().unwrap();
        app.secrets.clear();
        app.optional_secrets.clear();
        let id = config.entry_id();
        {
            let mut kernel = kernel.lock().unwrap();
            let entry = service_entry(&id, "arca.service", serde_json::to_value(&config).unwrap());
            kernel.propose(vec![EntryChange::Put(entry)], 0).unwrap();
            kernel.workloads = Some(node.clone());
        }

        // An explicit start: the fetch has IMAGE_BUILD, and the boot's shorter budget starts once the image is ready.
        let asked = Instant::now();
        tokio::task::block_in_place(|| node.start_app_with_timeout(config.clone(), BOOT)).unwrap();
        let image_deadline = deadlines.lock().unwrap()[0];
        assert!(image_deadline >= asked + IMAGE_BUILD);
        assert!(image_deadline <= Instant::now() + IMAGE_BUILD);
        assert!(asked.elapsed() >= FETCH);
        assert!(node.app_address(&id).is_some());
        assert_eq!(helper.app_starts().len(), 1);

        // A request's wake keeps one deadline for both, so the same slow fetch fails it within that deadline.
        tokio::task::block_in_place(|| node.stop_app(&id)).unwrap();
        let deadline = tokio::time::Instant::now() + BOOT;
        let route = RouteEntry {
            id: "workit.example.com".into(),
            host: "workit.example.com".into(),
            path_prefix: "/".into(),
            backend: ServiceBackend::App(id.clone()),
            pool_id: "apps".into(),
            target_port: 8080,
            edge_only: false,
            activation_deadline: BOOT,
            idle_timeout: Duration::from_secs(60),
            max_queue_depth: 1,
            max_concurrent: 1,
        };
        let woken = Activate(Arc::downgrade(&node))
            .activate(&route, deadline)
            .await;
        assert_eq!(woken.err().unwrap(), "the image build deadline expired");
        assert_eq!(deadlines.lock().unwrap()[1], deadline.into_std());
        assert!(tokio::time::Instant::now() < deadline + Duration::from_millis(500));
        assert!(node.app_address(&id).is_none());
        assert_eq!(helper.app_starts().len(), 1);

        BOOT_DEADLINE.take();
        let asked = Instant::now();
        tokio::task::block_in_place(|| node.start_app(config.clone())).unwrap();
        let boot_deadline = BOOT_DEADLINE.take().unwrap();
        assert_eq!(EXPLICIT_BOOT, Duration::from_secs(180));
        assert!(boot_deadline >= asked + EXPLICIT_BOOT);
        assert!(boot_deadline <= Instant::now() + EXPLICIT_BOOT);

        tokio::task::block_in_place(|| node.stop_app(&id)).unwrap();
        let route = crate::route::WorkloadRoute {
            port: route.target_port,
            path_prefix: route.path_prefix,
            reach: crate::route::Reach::Private,
        }
        .entry(&route.host, &config, &route.pool_id);
        assert_eq!(ACTIVATION, Duration::from_secs(60));
        assert_eq!(route.activation_deadline, ACTIVATION);
        let deadline = tokio::time::Instant::now() + route.activation_deadline;
        let activator = Activate(Arc::downgrade(&node));
        let instance = activator.activate(&route, deadline).await.unwrap();
        assert_eq!(BOOT_DEADLINE.take(), Some(deadline.into_std()));
        activator
            .drain_and_release(&route, &instance, false)
            .await
            .unwrap();
        drop(node);
        std::fs::remove_dir_all(state).unwrap();
    }

    /// Short parts of a stop, each long enough to tell from the others.
    const GRACE: Grace = Grace {
        streams: Duration::from_millis(100),
        guest: Duration::from_secs(2),
        end: Duration::from_secs(2),
    };

    /// Waits, for at most ten seconds, until `done` holds.
    async fn until(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < deadline, "not in time: {what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// A node with a kernel, the real activator and a fake helper. Its registry is up, and holds each fetch while `held`
    /// is locked.
    struct KeeperRig {
        state: PathBuf,
        helper: Arc<FakeHelper>,
        kernel: Arc<Mutex<Kernel>>,
        node: Arc<Workloads>,
        online: Arc<AtomicBool>,
        held: Arc<tokio::sync::Mutex<()>>,
        /// Each fetch asked for: when, and of which image.
        fetches: Arc<Mutex<Vec<(Instant, String)>>>,
    }

    impl Drop for KeeperRig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.state);
        }
    }

    impl KeeperRig {
        /// `tag` is short: the fake helper's sockets live under the state directory.
        fn new(tag: &str) -> Self {
            use crate::handlers::NoIncusProvider;
            use arca_approval::{
                ApprovalRefusal, ApprovalVerifier, FileNonces, OwnerKeys, PasskeyVerifier,
                SshSigVerifier,
            };
            use arca_kernel::identity::NodeKey;
            use arca_reconcile::PluginSet;

            let state = std::env::temp_dir().join(format!("arca-{tag}-{}", std::process::id()));
            std::fs::create_dir_all(state.join("built")).unwrap();
            let helper = Arc::new(FakeHelper::new(&state.join("fc")));
            let mut settings = pool_settings("10.218.0.0/24");
            settings.max_instances = 8;
            let pool =
                Pool::new("apps".into(), settings, WorkloadRole::App, helper.clone()).unwrap();
            let mut plugins = PluginSet::new();
            plugins.add::<service::Service>().unwrap();
            let kernel = Arc::new(Mutex::new(
                Kernel::open(
                    &state,
                    NodeKey::load_or_create(&state.join("key")).unwrap(),
                    plugins,
                    ApprovalVerifier::new(
                        "node".into(),
                        OwnerKeys::new(
                            SshSigVerifier::new(vec![]),
                            PasskeyVerifier::refusing(ApprovalRefusal::NoVerifier),
                        ),
                        FileNonces::open(&state.join("nonces")).unwrap(),
                    ),
                    "node".into(),
                    None,
                    |_| Ok(Box::new(NoIncusProvider)),
                    0,
                )
                .unwrap(),
            ));
            let online = Arc::new(AtomicBool::new(true));
            let held = Arc::new(tokio::sync::Mutex::new(()));
            let fetches = Arc::new(Mutex::new(Vec::new()));
            let images: ImageSource = {
                let (online, held, fetches) = (online.clone(), held.clone(), fetches.clone());
                let store = state.join("built");
                Arc::new(move |reference: String, _, _| {
                    let (online, held) = (online.clone(), held.clone());
                    let hex = reference.rsplit_once("@sha256:").unwrap().1;
                    let path = store.join(format!("{hex}.v1.erofs"));
                    fetches.lock().unwrap().push((Instant::now(), reference));
                    Box::pin(async move {
                        if !online.load(Ordering::Acquire) {
                            return Err("the registry does not answer".to_string());
                        }
                        let _held = held.lock().await;
                        std::fs::write(&path, "").unwrap();
                        Ok((
                            BuiltImage {
                                path,
                                format: ImageFormat::Erofs,
                            },
                            ImageConfig::default(),
                        ))
                    })
                })
            };
            let node = Workloads::with_test_pool(
                &kernel,
                Arc::new(pool),
                images,
                state.clone(),
                "127.0.0.1:0".parse().unwrap(),
            );
            Self {
                state,
                helper,
                kernel,
                node,
                online,
                held,
                fetches,
            }
        }

        fn put(&self, config: &ServiceConfig) {
            use crate::{desired_store::EntryChange, handlers::service_entry};
            let entry = service_entry(
                &config.entry_id(),
                "arca.service",
                serde_json::to_value(config).unwrap(),
            );
            self.kernel
                .lock()
                .unwrap()
                .propose(vec![EntryChange::Put(entry)], 0)
                .unwrap();
        }

        /// The record of an app that Arca was told to keep running, as `change` leaves it.
        fn app(&self, name: &str, change: impl FnOnce(&mut ServiceConfig)) -> ServiceConfig {
            let content = service::load_template_content(&templates(), "workit").unwrap();
            let mut config = template_record(&content);
            config.name = name.into();
            config.instance = name.into();
            config.project = arca_netproject::PROJECT.into();
            config.id = Some(service::fresh_id().unwrap());
            config.autostart = true;
            config.start = true;
            // As a created Firecracker app is recorded.
            config.pool.clear();
            let spec = config.workload_app.as_mut().unwrap();
            spec.secrets.clear();
            spec.optional_secrets.clear();
            change(&mut config);
            self.put(&config);
            config
        }

        fn serve(&self) -> tokio::task::JoinHandle<std::io::Result<()>> {
            let node = self.node.clone();
            tokio::spawn(async move { node.serve().await })
        }

        fn fetched(&self) -> usize {
            self.fetches.lock().unwrap().len()
        }

        fn runs(&self, config: &ServiceConfig) -> bool {
            self.node.app_address(&config.entry_id()).is_some()
        }

        async fn pinned(&self, config: &ServiceConfig) -> bool {
            self.node.live(&config.entry_id()).lock().await.pinned
        }

        /// Stops the app as `instance_stop` does.
        async fn stop(&self, config: &mut ServiceConfig, grace: Grace) -> Result<(), String> {
            config.start = false;
            self.put(config);
            self.node.stop_app_after(&config.entry_id(), grace).await
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_node_keeps_only_the_apps_that_should_always_run() {
        let rig = KeeperRig::new("kp");
        rig.online.store(false, Ordering::Release);
        let mut kept = rig.app("kept", |_| {});
        let left_alone = [
            rig.app("stopped", |config| config.start = false),
            rig.app("on-request", |config| config.autostart = false),
            rig.app("removing", |config| config.removing = true),
            rig.app("updating", |_| {}),
            // As an app that a runtime change moved here: its record still names its Incus instance's pool.
            rig.app("moved", |config| config.pool = "incus".into()),
        ];
        rig.node.suppress_routes(&left_alone[3].entry_id()).unwrap();
        // A start of any other app would be refused too, but only after a try that the log reports as a failure.
        assert_eq!(
            rig.node.always_on().into_keys().collect::<Vec<_>>(),
            [kept.entry_id()]
        );

        // The node's own listener runs the keeper. A start that fails is tried again, each time after a longer wait.
        let served = rig.serve();
        until("five tries", || rig.fetched() >= 5).await;
        {
            let fetches = rig.fetches.lock().unwrap();
            for (at, wait) in [KEEP, KEEP * 2, KEEP * 4, KEEP * 8].iter().enumerate() {
                assert!(
                    fetches[at + 1].0 - fetches[at].0 >= *wait,
                    "try {} came early",
                    at + 1
                );
            }
        }
        assert!(!rig.runs(&kept));
        rig.online.store(true, Ordering::Release);
        until("the app runs", || rig.runs(&kept)).await;
        assert!(rig.pinned(&kept).await);

        // An app that fails to answer a request is retired, and comes back.
        let budget = Budget::Shared(Instant::now() + Duration::from_secs(5));
        rig.node
            .wake_app(kept.clone(), budget, Wake::Request, None, None)
            .await
            .unwrap();
        rig.node
            .release_app(&kept.entry_id(), true, true)
            .await
            .unwrap();
        until("the app is back", || {
            rig.helper.app_starts().len() == 2 && rig.runs(&kept)
        })
        .await;

        // An app its owner stops stays stopped.
        rig.stop(&mut kept, STOP).await.unwrap();
        tokio::time::sleep(KEEP * 10).await;
        assert!(!rig.runs(&kept));
        assert_eq!(rig.helper.app_starts().len(), 2);
        assert!(rig.helper.jails().is_empty());

        // None of the others ever started.
        assert!(left_alone.iter().all(|config| !rig.runs(config)));
        served.abort();
    }

    /// As in `cmd_serve`, one task accepts the connections of every listener. With one worker, anything that waits for the
    /// kernel outside a blocking thread stops it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn the_listeners_answer_while_a_call_holds_the_kernel() {
        use std::io::Read;
        use tokio::io::AsyncWriteExt;
        let rig = KeeperRig::new("kl");
        let kept = rig.app("kept", |_| {});
        let other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = other.local_addr().unwrap();
        let listeners = tokio::spawn({
            let node = rig.node.clone();
            async move {
                tokio::select! {
                    ended = node.serve() => ended,
                    () = async {
                        loop {
                            let (mut client, _) = other.accept().await.unwrap();
                            client.write_all(b"ok").await.unwrap();
                        }
                    } => unreachable!("the other listener has no end"),
                }
            }
        });
        // On a plain thread, with plain sockets: a runtime that has stopped would stop its own timers too.
        let answered = tokio::task::spawn_blocking({
            let kernel = rig.kernel.clone();
            move || {
                let _kernel = kernel.lock().unwrap();
                // Long enough for the keeper to want the kernel, and for its start of the app to want it too.
                std::thread::sleep(KEEP * 5);
                (0..3).all(|_| {
                    let mut answer = String::new();
                    let mut client = std::net::TcpStream::connect(address).unwrap();
                    client
                        .set_read_timeout(Some(Duration::from_millis(500)))
                        .unwrap();
                    client.read_to_string(&mut answer).is_ok() && answer == "ok"
                })
            }
        })
        .await
        .unwrap();
        assert!(answered, "a held kernel stopped the other listener");
        until("the app runs", || rig.runs(&kept)).await;
        listeners.abort();
    }

    #[test]
    fn a_failing_start_is_tried_less_and_less_often_and_at_least_every_five_minutes() {
        let mut waits = vec![KEEP];
        while waits.last() != Some(&KEEP_MAX) {
            assert!(waits.len() < 30, "the wait never reaches its cap");
            let next = next_wait(*waits.last().unwrap());
            assert!(next == *waits.last().unwrap() * 2 || next == Duration::from_secs(300));
            waits.push(next);
        }
        assert_eq!(next_wait(KEEP_MAX), KEEP_MAX);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_keeper_starts_what_the_record_says_once_and_pins_what_already_runs() {
        let rig = KeeperRig::new("kr");
        let mut app = rig.app("moving", |_| {});
        let id = app.entry_id();
        let live = rig.node.live(&id);

        // The keeper waits for the app's lock with the record it read, and an update moves the record meanwhile.
        let busy = live.clone().lock_owned().await;
        let cancel = rig.node.keeper.start_of(&id).unwrap();
        let start = tokio::spawn({
            let (node, seen) = (rig.node.clone(), app.clone());
            async move {
                let budget = Budget::explicit(EXPLICIT_BOOT);
                node.wake_app(seen, budget, Wake::Kept, None, Some(&cancel))
                    .await
            }
        });
        tokio::time::sleep(KEEP * 2).await;
        let image = &mut app.workload_app.as_mut().unwrap().image;
        *image = format!(
            "{}@sha256:{}",
            image.split_once('@').unwrap().0,
            "b".repeat(64)
        );
        let moved = image.clone();
        rig.put(&app);
        drop(busy);
        start.await.unwrap().unwrap();
        assert_eq!(rig.fetches.lock().unwrap().pop().unwrap().1, moved);
        rig.stop(&mut app, GRACE).await.unwrap();

        // One start at a time, however many passes its image takes.
        let fetching = rig.held.clone().lock_owned().await;
        app.start = true;
        rig.put(&app);
        let node = rig.node.clone();
        let (delayed, delaying) = tokio::sync::oneshot::channel();
        let tasks = tokio::task::spawn_blocking(move || {
            // A start reads this before it takes the app's lock.
            let _stops = node.stops.lock().unwrap();
            delayed.send(()).unwrap();
            std::thread::sleep(KEEP * 10);
            node.keeper.tasks.len()
        });
        delaying.await.unwrap();
        let served = rig.serve();
        // The start, and at times the keeper's read.
        assert!(
            tasks.await.unwrap() <= 2,
            "more than one start is under way"
        );
        until("the keeper's fetch", || rig.fetched() == 1).await;
        tokio::time::sleep(KEEP * 10).await;
        assert_eq!(rig.fetched(), 1);
        assert_eq!(rig.node.app_state(&app), "idle", "it has no guest yet");
        drop(fetching);
        until("the app runs", || rig.runs(&app)).await;

        // An app that a request woke would be retired once idle: the keeper takes it over as it runs.
        live.lock().await.pinned = false;
        let boots = rig.helper.app_starts().len();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !rig.pinned(&app).await {
            assert!(Instant::now() < deadline, "the running app is not pinned");
            tokio::time::sleep(KEEP).await;
        }
        assert_eq!(rig.helper.app_starts().len(), boots);
        served.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_keeper_does_not_start_more_than_the_host_has_memory_for() {
        assert!(host_free_memory().unwrap() > 0);
        let rig = KeeperRig::new("km");
        let need = resources(&rig.app("one", |config| config.start = false)).memory_mib;
        let free = |mib| rig.node.set_free_memory(Some(mib));
        // Room for one of the two: the one being started counts, although its guest uses nothing yet.
        free(2 * need - 1);
        let fetching = rig.held.clone().lock_owned().await;
        let apps = [rig.app("first", |_| {}), rig.app("second", |_| {})];
        let served = rig.serve();
        until("the first start", || rig.fetched() == 1).await;
        tokio::time::sleep(KEEP * 10).await;
        assert_eq!(rig.fetched(), 1);
        free(need - 1);
        drop(fetching);
        until("one app runs", || apps.iter().any(|app| rig.runs(app))).await;
        tokio::time::sleep(KEEP * 10).await;
        let [up, down] = &apps;
        let (up, down) = if rig.runs(up) { (up, down) } else { (down, up) };
        assert!(!rig.runs(down));
        assert_eq!(rig.node.start_refusal(up), None);
        let why = rig.node.start_refusal(down).unwrap();
        let left = need - 1;
        assert!(why.contains(&format!("{need} MiB")) && why.contains(&format!("{left} MiB free")));
        // It is not given up once there is room, and memory is not blamed for what fails then.
        rig.online.store(false, Ordering::Release);
        free(need);
        until("a try", || rig.node.start_refusal(down).is_none()).await;
        assert!(!rig.runs(down));
        rig.online.store(true, Ordering::Release);
        until("both run", || apps.iter().all(|app| rig.runs(app))).await;
        served.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn arca_stops_its_guests_cleanly_before_it_ends() {
        let rig = KeeperRig::new("ks");
        let served = rig.serve();
        let kept = rig.app("kept", |_| {});
        let woken = rig.app("woken", |config| config.autostart = false);
        until("the kept app runs", || rig.runs(&kept)).await;
        let wake = async || {
            let budget = Budget::Shared(Instant::now() + Duration::from_secs(5));
            rig.node
                .wake_app(woken.clone(), budget, Wake::Request, None, None)
                .await
        };
        wake().await.unwrap();
        // Its response has ended.
        rig.node.live(&woken.entry_id()).lock().await.leases = 0;
        // And one the keeper is still fetching.
        let fetching = rig.held.clone().lock_owned().await;
        let slow = rig.app("slow", |_| {});
        until("the third fetch", || rig.fetched() == 3).await;
        // And one a call is.
        let called = rig.app("called", |config| config.start = false);
        let start = tokio::task::spawn_blocking({
            let node = rig.node.clone();
            move || node.start_app(called)
        });
        until("the fourth fetch", || rig.fetched() == 4).await;
        served.abort();
        // A start of the keeper that takes a while to end.
        let (end_start, start_ends) = std::sync::mpsc::channel::<()>();
        let tasks = &rig.node.keeper.tasks;
        drop(tasks.spawn_blocking(move || start_ends.recv()));

        let (draining, drained) = rig.helper.pause_app_drain();
        let ending = tokio::spawn({
            let node = rig.node.clone();
            async move { node.shutdown().await }
        });
        tokio::task::spawn_blocking(move || draining.recv().unwrap())
            .await
            .unwrap();
        assert!(!rig.helper.jails().is_empty(), "a guest is asked first");
        assert!(!ending.is_finished());
        drop(drained);
        until("the guests end", || rig.helper.jails().is_empty()).await;
        tokio::time::sleep(KEEP * 10).await;
        assert!(!ending.is_finished(), "the keeper's starts end first");
        drop(end_start);
        ending.await.unwrap();
        // The keeper may have been making one more start as it was aborted. It is refused, so it ends without a guest.
        until("no start is left", || rig.node.keeper.tasks.is_empty()).await;
        assert!(rig.helper.jails().is_empty());
        // The registry has not answered yet.
        let start = tokio::time::timeout(Duration::from_secs(5), start).await;
        assert!(start.expect("the call ends too").unwrap().is_err());
        // Neither the keeper nor a request brings one back, and each record still asks for its app.
        drop(fetching);
        assert!(wake().await.is_err());
        tokio::time::sleep(KEEP * 10).await;
        for app in [&kept, &woken, &slow] {
            assert!(!rig.runs(app));
            assert!(rig.node.record(&app.entry_id()).unwrap().start);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stop_cancels_the_start_the_keeper_makes() {
        let rig = KeeperRig::new("kc");
        let served = rig.serve();

        // None is made while another call holds the app, and one is made once the call lets go.
        let held = "service-held";
        let hold = rig.node.hold(held);
        let mut app = rig.app("held", |_| {});
        assert_eq!(app.entry_id(), held);
        tokio::time::sleep(KEEP * 10).await;
        assert_eq!(rig.fetched(), 0);
        drop(hold);
        until("the app runs", || rig.runs(&app)).await;
        rig.stop(&mut app, GRACE).await.unwrap();

        // While the image is fetched, which would go on for minutes.
        let fetching = rig.held.clone().lock_owned().await;
        let mut slow = rig.app("slow", |_| {});
        until("the keeper's fetch", || rig.fetched() == 2).await;
        rig.stop(&mut slow, GRACE).await.unwrap();
        drop(fetching);

        // While the guest is up and its app is not healthy yet: the app is let to stop before its guest ends.
        rig.helper.app_unready(true);
        let mut unwell = rig.app("unwell", |_| {});
        until("the guest's app", || rig.helper.app_starts().len() == 2).await;
        let (draining, _go) = rig.helper.pause_app_drain();
        let drained = std::thread::spawn(move || draining.recv().is_ok());
        drop(_go);
        rig.stop(&mut unwell, GRACE).await.unwrap();
        assert!(rig.helper.jails().is_empty());
        assert!(drained.join().unwrap(), "the app was not told to stop");

        rig.helper.app_unready(false);
        tokio::time::sleep(KEEP * 10).await;
        assert!(!rig.runs(&slow) && !rig.runs(&unwell));
        assert_eq!(rig.helper.app_starts().len(), 2);
        served.abort();
    }

    /// Whoever asked for the start: the next Arca would end the guest without a word to its app.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn arca_waits_for_the_guest_of_a_start_it_cancels_as_it_ends() {
        for (tag, wake) in [
            ("kw", Wake::Kept),
            ("kq", Wake::Request),
            ("kx", Wake::Explicit),
        ] {
            let rig = KeeperRig::new(tag);
            rig.helper.app_unready(true);
            let app = rig.app("starting", |config| config.autostart = wake == Wake::Kept);
            let served = rig.serve();
            let node = rig.node.clone();
            let start = tokio::spawn(async move {
                match wake {
                    Wake::Request => {
                        let budget = Budget::Shared(Instant::now() + ACTIVATION);
                        node.wake_app(app, budget, wake, None, None).await
                    }
                    Wake::Explicit => tokio::task::spawn_blocking(move || node.start_app(app))
                        .await
                        .unwrap(),
                    Wake::Update | Wake::Kept => Err("the keeper starts it".into()),
                }
            });
            until("the guest's app", || rig.helper.app_starts().len() == 1).await;
            served.abort();
            let (draining, drained) = rig.helper.pause_app_drain();
            let ending = tokio::spawn({
                let node = rig.node.clone();
                async move { node.shutdown().await }
            });
            tokio::task::spawn_blocking(move || draining.recv_timeout(Duration::from_secs(10)))
                .await
                .unwrap()
                .expect("the app is told to stop");
            tokio::time::sleep(KEEP * 5).await;
            assert!(!ending.is_finished(), "the guest is still being stopped");
            drop(drained);
            ending.await.unwrap();
            assert!(rig.helper.jails().is_empty());
            assert!(start.await.unwrap().is_err());
        }
    }

    /// The keeper reads the record again once it has the image, and again once the app is up: each time the app may no
    /// longer be one to run, without a stop that would have cancelled the start.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_keeper_does_not_leave_an_app_running_that_its_record_no_longer_asks_for() {
        type Change = fn(&KeeperRig, ServiceConfig);
        let changes: [Change; 4] = [
            |rig, mut app| {
                app.start = false;
                rig.put(&app);
            },
            |rig, mut app| {
                app.removing = true;
                rig.put(&app);
            },
            // Removed, and made again under its name.
            |rig, mut app| {
                app.id = Some(service::fresh_id().unwrap());
                rig.put(&app);
            },
            |rig, app| rig.node.suppress_routes(&app.entry_id()).unwrap(),
        ];
        let rig = KeeperRig::new("ka");
        for (at, change) in changes.into_iter().enumerate() {
            for fetching in [true, false] {
                let app = rig.app(&format!("app-{at}-{fetching}"), |_| {});
                let id = app.entry_id();
                let (fetches, boots) = (rig.fetched(), rig.helper.app_starts().len());
                let held = fetching.then(|| rig.held.clone().try_lock_owned().unwrap());
                rig.helper.app_unready(true);
                let cancel = rig.node.keeper.start_of(&id).unwrap();
                let start = tokio::spawn({
                    let (node, app) = (rig.node.clone(), app.clone());
                    async move {
                        let budget = Budget::explicit(EXPLICIT_BOOT);
                        node.wake_app(app, budget, Wake::Kept, None, Some(&cancel))
                            .await
                    }
                });
                if fetching {
                    until("the fetch", || rig.fetched() == fetches + 1).await;
                } else {
                    until("the app", || rig.helper.app_starts().len() == boots + 1).await;
                }
                change(&rig, app);
                rig.helper.app_unready(false);
                drop(held);
                assert!(start.await.unwrap().is_err(), "change {at}, {fetching}");
                assert!(rig.helper.jails().is_empty());
                let booted = rig.helper.app_starts().len() - boots;
                assert_eq!(booted, usize::from(!fetching), "change {at}");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stop_cancels_a_start_whose_guest_is_still_booting() {
        let rig = KeeperRig::new("kb");
        rig.helper.not_ready(u32::MAX);
        let served = rig.serve();
        let mut app = rig.app("booting", |_| {});
        until("the guest", || rig.helper.jails().len() == 1).await;
        assert_eq!(rig.node.app_state(&app), "starting");
        rig.stop(&mut app, GRACE).await.unwrap();
        assert_eq!(rig.node.app_state(&app), "stopped");
        assert!(rig.helper.jails().is_empty());
        assert!(rig.helper.app_starts().is_empty());
        served.abort();
    }

    /// `idle` promises that no guest uses the volume, so an app that nobody uses any more is not idle until it is gone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_app_let_go_after_its_last_request_is_stopping_until_its_guest_is_gone() {
        let rig = KeeperRig::new("ki");
        let app = rig.app("woken", |config| config.autostart = false);
        let id = app.entry_id();
        let budget = Budget::Shared(Instant::now() + ACTIVATION);
        rig.node
            .wake_app(app.clone(), budget, Wake::Request, None, None)
            .await
            .unwrap();
        assert_eq!(rig.node.app_state(&app), "running");
        let (draining, drained) = rig.helper.pause_app_drain();
        let release = tokio::spawn({
            let node = rig.node.clone();
            async move { node.release_app(&id, true, false).await }
        });
        tokio::task::spawn_blocking(move || draining.recv_timeout(Duration::from_secs(10)))
            .await
            .unwrap()
            .expect("the app is told to stop");
        assert_eq!(rig.node.app_state(&app), "stopping");
        drop(drained);
        release.await.unwrap().unwrap();
        assert_eq!(rig.node.app_state(&app), "idle");
        assert!(rig.helper.jails().is_empty());
    }

    #[test]
    fn workit_translates_to_the_pinned_app_start_contract() {
        let content = service::load_template_content(&templates(), "workit").unwrap();
        assert_eq!(content.template.runtime, Runtime::Firecracker);
        let app = content.workload_app(&content.template).unwrap();
        assert_eq!(
            app.image,
            "ghcr.io/automagik-si/workit@sha256:24b00d43f589bd7f2635a55b6c2a505c98dc9b723d7e62358119b260aff943b2"
        );
        let record = template_record(&content);
        let oci = ImageConfig {
            user: "10001:10001".into(),
            entrypoint: Some(vec!["/usr/local/bin/wk".into()]),
            cmd: Some(vec!["mcp".into(), "serve".into()]),
            env: Some(vec!["WK_MCP_DB_PATH=/var/lib/workit/mcp_tokens.db".into()]),
            ..ImageConfig::default()
        };
        assert_eq!(image_ids(&oci.user).unwrap(), (10001, 10001));
        let secrets: BTreeMap<_, _> = app
            .secrets
            .iter()
            .map(|key| (key.clone(), "a".repeat(64)))
            .collect();
        let start =
            app_settings(&record, oci, secrets.clone(), "192.0.2.1".parse().unwrap()).unwrap();
        assert_eq!(start.secrets, secrets);
        assert_eq!(
            app.secrets
                .iter()
                .filter(|key| !app.optional_secrets.contains(key))
                .collect::<Vec<_>>(),
            ["WK_MCP_MASTER_KEY"]
        );
        assert!(content.template.generate.is_empty());
        assert_eq!(start.env["WK_ARTIFACT_DIR"], "/run/workit-artifacts");
        assert_eq!(
            json!(start.ephemeral_mounts),
            json!([{
                "path": "/run/workit-artifacts", "sizeMib": 128, "mode": "0700"
            }])
        );
        let database = &start.env["WK_MCP_DB_PATH"];
        assert_eq!(database, "/data/mcp_tokens.db");
        assert_eq!(
            Path::new(database).strip_prefix(&start.data_mount).unwrap(),
            Path::new("mcp_tokens.db")
        );
        assert_eq!((start.uid, start.gid), (10001, 10001));
        assert_eq!(start.entrypoint, "/usr/local/bin/wk");
        assert_eq!(start.args, ["mcp", "serve"]);
        assert_eq!(
            (&*start.health_path, start.health_port, &*start.data_mount),
            ("/healthz", 8080, "/data")
        );
        assert_eq!(volume(&record).unwrap(), Some(10 << 30));
    }

    #[test]
    fn local_oci_dir_validation() {
        let default_cfg: Config =
            serde_json::from_value(json!({ "listen": "127.0.0.1:8088" })).unwrap();
        assert_eq!(default_cfg.local_oci_dir, None);

        let parsed: Config = serde_json::from_value(json!({
            "listen": "127.0.0.1:8088",
            "localOciDir": "/var/lib/arca/oci",
        }))
        .unwrap();
        assert_eq!(
            parsed.local_oci_dir,
            Some(PathBuf::from("/var/lib/arca/oci"))
        );

        let cfg: NodeConfig = serde_json::from_value(json!({
            "stateDir":"/tmp/arca-workload-config","kernel":{"projects":[],"droiddProjects":[]},
            "listen":{"unix":"/tmp/arca-workload-config/sock"},
            "tokens":{"hashDir":"/tmp/arca-workload-config/tokens"}
        }))
        .unwrap();
        let make = |dir: Option<&str>| Config {
            listen: "127.0.0.1:8088".parse().unwrap(),
            edge_peers: BTreeSet::new(),
            local_oci_dir: dir.map(PathBuf::from),
            app: None,
            function: Some(ConfiguredPool {
                name: "functions".into(),
                settings: pool_settings("10.218.0.0/28"),
            }),
        };
        assert!(make(Some("/var/lib/arca/oci")).check(&cfg).is_ok());
        assert_eq!(
            make(Some("oci")).check(&cfg).unwrap_err(),
            "workloads.localOciDir must be an absolute path without '..'"
        );
        assert_eq!(
            make(Some("/tmp/../etc")).check(&cfg).unwrap_err(),
            "workloads.localOciDir must be an absolute path without '..'"
        );
    }
}
