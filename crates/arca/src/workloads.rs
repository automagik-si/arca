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
use arca_mvm_engine::workload::{Instance, OrphanToken, Pool, Resources, Settings, remaining};
use arca_router::{Activator, Operation, RouteEntry, Router, ServiceBackend};
use axum::body::{Body, Bytes};
use serde::Deserialize;
use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;

use crate::config::NodeConfig;
use crate::kernel::Kernel;
use crate::service::{self, Runtime, ServiceConfig};

const CONTROL: Duration = Duration::from_secs(15);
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
type ImageBuild = Pin<Box<dyn Future<Output = Result<Prepared, String>> + Send>>;
/// Where a workload's root image comes from: the registry build, a local OCI layout, or a test's fixture.
pub(crate) type ImageSource = Arc<dyn Fn(String, PathBuf, Instant) -> ImageBuild + Send + Sync>;

fn registry_images() -> ImageSource {
    Arc::new(|reference, dir, deadline| {
        Box::pin(async move {
            crate::oci_image::build_registry_workload(&reference, platform(), dir, deadline)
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
        let mut used = runners
            .chain(cx)
            .map(|(name, range, subnet)| Ok((pool_tag(name), range, Subnet::parse(subnet)?)))
            .collect::<Result<Vec<_>, String>>()?;
        for (pool, role) in self.app.iter().map(|pool| (pool, WorkloadRole::App)).chain(
            self.function
                .iter()
                .map(|pool| (pool, WorkloadRole::Function)),
        ) {
            pool.open(role)?;
            let subnet = Subnet::parse(&pool.settings.subnet)?;
            let tag = pool_tag(&pool.name);
            let range = pool.settings.uid_range;
            if used.iter().any(|(other, uid, net)| {
                let mask = u32::MAX << (32 - subnet.prefix.min(net.prefix));
                *other == tag
                    || *uid == range
                    || u32::from(net.base) & mask == u32::from(subnet.base) & mask
            }) {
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

pub(crate) struct Workloads {
    kernel: Weak<Mutex<Kernel>>,
    pub(crate) handle: Handle,
    app: Option<Arc<Pool>>,
    function: Option<Arc<Pool>>,
    state: PathBuf,
    live: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<Live>>>>,
    // Independent of the guest I/O mutex, which End may hold past the caller's deadline.
    stops: Mutex<BTreeMap<String, StopState>>,
    // An entry represents a running app. Readers never take the guest I/O lock.
    observed_apps: Arc<Mutex<BTreeMap<String, std::net::Ipv4Addr>>>,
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
    /// `instance_start` or an update, which answers for the record itself: the app stays up, pinned.
    Explicit,
    /// [`Workloads::keep_apps`]: the app stays up, pinned, as long as its record still asks for that.
    Kept,
}

/// The starts [`Workloads::keep_apps`] makes of one app.
struct KeptStart {
    running: Option<tokio::task::JoinHandle<Result<IpAddr, String>>>,
    /// No start before this, and the wait the next failure sets.
    not_before: tokio::time::Instant,
    wait: Duration,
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
            registered: Mutex::default(),
            suppressed: Mutex::default(),
            ingress_streams: Mutex::default(),
            listen: "127.0.0.1:8088".parse().expect("test listen address"),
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
        tokio::select! {
            outcome = self.router.serve(listener) => outcome,
            () = sweep => unreachable!("reaper runs with the listener"),
            () = self.keep_apps() => unreachable!("the keeper runs with the listener"),
        }
    }

    /// The apps that run without a request: the template sets `autostart`, and the owner has not stopped them. An app
    /// being removed is left out, and so is one whose routes an update keeps off, since its image may not come up.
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
                    && !self.is_suppressed(id)
            })
            .collect()
    }

    /// Starts and pins each app of [`Workloads::always_on`] that does not run pinned. A start of Arca ends every guest,
    /// and an app that fails to answer a request is retired: nothing else brings either back. An app that is starting
    /// or stopping, whoever asked for it, is looked at again on the next pass.
    pub(crate) async fn keep_apps(self: &Arc<Self>) {
        let mut starts: BTreeMap<String, KeptStart> = BTreeMap::new();
        let mut passes = tokio::time::interval(KEEP);
        loop {
            passes.tick().await;
            let wanted = self.always_on();
            starts.retain(|id, _| wanted.contains_key(id));
            for (id, config) in wanted {
                let now = tokio::time::Instant::now();
                let start = starts.entry(id.clone()).or_insert_with(|| KeptStart {
                    running: None,
                    not_before: now,
                    wait: KEEP,
                });
                if let Some(ended) = start.running.take_if(|start| start.is_finished()) {
                    match ended.await.unwrap_or_else(|error| Err(error.to_string())) {
                        Ok(_) => start.wait = KEEP,
                        Err(error) => {
                            eprintln!(
                                "arca: workloads: app {id} should run and could not be started: {error}. The next try is in {} seconds",
                                start.wait.as_secs()
                            );
                            start.not_before = now + start.wait;
                            start.wait = (start.wait * 2).min(KEEP_MAX);
                        }
                    }
                }
                let down = self
                    .live(&id)
                    .try_lock()
                    .is_ok_and(|state| state.app.is_none() || !state.pinned);
                if down && start.running.is_none() && start.not_before <= now {
                    let node = self.clone();
                    start.running = Some(tokio::spawn(async move {
                        let budget = Budget::explicit(EXPLICIT_BOOT);
                        node.wake_app(config, budget, Wake::Kept, None, None).await
                    }));
                }
            }
        }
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
        let live = self.live(&id);
        let mut state = live.lock_owned().await;
        // The keeper may have waited for the lock while an update moved the record.
        let config = match wake {
            Wake::Kept => self.record(&id)?,
            Wake::Request | Wake::Explicit => config,
        };
        config.ensure_not_removing()?;
        let pool = self.app_pool_for(&config)?.clone();
        let stable_id = config.id.clone();
        let admitted = || {
            if wake != Wake::Explicit {
                let current = self.record(&id)?;
                current.ensure_not_removing()?;
                if current.id != stable_id
                    || !current.start
                    || self.is_suppressed(&id)
                    || cancel.is_some_and(CancellationToken::is_cancelled)
                {
                    return Err("the Firecracker app is stopped or draining".to_string());
                }
            }
            Ok(())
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
        self.end_orphans(&mut state)
            .await
            .map_err(|why| format!("{why}, so the app is not started"))?;
        let spec = config
            .workload_app
            .as_ref()
            .ok_or("the app has no approved workload settings")?;
        let (image, oci) = match prepared {
            Some(prepared) => prepared,
            None => self.image(&spec.image, budget.image()).await?,
        };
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
        let slot = tokio::task::spawn_blocking(move || {
            let instance = pool
                .activate(
                    &image,
                    WorkloadRole::App,
                    resources,
                    size.map(|bytes| (volume_name.as_str(), bytes)),
                    deadline,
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
                    if answer.ready == Some(true) {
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
                state.orphans.extend(orphan);
                return Err(err);
            }
        };
        let ip = slot.address();
        state.app = Some(slot);
        if let Err(refusal) = admitted() {
            state.retiring = true;
            self.retire_app(&id, state, Instant::now() + CONTROL)
                .await?;
            return Err(refusal);
        }
        self.observed_apps
            .lock()
            .expect("observed app lock")
            .insert(id, ip);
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
        self.retire_app(id, state, Instant::now() + CONTROL).await
    }

    async fn release_ingress_app(&self, id: &str) -> Result<(), String> {
        let live = self.live(id);
        let mut state = live.clone().lock_owned().await;
        state.leases = state.leases.saturating_sub(1);
        if state.retiring {
            return self.retire_app(id, state, Instant::now() + CONTROL).await;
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
                    return self.retire_app(id, state, Instant::now() + CONTROL).await;
                }
                return Ok(());
            }
        }
    }

    async fn retire_app(
        &self,
        id: &str,
        mut state: tokio::sync::OwnedMutexGuard<Live>,
        drain_until: Instant,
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
                observed.lock().expect("observed app lock").remove(&id);
                if let Err(error) = app.call(&Request::Drain {}, drain_until) {
                    eprintln!("arca: workloads: app {id} drain failed before teardown: {error}");
                }
                pool.release(app).map_err(|error| error.0)?;
                state.app = None;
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
            Wake::Explicit,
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
        self.handle.block_on(self.stop_app_after(id, CONTROL))
    }

    /// The update still holds the service claim. Its rollback can join the stop it timed out on.
    pub(crate) fn stop_app_for_rollback(self: &Arc<Self>, id: &str) -> Result<(), String> {
        let pending = match self.stops.lock().expect("app stops lock").get(id) {
            Some(StopState::Running(done)) => Some(done.clone()),
            _ => None,
        };
        let Some(mut done) = pending else {
            return self.stop_app(id);
        };
        self.handle.block_on(async {
            tokio::time::timeout(CONTROL, done.changed())
                .await
                .map_err(|_| {
                    "the app was still busy when its rollback stop deadline expired".to_string()
                })?
                .map_err(|_| "the app stop ended without a result".to_string())?;
            done.borrow().clone()
        })
    }

    /// Stops the app's instance, then ends every run failed boots of it left orphaned: an app is stopped only once all
    /// are torn down.
    async fn stop_app_after(self: &Arc<Self>, id: &str, grace: Duration) -> Result<(), String> {
        let until = tokio::time::Instant::now() + grace;
        // Reserve the last third for cancelling streams, guest Drain and helper End.
        let force_at = until - grace / 3;
        let (finished, done) = tokio::sync::watch::channel(Ok(()));
        {
            let mut stops = self.stops.lock().expect("app stops lock");
            if matches!(stops.get(id), Some(StopState::Running(_))) {
                return Err("the app is already stopping".into());
            }
            stops.insert(id.into(), StopState::Running(done));
        }
        let live = self.live(id);
        let node = self.clone();
        let app_id = id.to_owned();
        let mut stop = self.handle.spawn(async move {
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
            // Split the forced teardown window between guest shutdown and helper End.
            let drain_until = (until - grace / 6).into_std();
            let stopped = node.retire_app(&app_id, state, drain_until).await;
            let orphans = node.end_orphans(&mut *live.lock().await).await;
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
    async fn end_orphans(&self, state: &mut Live) -> Result<(), String> {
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
        match failed {
            None => Ok(()),
            Some(error) => Err(format!(
                "the instance a failed start left behind could not be torn down ({error})"
            )),
        }
    }

    pub(crate) fn app_address(&self, id: &str) -> Option<std::net::Ipv4Addr> {
        self.observed_apps
            .lock()
            .expect("observed app lock")
            .get(id)
            .copied()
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
            let state = app.lock_owned().await;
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
                .activate(&image, WorkloadRole::Function, resources, None, deadline)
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

fn platform() -> Platform<'static> {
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

fn command(configured: &[String], oci: &ImageConfig) -> Result<(String, Vec<String>), String> {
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

fn workdir(oci: &ImageConfig) -> String {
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
    let mut env = image_env(&oci);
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
                    Instant::now() + Duration::from_secs(5),
                )
            })
            .await
            .unwrap()
            .unwrap()
        };
        assert_eq!(helper.jails().len(), 1);
        (pool, helper, instance)
    }

    #[tokio::test]
    async fn stop_app_releases_the_vm_and_interrupts_a_stream_after_grace() {
        use axum::body::HttpBody;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let state = std::env::temp_dir().join(format!("arca-stop-app-{}", std::process::id()));
        let (pool, helper, instance) = running_app_fixture(&state).await;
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
        let node = streaming_node(&state, pool, address);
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
        let grace = Duration::from_millis(30);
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
        assert!(started.elapsed() >= grace);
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
        node.retire_app(id, guard, Instant::now()).await.unwrap();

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
            .insert(id.clone(), address);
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
        let node = Workloads::with_test_pool(&kernel, pool, images, state.clone());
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

    /// Waits, for at most ten seconds, until `done` holds.
    async fn until(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < deadline, "not in time: {what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_node_keeps_only_the_apps_that_should_always_run() {
        use crate::{
            desired_store::EntryChange,
            handlers::{NoIncusProvider, service_entry},
        };
        use arca_approval::{
            ApprovalRefusal, ApprovalVerifier, FileNonces, OwnerKeys, PasskeyVerifier,
            SshSigVerifier,
        };
        use arca_kernel::identity::NodeKey;
        use arca_reconcile::PluginSet;

        // Short: the fake helper's sockets live under it.
        let state = std::env::temp_dir().join(format!("arca-kp-{}", std::process::id()));
        std::fs::create_dir_all(&state).unwrap();
        let helper = Arc::new(FakeHelper::new(&state.join("fc")));
        let mut settings = pool_settings("10.218.0.0/24");
        settings.max_instances = 8;
        let pool = Pool::new("apps".into(), settings, WorkloadRole::App, helper.clone()).unwrap();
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
        // A registry that is down until `online`, and that then holds each fetch while `held` is locked.
        let online = Arc::new(AtomicBool::new(false));
        let held = Arc::new(tokio::sync::Mutex::new(()));
        let tries = Arc::new(Mutex::new(Vec::new()));
        let images: ImageSource = {
            let (online, held, tries) = (online.clone(), held.clone(), tries.clone());
            let store = state.join("built");
            std::fs::create_dir_all(&store).unwrap();
            Arc::new(move |reference: String, _, _| {
                let (online, held, tries) = (online.clone(), held.clone(), tries.clone());
                let hex = reference.rsplit_once("@sha256:").unwrap().1;
                let path = store.join(format!("{hex}.v1.erofs"));
                Box::pin(async move {
                    tries.lock().unwrap().push(Instant::now());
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
        let node = Arc::new_cyclic(|weak| Workloads {
            kernel: Arc::downgrade(&kernel),
            handle: Handle::current(),
            app: Some(Arc::new(pool)),
            function: None,
            state: state.clone(),
            live: Mutex::default(),
            stops: Mutex::default(),
            observed_apps: Arc::default(),
            registered: Mutex::default(),
            suppressed: Mutex::default(),
            ingress_streams: Mutex::default(),
            listen: "127.0.0.1:0".parse().unwrap(),
            router: Router::new(Arc::new(Activate(weak.clone()))),
            images,
        });
        let content = service::load_template_content(&templates(), "workit").unwrap();
        let put = |config: &ServiceConfig| {
            let entry = service_entry(
                &config.entry_id(),
                "arca.service",
                serde_json::to_value(config).unwrap(),
            );
            let mut kernel = kernel.lock().unwrap();
            kernel.propose(vec![EntryChange::Put(entry)], 0).unwrap();
        };
        let app = |name: &str, change: fn(&mut ServiceConfig)| {
            let mut config = template_record(&content);
            config.name = name.into();
            config.instance = name.into();
            config.project = arca_netproject::PROJECT.into();
            config.id = Some(service::fresh_id().unwrap());
            config.autostart = true;
            config.start = true;
            let spec = config.workload_app.as_mut().unwrap();
            spec.secrets.clear();
            spec.optional_secrets.clear();
            change(&mut config);
            put(&config);
            config
        };
        let mut kept = app("kept", |_| {});
        let left_alone = [
            app("stopped", |config| config.start = false),
            app("on-request", |config| config.autostart = false),
            app("removing", |config| {
                config.start = false;
                config.removing = true;
            }),
            app("updating", |_| {}),
        ];
        node.suppress_routes(&left_alone[3].entry_id()).unwrap();
        let id = kept.entry_id();
        // A start of any other app would be refused too, but only after a try that the log reports as a failure.
        assert_eq!(node.always_on().into_keys().collect::<Vec<_>>(), [&*id]);

        // The node's own listener runs the keeper. A start that fails is tried again, each time after a longer wait.
        let served = tokio::spawn({
            let node = node.clone();
            async move { node.serve().await }
        });
        until("five tries", || tries.lock().unwrap().len() >= 5).await;
        {
            let tries = tries.lock().unwrap();
            for (at, wait) in [KEEP, KEEP * 2, KEEP * 4, KEEP * 8].iter().enumerate() {
                assert!(
                    tries[at + 1] - tries[at] >= *wait,
                    "try {} came early",
                    at + 1
                );
            }
        }
        assert!(node.app_address(&id).is_none());
        online.store(true, Ordering::Release);
        until("the app runs", || node.app_address(&id).is_some()).await;
        assert!(node.live(&id).lock().await.pinned);

        // An app that fails to answer a request is retired, and comes back.
        let budget = Budget::Shared(Instant::now() + Duration::from_secs(5));
        node.wake_app(kept.clone(), budget, Wake::Request, None, None)
            .await
            .unwrap();
        node.release_app(&id, true, true).await.unwrap();
        until("the app is back", || {
            helper.app_starts().len() == 2 && node.app_address(&id).is_some()
        })
        .await;

        // An app its owner stops stays stopped.
        let stop = async |config: &mut ServiceConfig| {
            config.start = false;
            put(config);
            node.stop_app_after(&config.entry_id(), CONTROL).await
        };
        stop(&mut kept).await.unwrap();
        tokio::time::sleep(KEEP * 10).await;
        assert!(node.app_address(&id).is_none());
        assert_eq!(helper.app_starts().len(), 2);

        // A stop that comes while the keeper starts the app wins, whatever the start had already done.
        let fetching = held.clone().lock_owned().await;
        let tried = tries.lock().unwrap().len();
        kept.start = true;
        put(&kept);
        until("the keeper's fetch", || tries.lock().unwrap().len() > tried).await;
        kept.start = false;
        put(&kept);
        drop(fetching);
        node.stop_app_after(&id, CONTROL).await.unwrap();
        tokio::time::sleep(KEEP * 10).await;
        assert!(node.app_address(&id).is_none());
        assert_eq!(helper.app_starts().len(), 2);
        assert!(helper.jails().is_empty());

        // None of the others ever started.
        for config in &left_alone {
            assert!(node.app_address(&config.entry_id()).is_none());
        }
        served.abort();
        std::fs::remove_dir_all(state).unwrap();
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
