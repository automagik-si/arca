//! Node-local Firecracker apps and functions. The desired record selects the
//! runtime. Its image and command are bound by the create or runtime-change card.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use arca_fc_agent::{AppStart, FunctionStart, Request, Response};
use arca_mvm_engine::api::WorkloadRole;
use arca_mvm_engine::helper::{ExecHelper, Subnet, pool_tag};
use arca_mvm_engine::image::{ImageConfig, Platform};
use arca_mvm_engine::workload::{Instance, Pool, Resources, Settings, remaining};
use arca_router::{Activator, Operation, RouteEntry, Router, ServiceBackend};
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, State};
use serde::Deserialize;
use tokio::runtime::Handle;

use crate::config::NodeConfig;
use crate::kernel::Kernel;
use crate::service::{self, Runtime, ServiceConfig};

const CONTROL: Duration = Duration::from_secs(15);
pub(crate) const ACTIVATION: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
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
    fn open(&self) -> Result<Pool, String> {
        let helper = ExecHelper::new(self.settings.helper.clone()).map_err(|err| err.0)?;
        Pool::new(self.name.clone(), self.settings.clone(), Arc::new(helper)).map_err(|err| err.0)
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
        for pool in self.app.iter().chain(&self.function) {
            pool.open()?;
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
    registered: Mutex<BTreeSet<String>>,
    listen: SocketAddr,
    pub(crate) router: Router,
}

#[derive(Default)]
struct Live {
    app: Option<Instance>,
    leases: usize,
    pinned: bool,
    retiring: bool,
}

struct Activate(Weak<Workloads>);

impl Workloads {
    pub(crate) fn open(
        cfg: &NodeConfig,
        kernel: &Arc<Mutex<Kernel>>,
        handle: Handle,
    ) -> Result<Option<Arc<Self>>, String> {
        let Some(config) = &cfg.workloads else {
            return Ok(None);
        };
        let open = |configured: &ConfiguredPool| {
            let pool = configured.open()?;
            pool.start().map_err(|err| err.0)?;
            Ok::<_, String>(Arc::new(pool))
        };
        let app = config.app.as_ref().map(open).transpose()?;
        let function = config.function.as_ref().map(open).transpose()?;
        let service = Arc::new_cyclic(|weak| Self {
            kernel: Arc::downgrade(kernel),
            handle,
            app,
            function,
            state: cfg.state_dir.clone(),
            live: Mutex::default(),
            registered: Mutex::default(),
            listen: config.listen,
            router: Router::new(Arc::new(Activate(weak.clone()))),
        });
        service.sync();
        Ok(Some(service))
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

    /// Refresh from the signed desired state after a mutation or daemon restart.
    pub(crate) fn sync(&self) {
        let Some(kernel) = self.kernel.upgrade() else {
            return;
        };
        let Ok(kernel) = kernel.lock() else { return };
        let mut registered = self.registered.lock().expect("router registration lock");
        let mut current = BTreeSet::new();
        for (_, service) in crate::handlers::service_entries(kernel.entries()) {
            if service.runtime != Runtime::Firecracker
                || (service.function.is_none() && !service.start)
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

    pub(crate) async fn serve(self: &Arc<Self>) -> std::io::Result<()> {
        let listener = tokio::net::TcpListener::bind(self.listen).await?;
        let app = axum::Router::new()
            .fallback(
                |State(router): State<Router>,
                 ConnectInfo(peer): ConnectInfo<SocketAddr>,
                 request: axum::http::Request<Body>| async move {
                    match peer.ip() {
                        IpAddr::V4(ip)
                            if ip.is_loopback()
                                || ip.is_private()
                                || (ip.octets()[0] == 100
                                    && (64..=127).contains(&ip.octets()[1])) =>
                        {
                            router.handle(request, peer.ip(), "http").await
                        }
                        IpAddr::V6(ip) if ip.is_loopback() => {
                            router.handle(request, peer.ip(), "http").await
                        }
                        _ => axum::http::Response::builder()
                            .status(403)
                            .body(Body::empty())
                            .expect("valid status"),
                    }
                },
            )
            .with_state(self.router.clone());
        let reaper = self.router.clone();
        let sweep = async move {
            let mut ticks = tokio::time::interval(Duration::from_millis(250));
            loop {
                ticks.tick().await;
                reaper.reap().await;
            }
        };
        tokio::select! {
            outcome = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()) => outcome,
            () = sweep => unreachable!("reaper runs with the listener"),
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

    async fn wake_app(
        &self,
        config: ServiceConfig,
        deadline: Instant,
        pinned: bool,
    ) -> Result<IpAddr, String> {
        let live = self.live(&config.entry_id());
        let mut state = live.lock().await;
        if (!pinned && !config.start) || state.retiring {
            return Err("the Firecracker app is stopped or draining".into());
        }
        if let Some(app) = &state.app {
            let ip = app.address().into();
            state.pinned |= pinned;
            state.leases += usize::from(!pinned);
            return Ok(ip);
        }
        let pool = self.app.clone().ok_or("the node has no app pool")?;
        let spec = config
            .workload_app
            .as_ref()
            .ok_or("the app has no approved workload settings")?;
        let (image, oci) = crate::oci_image::build_registry_workload(
            &spec.image,
            platform(),
            self.state.join("workload-images"),
            deadline,
        )
        .await
        .map_err(|err| err.0)?;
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
                .map_err(|err| err.0)?;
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
                let _ = pool.discard(instance);
                return Err(err);
            }
            Ok::<_, String>(instance)
        })
        .await
        .map_err(|err| err.to_string())??;
        let ip = slot.address().into();
        state.app = Some(slot);
        state.pinned = pinned;
        state.leases = usize::from(!pinned);
        Ok(ip)
    }

    async fn release_app(&self, id: &str, route: bool) -> Result<(), String> {
        let live = self.live(id);
        let mut state = live.lock_owned().await;
        if route {
            state.leases = state.leases.saturating_sub(1);
        } else {
            state.pinned = false;
            state.retiring = true;
        }
        if state.leases != 0 || state.pinned {
            return Ok(());
        }
        state.retiring = true;
        let pool = self.app.clone().ok_or("the node has no app pool")?;
        tokio::task::spawn_blocking(move || {
            if let Some(app) = state.app.as_ref() {
                let _ = app.call(&Request::Drain {}, Instant::now() + CONTROL);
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
        self.handle
            .block_on(self.wake_app(config, Instant::now() + ACTIVATION, true))
    }

    pub(crate) fn stop_app(&self, id: &str) -> Result<(), String> {
        self.handle.block_on(async {
            self.release_app(id, false).await?;
            let until = tokio::time::Instant::now() + CONTROL;
            let live = self.live(id);
            while live.lock().await.app.is_some() {
                if tokio::time::Instant::now() >= until {
                    return Err("the Firecracker app is draining active requests".into());
                }
                self.router.reap().await;
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Ok(())
        })
    }

    pub(crate) fn app_address(&self, id: &str) -> Option<std::net::Ipv4Addr> {
        let live = self.live.lock().ok()?.get(id)?.clone();
        let running = live.try_lock().ok()?;
        running.app.as_ref().map(Instance::address)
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
        let (image, oci) = crate::oci_image::build_registry_workload(
            &reference,
            platform(),
            self.state.join("workload-images"),
            deadline,
        )
        .await
        .map_err(|err| err.0)?;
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
                .map_err(|err| err.0)?;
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
                    node.wake_app(app, deadline.into_std(), false)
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
    ) -> Operation<'a, ()> {
        Box::pin(async move {
            let node = self.0.upgrade().ok_or("the node is shutting down")?;
            if let ServiceBackend::App(id) = &route.backend {
                node.release_app(id, true).await?;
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

fn resources(config: &ServiceConfig) -> Resources {
    let cpu = config
        .limits
        .as_ref()
        .and_then(|limits| limits.cpu.as_deref())
        .and_then(|cpu| cpu.parse().ok())
        .unwrap_or(1);
    let memory = config
        .limits
        .as_ref()
        .and_then(|limits| limits.memory.as_deref())
        .and_then(service::size_bytes)
        .and_then(|bytes| u64::try_from(bytes).ok())
        .unwrap_or(256 << 20);
    Resources::new(cpu, memory.div_ceil(1 << 20))
}

fn volume(config: &ServiceConfig) -> Result<Option<u64>, String> {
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
    use serde_json::{Value, json};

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
        }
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
        let record: ServiceConfig = serde_json::from_value(json!({
            "name":"workit", "template":"workit", "instance":"workit", "ipv4":"",
            "ports":content.template.ports, "health":content.template.health, "data":content.template.data,
            "created":0, "source":null, "pool":"apps", "project":"arca-services", "bridge":"", "gateway":"",
            "runtime":"firecracker", "workloadApp":app,
        })).unwrap();
        let start = app_settings(
            &record,
            ImageConfig::default(),
            BTreeMap::new(),
            "192.0.2.1".parse().unwrap(),
        )
        .unwrap();
        assert_eq!((start.uid, start.gid), (10001, 10001));
        assert_eq!(start.entrypoint, "/usr/local/bin/wk");
        assert_eq!(start.args, ["mcp", "serve"]);
        assert_eq!(
            (&*start.health_path, start.health_port, &*start.data_mount),
            ("/healthz", 8080, "/data")
        );
        assert_eq!(volume(&record).unwrap(), Some(10 << 30));
    }
}
