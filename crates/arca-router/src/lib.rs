//! Single-node activation, admission, and HTTP forwarding.

mod proxy;

pub use proxy::{sanitize_hop_headers, websocket_upgrade};

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::http::{HeaderValue, Method, Request, Response, StatusCode, header, uri::Authority};
use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, timeout_at};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceBackend {
    App(String),
    Function(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteEntry {
    pub id: String,
    pub host: String,
    pub path_prefix: String,
    pub backend: ServiceBackend,
    pub pool_id: String,
    pub target_port: u16,
    pub edge_only: bool,
    pub activation_deadline: Duration,
    pub idle_timeout: Duration,
    pub max_queue_depth: usize,
    pub max_concurrent: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Instance {
    App(IpAddr),
    Function,
}

pub type Operation<'a, T> = Pin<Box<dyn Future<Output = Result<T, String>> + Send + 'a>>;

pub trait Activator: Send + Sync + 'static {
    /// A pool that cannot admit another instance must return an error. The
    /// activation continues across request cancellation so the router owns its result.
    fn activate<'a>(&'a self, route: &'a RouteEntry, deadline: Instant) -> Operation<'a, Instance>;

    /// Release is retryable. A failed release keeps the route closed to new work.
    fn drain_and_release<'a>(
        &'a self,
        route: &'a RouteEntry,
        instance: &'a Instance,
        failed: bool,
    ) -> Operation<'a, ()>;

    fn invoke<'a>(
        &'a self,
        _route: &'a RouteEntry,
        _payload: Bytes,
        _deadline: Instant,
    ) -> Operation<'a, Response<Body>> {
        Box::pin(async { Err("function invocation is unavailable".into()) })
    }
}

#[derive(Clone)]
pub struct Router {
    activator: Arc<dyn Activator>,
    table: Arc<Mutex<Table>>,
    edge_peers: Arc<BTreeSet<IpAddr>>,
    connect_timeout: Duration,
    response_header_timeout: Duration,
}

#[derive(Default)]
struct Table {
    routes: BTreeMap<String, Arc<Route>>,
    retired: Vec<Arc<Route>>,
}

struct Route {
    entry: RouteEntry,
    queue: Semaphore,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    activation: Option<watch::Receiver<Option<bool>>>,
    ready: Option<Instance>,
    abort: Option<watch::Sender<bool>>,
    active: usize,
    last_activity: Option<Instant>,
    retired: bool,
    release_due: bool,
    releasing: bool,
    force: bool,
    failed: bool,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Router {
    pub fn new(activator: Arc<dyn Activator>) -> Self {
        Self {
            activator,
            table: Arc::default(),
            edge_peers: Arc::default(),
            connect_timeout: Duration::from_secs(10),
            response_header_timeout: Duration::from_secs(300),
        }
    }

    /// Sets the deadline for connecting and preparing to send a request to an app.
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Sets how long to wait for response headers after an app request's upload completes.
    pub fn with_response_header_timeout(mut self, timeout: Duration) -> Self {
        self.response_header_timeout = timeout;
        self
    }

    pub fn with_edge_peers(mut self, peers: BTreeSet<IpAddr>) -> Self {
        self.edge_peers = Arc::new(peers);
        self
    }

    pub fn register(&self, mut entry: RouteEntry) -> Result<(), &'static str> {
        entry.host = hostname(&entry.host).ok_or("invalid route host")?;
        if entry.id.is_empty()
            || entry.pool_id.is_empty()
            || !entry.path_prefix.starts_with('/')
            || entry.path_prefix.contains(['?', '#'])
            || entry.activation_deadline.is_zero()
            || entry.idle_timeout.is_zero()
            || entry.max_concurrent == 0
            || entry.max_queue_depth > Semaphore::MAX_PERMITS
            || (matches!(entry.backend, ServiceBackend::App(_)) && entry.target_port == 0)
        {
            return Err("invalid route settings");
        }
        let mut table = lock(&self.table);
        if table.routes.values().any(|route| {
            route.entry.id != entry.id
                && route.entry.host == entry.host
                && route.entry.path_prefix == entry.path_prefix
        }) {
            return Err("route host and path already registered");
        }
        if table
            .routes
            .get(&entry.id)
            .is_some_and(|route| route.entry == entry)
        {
            return Ok(());
        }
        let route = Arc::new(Route {
            queue: Semaphore::new(entry.max_queue_depth),
            entry,
            state: Mutex::default(),
        });
        if let Some(previous) = table.routes.insert(route.entry.id.clone(), route) {
            lock(&previous.state).retired = true;
            table.retired.push(previous);
        }
        Ok(())
    }

    pub fn unregister(&self, id: &str) -> bool {
        let mut table = lock(&self.table);
        let Some(route) = table.routes.remove(id) else {
            return false;
        };
        lock(&route.state).retired = true;
        table.retired.push(route);
        true
    }

    pub fn is_edge_peer(&self, peer: IpAddr) -> bool {
        self.edge_peers.contains(&peer)
    }

    pub async fn serve(&self, listener: tokio::net::TcpListener) -> io::Result<()> {
        use hyper_util::rt::{TokioIo, TokioTimer};
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(connection) => connection,
                Err(error) => {
                    if let Some(delay) = accept_retry_delay(&error) {
                        eprintln!("arca-router: warning: accept failed, retrying: {error}");
                        tokio::time::sleep(delay).await;
                    }
                    continue;
                }
            };
            let ip = peer.ip();
            let private = match ip {
                IpAddr::V4(ip) => {
                    ip.is_loopback()
                        || ip.is_private()
                        || (ip.octets()[0] == 100 && (64..=127).contains(&ip.octets()[1]))
                }
                IpAddr::V6(ip) => ip.is_loopback(),
            };
            let allowed = private || self.is_edge_peer(ip);
            let router = self.clone();
            tokio::spawn(async move {
                let http = hyper::service::service_fn(move |request| {
                    let router = router.clone();
                    async move {
                        let reply = if allowed {
                            router.handle(request.map(Body::new), ip).await
                        } else {
                            axum::http::Response::builder()
                                .status(403)
                                .body(Body::empty())
                                .expect("valid response")
                        };
                        Ok::<_, std::convert::Infallible>(reply)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(10))
                    .serve_connection(TokioIo::new(stream), http)
                    .with_upgrades()
                    .await;
            });
        }
    }

    pub async fn handle(&self, mut request: Request<Body>, peer: IpAddr) -> Response<Body> {
        if request.method() == Method::CONNECT {
            return response(StatusCode::METHOD_NOT_ALLOWED);
        }
        let host = request
            .headers()
            .get(header::HOST)
            .and_then(|host| host.to_str().ok())
            .and_then(hostname);
        let Some(route) = host.and_then(|host| self.lookup(&host, request.uri().path())) else {
            return response(StatusCode::NOT_FOUND);
        };
        let from_edge = self.is_edge_peer(peer);
        if route.entry.edge_only && !from_edge {
            return response(StatusCode::FORBIDDEN);
        }
        let payload = if matches!(route.entry.backend, ServiceBackend::Function(_)) {
            match tokio::time::timeout(
                Duration::from_secs(15),
                function_payload(std::mem::take(request.body_mut())),
            )
            .await
            {
                Ok(Ok(payload)) => Some(payload),
                Ok(Err(status)) => return response(status),
                Err(_) => return response(StatusCode::REQUEST_TIMEOUT),
            }
        } else {
            None
        };
        let deadline = Instant::now() + route.entry.activation_deadline;
        let Some((instance, lease)) = self.acquire(&route, deadline).await else {
            return unavailable();
        };
        let upstream = match instance {
            Instance::App(address) => {
                let abort = lease.abort.clone();
                let answer = proxy::send(
                    request,
                    SocketAddr::new(address, route.entry.target_port),
                    peer,
                    from_edge,
                    lease,
                    self.connect_timeout,
                    self.response_header_timeout,
                )
                .await;
                match answer {
                    Ok(answer) => return answer,
                    Err(ProxyError::DeadBackend) => {
                        if !*abort.borrow() {
                            self.force_release(&route.entry.backend, true);
                        }
                        return unavailable();
                    }
                    Err(ProxyError::ResponseTimeout) => {
                        return response(StatusCode::GATEWAY_TIMEOUT);
                    }
                    Err(ProxyError::UpstreamError) => return response(StatusCode::BAD_GATEWAY),
                    Err(ProxyError::ClientError) => return response(StatusCode::BAD_REQUEST),
                    Err(ProxyError::Draining) => return unavailable(),
                }
            }
            Instance::Function => {
                let Some(payload) = payload else {
                    return unavailable();
                };
                self.activator
                    .invoke(&route.entry, payload, deadline)
                    .await
                    .unwrap_or_else(|_| unavailable())
            }
        };
        let (parts, body) = upstream.into_parts();
        Response::from_parts(parts, proxy::leased(body, lease))
    }

    fn lookup(&self, host: &str, path: &str) -> Option<Arc<Route>> {
        lock(&self.table)
            .routes
            .values()
            .filter(|route| {
                let prefix = &route.entry.path_prefix;
                route.entry.host == host
                    && path.strip_prefix(prefix).is_some_and(|suffix| {
                        suffix.is_empty() || prefix.ends_with('/') || suffix.starts_with('/')
                    })
            })
            .max_by_key(|route| route.entry.path_prefix.len())
            .cloned()
    }

    async fn acquire(&self, route: &Arc<Route>, deadline: Instant) -> Option<(Instance, Lease)> {
        let (_queued, mut pending) = {
            let mut state = lock(&route.state);
            if state.retired || state.release_due || state.releasing {
                return None;
            }
            if state.ready.is_some() {
                return route.lease(&mut state);
            }
            let queued = if state.activation.is_some() {
                Some(route.queue.try_acquire().ok()?)
            } else {
                None
            };
            let pending = state.activation.get_or_insert_with(|| {
                let (result, pending) = watch::channel(None);
                let route = route.clone();
                let activator = self.activator.clone();
                let guard = Activation(route);
                tokio::spawn(async move {
                    let instance = activator.activate(&guard.0.entry, deadline).await.ok();
                    let success = instance.is_some();
                    {
                        let mut state = lock(&guard.0.state);
                        state.ready = instance;
                        if success {
                            let (abort, _) = watch::channel(state.force);
                            state.abort = Some(abort);
                        }
                        state.last_activity = Some(Instant::now());
                    }
                    drop(guard);
                    result.send_replace(Some(success));
                });
                pending
            });
            (queued, pending.clone())
        };
        let ready = timeout_at(deadline, pending.wait_for(Option::is_some))
            .await
            .ok()?
            .ok()?;
        if *ready != Some(true) || Instant::now() >= deadline {
            return None;
        }
        route.lease(&mut lock(&route.state))
    }

    fn routes(&self) -> Vec<Arc<Route>> {
        let table = lock(&self.table);
        table
            .routes
            .values()
            .chain(&table.retired)
            .cloned()
            .collect()
    }

    /// Abort lingering streams for an app whose registrations have been removed.
    pub fn force_drain_app(&self, id: &str) {
        self.force_release(&ServiceBackend::App(id.into()), false);
    }

    fn force_release(&self, backend: &ServiceBackend, failed: bool) {
        for route in self
            .routes()
            .into_iter()
            .filter(|route| &route.entry.backend == backend)
        {
            let mut state = lock(&route.state);
            if state.ready.is_none() && state.activation.is_none() {
                continue;
            }
            state.release_due = true;
            state.force = true;
            state.failed |= failed;
            if let Some(abort) = &state.abort {
                abort.send_replace(true);
            }
        }
    }

    /// Release idle, failed, or retired instances. Only forced drains
    /// interrupt a response that still holds a lease.
    pub async fn reap(&self) {
        self.reap_routes(self.routes()).await;
    }

    pub async fn reap_app(&self, id: &str) {
        let backend = ServiceBackend::App(id.into());
        self.reap_routes(
            self.routes()
                .into_iter()
                .filter(|route| route.entry.backend == backend),
        )
        .await;
    }

    async fn reap_routes(&self, routes: impl IntoIterator<Item = Arc<Route>>) {
        let mut releases = tokio::task::JoinSet::new();
        for route in routes {
            let Some((instance, failed)) = route.begin_release(Instant::now()) else {
                continue;
            };
            let activator = self.activator.clone();
            releases.spawn(async move {
                let released = activator
                    .drain_and_release(&route.entry, &instance, failed)
                    .await
                    .is_ok();
                let mut state = lock(&route.state);
                state.releasing = false;
                if released {
                    state.ready = None;
                    state.abort = None;
                    state.active = 0;
                    state.release_due = false;
                    state.force = false;
                    state.failed = false;
                }
            });
        }
        while releases.join_next().await.is_some() {}
        lock(&self.table).retired.retain(|route| {
            let state = lock(&route.state);
            state.activation.is_some() || state.ready.is_some()
        });
    }
}

impl Route {
    fn lease(self: &Arc<Self>, state: &mut State) -> Option<(Instance, Lease)> {
        if state.retired
            || state.release_due
            || state.releasing
            || state.active >= self.entry.max_concurrent
        {
            return None;
        }
        let instance = state.ready.clone()?;
        let abort = state.abort.as_ref()?.subscribe();
        state.active += 1;
        if instance == Instance::Function {
            state.release_due = true;
        }
        Some((
            instance,
            Lease {
                route: self.clone(),
                abort,
            },
        ))
    }

    fn begin_release(&self, now: Instant) -> Option<(Instance, bool)> {
        let mut state = lock(&self.state);
        if (state.active != 0 && !state.force) || state.releasing {
            return None;
        }
        let idle = state
            .last_activity
            .is_some_and(|last| now.duration_since(last) >= self.entry.idle_timeout);
        if !(state.retired || state.release_due || idle) {
            return None;
        }
        let instance = state.ready.clone()?;
        state.release_due = true;
        state.releasing = true;
        Some((instance, state.failed))
    }
}

struct Activation(Arc<Route>);

impl Drop for Activation {
    fn drop(&mut self) {
        let mut state = lock(&self.0.state);
        state.activation = None;
        if state.ready.is_none() {
            state.force = false;
            state.failed = false;
            state.release_due = false;
        }
    }
}

struct Lease {
    route: Arc<Route>,
    abort: watch::Receiver<bool>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut state = lock(&self.route.state);
        if state
            .abort
            .as_ref()
            .is_some_and(|abort| abort.subscribe().same_channel(&self.abort))
        {
            state.active -= 1;
            if !state.release_due {
                state.last_activity = Some(Instant::now());
            }
        }
    }
}

fn accept_retry_delay(error: &io::Error) -> Option<Duration> {
    match error.kind() {
        io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionReset => None,
        _ => Some(Duration::from_secs(1)),
    }
}

enum ProxyError {
    DeadBackend,
    ResponseTimeout,
    UpstreamError,
    ClientError,
    Draining,
}

async fn aborted(mut signal: watch::Receiver<bool>) {
    let _ = signal.wait_for(|abort| *abort).await;
}

async fn function_payload(mut body: Body) -> Result<Bytes, StatusCode> {
    const LIMIT: usize = 64 << 10;
    if body.size_hint().lower() > LIMIT as u64 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let mut payload = Vec::new();
    while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Ok(bytes) = frame.into_data() {
            if bytes.len() > LIMIT - payload.len() {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            payload.extend_from_slice(&bytes);
        }
    }
    Ok(payload.into())
}

fn hostname(host: &str) -> Option<String> {
    let authority: Authority = host.parse().ok()?;
    if host.contains('@') {
        return None;
    }
    Some(authority.host().trim_end_matches('.').to_ascii_lowercase())
}

fn response(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

fn unavailable() -> Response<Body> {
    let mut response = response(StatusCode::SERVICE_UNAVAILABLE);
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

#[cfg(test)]
mod tests;
