//! Single-node activation, admission, and HTTP forwarding.

mod proxy;

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::body::{Body, Bytes};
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
    active: usize,
    last_activity: Option<Instant>,
    retired: bool,
    release_due: bool,
    releasing: bool,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Router {
    pub fn new(activator: Arc<dyn Activator>) -> Self {
        Self {
            activator,
            table: Arc::default(),
        }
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

    pub async fn handle(
        &self,
        request: Request<Body>,
        peer: IpAddr,
        scheme: &'static str,
    ) -> Response<Body> {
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
        let deadline = Instant::now() + route.entry.activation_deadline;
        let Some((instance, lease)) = self.acquire(&route, deadline).await else {
            return unavailable();
        };
        let upstream = match instance {
            Instance::App(address) => {
                proxy::send(
                    request,
                    SocketAddr::new(address, route.entry.target_port),
                    peer,
                    scheme,
                    deadline,
                )
                .await
            }
            Instance::Function => {
                let payload = match timeout_at(
                    deadline,
                    axum::body::to_bytes(request.into_body(), 64 << 10),
                )
                .await
                {
                    Ok(Ok(payload)) => payload,
                    Ok(Err(_)) => return response(StatusCode::PAYLOAD_TOO_LARGE),
                    Err(_) => return unavailable(),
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
                tokio::spawn(async move {
                    let instance = activator.activate(&route.entry, deadline).await.ok();
                    let mut state = lock(&route.state);
                    let success = instance.is_some();
                    state.ready = instance;
                    state.last_activity = Some(Instant::now());
                    state.activation = None;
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

    /// Release idle instances and instances from unregistered routes. An
    /// in-flight response retains its lease until the body ends or is dropped.
    pub async fn reap(&self) {
        let routes: Vec<_> = {
            let table = lock(&self.table);
            table
                .routes
                .values()
                .chain(&table.retired)
                .cloned()
                .collect()
        };
        let mut releases = tokio::task::JoinSet::new();
        for route in routes {
            let Some(instance) = route.begin_release(Instant::now()) else {
                continue;
            };
            let activator = self.activator.clone();
            releases.spawn(async move {
                let released = activator
                    .drain_and_release(&route.entry, &instance)
                    .await
                    .is_ok();
                let mut state = lock(&route.state);
                state.releasing = false;
                if released {
                    state.ready = None;
                    state.release_due = false;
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
        state.active += 1;
        if instance == Instance::Function {
            state.release_due = true;
        }
        Some((instance, Lease(self.clone())))
    }

    fn begin_release(&self, now: Instant) -> Option<Instance> {
        let mut state = lock(&self.state);
        if state.active != 0 || state.releasing {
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
        Some(instance)
    }
}

struct Lease(Arc<Route>);

impl Drop for Lease {
    fn drop(&mut self) {
        let mut state = lock(&self.0.state);
        state.active -= 1;
        state.last_activity = Some(Instant::now());
    }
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
