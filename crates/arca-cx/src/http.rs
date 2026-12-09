//! The authenticated Alex Fractal-CX HTTP surface.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arca_kernel::identity::NodeId;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{Semaphore, watch};

use crate::{Error, Manager, SpawnRequest, lock, now_ms};

pub const HANDLE_HEADER: &str = "x-arca-session-handle";
const EVENT_SPACING: Duration = Duration::from_millis(50);
const HISTORY_LIMIT: usize = 4096;
const MAX_SSE_STREAMS: usize = 64;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LifecycleState {
    Running,
    Draining,
    Destroyed,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Lifecycle {
    pub node_id: NodeId,
    pub pool: String,
    pub instance_id: String,
    pub state: LifecycleState,
    pub boot_ms: u64,
    pub ram_mib: u32,
    pub at_ms: u64,
}

#[derive(Default)]
struct Queue {
    pending: VecDeque<Lifecycle>,
    last_emit: Option<Instant>,
}

#[derive(Default)]
struct Feed {
    pools: BTreeMap<String, Queue>,
    history: VecDeque<(u64, Lifecycle)>,
    seq: u64,
}

pub(crate) struct Events {
    feed: Mutex<Feed>,
    changed: watch::Sender<u64>,
    streams: Arc<Semaphore>,
}

impl Events {
    pub(crate) fn new() -> Self {
        Self {
            feed: Mutex::new(Feed::default()),
            changed: watch::channel(0).0,
            streams: Arc::new(Semaphore::new(MAX_SSE_STREAMS)),
        }
    }

    pub(crate) fn push(&self, event: Lifecycle) {
        let mut feed = lock(&self.feed);
        let pending = &mut feed.pools.entry(event.pool.clone()).or_default().pending;
        if pending.len() >= HISTORY_LIMIT {
            pending.pop_front();
        }
        pending.push_back(event);
    }

    pub(crate) fn publish(&self) {
        let mut feed = lock(&self.feed);
        let now = Instant::now();
        let mut batch = Vec::new();
        for queue in feed.pools.values_mut() {
            if queue
                .last_emit
                .is_none_or(|last| now.duration_since(last) >= EVENT_SPACING)
                && let Some(event) = queue.pending.pop_front()
            {
                queue.last_emit = Some(now);
                batch.push(event);
            }
        }
        if batch.is_empty() {
            return;
        }
        for event in batch {
            feed.seq = (feed.seq + 1).max(now_ms() * 1000);
            let seq = feed.seq;
            if feed.history.len() == HISTORY_LIMIT {
                feed.history.pop_front();
            }
            feed.history.push_back((seq, event));
        }
        let seq = feed.seq;
        drop(feed);
        self.changed.send_if_modified(|published| {
            if *published >= seq {
                return false;
            }
            *published = seq;
            true
        });
    }

    fn next(&self, after: u64, pools: &BTreeSet<String>) -> Option<(u64, Lifecycle)> {
        let feed = lock(&self.feed);
        let start = feed.history.partition_point(|(seq, _)| *seq <= after);
        feed.history
            .range(start..)
            .find(|(_, event)| pools.contains(&event.pool))
            .cloned()
    }
}

/// The authenticated tenant, or a node owner. Individual routes can be limited
/// by the bearer token's allowlist.
pub struct Access {
    pub tenant: Option<String>,
    pub owner: bool,
    pub spawn: bool,
    pub touch: bool,
    pub close: bool,
    pub events: bool,
}

pub type Authenticate = dyn Fn(&HeaderMap) -> Option<Access> + Send + Sync;

#[derive(Clone)]
struct Http {
    manager: Arc<Manager>,
    authenticate: Arc<Authenticate>,
}

pub fn router(manager: Arc<Manager>, authenticate: Arc<Authenticate>) -> Router {
    Router::new()
        .route("/v1/microvms/spawn", post(spawn))
        .route("/v1/microvms/{vm_id}/touch", post(touch))
        .route("/v1/microvms/{vm_id}", delete(close))
        .route("/v1/microvms/events", get(events))
        .layer(DefaultBodyLimit::max(32 * 1024))
        .with_state(Http {
            manager,
            authenticate,
        })
}

impl Http {
    fn access(
        &self,
        headers: &HeaderMap,
        permit: impl FnOnce(&Access) -> bool,
    ) -> Result<Access, HttpError> {
        if headers.contains_key(header::ORIGIN) {
            return Err(Error::Forbidden.into());
        }
        let access = (self.authenticate)(headers).ok_or(HttpError::Unauthenticated)?;
        if (!access.owner && access.tenant.is_none()) || !permit(&access) {
            return Err(Error::Forbidden.into());
        }
        Ok(access)
    }
}

enum HttpError {
    Unauthenticated,
    Cx(Error),
}
impl From<Error> for HttpError {
    fn from(error: Error) -> Self {
        Self::Cx(error)
    }
}
impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        use StatusCode as Code;
        let (status, code) = match self {
            Self::Unauthenticated => (Code::UNAUTHORIZED, "unauthenticated"),
            Self::Cx(Error::Forbidden) => (Code::FORBIDDEN, "forbidden"),
            Self::Cx(Error::Invalid) => (Code::BAD_REQUEST, "invalid_request"),
            Self::Cx(Error::Capacity) => (Code::TOO_MANY_REQUESTS, "capacity"),
            Self::Cx(Error::InProgress) => (Code::CONFLICT, "in_progress"),
            Self::Cx(Error::SessionLost) => (Code::SERVICE_UNAVAILABLE, "session_lost"),
            Self::Cx(Error::Unavailable) => (Code::SERVICE_UNAVAILABLE, "unavailable"),
        };
        (status, Json(json!({"error": code}))).into_response()
    }
}

fn handle(headers: &HeaderMap) -> Result<Option<String>, HttpError> {
    let mut values = headers.get_all(HANDLE_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Error::Forbidden.into());
    }
    Ok(Some(
        value.to_str().map_err(|_| Error::Forbidden)?.to_owned(),
    ))
}

async fn spawn(
    State(http): State<Http>,
    headers: HeaderMap,
    body: Result<Json<SpawnRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<impl IntoResponse, HttpError> {
    let access = http.access(&headers, |access| access.spawn)?;
    let Json(request) = body.map_err(|_| Error::Invalid)?;
    if access
        .tenant
        .as_ref()
        .is_some_and(|tenant| *tenant != request.tenant_id)
    {
        return Err(Error::Forbidden.into());
    }
    let result = http.manager.spawn(request).await?;
    Ok((
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(result),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Touch {
    idle_ttl_s: u64,
}

async fn touch(
    State(http): State<Http>,
    Path(vm_id): Path<String>,
    headers: HeaderMap,
    body: Result<Json<Touch>, axum::extract::rejection::JsonRejection>,
) -> Result<impl IntoResponse, HttpError> {
    let access = http.access(&headers, |access| access.touch)?;
    let handle = handle(&headers)?.ok_or(Error::Forbidden)?;
    let Json(body) = body.map_err(|_| Error::Invalid)?;
    let result = tokio::task::spawn_blocking(move || {
        http.manager
            .touch(&vm_id, &handle, access.tenant.as_deref(), body.idle_ttl_s)
    })
    .await
    .map_err(|_| Error::Unavailable)??;
    Ok(Json(result))
}

async fn close(
    State(http): State<Http>,
    Path(vm_id): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, HttpError> {
    let access = http.access(&headers, |access| access.close)?;
    let handle = handle(&headers)?;
    tokio::task::spawn_blocking(move || {
        http.manager.close(
            &vm_id,
            handle.as_deref(),
            access.tenant.as_deref(),
            access.owner,
        )
    })
    .await
    .map_err(|_| Error::Unavailable)??;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Since {
    since_seq: Option<u64>,
}

async fn events(
    State(http): State<Http>,
    headers: HeaderMap,
    Query(since): Query<Since>,
) -> Result<impl IntoResponse, HttpError> {
    let access = http.access(&headers, |access| access.events)?;
    let feed = http.manager.events.clone();
    let permit = feed
        .streams
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::Capacity)?;
    let names: BTreeSet<String> = http
        .manager
        .pools
        .keys()
        .filter(|name| {
            http.manager
                .pool_for(access.tenant.as_deref(), name)
                .is_ok()
        })
        .cloned()
        .collect();
    let updates = feed.changed.subscribe();
    let cursor = headers
        .get("last-event-id")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .or(since.since_seq)
        .unwrap_or(0);
    let stream = futures_util::stream::unfold(
        (feed, updates, names, cursor, permit),
        |(feed, mut updates, names, mut cursor, permit)| async move {
            loop {
                if let Some((seq, event)) = feed.next(cursor, &names) {
                    cursor = seq;
                    let message = Event::default()
                        .id(seq.to_string())
                        .event("instance.lifecycle")
                        .json_data(event);
                    return Some((message, (feed, updates, names, cursor, permit)));
                }
                updates.changed().await.ok()?;
            }
        },
    );
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().text("keepalive")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_bursts_are_spaced_per_pool_and_replay_in_order() {
        let events = Events::new();
        let node_id = NodeId([0; 32]);
        let event = |pool: &str, instance: &str| Lifecycle {
            node_id,
            pool: pool.into(),
            instance_id: instance.into(),
            state: LifecycleState::Running,
            boot_ms: 10,
            ram_mib: 128,
            at_ms: 1,
        };
        events.push(event("one", "a"));
        events.push(event("one", "b"));
        events.push(event("two", "c"));
        events.publish();
        events.publish();

        let one = BTreeSet::from(["one".into()]);
        let (first, a) = events.next(0, &one).unwrap();
        assert_eq!(a.instance_id, "a");
        assert!(events.next(first, &one).is_none());
        let (_, c) = events.next(first, &BTreeSet::from(["two".into()])).unwrap();
        assert_eq!(c.instance_id, "c");

        std::thread::sleep(EVENT_SPACING);
        events.publish();
        let (second, b) = events.next(first, &one).unwrap();
        assert!(second > first);
        assert_eq!(b.instance_id, "b");
    }
}
