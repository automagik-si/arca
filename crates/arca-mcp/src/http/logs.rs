//! A bounded, authenticated tail of the same snapshots returned by service_logs.

use super::{HeaderMap, IntoResponse, Response, Server, State, StatusCode, header};
use crate::{Caller, ToolHandler, flight::Flights, flight::Ran};
use axum::{
    body::{Body, Bytes},
    extract::{
        Path, Query,
        rejection::{PathRejection, QueryRejection},
    },
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    convert::Infallible,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use tokio::{
    sync::mpsc,
    time::{Instant, sleep, timeout_at},
};
use tokio_stream::wrappers::ReceiverStream;

pub(super) const PATH: &str = "/v1/services/{name}/logs";
const STREAMS: usize = 8;
const STREAMS_PER_TOKEN: usize = 2;
const STREAMS_PER_TENANT: usize = 4;
const WINDOW: usize = 200;
const DEFAULT_REPLAY: usize = 50;
const MAX_LINE_BYTES: usize = 2_000;
const MAX_EVENTS: usize = 1_000;
const POLL: Duration = Duration::from_secs(2);
const JOURNAL_POLL: Duration = Duration::from_secs(10);
const LIFETIME: Duration = Duration::from_secs(300);

/// Each reservation occupies one entry until both the tail and any read it started have dropped it.
#[derive(Default)]
pub(super) struct StreamSlots(Mutex<[Option<StreamCaller>; STREAMS]>);

struct StreamCaller {
    token_id: String,
    tenant: Option<String>,
}

impl StreamSlots {
    pub(super) fn try_acquire(
        self: &Arc<Self>,
        token_id: &str,
        tenant: Option<&str>,
    ) -> Option<StreamPermit> {
        let mut slots = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let index = slots.iter().position(Option::is_none)?;
        let active = slots.iter().flatten();
        if active
            .clone()
            .filter(|slot| slot.token_id == token_id)
            .count()
            >= STREAMS_PER_TOKEN
        {
            return None;
        }
        if let Some(tenant) = tenant
            && active
                .filter(|slot| slot.tenant.as_deref() == Some(tenant))
                .count()
                >= STREAMS_PER_TENANT
        {
            return None;
        }
        slots[index] = Some(StreamCaller {
            token_id: token_id.to_string(),
            tenant: tenant.map(String::from),
        });
        Some(StreamPermit {
            slots: Arc::clone(self),
            index,
        })
    }
}

pub(super) struct StreamPermit {
    slots: Arc<StreamSlots>,
    index: usize,
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        self.slots.0.lock().unwrap_or_else(PoisonError::into_inner)[self.index] = None;
    }
}

pub(super) async fn serve(
    State(server): State<Arc<Server>>,
    slots: Arc<StreamSlots>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<Vec<(String, String)>>, QueryRejection>,
) -> Response {
    let Some(caller) = server.authenticate(&headers) else {
        return server.unauthorized(&headers);
    };
    let Some(verb) = server.verbs.iter().find(|verb| verb.name == "service_logs") else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let tool = verb.name;
    if !caller.admits(verb) {
        return server.forbidden(&caller, tool, false);
    }
    let (Ok(Path(name)), Ok(Query(query))) = (path, query) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let mut args = json!({ "name": name, "lines": WINDOW });
    let mut replay = None;
    for (key, value) in query {
        match key.as_str() {
            "tenant" if args.get("tenant").is_none() => args["tenant"] = json!(value),
            "lines" if replay.is_none() => match value.parse::<usize>() {
                Ok(lines) if (1..=WINDOW).contains(&lines) => replay = Some(lines),
                _ => return StatusCode::BAD_REQUEST.into_response(),
            },
            _ => return StatusCode::BAD_REQUEST.into_response(),
        }
    }
    if let Some(tenant) = &caller.limits.tenant
        && arca_api::tenant::resolve(verb, tenant, &mut args).is_err()
    {
        return server.forbidden(&caller, tool, false);
    }
    if arca_api::conforms(&(verb.params)(), &args).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if let Some(services) = &caller.limits.services
        && arca_api::limits::check(verb, services, &args).is_err()
    {
        return server.forbidden(&caller, tool, false);
    }
    let Some(handler) = server.handlers.get(tool).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(permit) = slots.try_acquire(&caller.token_id, args["tenant"].as_str()) else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };

    let deadline = Instant::now() + LIFETIME;
    let tail = Tail {
        server,
        headers,
        handler,
        args,
        caller,
        permit: Arc::new(permit),
    };
    let initial = match timeout_at(deadline, tail.read()).await {
        Ok(Ok(snapshot)) => snapshot,
        Ok(Err(StatusCode::UNAUTHORIZED)) => return tail.server.unauthorized(&tail.headers),
        Ok(Err(status)) => return status.into_response(),
        Err(_) => return StatusCode::GATEWAY_TIMEOUT.into_response(),
    };
    let (tx, rx) = mpsc::channel(2);
    // Reserve room for the end frame so the deadline can close the producer even
    // if the client stops reading while a data frame is queued.
    let end = tx
        .clone()
        .try_reserve_owned()
        .expect("a new channel has room");
    tokio::spawn(async move {
        // Dropping the body closes the receiver and cancels this producer, even
        // if it is sleeping or waiting for a snapshot. An active backend read
        // keeps its slot until it returns under the backend's own deadline.
        let reason = tokio::select! {
            _ = tx.closed() => None,
            result = timeout_at(deadline, tail.follow(&tx, initial, replay.unwrap_or(DEFAULT_REPLAY))) => {
                result.unwrap_or(Some("lifetime"))
            },
        };
        drop(tail);
        if let Some(reason) = reason {
            end.send(Ok(event("end", json!({ "reason": reason }))));
        }
    });

    (
        [
            (header::CONTENT_TYPE, "text/event-stream; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::HeaderName::from_static("x-accel-buffering"), "no"),
        ],
        Body::from_stream(ReceiverStream::new(rx)),
    )
        .into_response()
}

struct Tail {
    server: Arc<Server>,
    headers: HeaderMap,
    handler: Arc<dyn ToolHandler>,
    args: Value,
    caller: Caller,
    permit: Arc<StreamPermit>,
}

impl Tail {
    async fn read(&self) -> Result<Snapshot, StatusCode> {
        if self.server.authenticate(&self.headers).as_ref() != Some(&self.caller) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let key = Flights::key(
            "service_log_stream",
            &format!("{:?}", self.caller),
            &self.args,
        );
        let (handler, caller, args, permit) = (
            self.handler.clone(),
            self.caller.clone(),
            self.args.clone(),
            self.permit.clone(),
        );
        match self
            .server
            .reads
            .run(key, move || {
                let _permit = permit;
                handler.read_service_log_stream(args, &caller)
            })
            .await
        {
            Ran::Answered(Ok(value)) => {
                Snapshot::from_result(&value).ok_or(StatusCode::BAD_GATEWAY)
            }
            Ran::Answered(Err(crate::CallError::NotFound)) => Err(StatusCode::NOT_FOUND),
            Ran::Answered(Err(crate::CallError::Refused { code, .. })) if code == "not_found" => {
                Err(StatusCode::NOT_FOUND)
            }
            Ran::Answered(Err(crate::CallError::Forbidden { .. })) => Err(StatusCode::FORBIDDEN),
            _ => Err(StatusCode::BAD_GATEWAY),
        }
    }

    async fn follow(
        &self,
        tx: &mpsc::Sender<Result<Bytes, Infallible>>,
        mut snapshot: Snapshot,
        replay: usize,
    ) -> Option<&'static str> {
        let mut budget = MAX_EVENTS;
        let mut start = snapshot.lines.len().saturating_sub(replay);
        loop {
            for line in snapshot.lines[start..].iter().take(budget) {
                if tx
                    .send(Ok(event(
                        "log",
                        json!({
                            "line": line.text,
                            "source": snapshot.source,
                            "truncated": line.truncated,
                        }),
                    )))
                    .await
                    .is_err()
                {
                    return None;
                }
                budget -= 1;
            }
            if budget == 0 {
                return Some("budget");
            }
            sleep(snapshot.poll).await;
            let next = match self.read().await {
                Ok(next) => next,
                Err(StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) => return Some("revoked"),
                Err(_) => return Some("unreadable"),
            };
            start = snapshot.overlap(&next);
            if snapshot.source != next.source || (start == 0 && !snapshot.lines.is_empty()) {
                if tx.send(Ok(event("gap", json!({})))).await.is_err() {
                    return None;
                }
                budget -= 1;
            } else if start == next.lines.len()
                && tx
                    .send(Ok(Bytes::from_static(b": keep-alive\n\n")))
                    .await
                    .is_err()
            {
                return None;
            }
            snapshot = next;
        }
    }
}

fn event(name: &str, data: Value) -> Bytes {
    Bytes::from(format!("event: {name}\ndata: {data}\n\n"))
}

struct Snapshot {
    source: &'static str,
    poll: Duration,
    lines: Vec<Line>,
}

struct Line {
    digest: [u8; 32],
    text: String,
    truncated: bool,
}

impl Snapshot {
    fn from_result(result: &Value) -> Option<Self> {
        let source = match result["source"].as_str()? {
            "journal" => "journal",
            "console" => "console",
            _ => return None,
        };
        let lines = result["lines"].as_array()?;
        let lines = lines[lines.len().saturating_sub(WINDOW)..]
            .iter()
            .map(|line| {
                let text = line.as_str()?;
                let end = text.floor_char_boundary(MAX_LINE_BYTES);
                Some(Line {
                    digest: Sha256::digest(text).into(),
                    text: text[..end].to_string(),
                    truncated: end < text.len(),
                })
            })
            .collect::<Option<_>>()?;
        let poll = if source == "journal" || result["journalBacked"].as_bool() == Some(true) {
            JOURNAL_POLL
        } else {
            POLL
        };
        Some(Self {
            source,
            poll,
            lines,
        })
    }

    /// What has already been sent is the largest suffix still at the start of the next window.
    fn overlap(&self, next: &Self) -> usize {
        if self.source != next.source {
            return 0;
        }
        (1..=self.lines.len().min(next.lines.len()))
            .rev()
            .find(|&n| {
                self.lines[self.lines.len() - n..]
                    .iter()
                    .zip(&next.lines[..n])
                    .all(|(a, b)| a.digest == b.digest)
            })
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CallError, TokenStore};
    use arca_api::{Scope, verbs};
    use axum::body::to_bytes;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::oneshot;
    use tokio::time::advance;
    use tokio_stream::StreamExt;

    fn session(handler: impl ToolHandler + 'static) -> (Arc<Server>, HeaderMap) {
        let dir = crate::fresh::fresh_dir(&std::env::temp_dir()).unwrap();
        let tokens = TokenStore::load(&dir);
        std::fs::remove_dir(dir).unwrap();
        let tokens = tokens.unwrap();
        let token = tokens.hold("node:test", Scope::Viewer, vec!["service_logs".into()]);
        let server =
            Arc::new(Server::new(verbs(), tokens).handle("service_logs", Arc::new(handler)));
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        (server, headers)
    }

    async fn open(server: Arc<Server>, slots: Arc<StreamSlots>, headers: HeaderMap) -> Response {
        serve(
            State(server),
            slots,
            headers,
            Ok(Path("web".into())),
            Ok(Query(vec![])),
        )
        .await
    }

    #[test]
    fn tenant_and_node_limits_share_one_reservation_table() {
        let slots = Arc::new(StreamSlots::default());
        let try_open = |token, tenant| slots.try_acquire(token, tenant);
        let mut permits = Vec::new();
        for token in ["one", "two"] {
            for _ in 0..2 {
                permits.push(try_open(token, Some("abcdefgh")).unwrap());
            }
        }
        assert!(try_open("three", Some("abcdefgh")).is_none());
        for tenant in [Some("ijklmnop"), None] {
            for _ in 0..2 {
                let token = tenant.unwrap_or("unbound");
                permits.push(try_open(token, tenant).unwrap());
            }
        }
        assert!(try_open("four", None).is_none());
        drop(permits.remove(0));
        assert!(try_open("three", Some("abcdefgh")).is_some());
    }

    struct BlockingRead {
        started: Mutex<Option<oneshot::Sender<()>>>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl ToolHandler for BlockingRead {
        fn call(&self, _: Value, _: &Caller) -> Result<Value, CallError> {
            self.started
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .send(())
                .unwrap();
            self.release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            Ok(json!({"source": "console", "lines": ["ready"]}))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_initial_read_past_the_deadline_returns_gateway_timeout() {
        let (started, waiting) = oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let (server, headers) = session(BlockingRead {
            started: Mutex::new(Some(started)),
            release: Mutex::new(blocked),
        });
        let slots = Arc::new(StreamSlots::default());
        let request = tokio::spawn(open(server, Arc::clone(&slots), headers));
        waiting.await.unwrap();
        advance(LIFETIME).await;
        assert_eq!(request.await.unwrap().status(), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(slots.0.lock().unwrap().iter().flatten().count(), 1);
        release.send(()).unwrap();
        sleep(Duration::from_millis(1)).await;
        assert!(slots.0.lock().unwrap().iter().all(Option::is_none));
    }

    struct SourceChange {
        reads: AtomicUsize,
        journal_lines: &'static [&'static str],
    }

    impl ToolHandler for SourceChange {
        fn call(&self, _: Value, _: &Caller) -> Result<Value, CallError> {
            let (source, lines) = if self.reads.fetch_add(1, Ordering::Relaxed) == 0 {
                ("journal", self.journal_lines)
            } else {
                ("console", &["same", "other"][..])
            };
            Ok(json!({"source": source, "lines": lines}))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_empty_journal_window_still_emits_a_gap_on_a_source_change() {
        let (server, headers) = session(SourceChange {
            reads: AtomicUsize::new(0),
            journal_lines: &[],
        });
        let response = open(server, Arc::default(), headers).await;
        assert_eq!(response.status(), StatusCode::OK);
        let mut frames = response.into_body().into_data_stream();
        let started = Instant::now();
        let gap = frames.next().await.unwrap().unwrap();
        assert_eq!(gap, "event: gap\ndata: {}\n\n");
        assert!((JOURNAL_POLL..JOURNAL_POLL + POLL).contains(&started.elapsed()));
        let console = frames.next().await.unwrap().unwrap();
        assert!(
            std::str::from_utf8(&console)
                .unwrap()
                .contains("\"source\":\"console\"")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_body_releases_its_slot_and_retains_the_lifetime_end_frame() {
        let (server, headers) = session(SourceChange {
            reads: AtomicUsize::new(0),
            journal_lines: &["same", "other"],
        });
        let slots = Arc::new(StreamSlots::default());
        let response = open(server, Arc::clone(&slots), headers).await;
        assert_eq!(response.status(), StatusCode::OK);

        // Let the producer fill the queue and block without polling the body.
        sleep(Duration::from_millis(1)).await;
        assert_eq!(slots.0.lock().unwrap().iter().flatten().count(), 1);
        advance(LIFETIME).await;
        sleep(Duration::from_millis(1)).await;
        assert!(slots.0.lock().unwrap().iter().all(Option::is_none));
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert_eq!(body.matches("event: log\n").count(), 1);
        assert!(body.ends_with("event: end\ndata: {\"reason\":\"lifetime\"}\n\n"));
    }

    struct Unreadable(AtomicBool);

    impl ToolHandler for Unreadable {
        fn call(&self, _: Value, _: &Caller) -> Result<Value, CallError> {
            if self.0.swap(false, Ordering::Relaxed) {
                Ok(json!({"source": "console", "lines": ["ready"]}))
            } else {
                Err(CallError::Internal("log read failed".into()))
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unreadable_logs_return_gateway_error_before_start_and_an_end_frame_after() {
        let (server, headers) = session(Unreadable(AtomicBool::new(true)));
        let slots = Arc::new(StreamSlots::default());
        let response = open(Arc::clone(&server), Arc::clone(&slots), headers.clone()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.ends_with("event: end\ndata: {\"reason\":\"unreadable\"}\n\n"));

        let response = open(server, slots, headers).await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn windows_overlap_without_replaying_old_lines_or_confusing_changed_sources() {
        let snapshot = |source, lines| {
            Snapshot::from_result(&json!({"source": source, "lines": lines})).unwrap()
        };
        let before = snapshot("console", ["old", "same", "same"]);
        assert_eq!(
            before.overlap(&snapshot("console", ["same", "same", "new"])),
            2
        );
        assert_eq!(before.overlap(&before), 3);
        assert_eq!(
            before.overlap(&snapshot("journal", ["old", "same", "same"])),
            0
        );
    }

    #[test]
    fn a_journal_service_keeps_its_poll_interval_during_console_fallback() {
        let snapshot = Snapshot::from_result(&json!({
            "source": "console",
            "lines": [],
            "journalBacked": true,
        }))
        .unwrap();
        assert_eq!(snapshot.poll, JOURNAL_POLL);
    }

    #[test]
    fn clipping_preserves_utf8_and_frame_data_cannot_add_an_sse_field() {
        let snapshot = |suffix| {
            Snapshot::from_result(&json!({"source": "console", "lines": [
                format!("{}{suffix}", "語".repeat(800)),
            ]}))
            .unwrap()
        };
        let first = snapshot("one");
        let line = &first.lines[0];
        assert_eq!(line.text.len(), 1_998);
        assert!(line.truncated);
        assert_eq!(first.overlap(&snapshot("two")), 0);
        let frame = event("log", json!({"line": "one\nevent: injected\r\n\r\n"}));
        let actual = std::str::from_utf8(&frame).unwrap();
        assert_eq!(actual.lines().count(), 3);
        assert!(actual.contains(r"one\nevent: injected\r\n\r\n"));
    }
}
