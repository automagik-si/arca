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
use std::{convert::Infallible, sync::Arc, time::Duration};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    time::{Instant, sleep, timeout_at},
};
use tokio_stream::wrappers::ReceiverStream;

pub(super) const PATH: &str = "/v1/services/{name}/logs";
pub(super) const STREAMS: usize = 8;
const WINDOW: usize = 200;
const DEFAULT_REPLAY: usize = 50;
const MAX_LINE_BYTES: usize = 2_000;
const MAX_EVENTS: usize = 1_000;
const POLL: Duration = Duration::from_secs(2);
const LIFETIME: Duration = Duration::from_secs(300);

pub(super) async fn serve(
    State(server): State<Arc<Server>>,
    slots: Arc<Semaphore>,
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
    let Ok(permit) = slots.try_acquire_owned() else {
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
    let (tx, rx) = mpsc::channel(1);
    tokio::spawn(async move {
        // Dropping the body closes the receiver and cancels this producer, even
        // if it is sleeping or waiting for a snapshot. An active backend read
        // keeps its slot until it returns under the backend's own deadline.
        tokio::select! {
            _ = tx.closed() => {},
            _ = timeout_at(deadline, tail.follow(&tx, initial, replay.unwrap_or(DEFAULT_REPLAY))) => {},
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
    permit: Arc<OwnedSemaphorePermit>,
}

impl Tail {
    async fn read(&self) -> Result<Snapshot, StatusCode> {
        if self.server.authenticate(&self.headers).as_ref() != Some(&self.caller) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let key = Flights::key("service_logs", &format!("{:?}", self.caller), &self.args);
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
                handler.call(args, &caller)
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
        self,
        tx: &mpsc::Sender<Result<Bytes, Infallible>>,
        mut snapshot: Snapshot,
        replay: usize,
    ) {
        let mut budget = MAX_EVENTS;
        let mut start = snapshot.lines.len().saturating_sub(replay);
        loop {
            for line in &snapshot.lines[start..] {
                if budget == 0
                    || tx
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
                    return;
                }
                budget -= 1;
            }
            if budget == 0 {
                return;
            }
            sleep(POLL).await;
            let Ok(next) = self.read().await else {
                return;
            };
            start = snapshot.overlap(&next);
            if start == 0 && !snapshot.lines.is_empty() {
                if tx.send(Ok(event("gap", json!({})))).await.is_err() {
                    return;
                }
                budget -= 1;
            } else if start == next.lines.len()
                && tx
                    .send(Ok(Bytes::from_static(b": keep-alive\n\n")))
                    .await
                    .is_err()
            {
                return;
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
        Some(Self { source, lines })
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
