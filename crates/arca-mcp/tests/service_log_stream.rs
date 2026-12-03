mod common;

use arca_api::{Scope, verbs};
use arca_mcp::{CallError, Caller, Server, TokenStore, ToolHandler, mint, serve_unix};
use common::{Scratch, connect_unix, exchange, wait_for_socket, write_hash_file};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

#[derive(Default)]
struct Logs(Mutex<Vec<Value>>);

impl ToolHandler for Logs {
    fn call(&self, args: Value, _: &Caller) -> Result<Value, CallError> {
        let mut reads = self.0.lock().unwrap();
        let batch = reads.len();
        reads.push(args);
        let lines: Vec<_> = (0..200)
            .map(|n| format!("batch {batch} line {n}"))
            .collect();
        Ok(json!({"source": "console", "lines": lines}))
    }
}

struct Door {
    _runtime: tokio::runtime::Runtime,
    hashes: Scratch,
    _socket_dir: Scratch,
    path: PathBuf,
    logs: Arc<Logs>,
    tokens: TokenStore,
    bound: String,
    limited: String,
    other_tool: String,
}

impl Door {
    fn start() -> Self {
        let hashes = Scratch::new("tail-tokens");
        let token = |id, limits| {
            let (bearer, hash) = mint(Scope::Viewer);
            write_hash_file(hashes.path(), id, &format!("{hash}{limits}"), 0o400);
            bearer
        };
        let bound = token(
            "bound",
            "tools=service_logs\ntenant=abcdefgh\nservices=web\n",
        );
        let limited = token("limited", "tools=service_logs\nservices=web\n");
        let other_tool = token("status", "tools=arca_status\n");
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let logs = Arc::new(Logs::default());
        let tokens = TokenStore::load(hashes.path()).unwrap();
        let router = Server::new(verbs(), tokens.clone())
            .handle("service_logs", logs.clone())
            .router();
        let socket_dir = Scratch::new("tail");
        let path = socket_dir.at("mcp.sock");
        let served = path.clone();
        runtime.spawn(async move { serve_unix(router, &served).await.unwrap() });
        wait_for_socket(&path);
        Self {
            _runtime: runtime,
            hashes,
            _socket_dir: socket_dir,
            path,
            logs,
            tokens,
            bound,
            limited,
            other_tool,
        }
    }
}

fn request(path: &str, headers: &str) -> String {
    format!(
        "GET /v1/services/{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{headers}\r\n"
    )
}

fn auth(token: &str) -> String {
    format!("Authorization: Bearer {token}\r\n")
}

fn start_stream(path: &Path, request: &str) -> (String, BufReader<UnixStream>) {
    let mut socket = connect_unix(path);
    socket.write_all(request.as_bytes()).unwrap();
    let mut stream = BufReader::new(socket);
    let mut head = String::new();
    loop {
        let start = head.len();
        assert_ne!(stream.read_line(&mut head).unwrap(), 0);
        if &head[start..] == "\r\n" {
            return (head, stream);
        }
    }
}

#[test]
fn the_tail_authenticates_before_reading_and_resolves_only_the_permitted_service() {
    let door = Door::start();
    let bound = auth(&door.bound);
    let limited = auth(&door.limited);
    for (path, headers, status) in [
        ("web/logs", String::new(), 401),
        ("web/logs", auth("unknown"), 401),
        ("web/logs", format!("{bound}{bound}"), 401),
        (
            "web/logs",
            format!("{bound}Origin: https://example.test\r\n"),
            403,
        ),
        ("web/logs", auth(&door.other_tool), 403),
        ("other/logs", bound.clone(), 403),
        ("web/logs?tenant=ijklmnop", bound.clone(), 403),
        ("web/logs?tenant=abcdefgh", limited.clone(), 403),
        (
            "web/logs?tenant=abcdefgh&tenant=ijklmnop",
            bound.clone(),
            400,
        ),
        ("web/logs?lines=201", bound.clone(), 400),
        ("web/logs?lines=0", bound.clone(), 400),
        ("web/logs?lines=1&lines=2", bound.clone(), 400),
        ("web/logs?node=elsewhere", bound.clone(), 400),
        ("bad%2Fname/logs", bound.clone(), 400),
    ] {
        let reply = exchange(
            &mut connect_unix(&door.path),
            request(path, &headers).as_bytes(),
        );
        assert_eq!(reply.status, status, "{path}");
        assert!(reply.body.is_empty());
    }
    assert!(door.logs.0.lock().unwrap().is_empty());
    let (head, stream) = start_stream(&door.path, &request("web/logs?lines=1", &bound));
    assert!(head.starts_with("HTTP/1.1 200"));
    assert!(head.contains("content-type: text/event-stream; charset=utf-8\r\n"));
    assert!(head.contains("cache-control: no-store\r\n"));
    drop(stream);
    let (head, stream) = start_stream(&door.path, &request("web/logs", &limited));
    assert!(head.starts_with("HTTP/1.1 200"));
    drop(stream);
    assert_eq!(
        *door.logs.0.lock().unwrap(),
        vec![
            json!({"name": "web", "lines": 200, "tenant": "abcdefgh"}),
            json!({"name": "web", "lines": 200}),
        ]
    );
}

#[test]
fn the_tail_stops_after_its_event_budget_even_if_logs_keep_arriving() {
    let door = Door::start();
    let (head, mut stream) = start_stream(
        &door.path,
        &request("web/logs?lines=200", &auth(&door.bound)),
    );
    assert!(head.starts_with("HTTP/1.1 200"));
    let mut body = String::new();
    stream
        .read_to_string(&mut body)
        .expect("stream terminates on its event budget");
    assert_eq!(
        body.matches("event: log\n").count() + body.matches("event: gap\n").count(),
        1_000
    );
    assert!(body.contains("batch 0 line 0"));
    assert!(body.contains("batch 4 line 195"));
    assert!(!body.contains("batch 4 line 196"));
    assert!(body.contains("event: end\ndata: {\"reason\":\"budget\"}\n\n"));
}

#[test]
fn disconnect_releases_a_live_stream_slot_and_token_reload_ends_existing_tails() {
    let door = Door::start();
    let bound = request("web/logs?lines=1", &auth(&door.bound));
    let mut streams = Vec::new();
    for _ in 0..2 {
        let (head, stream) = start_stream(&door.path, &bound);
        assert!(head.starts_with("HTTP/1.1 200"));
        streams.push(stream);
    }
    assert!(
        start_stream(&door.path, &bound)
            .0
            .starts_with("HTTP/1.1 429")
    );
    let (head, _other_stream) = start_stream(
        &door.path,
        &request("web/logs?lines=1", &auth(&door.limited)),
    );
    assert!(head.starts_with("HTTP/1.1 200"));

    drop(streams.pop().unwrap());
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let (head, stream) = start_stream(&door.path, &bound);
        if head.starts_with("HTTP/1.1 200") {
            streams.push(stream);
            break;
        }
        assert!(head.starts_with("HTTP/1.1 429") && Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
    // Remove the token from the very store used by the router.
    std::fs::remove_file(door.hashes.at("bound.hash")).unwrap();
    door.tokens.reload(door.hashes.path()).unwrap();
    for mut stream in streams {
        let mut body = String::new();
        stream
            .read_to_string(&mut body)
            .expect("revoked stream closes");
        assert_eq!(body.matches("event: log\n").count(), 1);
        assert!(body.contains("event: end\ndata: {\"reason\":\"revoked\"}\n\n"));
    }
    assert_eq!(
        exchange(&mut connect_unix(&door.path), bound.as_bytes()).status,
        401
    );
}
