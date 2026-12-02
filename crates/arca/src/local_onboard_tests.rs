use super::*;
use std::os::unix::fs::DirBuilderExt;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::task::JoinHandle;

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = env::temp_dir().join(format!(
            "arca-onboard-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    local: Arc<LocalOnboard>,
    addr: std::net::SocketAddr,
    server: JoinHandle<()>,
    _scratch: Scratch,
}

impl Fixture {
    async fn new() -> Self {
        let scratch = Scratch::new();
        let local = Arc::new(LocalOnboard {
            node_name: "test-node".into(),
            state_dir: scratch.0.clone(),
            incus_socket: scratch.0.join("incus.sock"),
            has_managed_services: Box::new(|| false),
            link_config: arca_link::Config {
                name: Some("test-node".into()),
                local_only: true,
                ..Default::default()
            },
            managed_link: Mutex::new(None),
        });
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let router = local.clone().router();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        Self {
            local,
            addr,
            server,
            _scratch: scratch,
        }
    }

    async fn request(&self, path: &str, body: Option<Value>) -> Reply {
        self.with_headers(path, &format!("Host: {}\r\n", self.addr), body)
            .await
    }

    async fn with_headers(&self, path: &str, headers: &str, body: Option<Value>) -> Reply {
        let method = if body.is_some() { "POST" } else { "GET" };
        let payload = body.map(|body| body.to_string()).unwrap_or_default();
        let mut stream = TcpStream::connect(self.addr).await.unwrap();
        stream.write_all(format!(
            "{method} {path} HTTP/1.1\r\n{headers}Connection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        ).as_bytes()).await.unwrap();
        let mut result = String::new();
        stream.read_to_string(&mut result).await.unwrap();
        let (head, body) = result.split_once("\r\n\r\n").unwrap();
        let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
        Reply {
            status,
            head: head.to_owned(),
            body: body.to_owned(),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }
}

#[tokio::test]
async fn bootstrap_reads_the_configured_socket_and_reports_real_projects() {
    let node = Fixture::new().await;
    let fresh = node.request("/api/local/bootstrap", None).await;
    assert_eq!(fresh.status, 200);
    assert_eq!(fresh.json()["incusReady"], false);
    assert_eq!(fresh.json()["hasProjects"], false);
    assert_eq!(fresh.json()["onboardingComplete"], false);
    assert_eq!(fresh.json()["nodeName"], "test-node");
    assert_eq!(fresh.json()["arcaVersion"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        fresh.json()["provider"]["detectedAcp"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(fresh.json()["idStatus"]["mode"], "deferred");
    let listener = UnixListener::bind(&node.local.incus_socket).unwrap();
    let incus = tokio::spawn(async move {
        for project in ["default", "managed"] {
            for (route, metadata) in [
                ("/1.0", json!({})),
                ("/1.0/projects?recursion=1", json!([{"name": project}])),
            ] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(stream.read_u8().await.unwrap());
                }
                let request = String::from_utf8(request).unwrap();
                assert!(request.starts_with(&format!("GET {route} HTTP/1.1")));
                let body =
                    json!({"type": "sync", "status_code": 200, "metadata": metadata}).to_string();
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        }
    });
    let default = node.request("/api/local/bootstrap", None).await.json();
    assert_eq!(default["incusReady"], true);
    assert_eq!(default["hasProjects"], false);
    let managed = node.request("/api/local/bootstrap", None).await.json();
    assert_eq!(managed["hasProjects"], true);
    incus.await.unwrap();
}

#[tokio::test]
async fn static_assets_and_mutations_require_local_hosts_and_matching_origins() {
    let node = Fixture::new().await;
    for path in ["/onboard", "/onboard/index.html"] {
        let reply = node.request(path, None).await;
        assert_eq!(reply.status, 200);
        assert!(
            reply
                .head
                .contains("content-type: text/html; charset=utf-8")
        );
        assert!(reply.head.contains("x-content-type-options: nosniff"));
        assert!(reply.head.contains("referrer-policy: no-referrer"));
        assert!(reply.head.contains("frame-ancestors 'none'"));
    }
    for path in [
        "/onboard/missing.js",
        "/onboard/%2e%2e/index.html",
        "/onboard/bad%5Cname.js",
        "/shared/bad%00name.css",
    ] {
        assert_eq!(node.request(path, None).await.status, 404, "{path}");
    }
    let nonlocal = "Host: example.invalid\r\n";
    assert_eq!(
        node.with_headers("/onboard", nonlocal, None).await.status,
        403
    );
    assert_eq!(
        node.with_headers("/api/local/bootstrap", nonlocal, None)
            .await
            .status,
        403
    );
    for origin in ["https://example.invalid", "null", "http://localhost:1"] {
        let headers = format!("Host: {}\r\nOrigin: {origin}\r\n", node.addr);
        let response = node
            .with_headers(
                "/api/local/provider",
                &headers,
                Some(json!({"kind": "codex-acp"})),
            )
            .await;
        assert_eq!(response.status, 403, "{origin}");
    }
    assert!(!node.local.state_dir.join(PROVIDER_FILE).exists());
    let headers = format!("Host: {}\r\nOrigin: http://{}\r\n", node.addr, node.addr);
    let response = node
        .with_headers(
            "/api/local/provider",
            &headers,
            Some(json!({"kind": "codex-acp"})),
        )
        .await;
    assert_eq!(response.status, 200);
}

#[tokio::test]
async fn provider_writes_private_settings_and_never_returns_the_key() {
    let node = Fixture::new().await;
    for input in [
        json!({"kind": "unknown", "apiKey": "private-value"}),
        json!({"kind": "deepseek-key", "apiKey": "  "}),
    ] {
        let rejected = node.request("/api/local/provider", Some(input)).await;
        assert_eq!(rejected.status, 400);
        assert!(!rejected.body.contains("private-value"));
    }
    let set = node
        .request(
            "/api/local/provider",
            Some(json!({"kind": "deepseek-key", "apiKey": "  private-value  "})),
        )
        .await;
    assert_eq!(set.status, 200);
    assert_eq!(set.json()["kind"], "deepseek-key");
    assert!(!set.body.contains("private-value"));
    let path = node.local.state_dir.join(PROVIDER_FILE);
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        read_provider(&node.local.state_dir)
            .unwrap()
            .api_key
            .as_deref(),
        Some("private-value")
    );
    let bootstrap = node.request("/api/local/bootstrap", None).await;
    assert_eq!(bootstrap.json()["provider"]["label"], "DeepSeek (API key)");
    assert!(!bootstrap.body.contains("private-value"));
    assert!(!bootstrap.body.contains("apiKey"));
}

#[tokio::test]
async fn pairing_redeems_a_real_link_and_refuses_malformed_and_expired_links() {
    let source = Fixture::new().await;
    let target = Fixture::new().await;
    let bad = target
        .request("/api/local/cluster/join", Some(json!({"link": "invalid"})))
        .await;
    assert_eq!(bad.status, 400);
    assert_eq!(bad.json()["error"], "Invalid pairing link.");
    let pair = source
        .request("/api/local/cluster/pair", Some(json!({"minutes": 99})))
        .await;
    assert_eq!(pair.status, 200);
    let pair = pair.json();
    assert_eq!(pair["expiresInMinutes"], 60);
    let link = pair["link"].as_str().unwrap();
    let joined = target
        .request("/api/local/cluster/join", Some(json!({"link": link})))
        .await;
    assert_eq!(joined.status, 200, "{}", joined.body);
    assert_eq!(joined.json()["peerName"], "test-node");
    assert_eq!(joined.json()["peers"][0]["name"], "test-node");
    assert_eq!(
        target.request("/api/local/bootstrap", None).await.json()["cluster"]["peerCount"],
        1
    );
    let state = source.local.link_state().unwrap();
    let expired = state.pair_at(1, 0).unwrap();
    let failed = target
        .request(
            "/api/local/cluster/join",
            Some(json!({"link": expired.link})),
        )
        .await;
    assert_eq!(failed.status, 502, "{}", failed.body);
    assert!(!failed.body.contains("arca://"));
    source.local.shutdown_link().await;
    target.local.shutdown_link().await;
}

#[tokio::test]
async fn doctor_bounds_inputs_and_answers_with_local_facts() {
    let node = Fixture::new().await;
    let history = vec![json!({"role": "user", "content": "hi"}); HISTORY_LIMIT];
    let mut excessive_history = history.clone();
    excessive_history.push(json!({"role": "assistant", "content": "hi"}));
    let mut oversized_early_turn = history.clone();
    oversized_early_turn[0]["content"] = json!("x".repeat(MESSAGE_LIMIT + 1));
    let mut invalid_early_role = history.clone();
    invalid_early_role[0]["role"] = json!("system");
    for input in [
        json!({"message": "x".repeat(MESSAGE_LIMIT + 1)}),
        json!({"message": "hello", "history": excessive_history}),
        json!({"message": "hello", "history": oversized_early_turn}),
        json!({"message": "hello", "history": invalid_early_role}),
    ] {
        assert_eq!(
            node.request("/api/local/doctor/chat", Some(input))
                .await
                .status,
            400
        );
    }
    let local = node
        .request(
            "/api/local/doctor/chat",
            Some(json!({"message": "Como parear outro nó?", "history": history})),
        )
        .await;
    assert_eq!(local.status, 200);
    let local = local.json();
    assert_eq!(local["provider"], "local");
    assert_eq!(local["hasProjects"], false);
    let reply = local["reply"].as_str().unwrap();
    assert!(
        reply.contains("gere um link") && reply.contains("Incus: indisponível"),
        "{reply}"
    );
}

#[test]
fn doctor_context_keeps_the_latest_turns_in_order() {
    let mut request = DoctorRequest {
        message: "hello".into(),
        history: (0..14)
            .map(|i| ChatTurn {
                role: if i % 2 == 0 {
                    Role::User
                } else {
                    Role::Assistant
                },
                content: i.to_string(),
            })
            .collect(),
    };
    let contents: Vec<_> = request
        .recent_history()
        .iter()
        .map(|turn| turn.content.parse::<usize>().unwrap())
        .collect();
    assert_eq!(contents, (2..14).collect::<Vec<_>>());
    request.history.truncate(1);
    assert_eq!(request.recent_history()[0].content, "0");
}
