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
        Self::start("http://localhost:1", true).await
    }

    async fn with_deepseek(base: &str) -> Self {
        Self::start(base, true).await
    }

    async fn start(base: &str, incus_configured: bool) -> Self {
        let scratch = Scratch::new();
        let local = Arc::new(LocalOnboard {
            node_name: "test-node".into(),
            state_dir: scratch.0.clone(),
            incus_socket: incus_configured.then(|| scratch.0.join("incus.sock")),
            has_managed_services: Box::new(|| false),
            service_facts: Box::new(|| None),
            provider_path: Some(scratch.0.as_os_str().to_owned()),
            provider_home: None,
            deepseek: DeepSeek::new(base),
            transfers: Vec::new(),
            link_config: arca_link::Config {
                name: Some("test-node".into()),
                local_only: true,
                ..Default::default()
            },
            managed_link: Mutex::new(None),
            fleet: None,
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

fn serve_incus<const N: usize>(
    node: &Fixture,
    reads: [(&'static str, Value); N],
) -> JoinHandle<()> {
    let listener = UnixListener::bind(node.local.incus_socket.as_ref().unwrap()).unwrap();
    tokio::spawn(async move {
        for (route, metadata) in reads {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            let request = String::from_utf8(request).unwrap();
            assert!(
                request.starts_with(&format!("GET {route} HTTP/1.1")),
                "{request}"
            );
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
    })
}

async fn deepseek_stub(router: Router) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (base, server)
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
    let incus = serve_incus(
        &node,
        [
            ("/1.0", json!({})),
            ("/1.0/projects?recursion=1", json!([{"name": "default"}])),
            ("/1.0", json!({})),
            ("/1.0/projects?recursion=1", json!([{"name": "managed"}])),
        ],
    );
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
    for (path, expected) in [
        ("/onboard/app.css", "::view-transition-new(arca-wiz-step)"),
        ("/onboard/app.js", "doctor/chat"),
        ("/shared/arca-ark/arca-ark-flight.js", "ArcaArkFlight"),
        ("/shared/arca-ark/arca-ark-splash.js", "ArcaArkSplash"),
        ("/shared/arca-ds.css", ".arca-card"),
        ("/shared/tokens.css", "--bt-main"),
    ] {
        let reply = node.request(path, None).await;
        assert_eq!(reply.status, 200, "{path}");
        assert!(reply.body.contains(expected), "{path}");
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
    let executable = node.local.state_dir.join("codex");
    fs::write(&executable, []).unwrap();
    fs::set_permissions(executable, fs::Permissions::from_mode(0o700)).unwrap();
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
    let (base, upstream) =
        deepseek_stub(Router::new().route("/models", get(|| async { StatusCode::OK }))).await;
    let node = Fixture::with_deepseek(&base).await;
    for input in [
        json!({"kind": "unknown", "apiKey": "private-value"}),
        json!({"kind": "deepseek-account", "apiKey": "private-value"}),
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
    assert_eq!(
        bootstrap.json()["provider"]["label"],
        "DeepSeek (chave API)"
    );
    assert!(!bootstrap.body.contains("private-value"));
    assert!(!bootstrap.body.contains("apiKey"));
    upstream.abort();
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

/// Saving the code once had a deadline: the caller heard that no pairing link was made, and then the disk replaced the
/// pending code all the same.
#[tokio::test]
async fn a_pairing_link_that_the_disk_saves_late_is_not_reported_as_failed() {
    let node = Fixture::new().await;
    let input = || Some(json!({"minutes": 5}));
    let first = node.request("/api/local/cluster/pair", input()).await;
    assert_eq!(first.status, 200, "{}", first.body);
    // Holds the link's files as another process can.
    let lock = fs::File::open(node.local.state_dir.join(".link.lock")).unwrap();
    lock.lock().unwrap();
    let release = async move {
        tokio::time::sleep(JOIN_BUDGET + Duration::from_secs(1)).await;
        drop(lock);
    };
    let (late, ()) = tokio::join!(node.request("/api/local/cluster/pair", input()), release);
    assert_eq!(late.status, 200, "{}", late.body);
    let pending: Value =
        serde_json::from_slice(&fs::read(node.local.state_dir.join("pairing.json")).unwrap())
            .unwrap();
    let code = format!("&c={}&", pending["code"].as_str().unwrap());
    assert!(late.json()["link"].as_str().unwrap().contains(&code));
    assert!(!first.json()["link"].as_str().unwrap().contains(&code));
    node.local.shutdown_link().await;
}

#[tokio::test]
async fn incus_free_nodes_can_pair() {
    let source = Fixture::start("http://localhost:1", false).await;
    let target = Fixture::start("http://localhost:1", false).await;
    assert_eq!(
        source.request("/api/local/bootstrap", None).await.json()["incusReady"],
        false
    );
    let pair = source
        .request("/api/local/cluster/pair", Some(json!({"minutes": 1})))
        .await;
    assert_eq!(pair.status, 200, "{}", pair.body);
    let joined = target
        .request(
            "/api/local/cluster/join",
            Some(json!({"link": pair.json()["link"]})),
        )
        .await;
    assert_eq!(joined.status, 200, "{}", joined.body);
    assert_eq!(joined.json()["peerName"], "test-node");
    source.local.shutdown_link().await;
    target.local.shutdown_link().await;
}

#[tokio::test]
async fn doctor_bounds_inputs_and_requires_a_provider() {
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
    assert_eq!(local.status, 400);
    assert_eq!(
        local.json()["error"],
        "Configure um provedor de IA antes de conversar com o Doctor."
    );
    assert!(local.json().get("reply").is_none());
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

#[tokio::test]
async fn unavailable_and_non_executable_acp_providers_are_rejected() {
    let node = Fixture::new().await;
    let codex = node.local.state_dir.join("codex");
    fs::write(&codex, []).unwrap();
    for (kind, error) in [
        (
            "claude-acp",
            "Claude Code não está instalado nesta máquina.",
        ),
        ("codex-acp", "Codex não está instalado nesta máquina."),
    ] {
        let reply = node
            .request("/api/local/provider", Some(json!({"kind": kind})))
            .await;
        assert_eq!(reply.status, 400);
        assert_eq!(reply.json()["error"], error);
    }
    assert!(read_provider(&node.local.state_dir).is_none());
    assert!(
        node.request("/api/local/bootstrap", None).await.json()["provider"]["detectedAcp"]
            .as_array()
            .unwrap()
            .iter()
            .all(|provider| provider["available"] == false)
    );
}

#[tokio::test]
async fn deepseek_returns_auth_and_upstream_errors_without_replies_or_keys() {
    for (status, expected, error) in [
        (
            StatusCode::UNAUTHORIZED,
            401,
            "Chave da DeepSeek recusada. Verifique a chave e tente novamente.",
        ),
        (
            StatusCode::FORBIDDEN,
            401,
            "Chave da DeepSeek recusada. Verifique a chave e tente novamente.",
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            502,
            "Não foi possível falar com a DeepSeek agora.",
        ),
    ] {
        let rejected = move || async move { (status, "private-value") };
        let (base, upstream) = deepseek_stub(
            Router::new()
                .route("/models", get(rejected))
                .route("/chat/completions", post(rejected)),
        )
        .await;
        let node = Fixture::with_deepseek(&base).await;
        let provider = json!({"kind": "deepseek-key", "apiKey": "private-value"});
        let setup = node
            .request("/api/local/provider", Some(provider.clone()))
            .await;
        assert_eq!(setup.status, expected);
        assert_eq!(setup.json(), json!({"error": error}));
        assert!(read_provider(&node.local.state_dir).is_none());

        // A provider that previously worked can have its key revoked after setup.
        atomic_private(
            &node.local.state_dir,
            PROVIDER_FILE,
            provider.to_string().as_bytes(),
        )
        .unwrap();
        let chat = node
            .request(
                "/api/local/doctor/chat",
                Some(json!({"message": "Como está o nó?"})),
            )
            .await;
        assert_eq!(chat.status, expected);
        assert_eq!(chat.json(), json!({"error": error}));
        upstream.abort();
    }
}

#[tokio::test]
async fn deepseek_executes_tools_and_returns_grounded_text_and_cards() {
    let router = Router::new()
        .route("/models", get(|| async { StatusCode::OK }))
        .route("/chat/completions", post(|headers: axum::http::HeaderMap, Json(body): Json<Value>| async move {
            assert_eq!(headers[header::AUTHORIZATION], "Bearer private-value");
            assert_eq!(body["tools"].as_array().unwrap().iter()
                .map(|tool| tool["function"]["name"].as_str().unwrap()).collect::<Vec<_>>(),
                ["node_status", "list_projects_and_instances", "list_services", "node_metrics"]);
            let messages = body["messages"].as_array().unwrap();
            let tool_call = |id, name| json!({
                "id": id, "type": "function", "function": {"name": name, "arguments": "{}"}
            });
            let assistant = match messages.len() {
                2 => {
                    assert_eq!(messages[1]["content"], "Como estão os serviços e os projetos?");
                    json!({"role": "assistant", "content": null, "tool_calls": [
                        tool_call("status", "node_status"), tool_call("inventory", "list_projects_and_instances"),
                    ]})
                }
                5 => {
                    assert_eq!(messages[2]["role"], "assistant");
                    assert_eq!(messages[2]["tool_calls"][1]["id"], "inventory");
                    let project = tool_result(&messages[3], "status");
                    assert_eq!(project["node"], "test-node");
                    assert_eq!(project["incusReachable"], true);
                    assert_eq!(project["projectCount"], 2);
                    assert_eq!(project["instancesByStatus"]["Running"], 1);
                    let inventory = tool_result(&messages[4], "inventory");
                    assert_eq!(inventory["projects"], json!(["default", "arca"]));
                    assert_eq!(inventory["instances"][0], json!({
                        "name": "test-service", "project": "arca", "type": "container", "status": "Running",
                        "ipv4": [std::net::Ipv4Addr::new(192, 0, 2, 1)],
                    }));
                    assert!(!messages[4].to_string().contains("environment"));
                    json!({"role": "assistant", "content": null, "tool_calls": [
                        tool_call("services", "list_services"), tool_call("metrics", "node_metrics")
                    ]})
                }
                8 => {
                    let services = tool_result(&messages[6], "services");
                    assert_eq!(services["source"], "incus");
                    assert_eq!(services["services"][0]["name"], "test-service");
                    assert_eq!(services["serviceCount"], 1);
                    let metrics = tool_result(&messages[7], "metrics");
                    assert!(metrics["cpu"]["logicalCpus"].as_u64().unwrap() > 0);
                    assert!(metrics["memory"]["totalBytes"].is_number());
                    assert!(metrics["rootDisk"]["totalBytes"].is_number());
                    assert!(metrics["uptimeMs"].is_number());
                    json!({"role": "assistant", "tool_calls": null, "content": "O serviço test-service está rodando. private-value"})
                }
                _ => panic!("unexpected message count: {}", messages.len()),
            };
            Json(json!({"choices": [{"message": assistant}]}))
        }));
    let (base, upstream) = deepseek_stub(router).await;
    let node = Fixture::with_deepseek(&base).await;
    let incus = serve_incus(
        &node,
        [
            ("/1.0", json!({})),
            (
                "/1.0/projects?recursion=1",
                json!([{"name": "default"}, {"name": "arca"}]),
            ),
            (
                "/1.0/instances?all-projects=true&recursion=2",
                json!([{
                    "name": "test-service", "project": "arca", "type": "container", "status": "Running",
                    "config": {"environment.SECRET": "hidden-value"},
                    "state": {"network": {"eth0": {"addresses": [
                        {"family": "inet", "address": std::net::Ipv4Addr::new(192, 0, 2, 1)}
                    ]}}},
                }]),
            ),
        ],
    );
    let set = node
        .request(
            "/api/local/provider",
            Some(json!({
                "kind": "deepseek-key", "apiKey": "private-value",
            })),
        )
        .await;
    assert_eq!(set.status, 200);
    let reply = node
        .request(
            "/api/local/doctor/chat",
            Some(json!({
                "message": "Como estão os serviços e os projetos?",
            })),
        )
        .await;
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert!(!reply.body.contains("private-value"));
    let reply = reply.json();
    assert_eq!(
        reply["reply"],
        "O serviço test-service está rodando. [redigido]"
    );
    assert_eq!(reply["hasProjects"], true);
    let cards: Vec<_> = reply["cards"]
        .as_array()
        .unwrap()
        .iter()
        .map(|spec| {
            let root = spec["root"].as_str().unwrap();
            &spec["elements"][root]
        })
        .collect();
    assert_eq!(cards[0]["type"], "ProjectStatsCard");
    assert_eq!(
        cards[0]["props"]["stats"][0],
        json!({"label": "Projetos", "value": 2})
    );
    assert!(cards.iter().any(|card| card["type"] == "ServiceActionCard" && card["props"]["status"] == "1 no nó"));
    incus.await.unwrap();
    upstream.abort();
}

fn tool_result(message: &Value, id: &str) -> Value {
    assert_eq!(message["role"], "tool");
    assert_eq!(message["tool_call_id"], id);
    serde_json::from_str(message["content"].as_str().unwrap()).unwrap()
}

#[tokio::test]
async fn acp_runs_the_selected_executable_with_live_context_and_closed_stdin() {
    let node = Fixture::new().await;
    for (program, kind, first_arg) in [
        ("claude", "claude-acp", "-p"),
        ("codex", "codex-acp", "exec"),
    ] {
        let executable = node.local.state_dir.join(program);
        let script = format!(
            r#"#!/bin/sh
[ "$1" = "{first_arg}" ] || exit 1
if read -r line; then exit 2; fi
for last do :; done
case "$last" in
    *node_status*test-node*node_metrics*|*node_metrics*node_status*test-node*) ;;
    *) exit 3 ;;
esac
printf '%s\n' 'Saída do subprocesso.'
"#
        );
        fs::write(&executable, script).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            node.request("/api/local/provider", Some(json!({"kind": kind})))
                .await
                .status,
            200
        );
        let question = Some(json!({"message": "Como está o nó?"}));
        let reply = node
            .request("/api/local/doctor/chat", question.clone())
            .await;
        assert_eq!(reply.status, 200, "{}", reply.body);
        assert_eq!(reply.json()["reply"], "Saída do subprocesso.");
        fs::remove_file(executable).unwrap();
        assert_eq!(
            node.request("/api/local/doctor/chat", question)
                .await
                .status,
            502
        );
    }
}

#[tokio::test]
async fn deepseek_stops_after_four_tool_rounds_even_if_the_model_keeps_calling() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let router = Router::new()
        .route("/models", get(|| async { StatusCode::OK }))
        .route(
            "/chat/completions",
            post({
                let calls = calls.clone();
                move |Json(body): Json<Value>| {
                    let round = calls.fetch_add(1, Ordering::Relaxed);
                    async move {
                        assert_eq!(body["tool_choice"], if round < 4 { "auto" } else { "none" });
                        Json(json!({"choices": [{"message": {
                            "role": "assistant", "content": null, "tool_calls": [{
                                "id": format!("call-{round}"), "type": "function",
                                "function": {"name": "unknown_tool", "arguments": "{}"}
                            }]
                        }}]}))
                    }
                }
            }),
        );
    let (base, upstream) = deepseek_stub(router).await;
    let node = Fixture::with_deepseek(&base).await;
    let configured = node
        .request(
            "/api/local/provider",
            Some(json!({
                "kind": "deepseek-key", "apiKey": "private-value",
            })),
        )
        .await;
    assert_eq!(configured.status, 200);
    let chat = node
        .request(
            "/api/local/doctor/chat",
            Some(json!({"message": "Inspecione o nó."})),
        )
        .await;
    assert_eq!(chat.status, 502);
    assert!(chat.json().get("reply").is_none());
    assert_eq!(calls.load(Ordering::Relaxed), 5);
    upstream.abort();
}

#[test]
fn acp_discovery_falls_back_to_user_local_bin_dirs_when_path_omits_them() {
    let scratch = Scratch::new();
    let local_bin = scratch.0.join(".local/bin");
    let npm_bin = scratch.0.join(".npm-global/bin");
    fs::create_dir_all(&local_bin).unwrap();
    fs::create_dir_all(&npm_bin).unwrap();

    let claude = local_bin.join("claude");
    fs::write(&claude, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&claude, fs::Permissions::from_mode(0o755)).unwrap();

    let codex = npm_bin.join("codex");
    fs::write(&codex, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&codex, fs::Permissions::from_mode(0o755)).unwrap();

    let non_exec = local_bin.join("not-exec");
    fs::write(&non_exec, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();

    let local = LocalOnboard {
        node_name: "test-node".into(),
        state_dir: scratch.0.clone(),
        incus_socket: Some(scratch.0.join("incus.sock")),
        has_managed_services: Box::new(|| false),
        service_facts: Box::new(|| None),
        provider_path: Some(std::ffi::OsString::from("/nonexistent-path")),
        provider_home: Some(scratch.0.clone()),
        deepseek: DeepSeek::new("http://localhost:1"),
        transfers: Vec::new(),
        link_config: arca_link::Config::default(),
        managed_link: Mutex::new(None),
        fleet: None,
    };
    assert_eq!(local.executable("claude"), Some(claude));
    assert_eq!(local.executable("codex"), Some(codex));
    assert_eq!(local.executable("not-exec"), None);

    // Explicit PATH entry takes precedence over fallback user-local bin dirs.
    let override_dir = scratch.0.join("path-override");
    fs::create_dir_all(&override_dir).unwrap();
    let path_claude = override_dir.join("claude");
    fs::write(&path_claude, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&path_claude, fs::Permissions::from_mode(0o755)).unwrap();
    let with_override = LocalOnboard {
        provider_path: Some(override_dir.as_os_str().to_owned()),
        ..local
    };
    assert_eq!(with_override.executable("claude"), Some(path_claude));

    // Relative HOME is ignored for executable discovery.
    let relative_home = LocalOnboard {
        provider_path: None,
        provider_home: Some(PathBuf::from("relative-home")),
        ..with_override
    };
    assert_eq!(relative_home.executable("claude"), None);
}

#[tokio::test]
async fn deepseek_accepts_empty_tool_arguments_and_rejects_unexpected_ones() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let router = Router::new()
        .route("/models", get(|| async { StatusCode::OK }))
        .route(
            "/chat/completions",
            post({
                let calls = calls.clone();
                move |Json(body): Json<Value>| {
                    let round = calls.fetch_add(1, Ordering::Relaxed);
                    async move {
                        match round {
                            0 => Json(json!({"choices": [{"message": {
                                "role": "assistant", "content": null, "tool_calls": [
                                    {
                                        "id": "call-empty", "type": "function",
                                        "function": {"name": "node_status", "arguments": ""}
                                    },
                                    {
                                        "id": "call-bad", "type": "function",
                                        "function": {"name": "node_status", "arguments": "{\"unexpected\":1}"}
                                    }
                                ]
                            }}]})),
                            _ => {
                                let tool_messages: Vec<&Value> = body["messages"]
                                    .as_array()
                                    .unwrap()
                                    .iter()
                                    .filter(|msg| msg["role"] == "tool")
                                    .collect();
                                assert_eq!(tool_messages.len(), 2);
                                let ok_payload: Value = serde_json::from_str(
                                    tool_messages[0]["content"].as_str().unwrap(),
                                )
                                .unwrap();
                                assert_eq!(ok_payload["node"], "test-node");
                                let err_payload: Value = serde_json::from_str(
                                    tool_messages[1]["content"].as_str().unwrap(),
                                )
                                .unwrap();
                                assert_eq!(
                                    err_payload["error"],
                                    "Ferramenta ou argumentos inválidos."
                                );
                                Json(json!({"choices": [{"message": {
                                    "role": "assistant", "content": "Nó inspecionado com sucesso."
                                }}]}))
                            }
                        }
                    }
                }
            }),
        );
    let (base, upstream) = deepseek_stub(router).await;
    let node = Fixture::with_deepseek(&base).await;
    assert_eq!(
        node.request(
            "/api/local/provider",
            Some(json!({"kind": "deepseek-key", "apiKey": "private-value"})),
        )
        .await
        .status,
        200
    );
    let chat = node
        .request(
            "/api/local/doctor/chat",
            Some(json!({"message": "Como está o nó?"})),
        )
        .await;
    assert_eq!(chat.status, 200);
    assert_eq!(chat.json()["reply"], "Nó inspecionado com sucesso.");
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    upstream.abort();
}
