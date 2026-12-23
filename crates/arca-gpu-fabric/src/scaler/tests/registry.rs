//! Registered slots, model-aware routing and canary eviction.
use super::*;
use crate::budget::Time;
use axum::{Extension, extract::ConnectInfo};
use std::net::SocketAddr;

const SLOTS: &str = "/_arca/fabric/slots";

struct Backend {
    url: String,
    healthy: AtomicBool,
    probes: AtomicUsize,
}

// An inference server that answers real requests with its own name.
async fn backend(name: &'static str, models: &'static [&'static str]) -> Arc<Backend> {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let state = Arc::new(Backend {
        url: format!("http://{}", socket.local_addr().unwrap()),
        healthy: AtomicBool::new(true),
        probes: AtomicUsize::new(0),
    });
    let (health, infer) = (state.clone(), state.clone());
    let code = |ok| {
        if ok {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        }
    };
    let app = Router::new()
        .route(
            "/health",
            get(move || {
                let ok = health.healthy.load(SeqCst);
                async move { code(ok) }
            }),
        )
        .route(
            "/v1/models",
            get(move || async move {
                let data: Vec<_> = models.iter().map(|id| json!({"id":id})).collect();
                Json(json!({"data":data}))
            }),
        )
        .route(
            "/v1/chat/completions",
            post(move |Json(body): Json<Value>| {
                let ok = infer.healthy.load(SeqCst);
                let probe = body["messages"][0]["content"] == "ping";
                infer.probes.fetch_add(usize::from(probe), SeqCst);
                async move {
                    let reply = json!({"choices":[{"message":{"content":name}}]});
                    (code(ok), Json(reply))
                }
            }),
        )
        .route(
            "/v1/audio/transcriptions",
            post(move || async move { name }),
        )
        .route(
            "/v1/embeddings",
            post(move || async move { Json(json!({"data":[{"embedding":[0.5]}]})) }),
        );
    tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
    state
}

async fn gateway(f: &Arc<Fabric>, peer: &str) -> String {
    let peer = ConnectInfo(peer.parse::<SocketAddr>().unwrap());
    server(inference_router(f.clone(), true).layer(Extension(peer))).await
}

async fn sweep(f: &Fabric) {
    for target in f.due_canaries() {
        f.canary(target).await;
    }
}

fn slot(id: &str, endpoint: &str, models: &[&str]) -> Value {
    json!({"slot_id":id,"endpoint":endpoint,"models":models,"tier":"tier1","lease_ttl_s":600})
}

fn register(f: &Fabric, slot: &Value) -> Value {
    match f.register(serde_json::from_value(slot.clone()).unwrap()) {
        Ok((_, slot)) => slot,
        Err(RegistryError::Invalid(e) | RegistryError::Conflict(e)) => panic!("{e}: {slot}"),
    }
}

async fn chat(url: &str, model: &str) -> (StatusCode, String) {
    let client = Client::builder().no_proxy().build().unwrap();
    let response = client
        .post(format!("{url}/v1/chat/completions"))
        .json(&json!({"model":model,"messages":[]}))
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body: Value = response.json().await.unwrap_or_default();
    let name = &body["choices"][0]["message"]["content"];
    (status, name.as_str().unwrap_or_default().to_owned())
}

async fn listed(f: &Fabric, url: &str) -> Vec<String> {
    let response = f.upstream.get(format!("{url}/v1/models")).send().await;
    let body: Value = response.unwrap().json().await.unwrap();
    let ids = body["data"].as_array().unwrap().iter();
    ids.map(|m| m["id"].as_str().unwrap().to_owned()).collect()
}

fn telemetry(f: &Fabric, id: &str) -> Value {
    let status = f.status();
    let slots = status["slots"].as_array().unwrap();
    let found = slots.iter().find(|s| s["slot_id"] == id);
    found.cloned().unwrap_or_default()
}

async fn idle_fabric(dir: &Scratch, floor: &str) -> Arc<Fabric> {
    fabric(dir, floor, mock(floor), json!({"dailyBudgetUsd":10}), None).await
}

#[tokio::test]
async fn control_api_registers_renews_and_removes_loopback_slots() {
    let dir = Scratch::new();
    let floor = backend("floor", &["floor"]).await;
    let gpu = backend("gpu", &["chat-b", "chat-a"]).await;
    let f = idle_fabric(&dir, &floor.url).await;
    let url = gateway(&f, "127.0.0.1:9").await;
    let post = |body: Value| f.upstream.post(format!("{url}{SLOTS}")).json(&body).send();

    let mut body = slot("gpu-a", &gpu.url, &["chat-b", "chat-a"]);
    body["tags"] = json!(["spot"]);
    body["weight"] = json!(3);
    let created = post(body.clone()).await.unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let created: Value = created.json().await.unwrap();
    assert_eq!(created["healthy"], false);
    assert_eq!(created["endpoint"], gpu.url);
    assert_eq!(listed(&f, &url).await, ["floor"]);
    assert_eq!(
        chat(&url, "chat-a").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );

    sweep(&f).await;
    assert_eq!(gpu.probes.load(SeqCst), 2);
    assert_eq!(listed(&f, &url).await, ["chat-a", "chat-b", "floor"]);
    for (model, name) in [("chat-a", "gpu"), ("chat-b", "gpu"), ("floor", "floor")] {
        assert_eq!(chat(&url, model).await, (StatusCode::OK, name.to_owned()));
    }
    // Registered traffic must not wake a paid rental.
    assert_eq!(f.status()["generation"], 0);

    // A heartbeat renews the lease, caps its length and keeps the verification.
    elapsed(300).await;
    body["lease_ttl_s"] = json!(1_000_000);
    let renewed = post(body.clone()).await.unwrap();
    assert_eq!(renewed.status(), StatusCode::OK);
    let renewed: Value = renewed.json().await.unwrap();
    assert_eq!(renewed["lease_ttl_s"], 3600);
    assert_eq!(renewed["healthy"], true);
    let expiry = |v: &Value| v["lease_expires_utc"].as_str().unwrap().parse::<Time>();
    let extended = expiry(&renewed).unwrap() - expiry(&created).unwrap();
    assert!((3299..=3302).contains(&extended.num_seconds()));

    let list: Value = f
        .upstream
        .get(format!("{url}{SLOTS}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["slots"].as_array().unwrap().len(), 1);
    assert_eq!(list["slots"][0]["tags"], json!(["spot"]));
    assert_eq!(list["slots"][0]["weight"], 3);

    // A new endpoint must pass a canary before it receives traffic.
    body["endpoint"] = json!(floor.url);
    assert_eq!(post(body).await.unwrap().status(), StatusCode::OK);
    assert_eq!(listed(&f, &url).await, ["floor"]);

    let remove = || f.upstream.delete(format!("{url}{SLOTS}/gpu-a")).send();
    assert_eq!(remove().await.unwrap().status(), StatusCode::NO_CONTENT);
    assert_eq!(remove().await.unwrap().status(), StatusCode::NOT_FOUND);
    assert!(telemetry(&f, "gpu-a").is_null());
}

#[tokio::test]
async fn control_api_refuses_remote_or_unknown_peers() {
    let dir = Scratch::new();
    let floor = backend("floor", &["floor"]).await;
    let f = idle_fabric(&dir, &floor.url).await;
    let body = slot("gpu-a", &floor.url, &["floor"]);
    for url in [
        gateway(&f, "192.0.2.1:9").await,
        gateway(&f, "[::ffff:192.0.2.1]:9").await,
        server(inference_router(f.clone(), true)).await,
    ] {
        let slots = format!("{url}{SLOTS}");
        for request in [
            f.upstream.get(&slots),
            f.upstream.post(&slots).json(&body),
            f.upstream.delete(format!("{slots}/gpu-a")),
        ] {
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
    }
    // A separate admin listener takes the control API off the inference listener.
    let public = server(inference_router(f.clone(), false)).await;
    let response = f
        .upstream
        .post(format!("{public}{SLOTS}"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    for peer in ["[::1]:9", "[::ffff:127.0.0.1]:9"] {
        let url = gateway(&f, peer).await;
        let response = f.upstream.get(format!("{url}{SLOTS}")).send().await;
        assert_eq!(response.unwrap().status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn registration_validates_every_field_and_bounds_the_registry() {
    let dir = Scratch::new();
    let floor = backend("floor", &["floor"]).await;
    let f = idle_fabric(&dir, &floor.url).await;
    let accepted = |slot: &Value| {
        serde_json::from_value(slot.clone()).is_ok_and(|slot| f.register(slot).is_ok())
    };
    let good = slot("gpu-a", "https://gpu.example:8443/base", &["org/model:tag"]);
    assert!(accepted(&good));
    let many: Vec<_> = (0..17).map(|n| format!("m{n}")).collect();
    for (field, value) in [
        ("slot_id", json!("")),
        ("slot_id", json!("a/b")),
        ("slot_id", json!("a".repeat(129))),
        ("slot_id", json!("tier0")),
        ("slot_id", json!("rental")),
        ("endpoint", json!("")),
        ("endpoint", json!("ftp://gpu.example")),
        ("endpoint", json!("http://")),
        ("endpoint", json!("http://gpu.example:0")),
        ("endpoint", json!("http://gpu.example:99999")),
        ("endpoint", json!("http://user:pass@gpu.example")),
        ("endpoint", json!("http://gpu.example/?key=1")),
        ("endpoint", json!("http://gpu.exa\nmple")),
        ("endpoint", json!(" http://gpu.example")),
        (
            "endpoint",
            json!(format!("http://gpu.example/{}", "a".repeat(512))),
        ),
        ("models", json!([])),
        ("models", json!([""])),
        ("models", json!(["a", "a"])),
        ("models", json!(["a\u{7}"])),
        ("models", json!(["a".repeat(129)])),
        ("models", json!(many)),
        ("tier", json!("tier9")),
        ("lease_ttl_s", json!(0)),
        ("lease_ttl_s", json!(-1)),
        ("weight", json!(0)),
        ("weight", json!(101)),
        ("tags", json!(["bearer-abc"])),
        ("tags", json!(many)),
        ("canary", json!("none")),
        ("unknown", json!(1)),
    ] {
        let mut bad = good.clone();
        bad[field] = value.clone();
        assert!(!accepted(&bad), "{field}: {value}");
    }
    for required in ["slot_id", "endpoint", "models", "tier", "lease_ttl_s"] {
        let mut bad = good.clone();
        bad.as_object_mut().unwrap().remove(required);
        assert!(!accepted(&bad), "{required}");
    }
    for n in 1..64 {
        assert!(accepted(&slot(&format!("gpu-{n}"), &floor.url, &["m"])));
    }
    assert!(!accepted(&slot("gpu-over", &floor.url, &["m"])));
    assert!(accepted(&good)); // Renewal needs no free place.
    elapsed(601).await;
    assert!(accepted(&slot("gpu-over", &floor.url, &["m"])));
    assert_eq!(f.registrations()["slots"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn registration_refuses_this_gateway_as_its_own_backend() {
    let dir = Scratch::new();
    let config = |listen: &str, admin: Value| {
        serde_json::from_value::<Config>(json!({"listen":listen,"adminListen":admin,
            "receiptsPath":dir.0.join("journal"),
            "tier0":{"provider":"owned","endpoint":"http://127.0.0.1:7000"},
            "tier1":mock("http://127.0.0.1:7001")}))
        .unwrap()
    };
    let accepted = |f: &Fabric, endpoint: &str| {
        let slot = slot("gpu-a", endpoint, &["m"]);
        f.register(serde_json::from_value(slot).unwrap()).is_ok()
    };
    let f = Fabric::new(config("0.0.0.0:7002", json!("127.0.0.1:7003"))).unwrap();
    for endpoint in [
        "http://127.0.0.1:7002",
        "http://localhost:7002/v1",
        "http://0.0.0.0:7002",
        "http://[::1]:7002",
        "http://127.0.0.1:7003",
    ] {
        assert!(!accepted(&f, endpoint), "{endpoint}");
    }
    assert!(accepted(&f, "http://127.0.0.1:7004"));
    assert!(accepted(&f, "http://192.0.2.1:7002"));
}

#[tokio::test]
async fn expired_registrations_leave_routing_without_a_sweep() {
    let dir = Scratch::new();
    let floor = backend("floor", &["floor"]).await;
    let gpu = backend("gpu", &["chat"]).await;
    let f = idle_fabric(&dir, &floor.url).await;
    let mut body = slot("gpu-a", &gpu.url, &["chat"]);
    body["lease_ttl_s"] = json!(30);
    register(&f, &body);
    sweep(&f).await;
    let stream = f.route(Some("chat"), false).unwrap();
    assert_eq!(stream.endpoint(), gpu.url);
    assert_eq!(telemetry(&f, "gpu-a")["active_streams"], 1);
    assert_eq!(f.status()["active_streams"], 1);
    elapsed(31).await;
    assert!(!f.models().contains("chat"));
    assert!(telemetry(&f, "gpu-a").is_null());
    assert_eq!(f.registrations(), json!({"slots":[]}));
    assert!(f.route(Some("chat"), false).unwrap().floor());
    drop(stream);
    sweep(&f).await;
    assert_eq!(events(&f.status(), "slot_lease_expired").len(), 1);
    // A probe that started before the expiry cannot revive the slot.
    register(&f, &body);
    let stale = f.due_canaries();
    assert!(f.deregister("gpu-a"));
    register(&f, &body);
    for target in stale {
        f.canary(target).await;
    }
    assert_eq!(telemetry(&f, "gpu-a")["healthy"], false);
}

#[tokio::test]
async fn consecutive_canary_failures_evict_until_a_clean_pass() {
    let dir = Scratch::new();
    let floor = backend("floor", &["floor"]).await;
    let gpu = backend("gpu", &["chat"]).await;
    let f = idle_fabric(&dir, &floor.url).await;
    let url = gateway(&f, "127.0.0.1:9").await;
    register(&f, &slot("gpu-a", &gpu.url, &["chat"]));
    sweep(&f).await;
    sweep(&f).await;
    assert_eq!(gpu.probes.load(SeqCst), 1); // Once per interval.
    elapsed(59).await;
    sweep(&f).await;
    assert_eq!(gpu.probes.load(SeqCst), 1);

    gpu.healthy.store(false, SeqCst);
    elapsed(2).await;
    sweep(&f).await;
    let slot = telemetry(&f, "gpu-a");
    assert_eq!(
        (&slot["healthy"], &slot["evicted"]),
        (&json!(true), &json!(false))
    );
    assert_eq!(slot["consecutive_failures"], 1);
    elapsed(5).await;
    sweep(&f).await;
    let slot = telemetry(&f, "gpu-a");
    assert_eq!(
        (&slot["healthy"], &slot["evicted"]),
        (&json!(false), &json!(true))
    );
    assert_eq!(listed(&f, &url).await, ["floor"]);
    assert_eq!(chat(&url, "chat").await.0, StatusCode::SERVICE_UNAVAILABLE);
    let receipt = events(&f.status(), "slot_canary_evicted")[0].clone();
    assert_eq!(receipt["slot_id"], "gpu-a");
    assert_eq!(receipt["consecutive_failures"], 2);

    // A heartbeat alone does not restore the slot, and repeated failures stay quiet.
    register(&f, &super::registry::slot("gpu-a", &gpu.url, &["chat"]));
    elapsed(5).await;
    sweep(&f).await;
    assert_eq!(telemetry(&f, "gpu-a")["evicted"], true);
    assert_eq!(events(&f.status(), "slot_canary_evicted").len(), 1);

    gpu.healthy.store(true, SeqCst);
    elapsed(5).await;
    sweep(&f).await;
    assert_eq!(listed(&f, &url).await, ["chat", "floor"]);
    assert_eq!(chat(&url, "chat").await.1, "gpu");
    assert_eq!(events(&f.status(), "slot_recovered").len(), 1);
    let slot = telemetry(&f, "gpu-a");
    assert_eq!(slot["consecutive_failures"], 0);
    assert!(slot["last_canary_ok_utc"].is_string());
    assert!(slot["last_canary_latency_ms"].is_u64());
}

#[tokio::test]
async fn canary_covers_every_model_with_the_registered_check() {
    let dir = Scratch::new();
    let floor = backend("floor", &["floor"]).await;
    let gpu = backend("gpu", &["embed", "speech"]).await;
    let f = idle_fabric(&dir, &floor.url).await;
    for (id, models, check) in [
        ("embeddings", &["embed"][..], "embeddings"),
        ("audio", &["speech"], "models"),
        ("partial", &["embed", "absent"], "models"),
    ] {
        let mut body = slot(id, &gpu.url, models);
        body["canary"] = json!(check);
        register(&f, &body);
    }
    sweep(&f).await;
    assert_eq!(gpu.probes.load(SeqCst), 0);
    assert_eq!(telemetry(&f, "embeddings")["healthy"], true);
    assert_eq!(telemetry(&f, "audio")["healthy"], true);
    assert_eq!(telemetry(&f, "partial")["healthy"], false);
}

#[tokio::test]
async fn routing_prefers_the_lowest_tier_then_weighted_load() {
    let dir = Scratch::new();
    let floor = backend("floor", &["floor"]).await;
    let (a, b, c) = (
        backend("a", &["chat"]).await,
        backend("b", &["chat"]).await,
        backend("c", &["chat"]).await,
    );
    let f = idle_fabric(&dir, &floor.url).await;
    for (id, backend, tier, weight) in [
        ("a", &a, "tier1", 1),
        ("b", &b, "tier1", 3),
        ("c", &c, "fallback", 100),
    ] {
        let mut body = slot(id, &backend.url, &["chat"]);
        body["tier"] = json!(tier);
        body["weight"] = json!(weight);
        register(&f, &body);
    }
    sweep(&f).await;
    let streams: Vec<_> = (0..8)
        .map(|_| f.route(Some("chat"), false).unwrap())
        .collect();
    let count = |url: &str| streams.iter().filter(|s| s.endpoint() == url).count();
    assert_eq!((count(&a.url), count(&b.url), count(&c.url)), (2, 6, 0));
    assert_eq!(telemetry(&f, "b")["active_streams"], 6);
    drop(streams);
    assert_eq!(telemetry(&f, "b")["active_streams"], 0);
    f.deregister("a");
    f.deregister("b");
    assert_eq!(f.route(Some("chat"), false).unwrap().endpoint(), c.url);
}

#[tokio::test]
async fn static_burst_model_still_wakes_while_a_registered_slot_serves() {
    let dir = Scratch::new();
    let floor = backend("floor", &["floor"]).await;
    let burst = backend("burst", &["large"]).await;
    let gpu = backend("gpu", &["large"]).await;
    let mut rental = mock(&burst.url);
    rental["model"] = json!("large");
    rental["canary"] = json!(true);
    let policy = json!({"dailyBudgetUsd":10,"tier0Slots":1});
    let f = fabric(&dir, &floor.url, rental, policy, None).await;
    let url = gateway(&f, "127.0.0.1:9").await;

    // A saturated floor cannot overflow to a rental that serves another model.
    let held = f.route(Some("floor"), false).unwrap();
    let queued = f.route(Some("floor"), true).unwrap();
    assert!(queued.floor() && !queued.burst_eligible);
    drop((held, queued));
    assert_eq!(f.status()["generation"], 0);

    // The floor does not declare this model, so the caller waits for the rental.
    let refused = chat(&url, "large").await;
    assert_eq!(refused, (StatusCode::SERVICE_UNAVAILABLE, String::new()));
    assert_eq!(f.status()["generation"], 1);
    register(&f, &slot("gpu-a", &gpu.url, &["large"]));
    sweep(&f).await;
    assert_eq!(chat(&url, "large").await.1, "gpu");
    step(&f, false).await;
    step(&f, false).await;
    assert_eq!(f.status()["tier1"]["state"], "ready");
    assert_eq!(chat(&url, "large").await.1, "burst");
    assert_eq!(chat(&url, "floor").await.1, "floor");
    assert_eq!(listed(&f, &url).await, ["floor", "large"]);
    let rental = telemetry(&f, "rental");
    assert_eq!(rental["healthy"], true);
    assert_eq!(rental["estimated_dph_usd"], 1.25);
    assert!(rental["lease_expires_utc"].is_string());

    // The burst slot fails inference but still passes its health check.
    f.deregister("gpu-a");
    sweep(&f).await;
    burst.healthy.store(false, SeqCst);
    for _ in 0..2 {
        elapsed(61).await;
        sweep(&f).await;
    }
    assert_eq!(listed(&f, &url).await, ["floor"]);
    // The floor declares another model, so it must not answer for this one.
    let refused = chat(&url, "large").await;
    assert_eq!(refused, (StatusCode::SERVICE_UNAVAILABLE, String::new()));
    assert_eq!(telemetry(&f, "rental")["evicted"], true);
    assert_eq!(
        events(&f.status(), "slot_canary_evicted")[0]["slot_id"],
        "rental"
    );
    assert_clean(&f.status());
}

#[tokio::test]
async fn evicted_floor_fails_over_to_a_registered_slot_or_reports_unavailable() {
    let dir = Scratch::new();
    let floor = backend("floor", &["floor"]).await;
    let gpu = backend("gpu", &["floor"]).await;
    let f = idle_fabric(&dir, &floor.url).await;
    let url = gateway(&f, "127.0.0.1:9").await;
    register(&f, &slot("gpu-a", &gpu.url, &["floor"]));
    sweep(&f).await;
    assert_eq!(chat(&url, "floor").await.1, "floor");
    assert_eq!(listed(&f, &url).await, ["floor"]); // Both slots serve it.
    floor.healthy.store(false, SeqCst);
    elapsed(61).await;
    sweep(&f).await;
    assert_eq!(telemetry(&f, "tier0")["evicted"], false);
    elapsed(6).await;
    sweep(&f).await;
    assert_eq!(telemetry(&f, "tier0")["evicted"], true);
    assert!(!f.ready());
    assert_eq!(chat(&url, "floor").await.1, "gpu");
    f.deregister("gpu-a");
    assert_eq!(chat(&url, "floor").await.0, StatusCode::SERVICE_UNAVAILABLE);
    assert!(listed(&f, &url).await.is_empty());
    floor.healthy.store(true, SeqCst);
    elapsed(6).await;
    sweep(&f).await;
    assert_eq!(chat(&url, "floor").await.1, "floor");
}

#[tokio::test]
async fn audio_requests_route_by_the_model_in_json_or_form_bodies() {
    let dir = Scratch::new();
    let floor = backend("floor", &["floor"]).await;
    let gpu = backend("gpu", &["speech"]).await;
    let f = idle_fabric(&dir, &floor.url).await;
    let url = gateway(&f, "127.0.0.1:9").await;
    let mut body = slot("gpu-a", &gpu.url, &["speech"]);
    body["canary"] = json!("models");
    register(&f, &body);
    sweep(&f).await;
    let form = |model: &str| {
        format!(
            "--edge\r\nContent-Disposition: form-data; name=\"file\"; filename=\"model\"\r\n\
             Content-Type: audio/wav\r\n\r\n\0\r\n\r\nspeech\r\n--edge\r\n\
             content-disposition: form-data; name=\"model\"\r\n\r\n{model}\r\n--edge--\r\n"
        )
    };
    let multipart = "multipart/form-data; boundary=\"edge\"";
    for (content_type, body, name) in [
        (multipart, form("speech"), "gpu"),
        (multipart, form("other"), "floor"),
        (
            "multipart/form-data; boundary=absent",
            form("speech"),
            "floor",
        ),
        ("multipart/form-data", form("speech"), "floor"),
        (multipart, "--edge\r\ntruncated".into(), "floor"),
        (
            "application/json",
            json!({"model":"speech"}).to_string(),
            "gpu",
        ),
        ("application/json", "broken".into(), "floor"),
    ] {
        let response = f
            .upstream
            .post(format!("{url}/v1/audio/transcriptions"))
            .header(header::CONTENT_TYPE, content_type)
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.text().await.unwrap(),
            name,
            "{content_type}: {body}"
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn unreachable_backend_fails_within_the_connect_timeout() {
    // A full accept queue drops new connections, like a host that went dark.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let addr = listener.local_addr().unwrap();
    let mut queued = Vec::new();
    for _ in 0..8 {
        let connect = tokio::net::TcpStream::connect(addr);
        match tokio::time::timeout(Duration::from_millis(200), connect).await {
            Ok(stream) => queued.push(stream.unwrap()),
            Err(_) => break,
        }
    }
    let dir = Scratch::new();
    let floor = ok_server().await;
    let f = idle_fabric(&dir, &floor).await;
    register(&f, &slot("dark", &format!("http://{addr}"), &["chat"]));
    let started = std::time::Instant::now();
    sweep(&f).await;
    assert!(started.elapsed() < Duration::from_millis(3500));
    assert_eq!(telemetry(&f, "dark")["consecutive_failures"], 1);

    // Make the dark slot the floor to send a real request through the gateway.
    let dir = Scratch::new();
    let f = idle_fabric(&dir, &format!("http://{addr}")).await;
    let url = gateway(&f, "127.0.0.1:9").await;
    let started = std::time::Instant::now();
    assert_eq!(chat(&url, "floor").await.0, StatusCode::BAD_GATEWAY);
    assert!(started.elapsed() >= Duration::from_millis(1500));
    assert!(started.elapsed() < Duration::from_millis(3500));
}

#[tokio::test]
async fn connect_timeout_spares_a_slow_stream() {
    let floor = server(
        Router::new()
            .route("/health", get(|| async { StatusCode::OK }))
            .route(
                "/v1/chat/completions",
                post(|| async {
                    let chunks = futures_util::stream::unfold(0, |n| async move {
                        if n == 2 {
                            return None;
                        }
                        tokio::time::sleep(Duration::from_millis(2300)).await;
                        Some((Ok::<_, Infallible>(Bytes::from_static(b"chunk")), n + 1))
                    });
                    Body::from_stream(chunks)
                }),
            ),
    )
    .await;
    let dir = Scratch::new();
    let f = idle_fabric(&dir, &floor).await;
    let url = gateway(&f, "127.0.0.1:9").await;
    let body = turn(&f.upstream, &url).await.text().await.unwrap();
    assert_eq!(body, "chunkchunk");
}

#[tokio::test]
async fn canary_loop_probes_new_slots_past_a_stalled_one() {
    let dir = Scratch::new();
    let floor = backend("floor", &["floor"]).await;
    let gpu = backend("gpu", &["chat"]).await;
    let stalled = server(Router::new().fallback(std::future::pending::<StatusCode>)).await;
    let policy = json!({"dailyBudgetUsd":10,"canaryIntervalS":1});
    let f = fabric(&dir, &floor.url, mock(&floor.url), policy, None).await;
    let worker = tokio::spawn(f.clone().canaries());
    register(&f, &slot("a-stalled", &stalled, &["chat"]));
    tokio::time::sleep(Duration::from_millis(50)).await;
    register(&f, &slot("gpu-a", &gpu.url, &["chat"]));
    tokio::time::timeout(Duration::from_secs(4), async {
        while gpu.probes.load(SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(telemetry(&f, "gpu-a")["healthy"], true);
    assert_eq!(telemetry(&f, "a-stalled")["consecutive_failures"], 0);
    worker.abort();
}

#[test]
fn canary_interval_is_bounded() {
    for (interval, valid) in [(0, false), (1, true), (3600, true), (3601, false)] {
        let cfg: Config = serde_json::from_value(json!({"listen":"127.0.0.1:0",
            "receiptsPath":"receipts","tier0":{"provider":"owned","endpoint":"http://127.0.0.1"},
            "tier1":mock("http://127.0.0.1"),"policy":{"canaryIntervalS":interval}}))
        .unwrap();
        assert_eq!(cfg.validate_service().is_ok(), valid);
    }
}
