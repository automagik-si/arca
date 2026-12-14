use super::*;
use arca_provider::compute_profile::ComputeProfileId;
use axum::{Extension, http::HeaderMap};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::atomic::AtomicU16,
};

const CHAT: &str = "/v1/chat/completions";
const SLOTS: &str = "/_arca/fabric/slots";
type Hits = Arc<Mutex<Vec<&'static str>>>;

struct Backend {
    url: String,
    status: Arc<AtomicU16>,
}

async fn backend(name: &'static str, code: u16, hits: &Hits) -> Backend {
    let status = Arc::new(AtomicU16::new(code));
    let reply = status.clone();
    let log = hits.clone();
    let app = Router::new()
        .route("/health", get(|| async { "ok" }))
        .route(
            "/v1/models",
            get(|| async { Json(json!({"data":[{"id":"shared"},{"id":"extra"}]})) }),
        )
        .route(
            CHAT,
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                log.lock().unwrap().push(name);
                let code = reply.load(SeqCst);
                async move {
                    assert_eq!(body["model"], "shared");
                    for key in [
                        "x-arca-tier",
                        "x-arca-profile",
                        "x-arca-custody",
                        "x-arca-country",
                    ] {
                        assert!(!headers.contains_key(key));
                    }
                    (StatusCode::from_u16(code).unwrap(), name)
                }
            }),
        );
    Backend {
        url: server(app).await,
        status,
    }
}

fn config(dir: &Scratch, floor: &str, burst: &str) -> Value {
    let addr = |port| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    json!({
        "listen":addr(1), "adminListen":addr(2),
        "profileListeners":[{"listen":addr(3),"profile":"br_sovereign_prod"},{"listen":addr(4),"profile":"dev_eval_cheap"}],
        "receiptsPath":dir.0.join("journal"),
        "tier0":{"provider":"owned","endpoint":floor,"country":"BR","model":"shared"},
        "tier1":{"provider":"mock","instanceId":"burst","mockRunning":true,"endpoint":burst,"model":"shared"}
    })
}

fn registration(id: &str, endpoint: &str, tier: &str) -> Value {
    json!({"slot_id":id,"endpoint":endpoint,"models":["shared","extra"],"tier":tier,
        "canary":"models","lease_ttl_s":600})
}

fn request(client: &Client, url: &str) -> reqwest::RequestBuilder {
    client
        .post(format!("{url}{CHAT}"))
        .header("x-arca-custody", "synthetic_only")
        .header("x-arca-profile", "dev_eval_cheap")
        .header("x-arca-country", "US")
        .header("x-arca-tier", "1")
        .json(&json!({"model":"shared"}))
}

#[tokio::test]
async fn static_postures_listeners_and_policy_are_validated() {
    let dir = Scratch::new();
    let url = ok_server().await;
    let base = config(&dir, &url, &url);
    let parse = |v| serde_json::from_value::<Config>(v).unwrap();
    let cfg = parse(base.clone());
    cfg.validate().unwrap();
    assert_eq!(cfg.policy.circuit_breaker_base_s, 30);
    assert_eq!(cfg.policy.circuit_breaker_max_s, 90);
    assert_eq!(cfg.policy.max_pre_first_byte_attempts, 3);
    for field in [
        "circuitBreakerBaseS",
        "circuitBreakerMaxS",
        "maxPreFirstByteAttempts",
    ] {
        let mut bad = base.clone();
        bad["policy"][field] = json!(0);
        assert_eq!(parse(bad).validate(), Err("invalid GPU fabric policy"));
    }
    for addr in [
        &base["listen"],
        &base["adminListen"],
        &base["profileListeners"][0]["listen"],
    ] {
        let mut bad = base.clone();
        bad["profileListeners"][1]["listen"] = addr.clone();
        assert_eq!(
            parse(bad).validate(),
            Err("profile listeners require distinct addresses")
        );
    }
    for provider in ["vast", "verda", "cloudRun"] {
        let mut v = base.clone();
        v["tier1"] = json!({"provider":provider,"instanceId":"burst","endpoint":url,"dphUsd":1,"custody":"enterprise_dpa"});
        if provider == "cloudRun" {
            assert_eq!(
                parse(v.clone()).validate(),
                Err("enterprise_dpa requires verified dpa")
            );
            v["tier1"]["dpaVerified"] = json!(true);
            parse(v).validate().unwrap();
        } else {
            assert_eq!(
                parse(v.clone()).validate(),
                Err("custody exceeds connector ceiling")
            );
            v["tier1"]["connector"] = json!("owner");
            assert_eq!(
                parse(v).validate(),
                Err("custody exceeds connector ceiling")
            );
        }
    }
    for key in ["tier0", "fallback"] {
        let mut bad = base.clone();
        bad[key] = base["tier0"].clone();
        bad[key]["connector"] = json!("notebook");
        assert_eq!(
            parse(bad).validate(),
            Err("custody exceeds connector ceiling")
        );
    }
}

async fn free_listener() -> TcpListener {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap()
}

async fn list(client: &Client, url: &str) -> Value {
    client
        .get(format!("{url}/v1/models"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["data"]
        .clone()
}

#[tokio::test]
async fn sovereign_listener_never_spills_across_custody() {
    let dir = Scratch::new();
    let hits = Hits::default();
    let floor = backend("floor", 529, &hits).await;
    let burst = backend("burst", 200, &hits).await;
    let spare = backend("spare", 200, &hits).await;
    let notebook = backend("notebook", 200, &hits).await;
    let rental = backend("rental", 200, &hits).await;
    let foreign = backend("foreign", 200, &hits).await;
    let mut cfg = config(&dir, &floor.url, &burst.url);
    cfg["fallback"] = json!({"provider":"mock","instanceId":"spare","mockRunning":true,
        "endpoint":spare.url,"model":"shared","custody":"local_private","country":"US"});
    let sockets = [
        free_listener().await,
        free_listener().await,
        free_listener().await,
        free_listener().await,
    ];
    let [public, admin, br, dev] = sockets.each_ref().map(|s| s.local_addr().unwrap());
    cfg["listen"] = json!(public);
    cfg["adminListen"] = json!(admin);
    cfg["profileListeners"][0]["listen"] = json!(br);
    cfg["profileListeners"][1]["listen"] = json!(dev);
    let cfg = serde_json::from_value(cfg).unwrap();
    drop(sockets);
    let service = tokio::spawn(crate::serve(cfg));
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = Client::builder().no_proxy().build().unwrap();
    let slots = format!("http://{admin}{SLOTS}");
    let br = format!("http://{br}");
    let dev = format!("http://{dev}");
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            assert!(!service.is_finished());
            if client
                .get(format!("{br}/ready"))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        client
            .get(format!("{br}{SLOTS}"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    let post_slot = |body: Value| client.post(&slots).json(&body).send();
    for connector in ["notebook", "rental_gpu"] {
        for custody in ["enterprise_dpa", "local_private"] {
            let mut body = registration("invalid", &notebook.url, "tier0_5");
            body["connector"] = json!(connector);
            body["custody"] = json!(custody);
            assert_eq!(post_slot(body).await.unwrap().status(), 400);
        }
    }
    for listener in [&br, &dev] {
        assert_eq!(
            post_slot(registration("loop", listener, "tier1"))
                .await
                .unwrap()
                .status(),
            400
        );
    }
    let get_slots = || async {
        client
            .get(&slots)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["slots"]
            .clone()
    };
    assert_eq!(get_slots().await, json!([]));
    for (id, endpoint, tier, connector) in [
        ("book", &notebook.url, "tier0_5", "notebook"),
        ("rent", &rental.url, "tier1", "rental_gpu"),
        ("foreign", &foreign.url, "tier0", "owner"),
    ] {
        let mut body = registration(id, endpoint, tier);
        if id == "foreign" {
            body["connector"] = json!("owner");
            body["custody"] = json!("local_private");
        }
        body["country"] = json!("US");
        let response = post_slot(body).await.unwrap();
        assert_eq!(response.status(), 201);
        let slot: Value = response.json().await.unwrap();
        assert_eq!(slot["connector"], connector);
        assert_eq!(slot["country"], "US");
        if id != "foreign" {
            assert_eq!(slot["custody"], "synthetic_only");
        }
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let status: Value = client
                .get(format!("http://{admin}/_arca/fabric/status"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let slots = status["slots"].as_array().unwrap();
            if slots.len() == 6 && slots.iter().all(|slot| slot["healthy"] == true) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(list(&client, &dev).await.as_array().unwrap().len(), 2);
    assert_eq!(
        list(&client, &br).await,
        json!([{"id":"shared","object":"model"}])
    );
    let response = request(&client, &br).send().await.unwrap();
    assert_eq!(response.status(), 529);
    assert_eq!(list(&client, &br).await, json!([]));
    let response = request(&client, &br).send().await.unwrap();
    assert_eq!(response.status(), 503);
    assert_eq!(
        response.json::<Value>().await.unwrap()["error"],
        "no eligible backend serves this model for compute profile"
    );
    assert_eq!(*hits.lock().unwrap(), ["floor"]);
    service.abort();
    assert!(service.await.unwrap_err().is_cancelled());
}

async fn dev_gateway(cfg: Value) -> (Arc<Fabric>, String) {
    let cfg: Config = serde_json::from_value(cfg).unwrap();
    cfg.validate().unwrap();
    let f = Fabric::new(cfg).unwrap();
    f.initialize().await;
    for idx in 0..f.providers.len() {
        f.tick(idx, true).await.unwrap();
        assert!(f.lock().burst_available(idx));
    }
    let profile = ComputeProfile::builtin(ComputeProfileId::DevEvalCheap);
    let url = server(inference_router(f.clone(), false).layer(Extension(Arc::new(profile)))).await;
    (f, url)
}

async fn register_ready(f: &Fabric, body: Value) {
    assert!(f.register(serde_json::from_value(body).unwrap()).is_ok());
    for target in f.due_canaries() {
        f.canary(target).await;
    }
    assert!(
        f.registrations()["slots"]
            .as_array()
            .unwrap()
            .iter()
            .all(|slot| slot["healthy"] == true)
    );
}

#[tokio::test]
async fn spillover_skips_tripped_slots_then_recovers() {
    let dir = Scratch::new();
    let hits = Hits::default();
    let floor = backend("floor", 529, &hits).await;
    let book = backend("book", 503, &hits).await;
    let burst = backend("burst", 200, &hits).await;
    let spare = backend("spare", 200, &hits).await;
    let mut cfg = config(&dir, &floor.url, &burst.url);
    cfg["fallback"] = json!({"provider":"mock","instanceId":"spare","mockRunning":true,
        "endpoint":spare.url,"model":"shared"});
    cfg["policy"] =
        json!({"maxPreFirstByteAttempts":4,"circuitBreakerBaseS":10,"circuitBreakerMaxS":10});
    let (f, url) = dev_gateway(cfg).await;
    let slot = registration("book", &book.url, "tier0_5");
    register_ready(&f, slot.clone()).await;
    let send = || async {
        let response = request(&f.upstream, &url).send().await.unwrap();
        assert_eq!(response.status(), 200);
        response.text().await.unwrap()
    };
    assert_eq!(send().await, "burst");
    assert_eq!(*hits.lock().unwrap(), ["floor", "book", "burst"]);
    let status = f.status();
    assert_eq!(status["slots"][0]["custody"], "local_private");
    assert!(status["slots"][0]["tripped_until_utc"].is_string());
    assert_eq!(status["tier1"]["state"], "ready");
    let registered = &f.registrations()["slots"][0];
    assert_eq!(registered["slot_id"], "book");
    assert_eq!(registered["healthy"], true);
    assert!(registered["tripped_until_utc"].is_string());
    assert_eq!(
        list(&f.upstream, &url).await,
        json!([{"id":"shared","object":"model"}])
    );
    register_ready(&f, slot).await;
    floor.status.store(200, SeqCst);
    elapsed(5).await;
    assert_eq!(send().await, "burst");
    assert_eq!(*hits.lock().unwrap(), ["floor", "book", "burst", "burst"]);
    elapsed(6).await;
    assert_eq!(send().await, "floor");
    assert!(f.registrations()["slots"][0]["tripped_until_utc"].is_null());
    assert!(f.status()["slots"][0]["tripped_until_utc"].is_null());
    floor.status.store(529, SeqCst);
    burst.status.store(502, SeqCst);
    hits.lock().unwrap().clear();
    assert_eq!(send().await, "spare");
    assert_eq!(*hits.lock().unwrap(), ["floor", "book", "burst", "spare"]);
    assert_eq!(f.status()["tier1"]["state"], "ready");
}

#[tokio::test]
async fn dynamic_tiers_and_attempt_limit_preserve_the_last_status() {
    let dir = Scratch::new();
    let hits = Hits::default();
    let floor = backend("floor", 200, &hits).await;
    let mut cfg = config(&dir, &floor.url, &floor.url);
    cfg["tier0"]["model"] = json!("extra");
    cfg["tier1"]["model"] = json!("extra");
    let (f, url) = dev_gateway(cfg).await;
    for (id, tier, code) in [
        ("a", "fallback", 200),
        ("b", "tier1", 502),
        ("c", "tier0_5", 503),
        ("d", "tier0", 529),
    ] {
        let b = backend(id, code, &hits).await;
        register_ready(&f, registration(id, &b.url, tier)).await;
    }
    let send = || request(&f.upstream, &url).send();
    assert_eq!(send().await.unwrap().status(), 502);
    assert_eq!(*hits.lock().unwrap(), ["d", "c", "b"]);
    assert_eq!(send().await.unwrap().text().await.unwrap(), "a");
    assert_eq!(*hits.lock().unwrap(), ["d", "c", "b", "a"]);
}

#[tokio::test]
async fn non_retryable_status_and_body_pass_through() {
    let dir = Scratch::new();
    let hits = Hits::default();
    let floor = backend("floor", 200, &hits).await;
    let burst = backend("burst", 200, &hits).await;
    let (f, url) = dev_gateway(config(&dir, &floor.url, &burst.url)).await;
    for code in [400, 401, 422, 429, 500, 200] {
        floor.status.store(code, SeqCst);
        let response = request(&f.upstream, &url).send().await.unwrap();
        assert_eq!(response.status(), code);
        assert_eq!(response.text().await.unwrap(), "floor");
        assert!(f.status()["slots"][0]["tripped_until_utc"].is_null());
    }
    assert_eq!(*hits.lock().unwrap(), ["floor"; 6]);
}

#[tokio::test]
async fn no_replay_after_a_partial_response() {
    let dir = Scratch::new();
    let hits = Hits::default();
    let burst = backend("burst", 200, &hits).await;
    let disconnect = Arc::new(Notify::new());
    let drop_stream = disconnect.clone();
    let floor = server(
        Router::new()
            .route("/health", get(|| async { "ok" }))
            .route(
                CHAT,
                post(move || {
                    let drop_stream = drop_stream.clone();
                    async move {
                        Body::from_stream(futures_util::stream::unfold(0, move |step| {
                            let drop_stream = drop_stream.clone();
                            async move {
                                match step {
                                    0 => Some((Ok(Bytes::from_static(b"partial")), 1)),
                                    1 => {
                                        drop_stream.notified().await;
                                        Some((
                                            Err(std::io::Error::from(
                                                std::io::ErrorKind::ConnectionReset,
                                            )),
                                            2,
                                        ))
                                    }
                                    _ => None,
                                }
                            }
                        }))
                    }
                }),
            ),
    )
    .await;
    let (f, url) = dev_gateway(config(&dir, &floor, &burst.url)).await;
    let mut response = request(&f.upstream, &url).send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.chunk().await.unwrap().unwrap(), "partial");
    disconnect.notify_one();
    assert!(
        tokio::time::timeout(Duration::from_secs(3), response.chunk())
            .await
            .unwrap()
            .is_err()
    );
    assert!(hits.lock().unwrap().is_empty());
    assert_eq!(f.status()["active_streams"], 0);
    assert!(f.status()["slots"][0]["tripped_until_utc"].is_null());
}

#[tokio::test]
async fn transport_failure_and_header_timeout_spill_before_streaming() {
    let hits = Hits::default();
    let burst = backend("burst", 200, &hits).await;
    for disconnect in [true, false] {
        let dir = Scratch::new();
        let listener = free_listener().await;
        let floor = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new()
            .route("/health", get(|| async { "ok" }))
            .route(CHAT, post(std::future::pending::<StatusCode>));
        let upstream = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut cfg = config(&dir, &floor, &burst.url);
        cfg["policy"] = json!({"responseHeaderTimeoutS":1});
        let (f, url) = dev_gateway(cfg).await;
        if disconnect {
            upstream.abort();
            assert!(upstream.await.unwrap_err().is_cancelled());
        }
        let response = request(&f.upstream, &url).send().await.unwrap();
        assert_eq!(response.text().await.unwrap(), "burst");
        assert!(f.status()["slots"][0]["tripped_until_utc"].is_string());
    }
    assert_eq!(*hits.lock().unwrap(), ["burst", "burst"]);
}

#[tokio::test]
async fn late_failure_cannot_trip_a_replacement_registration() {
    let dir = Scratch::new();
    let hits = Hits::default();
    let old = backend("old", 503, &hits).await;
    let new = backend("new", 200, &hits).await;
    let mut cfg = config(&dir, &old.url, &old.url);
    cfg["tier0"]["model"] = json!("extra");
    cfg["tier1"]["model"] = json!("extra");
    let (f, url) = dev_gateway(cfg).await;
    register_ready(&f, registration("book", &old.url, "tier0_5")).await;
    let profile = ComputeProfile::builtin(ComputeProfileId::DevEvalCheap);
    let in_flight = f
        .route_for_profile(Some(&profile), Some("shared"), false, &HashSet::new())
        .unwrap();
    assert_eq!(in_flight.endpoint(), old.url);
    register_ready(&f, registration("book", &new.url, "tier0_5")).await;
    in_flight.record_response(true);
    assert_eq!(
        request(&f.upstream, &url)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "new"
    );
    assert_eq!(*hits.lock().unwrap(), ["new"]);
}
