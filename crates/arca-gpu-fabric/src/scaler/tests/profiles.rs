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

async fn dev_listener(f: &Arc<Fabric>) -> String {
    let profile = ComputeProfile::builtin(ComputeProfileId::DevEvalCheap);
    server(inference_router(f.clone(), false).layer(Extension(Arc::new(profile)))).await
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
    let url = dev_listener(&f).await;
    (f, url)
}

async fn stopped_rentals(dir: &Scratch, fallback: bool) -> Arc<Fabric> {
    let endpoint = backend("shared", 200, &Hits::default()).await;
    let mut cfg = config(dir, &endpoint.url, &endpoint.url);
    cfg["tier1"]["mockRunning"] = json!(false);
    cfg["tier1"]["connector"] = json!("rental_gpu");
    cfg["tier1"]["dphUsd"] = json!(1);
    cfg["policy"] = json!({"dailyBudgetUsd":10,"idleStopS":5,"drainGraceS":0});
    if fallback {
        cfg["fallback"] = cfg["tier1"].clone();
        cfg["fallback"]["instanceId"] = json!("spare");
    }
    let cfg: Config = serde_json::from_value(cfg).unwrap();
    cfg.validate().unwrap();
    let f = Fabric::new(cfg).unwrap();
    f.initialize().await;
    f
}

async fn finish_wake(f: &Fabric, idx: usize) {
    assert!(f.lock().rentals[idx].phase == Phase::Waking);
    f.tick(idx, false).await.unwrap();
    f.tick(idx, false).await.unwrap();
    assert!(f.lock().burst_available(idx));
}

async fn finish_idle_stop(f: &Fabric, idx: usize) {
    f.tick(idx, false).await.unwrap();
    assert!(matches!(f.lock().rentals[idx].phase, Phase::Draining(_)));
    f.tick(idx, false).await.unwrap();
    f.tick(idx, false).await.unwrap();
    assert!(f.lock().rentals[idx].phase == Phase::Stopped);
}

#[derive(Default)]
struct FallbackApi {
    running: AtomicBool,
    pause_inspection: AtomicBool,
    entered: Notify,
    release: Notify,
}

impl FallbackApi {
    async fn serve(self: &Arc<Self>) -> String {
        let read = self.clone();
        let write = self.clone();
        server(
            Router::new().route(
                "/instances/42/",
                get(move || {
                    let api = read.clone();
                    async move {
                        if api.pause_inspection.swap(false, SeqCst) {
                            api.entered.notify_one();
                            api.release.notified().await;
                        }
                        let state = if api.running.load(SeqCst) {
                            "running"
                        } else {
                            "stopped"
                        };
                        Json(json!({"actual_status":state,"cur_state":state}))
                    }
                })
                .put(move |Json(body): Json<Value>| {
                    write.running.store(body["state"] == "running", SeqCst);
                    async { StatusCode::OK }
                }),
            ),
        )
        .await
    }
}

#[tokio::test]
async fn primary_traffic_after_cooldown_does_not_keep_fallback_billing() {
    let dir = Scratch::new();
    let hits = Hits::default();
    let floor = backend("floor", 200, &hits).await;
    let primary = backend("primary", 503, &hits).await;
    let spare = backend("spare", 200, &hits).await;
    let api = Arc::new(FallbackApi::default());
    let mut cfg = config(&dir, &floor.url, &primary.url);
    cfg["tier1"]["dphUsd"] = json!(1);
    cfg["fallback"] = json!({"provider":"vast","instanceId":"42","endpoint":spare.url,
        "model":"shared","apiBase":api.serve().await,"tokenFile":dir.credential(),"dphUsd":2});
    cfg["policy"] = json!({"dailyBudgetUsd":10,"idleStopS":8,"drainGraceS":2,
        "circuitBreakerBaseS":3,"circuitBreakerMaxS":3,
        // Every request prefers a rental.
        "wakeConcurrency":1});
    let cfg: Config = serde_json::from_value(cfg).unwrap();
    cfg.validate().unwrap();
    let f = Fabric::new(cfg).unwrap();
    f.initialize().await;
    f.tick(0, true).await.unwrap();
    assert!(f.lock().burst_available(0));
    assert!(f.lock().rentals[1].phase == Phase::Stopped);
    let url = dev_listener(&f).await;
    let send = || async {
        let response = f
            .upstream
            .post(format!("{url}{CHAT}"))
            .json(&json!({"model":"shared"}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        response.text().await.unwrap()
    };
    assert_eq!(send().await, "floor");
    assert_eq!(*hits.lock().unwrap(), ["primary", "floor"]);
    let id = BackendId::Static(BackendTier::Tier1);
    assert!(f.lock().tripped_until(&id).is_some());
    assert!(f.lock().rentals[1].phase == Phase::Waking);
    primary.status.store(200, SeqCst);
    for _ in 0..2 {
        elapsed(1).await;
        f.tick(1, false).await.unwrap();
    }
    assert!(f.lock().burst_available(1));
    assert_eq!(f.status()["estimated_dph_usd"], 3.0);
    elapsed(1).await;
    assert!(f.lock().tripped_until(&id).is_none());
    for _ in 0..5 {
        assert_eq!(send().await, "primary");
        f.tick(0, false).await.unwrap();
        f.tick(1, false).await.unwrap();
        elapsed(2).await;
    }
    assert!(matches!(f.lock().rentals[1].phase, Phase::Draining(_)));

    // Keep the idle-stop inspection in flight across another primary request.
    api.pause_inspection.store(true, SeqCst);
    let traffic = async {
        tokio::time::timeout(Duration::from_secs(2), api.entered.notified())
            .await
            .unwrap();
        assert_eq!(send().await, "primary");
        api.release.notify_one();
    };
    let (tick, ()) = tokio::join!(f.tick(1, false), traffic);
    tick.unwrap();
    assert!(f.lock().rentals[1].phase == Phase::Stopping(Stop::Idle));
    elapsed(1).await;
    assert_eq!(send().await, "primary");
    f.tick(1, false).await.unwrap();
    assert!(f.lock().rentals[1].phase == Phase::Stopped);
    assert!(!f.lock().rentals[1].billable);
    assert!(f.lock().burst_available(0));
    assert_eq!(f.status()["estimated_dph_usd"], 1.0);
    assert!(!hits.lock().unwrap().contains(&"spare"));
}

#[tokio::test]
async fn legacy_floor_pins_only_selected_and_mixed_leases_balance() {
    let dir = Scratch::new();
    let f = stopped_rentals(&dir, true).await;
    let legacy = f.admit(false);
    assert!(legacy.floor());
    for idx in 0..2 {
        f.lock().demand(idx, false);
        finish_wake(&f, idx).await;
    }
    let br = ComputeProfile::builtin(ComputeProfileId::BrSovereignProd);
    let dev = ComputeProfile::builtin(ComputeProfileId::DevEvalCheap);
    let profile = f
        .route_for_profile(Some(&br), Some("shared"), false, &HashSet::new())
        .unwrap();
    assert!(profile.floor());
    let burst = f.admit(true);
    assert_eq!(burst.burst, Some(0));
    let excluded = HashSet::from([BackendId::Static(BackendTier::Tier1)]);
    let spare = f
        .route_for_profile(Some(&dev), Some("shared"), true, &excluded)
        .unwrap();
    assert_eq!(spare.burst, Some(1));
    {
        let s = f.lock();
        assert_eq!(
            (s.floor_streams, s.legacy_floor_streams, s.burst_streams),
            (2, 1, 2)
        );
        assert!(s.rentals.iter().all(|r| r.active_streams == 1));
    }
    drop(burst);
    drop(profile);
    drop(spare);
    elapsed(6).await;
    f.tick(0, false).await.unwrap();
    assert!(f.lock().burst_available(0));
    assert_eq!(f.status()["idle_seconds"], 0.0);
    finish_idle_stop(&f, 1).await;
    drop(legacy);
    let s = f.lock();
    assert_eq!(
        (s.floor_streams, s.legacy_floor_streams, s.burst_streams),
        (0, 0, 0)
    );
    assert!(s.rentals.iter().all(|r| r.active_streams == 0));
    assert!(s.rental_idle(0) < Duration::from_secs(5));
    assert!(s.rental_idle(1) >= Duration::from_secs(5));
}

#[tokio::test]
async fn demand_during_idle_stop_survives_a_slow_cold_boot() {
    let dir = Scratch::new();
    let f = stopped_rentals(&dir, false).await;
    f.lock().demand(0, false);
    finish_wake(&f, 0).await;
    elapsed(6).await;
    f.tick(0, false).await.unwrap();
    f.tick(0, false).await.unwrap();
    assert!(f.lock().rentals[0].phase == Phase::Stopping(Stop::Idle));
    let dev = ComputeProfile::builtin(ComputeProfileId::DevEvalCheap);
    f.press_for_profile(Some(&dev), Some("shared"), true, &HashSet::new());
    assert!(f.lock().rentals[0].wake_pending.is_some());
    assert!(f.lock().rental_idle(0) < Duration::from_secs(5));
    f.tick(0, false).await.unwrap();
    assert!(f.lock().rentals[0].wake_pending.is_none());
    assert!(f.lock().rentals[0].phase == Phase::Waking);
    f.tick(0, false).await.unwrap();
    elapsed(6).await;
    assert!(f.lock().rental_idle(0) >= Duration::from_secs(5));
    f.tick(0, false).await.unwrap();
    assert!(f.lock().burst_available(0));
    f.tick(0, false).await.unwrap();
    assert!(f.lock().burst_available(0));
    elapsed(6).await;
    finish_idle_stop(&f, 0).await;
}

#[tokio::test]
async fn sleep_timeout_recovery_without_demand_preserves_idle_deadline() {
    let dir = Scratch::new();
    let endpoint = ok_server().await;
    let sleeping = Arc::new(AtomicBool::new(false));
    let (sleep, wake) = (sleeping.clone(), sleeping.clone());
    let applied = Arc::new(Notify::new());
    let signal = applied.clone();
    let control = server(
        Router::new()
            .route(
                "/sleep",
                post(move || {
                    sleep.store(true, SeqCst);
                    signal.notify_one();
                    std::future::pending::<StatusCode>()
                }),
            )
            .route(
                "/is_sleeping",
                get(move || {
                    let asleep = sleeping.load(SeqCst);
                    async move { Json(asleep) }
                }),
            )
            .route(
                "/wake_up",
                post(move || {
                    wake.store(false, SeqCst);
                    async { StatusCode::OK }
                }),
            ),
    )
    .await;
    let mut slot = mock(&endpoint);
    slot["mockRunning"] = json!(true);
    slot["sleepModeEnabled"] = json!(true);
    slot["devSleepUrl"] = json!(control);
    let policy = json!({"dailyBudgetUsd":10,"softSleepIdleS":2,"idleStopS":12,"drainGraceS":0});
    let f = fabric(&dir, &endpoint, slot, policy, None).await;
    f.tick(0, true).await.unwrap();
    assert!(f.lock().burst_available(0));
    let activity = f.lock().rentals[0].activity;
    elapsed(3).await;
    let timeout = async {
        tokio::time::timeout(Duration::from_secs(2), applied.notified())
            .await
            .unwrap();
        elapsed(6).await;
    };
    let (tick, ()) = tokio::join!(f.tick(0, false), timeout);
    tick.unwrap();
    assert!(matches!(
        f.lock().rentals[0].phase,
        Phase::RecoveringSleep { .. }
    ));
    f.tick(0, false).await.unwrap();
    f.tick(0, false).await.unwrap();
    assert!(f.lock().burst_available(0));
    assert_eq!(f.lock().rentals[0].activity, activity);
    elapsed(5).await;
    finish_idle_stop(&f, 0).await;
}

#[tokio::test]
async fn ready_fallback_precedes_waking_a_stopped_primary() {
    let dir = Scratch::new();
    let f = stopped_rentals(&dir, true).await;
    let dev = ComputeProfile::builtin(ComputeProfileId::DevEvalCheap);
    let excluded = HashSet::from([BackendId::Static(BackendTier::Tier1)]);
    elapsed(6).await;
    f.press_for_profile(Some(&dev), Some("shared"), true, &excluded);
    assert!(f.lock().rental_idle(1) < Duration::from_secs(5));
    assert!(f.lock().rental_idle(0) >= Duration::from_secs(5));
    finish_wake(&f, 1).await;
    let lease = f
        .route_for_profile(Some(&dev), Some("shared"), true, &HashSet::new())
        .unwrap();
    assert_eq!(lease.burst, Some(1));
    assert!(f.lock().rentals[0].phase == Phase::Stopped);
}

#[tokio::test]
async fn profile_pressure_uses_ready_burst_and_floor_traffic_allows_idle_stop() {
    let dir = Scratch::new();
    let f = stopped_rentals(&dir, false).await;
    let dev = ComputeProfile::builtin(ComputeProfileId::DevEvalCheap);
    let br = ComputeProfile::builtin(ComputeProfileId::BrSovereignProd);
    let route = |profile, heavy| {
        f.route_for_profile(Some(profile), Some("shared"), heavy, &HashSet::new())
            .unwrap()
    };
    assert!(route(&dev, false).floor());
    f.press_for_profile(Some(&dev), Some("shared"), false, &HashSet::new());
    assert!(f.lock().rentals[0].phase == Phase::Stopped);
    assert!(route(&dev, true).floor());
    finish_wake(&f, 0).await;
    let heavy = route(&dev, true);
    assert_eq!(heavy.burst, Some(0));
    assert_eq!(f.status()["tier1"]["active_streams"], 1);
    drop(heavy);
    let light = route(&dev, false);
    assert!(light.floor());
    assert_eq!(route(&dev, false).burst, Some(0));
    elapsed(3).await;
    drop(light);
    let sovereign = route(&br, true);
    assert!(sovereign.floor());
    elapsed(3).await;
    assert!(route(&br, false).floor());
    finish_idle_stop(&f, 0).await;
    assert_eq!(f.status()["tier0"]["active_streams"], 1);
}

#[tokio::test]
async fn profile_rewakes_selected_fallback_after_primary_retirement_and_idle() {
    let dir = Scratch::new();
    let f = stopped_rentals(&dir, true).await;
    let dev = ComputeProfile::builtin(ComputeProfileId::DevEvalCheap);
    let br = ComputeProfile::builtin(ComputeProfileId::BrSovereignProd);
    let excluded = HashSet::new();
    let route = |profile| {
        f.route_for_profile(Some(profile), Some("shared"), true, &excluded)
            .unwrap()
    };
    assert!(route(&dev).floor());
    f.lock().rentals[0].phase = Phase::Stopping(Stop::Unschedulable);
    f.tick(0, false).await.unwrap();
    assert!(f.lock().rentals[0].retired);
    assert_eq!(f.lock().selected, 1);
    finish_wake(&f, 1).await;
    elapsed(6).await;
    finish_idle_stop(&f, 1).await;

    assert!(route(&br).floor());
    f.press_for_profile(Some(&br), Some("shared"), true, &excluded);
    assert!(f.lock().rentals[1].phase == Phase::Stopped);
    assert!(route(&dev).floor());
    finish_wake(&f, 1).await;
    assert_eq!(route(&dev).burst, Some(1));
    elapsed(6).await;
    finish_idle_stop(&f, 1).await;
    f.press_for_profile(Some(&dev), Some("shared"), true, &excluded);
    assert!(f.lock().rentals[1].phase == Phase::Waking);
    assert!(f.lock().rentals[0].phase == Phase::Stopped);
}

#[tokio::test]
async fn expired_cooldowns_escalate_until_a_successful_probe() {
    let dir = Scratch::new();
    let endpoint = backend("shared", 200, &Hits::default()).await;
    let mut cfg = config(&dir, &endpoint.url, &endpoint.url);
    cfg["policy"] = json!({"circuitBreakerBaseS":10,"circuitBreakerMaxS":90});
    let (f, _) = dev_gateway(cfg).await;
    let dev = ComputeProfile::builtin(ComputeProfileId::DevEvalCheap);
    let probe = || {
        f.route_for_profile(Some(&dev), Some("shared"), false, &HashSet::new())
            .unwrap()
    };
    let id = BackendId::Static(BackendTier::Tier0);
    // Fix the jitter seed and advance exactly to each next admissible probe.
    tokio::time::pause();
    {
        let mut s = f.lock();
        s.started = Instant::now();
        s.started_utc = Time::UNIX_EPOCH;
    }
    let mut now = Time::UNIX_EPOCH;
    let mut longest = 0;
    for failures in 1..=1024 {
        let lease = probe();
        assert!(lease.floor());
        lease.record_response(true);
        drop(lease);
        let until = f.lock().tripped_until(&id).unwrap();
        let delay = (until - now).to_std().unwrap();
        assert_eq!(f.lock().breakers[&id].consecutive_failures, failures);
        assert!((10..=(10 << failures.min(4)).min(90)).contains(&delay.as_secs()));
        tokio::time::advance(delay).await;
        now = until;
        longest = longest.max(delay.as_secs());
        if longest == 90 {
            break;
        }
    }
    assert_eq!(longest, 90);
    probe().record_response(false);
    assert!(!f.lock().breakers.contains_key(&id));
    probe().record_response(true);
    assert_eq!(f.lock().breakers[&id].consecutive_failures, 1);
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
