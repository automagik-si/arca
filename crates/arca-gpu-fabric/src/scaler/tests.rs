use super::*;
use crate::proxy::inference_router;
use axum::{
    Json, Router,
    body::{Body, Bytes},
    http::{Method, header},
    routing::{get, post},
};
use std::{
    convert::Infallible,
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
};
use tokio::{net::TcpListener, sync::watch};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "fabric-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, SeqCst)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn credential(&self) -> PathBuf {
        let path = self.0.join("credential");
        fs::write(&path, "fixture-provider-token").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn server(router: Router) -> String {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(socket, router).await.unwrap();
    });
    format!("http://{addr}")
}
async fn elapsed(s: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(s)).await;
    tokio::time::resume();
}
async fn fabric(
    dir: &Scratch,
    floor: &str,
    burst: Value,
    policy: Value,
    fallback: Option<Value>,
) -> Arc<Fabric> {
    let cfg:Config=serde_json::from_value(json!({"listen":"127.0.0.1:0","receiptsPath":dir.0.join("journal"),
        "tier0":{"provider":"owned","endpoint":floor,"model":"floor"},"tier1":burst,"fallback":fallback,"policy":policy})).unwrap();
    cfg.validate().unwrap();
    let f = Fabric::new(cfg).unwrap();
    f.initialize().await;
    f
}
fn mock(endpoint: &str) -> Value {
    json!({"provider":"mock","instanceId":"rental","endpoint":endpoint,"dphUsd":1.25})
}
fn models() -> axum::routing::MethodRouter {
    get(|| async { Json(json!({"data":[{"id":"floor"}]})) })
}
async fn ok_server() -> String {
    server(
        Router::new()
            .route("/v1/models", models())
            .route("/health", get(|| async { StatusCode::OK })),
    )
    .await
}
fn assert_clean(value: &Value) {
    let wire = value.to_string().to_ascii_lowercase();
    for forbidden in [
        "bearer ",
        "api_key",
        "secret",
        "sk-",
        "fixture-provider-token",
    ] {
        assert!(!wire.contains(forbidden));
    }
}
async fn step(f: &Fabric, watchdog: bool) {
    f.tick(0, watchdog).await.unwrap();
}
async fn turn(client: &Client, url: &str) -> reqwest::Response {
    client
        .post(format!("{url}/v1/chat/completions"))
        .json(&json!({"messages":[]}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
}

#[tokio::test]
async fn noise_burst_and_pinned_sse_across_readiness_and_drain() {
    let dir = Scratch::new();
    let (close, rx) = watch::channel(false);
    let floor = server(
        Router::new()
            .route("/health", get(|| async { StatusCode::OK }))
            .route(
                "/v1/chat/completions",
                post(move || {
                    let rx = rx.clone();
                    async move {
                        let chunks =
                            futures_util::stream::unfold((0, rx), |(step, mut rx)| async move {
                                let payload = match step {
                                    0 => "data: floor\n\n",
                                    1 => {
                                        rx.wait_for(|v| *v).await.ok()?;
                                        "data: [DONE]\n\n"
                                    }
                                    _ => return None,
                                };
                                Some((
                                    Ok::<_, Infallible>(Bytes::from_static(payload.as_bytes())),
                                    (step + 1, rx),
                                ))
                            });
                        (
                            [(header::CONTENT_TYPE, "text/event-stream")],
                            Body::from_stream(chunks),
                        )
                    }
                }),
            ),
    )
    .await;
    let canary_ok = Arc::new(AtomicBool::new(false));
    let gate = canary_ok.clone();
    let burst = server(
        Router::new()
            .route("/health", get(|| async { StatusCode::OK }))
            .route(
                "/v1/models",
                get(|| async { Json(json!({"data":[{"id":"burst"}]})) }),
            )
            .route(
                "/v1/chat/completions",
                post(move |Json(body): Json<Value>| {
                    let gate = gate.clone();
                    async move {
                        if body["max_tokens"] == 16 {
                            assert_eq!(body["temperature"], 0);
                            if !gate.load(SeqCst) {
                                return "data: bogus".to_owned();
                            }
                            assert_eq!(body["stream"], false);
                            return json!({"choices":[{"message":{"content":"ok"}}]}).to_string();
                        }
                        "data: burst\n\n".to_owned()
                    }
                }),
            ),
    )
    .await;
    let mut slot = mock(&burst);
    slot["model"] = json!("burst");
    slot["canary"] = json!(true);
    let f = fabric(
        &dir,
        &floor,
        slot,
        json!({"idleStopS":5,"drainGraceS":2}),
        None,
    )
    .await;
    let gateway = server(inference_router(f.clone(), true)).await;
    let client = &f.upstream;
    elapsed(10).await;
    for (method, path) in [
        (Method::GET, "/health"),
        (Method::GET, "/ready"),
        (Method::GET, "/metrics"),
        (Method::GET, "/v1/models"),
        (Method::HEAD, "/v1/chat/completions"),
        (Method::OPTIONS, "/v1/responses"),
        (Method::GET, "/_arca/fabric/status"),
    ] {
        assert!(
            client
                .request(method, format!("{gateway}{path}"))
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );
    }
    let status: Value = client
        .get(format!("{gateway}/_arca/fabric/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status.as_object().unwrap().len(), 8);
    assert_eq!(
        status["tier1"],
        json!({"state":"stopped","dph_usd":0.0,"billable":false,"active_streams":0})
    );
    assert_eq!(
        status["tier0"],
        json!({"state":"ready","dph_usd":0.0,"billable":false,"active_streams":0})
    );
    assert_eq!(status["generation"], 0);
    assert!(status["idle_seconds"].as_f64().unwrap() >= 10.0);
    let mut first = tokio::time::timeout(Duration::from_millis(100), turn(client, &gateway))
        .await
        .unwrap();
    assert_eq!(first.chunk().await.unwrap().unwrap(), "data: floor\n\n");
    assert_eq!(f.status()["generation"], 0);
    let mut second = turn(client, &gateway).await;
    assert_eq!(second.chunk().await.unwrap().unwrap(), "data: floor\n\n");
    step(&f, false).await;
    step(&f, false).await;
    assert_eq!(f.status()["tier1"]["state"], "waking");
    assert_eq!(f.status()["generation"], 1);
    canary_ok.store(true, SeqCst);
    step(&f, false).await;
    assert_eq!(
        turn(client, &gateway).await.text().await.unwrap(),
        "data: burst\n\n"
    );
    elapsed(7).await;
    step(&f, false).await;
    assert_eq!(f.status()["active_streams"], 2);
    assert_eq!(f.status()["idle_seconds"], 0.0);
    close.send_replace(true);
    for stream in [first, second] {
        assert_eq!(stream.text().await.unwrap(), "data: [DONE]\n\n");
    }
    elapsed(6).await;
    step(&f, false).await;
    assert_eq!(f.status()["tier1"]["state"], "draining");
    assert_eq!(
        turn(client, &gateway).await.text().await.unwrap(),
        "data: burst\n\n"
    );
    elapsed(3).await;
    step(&f, false).await;
    assert_eq!(f.status()["tier1"]["state"], "ready");
    assert_eq!(f.status()["generation"], 1);
    elapsed(3).await;
    step(&f, false).await;
    elapsed(3).await;
    step(&f, false).await;
    step(&f, false).await;
    assert_eq!(f.status()["tier1"]["state"], "stopped");
    assert_eq!(f.status()["estimated_dph_usd"], 0.0);
    assert_eq!(
        f.status()["recent_receipts"][0]["event"],
        "tier1_auto_stopped"
    );
    assert_clean(&f.status());
}

#[tokio::test]
async fn soft_sleep_bills_until_verified_stop_and_wakes_before_routing() {
    let dir = Scratch::new();
    let sleeping = Arc::new(AtomicBool::new(false));
    let lose_first_response = Arc::new(AtomicBool::new(true));
    let (sleep, wake, read) = (sleeping.clone(), sleeping.clone(), sleeping.clone());
    let endpoint = server(
        Router::new()
            .route("/v1/models", models())
            .route("/health", get(|| async { StatusCode::OK }))
            .route(
                "/sleep",
                post(move |Json(body): Json<Value>| {
                    let s = sleep.clone();
                    let lose = lose_first_response.clone();
                    async move {
                        assert_eq!(body, json!({"level":"1"}));
                        s.store(true, SeqCst);
                        if lose.swap(false, SeqCst) {
                            std::future::pending::<()>().await;
                        }
                        StatusCode::OK
                    }
                }),
            )
            .route(
                "/wake_up",
                post(move || {
                    let s = wake.clone();
                    async move {
                        s.store(false, SeqCst);
                        StatusCode::OK
                    }
                }),
            )
            .route(
                "/is_sleeping",
                get(move || {
                    let s = read.clone();
                    async move { Json(json!({"is_sleeping":s.load(SeqCst)})) }
                }),
            ),
    )
    .await;
    let mut slot = mock(&endpoint);
    slot["sleepModeEnabled"] = json!(true);
    slot["devSleepUrl"] = json!(endpoint);
    let f = fabric(
        &dir,
        &endpoint,
        slot,
        json!({"softSleepIdleS":2,"idleStopS":5,"drainGraceS":0}),
        None,
    )
    .await;
    drop(f.admit(true));
    step(&f, false).await;
    step(&f, false).await;
    for cycle in 0..2 {
        elapsed(3).await;
        step(&f, false).await;
        assert!(sleeping.load(SeqCst));
        assert_eq!(
            f.status()["tier1"]["state"],
            if cycle == 0 {
                "waking"
            } else {
                "soft_sleeping"
            }
        );
        assert_eq!(f.status()["estimated_dph_usd"], 1.25);
        if cycle == 0 {
            assert!(f.admit(false).burst.is_none());
            step(&f, false).await;
            step(&f, false).await;
            assert!(!sleeping.load(SeqCst));
            assert_eq!(f.status()["tier1"]["state"], "ready");
        }
    }
    elapsed(4).await;
    for _ in 0..3 {
        step(&f, false).await;
    }
    assert_eq!(f.status()["estimated_dph_usd"], 0.0);
}

#[tokio::test]
async fn zombie_needs_continuous_failure_outside_boot_grace_and_verified_stop() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let healthy = Arc::new(AtomicBool::new(false));
    let probe = healthy.clone();
    let endpoint = server(Router::new().route(
        "/health",
        get(move || {
            let p = probe.clone();
            async move {
                if p.load(SeqCst) {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                }
            }
        }),
    ))
    .await;
    let mut slot = mock(&endpoint);
    slot["mockRunning"] = json!(true);
    let f = fabric(
        &dir,
        &floor,
        slot,
        json!({"bootGraceS":5,"zombieGraceS":2}),
        None,
    )
    .await;
    step(&f, true).await;
    elapsed(4).await;
    step(&f, true).await;
    assert_eq!(f.lock().rentals[0].failures, 0);
    elapsed(2).await;
    step(&f, true).await;
    elapsed(1).await;
    healthy.store(true, SeqCst);
    step(&f, true).await;
    healthy.store(false, SeqCst);
    step(&f, true).await;
    elapsed(1).await;
    step(&f, true).await;
    assert!(f.status()["recent_receipts"].as_array().unwrap().is_empty());
    elapsed(1).await;
    step(&f, true).await;
    step(&f, false).await;
    assert_eq!(f.status()["tier1"]["billable"], true);
    step(&f, false).await;
    let status = f.status();
    assert_eq!(status["estimated_dph_usd"], 0.0);
    let journal = dir.0.join("journal");
    for _ in 0..100 {
        if fs::read(&journal).unwrap().ends_with(b"\n") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let receipt: Value = serde_json::from_str(&fs::read_to_string(&journal).unwrap()).unwrap();
    assert_eq!(
        fs::metadata(journal).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(receipt, status["recent_receipts"][0]);
    assert_eq!(receipt["event"], "zombie_auto_stopped");
    assert_eq!(receipt["saved_dph_usd"], 1.25);
    assert_eq!(receipt["consecutive_failures"], 3);
    assert_eq!(receipt["billable"], false);
    assert_clean(&status);
}

#[tokio::test]
async fn scheduling_vast_slot_is_stopped_before_fallback_wakes() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let state = Arc::new(Mutex::new(("stopped".to_owned(), Vec::<String>::new())));
    let (read, write) = (state.clone(), state.clone());
    let api=server(Router::new().route("/api/v0/instances/42/",
        get(move |headers:axum::http::HeaderMap|{let read=read.clone(); async move{
            assert_eq!(headers["authorization"],"Bearer fixture-provider-token");
            Json(json!({"instances":{"actual_status":null,"cur_state":read.lock().unwrap().0,"dph_total":2.5,"gpu_util":3,"storage_total_cost":0.1}}))
        }}).put(move |Json(body):Json<Value>|{let write=write.clone();async move{
            let mut s=write.lock().unwrap();
            let requested=body["state"].as_str().unwrap();
            s.1.push(requested.into());s.0=match requested {"running"=>"scheduling","stopped"=>"stopped",_=>panic!("unexpected action")}.into();
            StatusCode::OK
        }}))).await;
    let slot = json!({"provider":"vast","endpoint":floor,"instanceId":"42","apiBase":format!("{api}/api/v0"),"tokenFile":dir.credential()});
    let f = fabric(
        &dir,
        &floor,
        slot,
        json!({"schedulingTimeoutS":2}),
        Some(mock(&floor)),
    )
    .await;
    let inspection = f.providers[0].inspect(f.slot(0)).await.unwrap();
    assert_eq!(inspection.gpu_util, Some(3.0));
    assert_eq!(inspection.storage_cost, Some(0.1));
    drop(f.admit(true));
    step(&f, false).await;
    step(&f, false).await;
    elapsed(3).await;
    step(&f, false).await;
    step(&f, false).await;
    step(&f, false).await;
    assert_eq!(state.lock().unwrap().1, ["running", "stopped"]);
    assert_eq!(f.status()["generation"], 2);
    f.tick(1, false).await.unwrap();
    f.tick(1, false).await.unwrap();
    assert_eq!(f.admit(false).burst, Some(1));
    assert!(f.lock().rentals[0].retired);
    assert_clean(&f.status());
}

#[tokio::test]
async fn verda_waits_for_absence_then_reuses_os_volume_on_wake() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let listings = Arc::new(Mutex::new(
        json!([{"id":"00000000-0000-4000-8000-000000000001","os_volume_id":"volume","status":"running"}]),
    ));
    let actions = Arc::new(Mutex::new(Vec::<Value>::new()));
    let (read, delete, deploy) = (listings.clone(), actions.clone(), actions.clone());
    let api = server(
        Router::new().route(
            "/v1/instances",
            get(move || {
                let read = read.clone();
                async move { Json(read.lock().unwrap().clone()) }
            })
            .put(move |Json(body): Json<Value>| {
                let delete = delete.clone();
                async move {
                    delete.lock().unwrap().push(body);
                    StatusCode::ACCEPTED
                }
            })
            .post(move |Json(body): Json<Value>| {
                let deploy = deploy.clone();
                async move {
                    deploy.lock().unwrap().push(body);
                    StatusCode::CREATED
                }
            }),
        ),
    )
    .await;
    let slot = json!({"provider":"verda","instanceId":"00000000-0000-4000-8000-000000000001","endpoint":floor,"dphUsd":3.0,"tokenFile":dir.credential(),"apiBase":format!("{api}/v1"),
        "deployment":{"osVolumeId":"volume","instanceType":"gpu","locationCode":"zone","hostname":"burst"}});
    let f = fabric(
        &dir,
        &floor,
        slot,
        json!({"idleStopS":3,"drainGraceS":0}),
        None,
    )
    .await;
    step(&f, true).await;
    elapsed(4).await;
    step(&f, false).await;
    step(&f, false).await;
    assert_eq!(
        actions.lock().unwrap()[0],
        json!({"id":"00000000-0000-4000-8000-000000000001","action":"delete","volume_ids":[],"delete_permanently":false})
    );
    *listings.lock().unwrap() = json!([{"id":"00000000-0000-4000-8000-000000000001","os_volume_id":"volume","status":"offline"}]);
    step(&f, false).await;
    assert_eq!(f.status()["tier1"]["billable"], true);
    assert_eq!(f.status()["estimated_dph_usd"], 3.0);
    *listings.lock().unwrap() = json!([]);
    step(&f, false).await;
    assert_eq!(f.status()["estimated_dph_usd"], 0.0);
    assert_eq!(
        f.status()["recent_receipts"][0]["instance_id"],
        "00000000-0000-4000-8000-000000000001"
    );
    drop(f.admit(true));
    step(&f, false).await;
    assert_eq!(actions.lock().unwrap()[1]["image"], "volume");
    *listings.lock().unwrap() =
        json!([{"id":"opaque-token-shaped-string","os_volume_id":"volume","status":"running"}]);
    elapsed(2).await;
    assert!(f.providers[0].inspect(f.slot(0)).await.is_err());
    assert!(
        !f.status()
            .to_string()
            .contains("opaque-token-shaped-string")
    );
    elapsed(3).await;
    *listings.lock().unwrap() = json!([{"id":"00000000-0000-4000-8000-000000000002","os_volume_id":"volume","status":"running"}]);
    step(&f, false).await;
    assert_eq!(
        f.lock().rentals[0].id,
        "00000000-0000-4000-8000-000000000002"
    );
    assert_eq!(f.status()["tier1"]["state"], "ready");
    elapsed(4).await;
    step(&f, false).await;
    step(&f, false).await;
    assert_eq!(
        actions.lock().unwrap()[2]["id"],
        "00000000-0000-4000-8000-000000000002"
    );
    *listings.lock().unwrap() = json!([]);
    step(&f, false).await;
    assert_eq!(
        f.status()["recent_receipts"][1]["instance_id"],
        "00000000-0000-4000-8000-000000000002"
    );
    assert_clean(&f.status());
}

#[tokio::test]
async fn dry_run_preserves_running_rental_and_appends_once() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let failed = server(Router::new()).await;
    let mut slot = mock(&failed);
    slot["mockRunning"] = json!(true);
    let f = fabric(
        &dir,
        &floor,
        slot,
        json!({"dryRun":true,"bootGraceS":0,"zombieGraceS":2}),
        None,
    )
    .await;
    step(&f, true).await;
    elapsed(3).await;
    step(&f, true).await;
    step(&f, true).await;
    let status = f.status();
    assert_eq!(status["recent_receipts"].as_array().unwrap().len(), 1);
    assert_eq!(
        status["recent_receipts"][0]["event"],
        "zombie_detected_dry_run"
    );
    assert_eq!(status["tier1"]["billable"], true);
    assert_eq!(
        f.providers[0].inspect(f.slot(0)).await.unwrap().status,
        ProviderStatus::Running
    );
}

#[tokio::test]
async fn separate_listener_keeps_status_private_and_queue_age_wakes_once() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let f = fabric(
        &dir,
        &floor,
        mock(&floor),
        json!({"tier0Slots":1,"wakeConcurrency":8,"wakeQueueMs":1}),
        None,
    )
    .await;
    let url = server(inference_router(f.clone(), false)).await;
    assert_eq!(
        f.upstream
            .get(format!("{url}/_arca/fabric/status"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    let permit = f.slots.clone().acquire_owned().await.unwrap();
    let response = f
        .upstream
        .post(format!("{url}/v1/embeddings"))
        .json(&json!({"input":"hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND); // The floor received this turn.
    assert_eq!(f.status()["generation"], 1);
    assert_eq!(f.status()["tier1"]["state"], "waking");
    drop(permit);
}

#[tokio::test]
async fn min_zero_serverless_stops_probing_an_idle_service() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let probes = Arc::new(AtomicUsize::new(0));
    let counter = probes.clone();
    let burst = server(Router::new().route("/v1/models", models()).route(
        "/health",
        get(move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, SeqCst);
                StatusCode::OK
            }
        }),
    ))
    .await;
    let f = fabric(
        &dir,
        &floor,
        json!({"provider":"cloudRun","instanceId":"service","endpoint":burst,"dphUsd":0.5}),
        json!({"idleStopS":2,"drainGraceS":0}),
        None,
    )
    .await;
    step(&f, true).await;
    assert_eq!(probes.load(SeqCst), 0);
    drop(f.admit(true));
    step(&f, false).await;
    step(&f, false).await;
    assert_eq!(probes.load(SeqCst), 1);
    elapsed(3).await;
    for _ in 0..4 {
        step(&f, true).await;
    }
    assert_eq!(f.status()["tier1"]["state"], "stopped");
    assert_eq!(probes.load(SeqCst), 1);
}

#[tokio::test]
async fn a_delayed_stopped_inspection_cannot_overwrite_a_new_generation() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let count = Arc::new(AtomicUsize::new(0));
    let (seen, gate) = (entered.clone(), release.clone());
    let api = server(Router::new().route(
        "/instances/42/",
        get(move || {
            let (seen, gate, count) = (seen.clone(), gate.clone(), count.clone());
            async move {
                if count.fetch_add(1, SeqCst) == 1 {
                    seen.notify_one();
                    gate.notified().await;
                }
                Json(json!({"cur_state":"stopped"}))
            }
        }),
    ))
    .await;
    let f=fabric(&dir,&floor,json!({"provider":"vast","endpoint":floor,"instanceId":"42","apiBase":api,"tokenFile":dir.credential()}),json!({}),None).await;
    let worker = f.clone();
    let inspect = tokio::spawn(async move {
        worker.tick(0, true).await.unwrap();
    });
    entered.notified().await;
    drop(f.admit(true));
    release.notify_one();
    inspect.await.unwrap();
    assert_eq!(f.status()["generation"], 1);
    assert_eq!(f.status()["tier1"]["state"], "waking");
}

#[tokio::test]
async fn restart_adopts_a_scheduling_rental_without_issuing_start() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let stopped = Arc::new(AtomicBool::new(false));
    let (read, write) = (stopped.clone(), stopped.clone());
    let api=server(Router::new().route("/instances/42/",
        get(move ||{let flag=read.clone();async move{
            Json(json!({"cur_state":if flag.load(SeqCst) {"stopped"} else {"scheduling"},"dph_total":1.0}))
        }}).put(move|Json(body):Json<Value>|{let flag=write.clone();async move{
            assert_eq!(body,json!({"state":"stopped"}));flag.store(true,SeqCst);
        }}))).await;
    let slot = json!({"provider":"vast","instanceId":"42","endpoint":floor,"tokenFile":dir.credential(),"apiBase":api});
    let f = fabric(
        &dir,
        &floor,
        slot,
        json!({"schedulingTimeoutS":2}),
        Some(mock(&floor)),
    )
    .await;
    assert_eq!(f.status()["tier1"]["state"], "waking");
    elapsed(3).await;
    for _ in 0..3 {
        step(&f, false).await;
    }
    assert!(stopped.load(SeqCst));
    assert_eq!(
        f.status()["recent_receipts"][0]["event"],
        "slot_unschedulable"
    );
    assert_eq!(f.lock().selected, 1);
}

#[tokio::test]
async fn one_floor_slot_wakes_only_on_pressure_and_serializes_positive_zero() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let f = fabric(&dir, &floor, mock(&floor), json!({"tier0Slots":1}), None).await;
    let first = f.admit(false);
    assert_eq!(first.burst, None);
    assert_eq!(f.status()["tier1"]["state"], "stopped");
    assert!(f.status().to_string().contains("\"estimated_dph_usd\":0.0"));
    let _second = f.admit(false);
    assert_eq!(f.status()["generation"], 1);
}

#[tokio::test]
async fn vast_contract_readback_is_required_to_clear_billing() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let record = Arc::new(Mutex::new(
        json!({"actual_status":"offline","intended_status":"stopped"}),
    ));
    let read = record.clone();
    let api = server(Router::new().route(
        "/instances/42/",
        get(move || {
            let read = read.clone();
            async move {
                let record = read.lock().unwrap().clone();
                let code = if record.is_null() {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::OK
                };
                (code, Json(record))
            }
        }),
    ))
    .await;
    let slot = json!({"provider":"vast","endpoint":floor,"instanceId":"42","apiBase":api,"tokenFile":dir.credential()});
    let f = fabric(&dir, &floor, slot, json!({}), None).await;
    for (data, billable) in [
        (
            json!({"actual_status":"offline","cur_state":"running","intended_status":"stopped"}),
            true,
        ),
        (json!({"actual_status":"exited"}), true),
        (json!({"cur_state":"stopped","next_state":"running"}), true),
        (
            json!({"actual_status":"exited","intended_status":"stopped"}),
            false,
        ),
        (json!({"cur_state":"stopped"}), false),
        (Value::Null, true),
    ] {
        *record.lock().unwrap() = data;
        elapsed(2).await;
        step(&f, true).await;
        assert_eq!(f.status()["tier1"]["billable"], billable);
    }
    assert_eq!(f.status()["recent_receipts"], json!([]));
}

#[tokio::test]
async fn shared_inspection_budget_honors_retry_after_and_transient_backoff() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let api = server(Router::new().route(
        "/instances/{id}/",
        get(move || {
            let n = seen.fetch_add(1, SeqCst);
            async move {
                let code = match n {
                    0 => StatusCode::TOO_MANY_REQUESTS,
                    1 => StatusCode::SERVICE_UNAVAILABLE,
                    _ => StatusCode::OK,
                };
                (
                    code,
                    [("retry-after", "10")],
                    Json(json!({"cur_state":"stopped"})),
                )
            }
        }),
    ))
    .await;
    let primary = json!({"provider":"vast","endpoint":floor,"instanceId":"42","apiBase":api,"tokenFile":dir.credential()});
    let mut fallback = primary.clone();
    fallback["instanceId"] = json!("43");
    let f = fabric(&dir, &floor, primary, json!({}), Some(fallback)).await;
    assert_eq!(calls.load(SeqCst), 1);
    elapsed(9).await;
    f.tick(1, true).await.unwrap();
    assert_eq!(calls.load(SeqCst), 1);
    elapsed(2).await;
    f.tick(1, true).await.unwrap();
    elapsed(3).await;
    step(&f, true).await;
    assert_eq!(calls.load(SeqCst), 2);
    elapsed(2).await;
    step(&f, true).await;
    let start = Instant::now();
    f.tick(1, true).await.unwrap();
    assert!(start.elapsed() >= Duration::from_millis(950));
    assert_eq!(calls.load(SeqCst), 4);
}

#[tokio::test]
async fn late_demand_during_idle_inspection_keeps_warm_rental() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let block = Arc::new(AtomicBool::new(false));
    let stops = Arc::new(AtomicUsize::new(0));
    let (seen, gate, hold, count) = (
        entered.clone(),
        release.clone(),
        block.clone(),
        stops.clone(),
    );
    let api = server(
        Router::new().route(
            "/instances/42/",
            get(move || {
                let (seen, gate, hold) = (seen.clone(), gate.clone(), hold.clone());
                async move {
                    if hold.load(SeqCst) {
                        seen.notify_one();
                        gate.notified().await;
                    }
                    Json(json!({"actual_status":"running"}))
                }
            })
            .put(move || {
                count.fetch_add(1, SeqCst);
                async { StatusCode::OK }
            }),
        ),
    )
    .await;
    let f=fabric(&dir,&floor,json!({"provider":"vast","endpoint":floor,"instanceId":"42","apiBase":api,"tokenFile":dir.credential()}),json!({"idleStopS":3,"drainGraceS":0}),None).await;
    elapsed(2).await;
    step(&f, true).await;
    elapsed(4).await;
    step(&f, false).await;
    block.store(true, SeqCst);
    let worker = f.clone();
    let tick = tokio::spawn(async move {
        step(&worker, false).await;
    });
    entered.notified().await;
    let lease = f.admit(false);
    assert_eq!(lease.burst, Some(0));
    drop(lease);
    release.notify_one();
    tick.await.unwrap();
    assert_eq!(stops.load(SeqCst), 0);
    assert_eq!(f.status()["tier1"]["state"], "ready");
}

#[tokio::test]
async fn scheduling_during_a_burst_lease_defers_stop_until_release() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let state = Arc::new(Mutex::new("running"));
    let (read, write) = (state.clone(), state.clone());
    let api = server(
        Router::new().route(
            "/instances/42/",
            get(move || {
                let state = read.clone();
                async move {
                    let state = *state.lock().unwrap();
                    Json(json!({"actual_status":state,"cur_state":state}))
                }
            })
            .put(move || {
                *write.lock().unwrap() = "stopped";
                async { StatusCode::OK }
            }),
        ),
    )
    .await;
    let slot = json!({"provider":"vast","endpoint":floor,"instanceId":"42","apiBase":api,"tokenFile":dir.credential()});
    let f = fabric(&dir, &floor, slot, json!({"schedulingTimeoutS":2}), None).await;
    elapsed(2).await;
    step(&f, true).await;
    let lease = f.admit(false);
    assert_eq!(lease.burst, Some(0));
    *state.lock().unwrap() = "scheduling";
    for _ in 0..3 {
        elapsed(3).await;
        step(&f, true).await;
    }
    assert_eq!(*state.lock().unwrap(), "scheduling");
    assert_eq!(f.status()["active_streams"], 1);
    drop(lease);
    for _ in 0..4 {
        elapsed(3).await;
        step(&f, true).await;
    }
    assert_eq!(
        f.status()["recent_receipts"][0]["event"],
        "slot_unschedulable"
    );
}

#[tokio::test]
async fn wake_reconciles_rejected_and_unacknowledged_start_before_retry() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let attempts = Arc::new(AtomicUsize::new(0));
    let (read, write) = (attempts.clone(), attempts.clone());
    let api=server(Router::new().route("/instances/42/",get(move || {
        let running=read.load(SeqCst)>=2; async move { Json(json!({"cur_state":if running {"running"} else {"stopped"},"actual_status":if running {"running"} else {"exited"}})) }
    }).put(move || { write.fetch_add(1,SeqCst); async {StatusCode::BAD_GATEWAY} }))).await;
    let f=fabric(&dir,&floor,json!({"provider":"vast","endpoint":floor,"instanceId":"42","apiBase":api,"tokenFile":dir.credential()}),json!({}),None).await;
    drop(f.admit(true));
    for _ in 0..6 {
        elapsed(5).await;
        step(&f, false).await;
    }
    assert_eq!(attempts.load(SeqCst), 2);
    assert_eq!(f.status()["generation"], 1);
    assert_eq!(f.admit(false).burst, Some(0));
}

#[tokio::test]
async fn promotion_requires_discovery_even_without_configured_model() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let data = Arc::new(Mutex::new(json!([])));
    let read = data.clone();
    let endpoint = server(
        Router::new()
            .route("/health", get(|| async { StatusCode::OK }))
            .route(
                "/v1/models",
                get(move || {
                    let read = read.clone();
                    async move { Json(json!({"data":read.lock().unwrap().clone()})) }
                }),
            ),
    )
    .await;
    let f = fabric(&dir, &floor, mock(&endpoint), json!({}), None).await;
    drop(f.admit(true));
    step(&f, false).await;
    for invalid in [json!([]), json!([{}]), json!([{"id":" "}])] {
        *data.lock().unwrap() = invalid;
        step(&f, false).await;
        assert_eq!(f.status()["tier1"]["state"], "waking");
    }
    *data.lock().unwrap() = json!([{"id":"other"}]);
    let mut slot = mock(&endpoint);
    slot["model"] = json!("missing");
    assert!(!f.readiness(&serde_json::from_value(slot).unwrap()).await);
    step(&f, false).await;
    assert_eq!(f.admit(false).burst, Some(0));
}

#[tokio::test]
async fn failed_liveness_preserves_progressing_streams_and_expires_stalls() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let health = Arc::new(AtomicBool::new(true));
    let read = health.clone();
    let endpoint = server(
        Router::new()
            .route("/v1/models", models())
            .route(
                "/health",
                get(move || {
                    let ok = read.load(SeqCst);
                    async move {
                        if ok {
                            StatusCode::OK
                        } else {
                            StatusCode::SERVICE_UNAVAILABLE
                        }
                    }
                }),
            )
            .route(
                "/v1/chat/completions",
                post(|| async {
                    let chunks = futures_util::stream::unfold(0, |n| async move {
                        if n >= 4 {
                            std::future::pending::<()>().await;
                        }
                        if n > 0 {
                            tokio::time::sleep(Duration::from_millis(450)).await;
                        }
                        Some((
                            Ok::<_, Infallible>(Bytes::from_static(b"data: token\n\n")),
                            n + 1,
                        ))
                    });
                    (
                        [(header::CONTENT_TYPE, "text/event-stream")],
                        Body::from_stream(chunks),
                    )
                }),
            )
            .route("/v1/responses", post(std::future::pending::<StatusCode>)),
    )
    .await;
    let mut slot = mock(&endpoint);
    slot["mockRunning"] = json!(true);
    let f = fabric(
        &dir,
        &floor,
        slot,
        json!({"responseHeaderTimeoutS":1,"streamInactivityS":1,"bootGraceS":0,"zombieGraceS":0}),
        None,
    )
    .await;
    step(&f, true).await;
    let gateway = server(inference_router(f.clone(), true)).await;
    let stalled = f
        .upstream
        .post(format!("{gateway}/v1/responses"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(stalled.status(), StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(f.status()["active_streams"], 0);
    let mut stream = turn(&f.upstream, &gateway).await;
    health.store(false, SeqCst);
    for _ in 0..4 {
        assert_eq!(stream.chunk().await.unwrap().unwrap(), "data: token\n\n");
        step(&f, true).await;
        assert_eq!(f.status()["active_streams"], 1);
        assert_eq!(f.status()["recent_receipts"], json!([]));
    }
    assert!(stream.chunk().await.is_err());
    assert_eq!(f.status()["active_streams"], 0);
    for _ in 0..3 {
        step(&f, true).await;
    }
    assert_eq!(
        f.status()["recent_receipts"][0]["event"],
        "zombie_auto_stopped"
    );
}

#[tokio::test]
async fn journal_repairs_torn_tail_and_write_failure_does_not_block_fallback() {
    let dir = Scratch::new();
    let path = dir.0.join("journal");
    let prefix = b"{\"event\":\"previous\"}\n";
    let mut damaged = prefix.to_vec();
    damaged.extend_from_slice(b"bad-json\n{\"event\":");
    fs::write(&path, damaged).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let floor = ok_server().await;
    let mut fallback = mock(&floor);
    fallback["instanceId"] = json!("alternative");
    let f = fabric(&dir, &floor, mock(&floor), json!({}), Some(fallback)).await;
    assert_eq!(fs::read(&path).unwrap(), prefix);
    // A read-only descriptor makes the actual write fail without affecting the host filesystem.
    let unwritable = fs::File::open(&path).unwrap();
    let journal = Journal::writer(unwritable, prefix.len() as u64).unwrap();
    {
        let mut s = f.lock();
        s.journal = journal;
        s.rentals[0].phase = Phase::Stopping(Stop::Unschedulable);
    }
    step(&f, false).await;
    assert_eq!(f.lock().selected, 1);
    assert_eq!(f.admit(false).burst, None);
    let url = server(inference_router(f.clone(), true)).await;
    assert_eq!(
        f.upstream
            .get(format!("{url}/ready"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while f.status()["journal"]["write_errors"] == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(f.status()["journal"]["dropped_receipts"], 0);
    assert_eq!(
        f.status()["recent_receipts"][0]["event"],
        "slot_unschedulable"
    );
}

#[test]
fn config_preflights_private_paths_identities_rates_and_control_targets() {
    use std::os::unix::fs::symlink;
    let dir = Scratch::new();
    let credential = dir.credential();
    let endpoint = "http://127.0.0.1:8080";
    let primary =
        json!({"provider":"vast","instanceId":"42","endpoint":endpoint,"tokenFile":credential});
    let mut cfg = json!({"listen":"127.0.0.1:0","receiptsPath":dir.0.join("journal"),
        "tier0":{"provider":"owned","endpoint":endpoint},"tier1":primary,"fallback":primary});
    let validate = |v: &Value| {
        serde_json::from_value::<Config>(v.clone())
            .unwrap()
            .validate()
    };
    cfg["fallback"]["apiBase"] = json!("HTTPS://CONSOLE.VAST.AI:443/api/v0///");
    assert!(validate(&cfg).is_err());
    cfg["fallback"]["instanceId"] = json!("43");
    assert!(validate(&cfg).is_ok());
    cfg["tier1"]["instanceId"] = json!("0042");
    assert!(validate(&cfg).is_err());
    cfg["tier1"] = json!({"provider":"verda","instanceId":"00000000-0000-4000-8000-000000000001","endpoint":endpoint,"tokenFile":credential,"dphUsd":2.0,
        "deployment":{"osVolumeId":"volume","instanceType":"gpu","locationCode":"zone","hostname":"test"}});
    cfg["fallback"] = cfg["tier1"].clone();
    cfg["fallback"]["instanceId"] = json!("00000000-0000-4000-8000-000000000002");
    assert!(validate(&cfg).is_err());
    cfg["fallback"] = Value::Null;
    assert!(validate(&cfg).is_ok());
    cfg["tier1"]["dphUsd"] = json!(0.0);
    assert!(validate(&cfg).is_err());
    cfg["tier1"]["dphUsd"] = json!(2.0);
    cfg["tier1"]["instanceId"] = json!("opaque-credential-shaped-value");
    assert!(validate(&cfg).is_err());
    cfg["tier1"] = primary.clone();
    let journal = dir.0.join("journal");
    assert!(!journal.exists());
    fs::write(&journal, b"existing contents").unwrap();
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(validate(&cfg).is_err());
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(validate(&cfg).is_ok());
    assert_eq!(fs::read(&journal).unwrap(), b"existing contents");
    symlink(&dir.0, dir.0.join("link")).unwrap();
    cfg["tier1"]["tokenFile"] = json!(dir.0.join("link/credential"));
    assert!(validate(&cfg).is_err());
    cfg["tier1"] = primary.clone();
    cfg["receiptsPath"] = json!(dir.0.join("link/new-file"));
    assert!(validate(&cfg).is_err());
    symlink(&journal, dir.0.join("alias")).unwrap();
    cfg["receiptsPath"] = json!(dir.0.join("alias"));
    assert!(validate(&cfg).is_err());
}
