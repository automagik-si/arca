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
async fn ok_server() -> String {
    server(Router::new().route("/health", get(|| async { StatusCode::OK }))).await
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
                                return String::new();
                            }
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
    assert_eq!(status.as_object().unwrap().len(), 7);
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
    let (sleep, wake, read) = (sleeping.clone(), sleeping.clone(), sleeping.clone());
    let endpoint = server(
        Router::new()
            .route("/health", get(|| async { StatusCode::OK }))
            .route(
                "/sleep",
                post(move |Json(body): Json<Value>| {
                    let s = sleep.clone();
                    async move {
                        assert_eq!(body, json!({"level":"1"}));
                        s.store(true, SeqCst);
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
        assert_eq!(f.status()["tier1"]["state"], "soft_sleeping");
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
            Json(json!({"instances":{"actual_status":read.lock().unwrap().0,"dph_total":2.5,"gpu_util":3,"storage_total_cost":0.1}}))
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
        json!([{"id":"compute","os_volume_id":"volume","status":"running"}]),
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
    let slot = json!({"provider":"verda","instanceId":"compute","endpoint":floor,"dphUsd":3.0,"tokenFile":dir.credential(),"apiBase":format!("{api}/v1"),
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
        json!({"id":"compute","action":"delete","volume_ids":[],"delete_permanently":false})
    );
    *listings.lock().unwrap() =
        json!([{"id":"compute","os_volume_id":"volume","status":"offline"}]);
    step(&f, false).await;
    assert_eq!(f.status()["tier1"]["billable"], true);
    assert_eq!(f.status()["estimated_dph_usd"], 3.0);
    *listings.lock().unwrap() = json!([]);
    step(&f, false).await;
    assert_eq!(f.status()["estimated_dph_usd"], 0.0);
    assert_eq!(f.status()["recent_receipts"][0]["instance_id"], "compute");
    drop(f.admit(true));
    step(&f, false).await;
    assert_eq!(actions.lock().unwrap()[1]["image"], "volume");
    *listings.lock().unwrap() =
        json!([{"id":"replacement","os_volume_id":"volume","status":"running"}]);
    step(&f, false).await;
    assert_eq!(f.lock().rentals[0].id, "replacement");
    assert_eq!(f.status()["tier1"]["state"], "ready");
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
    let burst = server(Router::new().route(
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
                Json(json!({"actual_status":"stopped"}))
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
            Json(json!({"actual_status":if flag.load(SeqCst) {"stopped"} else {"scheduling"},"dph_total":1.0}))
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
