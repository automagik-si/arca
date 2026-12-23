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
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
};
use tokio::{net::TcpListener, sync::watch};

mod presoak;
mod profiles;
mod registry;
mod verda_spot;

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

// Journal::drop can return while the detached writer still holds the lock and flushes receipts.
fn wait_journal_closed(path: &Path) {
    use rustix::fs::{FlockOperation, flock};
    use std::time::Instant;

    let file = fs::File::open(path).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return,
            Err(rustix::io::Errno::WOULDBLOCK) => {
                assert!(Instant::now() < deadline, "journal still locked: {path:?}");
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => panic!("cannot lock journal {path:?}: {err}"),
        }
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
fn events<'a>(status: &'a Value, name: &str) -> Vec<&'a Value> {
    status["recent_receipts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["event"] == name)
        .collect()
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
    if matches!(f.slot(0).provider, Kind::Verda | Kind::Vast) {
        elapsed(1).await;
    }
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
        json!({"dailyBudgetUsd":10,"idleStopS":5,"drainGraceS":2}),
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
    assert_eq!(status.as_object().unwrap().len(), 10);
    assert_eq!(
        status["tier1"],
        json!({"state":"stopped","dph_usd":0.0,"billable":false,"active_streams":0,
        "pinned":false,"pin_reason":null,"lease_ttl_s":7200,"stopped_disk_ttl_s":7200,
        "lease_started_utc":null,"stopped_since_utc":status["tier1"]["stopped_since_utc"]})
    );
    assert_eq!(
        status["tier0"],
        json!({"state":"ready","dph_usd":0.0,"billable":false,"active_streams":0,
        "pinned":false,"pin_reason":null,"lease_ttl_s":7200,"stopped_disk_ttl_s":7200})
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
        f.status()["recent_receipts"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["event"],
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
                        if lose.swap(false, SeqCst) {
                            std::future::pending::<()>().await;
                        }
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
        json!({"dailyBudgetUsd":10,"softSleepIdleS":2,"idleStopS":5,"drainGraceS":0}),
        None,
    )
    .await;
    drop(f.admit(true));
    step(&f, false).await;
    step(&f, false).await;
    for cycle in 0..2 {
        elapsed(3).await;
        step(&f, false).await;
        assert_eq!(sleeping.load(SeqCst), cycle != 0);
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
            assert!(f.admit(true).burst.is_none());
            sleeping.store(true, SeqCst); // The timed-out sleep settles after the first read.
            step(&f, false).await;
            assert!(!sleeping.load(SeqCst)); // An acknowledged wake preceded readiness.
            sleeping.store(true, SeqCst);
            step(&f, false).await;
            assert!(f.admit(true).burst.is_none());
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
async fn ambiguous_sleep_recycles_vast_if_wake_or_readiness_never_recovers() {
    let floor = ok_server().await;
    for acknowledge_wake in [false, true] {
        let dir = Scratch::new();
        let sleeping = Arc::new(AtomicBool::new(false));
        let apply_sleep = Arc::new(Notify::new());
        let applied = Arc::new(Notify::new());
        let wakes = Arc::new(AtomicUsize::new(0));
        let (sleep, apply, done) = (sleeping.clone(), apply_sleep.clone(), applied.clone());
        let wake = wakes.clone();
        let endpoint = server(
            Router::new()
                .route("/v1/models", models())
                .route("/health", get(|| async { StatusCode::OK }))
                .route(
                    "/sleep",
                    post(move || {
                        let (sleep, apply, done) = (sleep.clone(), apply.clone(), done.clone());
                        tokio::spawn(async move {
                            apply.notified().await;
                            sleep.store(true, SeqCst);
                            done.notify_one();
                        });
                        std::future::pending::<StatusCode>()
                    }),
                )
                .route(
                    "/is_sleeping",
                    get(move || {
                        let asleep = sleeping.load(SeqCst);
                        async move { Json(json!({"is_sleeping":asleep})) }
                    }),
                )
                .route(
                    "/wake_up",
                    post(move || {
                        wake.fetch_add(1, SeqCst);
                        async move {
                            if acknowledge_wake {
                                StatusCode::OK
                            } else {
                                StatusCode::SERVICE_UNAVAILABLE
                            }
                        }
                    }),
                ),
        )
        .await;
        let stopped = Arc::new(AtomicBool::new(false));
        let stops = Arc::new(AtomicUsize::new(0));
        let (read, write) = (stopped.clone(), stops.clone());
        let api = server(Router::new().route("/instances/42/",
            get(move || {
                let state = if read.load(SeqCst) { "stopped" } else { "running" };
                async move { Json(json!({"instances":{"actual_status":state,"cur_state":state,"dph_base":1.0}})) }
            }).put(move |Json(body): Json<Value>| {
                assert_eq!(body["state"], "stopped");
                write.fetch_add(1, SeqCst);
                async { StatusCode::OK }
            })
        )).await;
        let slot = json!({"provider":"vast","dphUsd":1.0,"endpoint":endpoint,"instanceId":"42","apiBase":api,
            "tokenFile":dir.credential(),"sleepModeEnabled":true,"devSleepUrl":endpoint});
        let f = fabric(
            &dir,
            &floor,
            slot,
            json!({"dailyBudgetUsd":10,"softSleepIdleS":2,"idleStopS":60,
            "bootGraceS":0,"schedulingTimeoutS":6,"zombieGraceS":0}),
            None,
        )
        .await;
        step(&f, true).await;
        assert_eq!(f.status()["tier1"]["state"], "ready");
        elapsed(2).await;
        step(&f, false).await;
        assert_eq!(f.status()["tier1"]["state"], "waking");
        apply_sleep.notify_one(); // The backend applies sleep after the control timeout.
        applied.notified().await;
        for _ in 0..8 {
            assert!(f.admit(false).burst.is_none());
            step(&f, false).await;
            if stops.load(SeqCst) > 0 {
                break;
            }
        }
        assert!(wakes.load(SeqCst) >= 2);
        assert_eq!(stops.load(SeqCst), 1);
        let status = f.status();
        assert_eq!(status["tier1"]["state"], "stopping");
        assert_eq!(status["tier1"]["billable"], true);
        assert!(events(&status, "sleep_recovery_stopped").is_empty());

        stopped.store(true, SeqCst);
        step(&f, false).await;
        let status = f.status();
        assert_eq!(status["tier1"]["state"], "stopped");
        assert_eq!(status["tier1"]["billable"], false);
        assert_eq!(status["estimated_dph_usd"], 0.0);
        let receipt = events(&status, "sleep_recovery_stopped")[0];
        assert_eq!(receipt["event"], "sleep_recovery_stopped");
        assert_eq!(receipt["billable"], false);
        assert_eq!(receipt["saved_dph_usd"], 1.0);
        assert!(f.admit(true).burst.is_none());
        assert_eq!(
            f.status()["generation"].as_u64().unwrap(),
            status["generation"].as_u64().unwrap() + 1
        );
        drop(f);
        wait_journal_closed(&dir.0.join("journal"));
        let journal = fs::read_to_string(dir.0.join("journal")).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(journal.lines().last().unwrap()).unwrap(),
            *receipt
        );
    }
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
    slot["dphUsd"] = json!(0);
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
    assert_eq!(receipt["saved_dph_usd"], 0.0);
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
            let state_value = read.lock().unwrap().0.clone();
            Json(json!({"instances":{"actual_status":state_value,"cur_state":state_value,"dph_total":2.5,"gpu_util":3,"storage_cost":0.1,"storage_total_cost":0.1}}))
        }}).put(move |Json(body):Json<Value>|{let write=write.clone();async move{
            let mut s=write.lock().unwrap();
            let requested=body["state"].as_str().unwrap();
            s.1.push(requested.into());s.0=match requested {"running"=>"scheduling","stopped"=>"stopped",_=>panic!("unexpected action")}.into();
            StatusCode::OK
        }}))).await;
    let slot = json!({"provider":"vast","dphUsd":1.0,"endpoint":floor,"instanceId":"42","apiBase":format!("{api}/api/v0"),"tokenFile":dir.credential()});
    let f = fabric(
        &dir,
        &floor,
        slot,
        json!({"dailyBudgetUsd":10,"schedulingTimeoutS":2}),
        Some(mock(&floor)),
    )
    .await;
    elapsed(1).await;
    let InspectOutcome::Observed(inspection) =
        f.providers[0].inspect(f.slot(0), None, None).await.unwrap()
    else {
        panic!("expected observation")
    };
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
    assert_eq!(
        events(&f.status(), "slot_unschedulable")[0]["saved_dph_usd"],
        2.4
    );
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
        json!({"dailyBudgetUsd":10,"idleStopS":3,"drainGraceS":0}),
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
        events(&f.status(), "tier1_auto_stopped")[0]["instance_id"],
        "00000000-0000-4000-8000-000000000001"
    );
    drop(f.admit(true));
    step(&f, false).await;
    assert_eq!(actions.lock().unwrap()[1]["image"], "volume");
    *listings.lock().unwrap() =
        json!([{"id":"opaque-token-shaped-string","os_volume_id":"volume","status":"running"}]);
    elapsed(2).await;
    assert!(f.providers[0].inspect(f.slot(0), None, None).await.is_err());
    assert!(
        !f.status()
            .to_string()
            .contains("opaque-token-shaped-string")
    );
    elapsed(3).await;
    *listings.lock().unwrap() = json!([{"id":"00000000-0000-4000-8000-000000000002","os_volume_id":"volume","status":"running"}]);
    step(&f, false).await;
    assert_eq!(
        f.lock().rentals[0].receipt_id,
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
    let target = "00000000-0000-4000-8000-000000000002";
    let replacement = "00000000-0000-4000-8000-000000000003";
    let record = |id| json!({"id":id,"os_volume_id":"volume","status":"running"});
    *listings.lock().unwrap() = json!([record(replacement), record(target)]);
    elapsed(11).await;
    step(&f, false).await;
    assert_eq!(actions.lock().unwrap()[3]["id"], target);
    assert_eq!(events(&f.status(), "tier1_auto_stopped").len(), 1);
    *listings.lock().unwrap() = json!([record(replacement)]);
    step(&f, false).await;
    assert_eq!(
        events(&f.status(), "tier1_auto_stopped")[1]["instance_id"],
        target
    );
    assert_eq!(f.status()["tier1"]["billable"], true);
    assert_eq!(actions.lock().unwrap().len(), 4);
    // A rotated UUID-shaped bearer matches the adopted ID. It is still usable for
    // provider actions, but both receipt destinations use the local slot identifier.
    fs::write(f.slot(0).token_file.as_ref().unwrap(), replacement).unwrap();
    step(&f, true).await;
    elapsed(4).await;
    step(&f, false).await;
    step(&f, false).await;
    assert_eq!(actions.lock().unwrap()[4]["id"], replacement);
    *listings.lock().unwrap() = json!([]);
    step(&f, false).await;
    assert_eq!(
        events(&f.status(), "tier1_auto_stopped")[2]["instance_id"],
        "burst-slot"
    );
    assert!(!f.status().to_string().contains(replacement));
    drop(f);
    wait_journal_closed(&dir.0.join("journal"));
    let journal = fs::read_to_string(dir.0.join("journal")).unwrap();
    assert!(journal.contains("burst-slot"));
    assert!(!journal.contains(replacement));
}

#[tokio::test]
async fn dry_run_preserves_running_rental_and_appends_once() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let failed = server(Router::new()).await;
    let mut slot = mock(&failed);
    slot["mockRunning"] = json!(true);
    slot["dphUsd"] = json!(0);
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
    assert!(matches!(
        f.providers[0].inspect(f.slot(0), None, None).await,
        Ok(InspectOutcome::Observed(Inspection {
            status: ProviderStatus::Running,
            ..
        }))
    ));
}

#[tokio::test]
async fn separate_listener_keeps_status_private_and_queue_age_wakes_once() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let f = fabric(
        &dir,
        &floor,
        mock(&floor),
        json!({"dailyBudgetUsd":10,"tier0Slots":1,"wakeConcurrency":8,"wakeQueueMs":1}),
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
        json!({"dailyBudgetUsd":10,"idleStopS":2,"drainGraceS":0}),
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
                Json(json!({"actual_status":"exited","cur_state":"stopped"}))
            }
        }),
    ))
    .await;
    let f=fabric(&dir,&floor,json!({"provider":"vast","dphUsd":1.0,"endpoint":floor,"instanceId":"42","apiBase":api,"tokenFile":dir.credential()}),json!({"dailyBudgetUsd":10}),None).await;
    elapsed(1).await;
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
            Json(json!({"actual_status":if flag.load(SeqCst) {"exited"} else {"scheduling"},"cur_state":if flag.load(SeqCst) {"stopped"} else {"scheduling"},"dph_total":1.0}))
        }}).put(move|Json(body):Json<Value>|{let flag=write.clone();async move{
            assert_eq!(body,json!({"state":"stopped"}));flag.store(true,SeqCst);
        }}))).await;
    let slot = json!({"provider":"vast","dphUsd":1.0,"instanceId":"42","endpoint":floor,"tokenFile":dir.credential(),"apiBase":api});
    let f = fabric(
        &dir,
        &floor,
        slot,
        json!({"dailyBudgetUsd":10,"schedulingTimeoutS":2}),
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
        events(&f.status(), "slot_unschedulable")[0]["event"],
        "slot_unschedulable"
    );
    assert_eq!(f.lock().selected, 1);
}

#[tokio::test]
async fn one_floor_slot_wakes_only_on_pressure_and_serializes_positive_zero() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let f = fabric(
        &dir,
        &floor,
        mock(&floor),
        json!({"dailyBudgetUsd":10,"tier0Slots":1}),
        None,
    )
    .await;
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
    let slot = json!({"provider":"vast","dphUsd":1.0,"endpoint":floor,"instanceId":"42","apiBase":api,"tokenFile":dir.credential()});
    let f = fabric(&dir, &floor, slot, json!({"dailyBudgetUsd":10}), None).await;
    for (data, billable) in [
        (
            json!({"actual_status":"offline","cur_state":"running","intended_status":"stopped"}),
            true,
        ),
        (json!({"actual_status":"exited"}), true),
        (json!({"cur_state":"stopped","next_state":"running"}), true),
        (
            json!({"actual_status":"exited","intended_status":"stopped"}),
            true,
        ),
        (json!({"cur_state":"stopped"}), true),
        (
            json!({"actual_status":"exited","cur_state":"running","intended_status":"stopped"}),
            true,
        ),
        (
            json!({"actual_status":"frozen","cur_state":"stopped","intended_status":"stopped"}),
            true,
        ),
        (
            json!({"actual_status":"mystery","cur_state":"stopped"}),
            true,
        ),
        (
            json!({"actual_status":"stopped","cur_state":"mystery"}),
            true,
        ),
        (
            json!({"actual_status":"exited","cur_state":"stopped","next_state":"starting"}),
            true,
        ),
        (
            json!({"actual_status":"exited","cur_state":"stopped","intended_status":"starting"}),
            true,
        ),
        (
            json!({"actual_status":"exited","cur_state":"stopped","next_state":"unexpected"}),
            true,
        ),
        (
            json!({"actual_status":"exited","cur_state":"stopped","next_state":null}),
            false,
        ),
        (Value::Null, true),
    ] {
        *record.lock().unwrap() = data;
        elapsed(2).await;
        step(&f, true).await;
        assert_eq!(f.status()["tier1"]["billable"], billable);
    }
    for mask in 0..16 {
        let field = |bit, value| (mask & (1 << bit) != 0).then_some(value);
        *record.lock().unwrap() = json!({
            "actual_status":field(0,"exited"), "cur_state":field(1,"stopped"),
            "next_state":field(2,"stopped"), "intended_status":field(3,"stopped"),
        });
        elapsed(2).await;
        step(&f, true).await;
        assert_eq!(
            f.status()["tier1"]["billable"],
            mask & 3 != 3,
            "nullable fields {mask}"
        );
    }
    assert!(
        f.status()["recent_receipts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| matches!(
                r["event"].as_str(),
                Some("lease_started" | "rental_stopped" | "spend_tick")
            ))
    );
}

#[tokio::test]
async fn vast_compute_estimate_and_stop_receipt_use_hourly_disk_cost() {
    let floor = ok_server().await;
    let disk_hour = 0.002074074074074074;
    let disk_rate = 0.14933333333333335;
    let total = 1.0020740740740741;
    for (prices, expected) in [
        (
            json!({"storage_total_cost":disk_hour,"storage_cost":disk_rate}),
            1.0,
        ),
        (json!({"storage_total_cost":disk_hour}), 1.0),
        (
            json!({"dph_base":0.75,"storage_total_cost":disk_hour}),
            0.75,
        ),
        (json!({"storage_cost":disk_rate}), total),
        (json!({"dph_base":0.0,"storage_cost":disk_rate}), total),
        (json!({"dph_base":0.0,"storage_total_cost":2.0}), 0.0),
        (json!({"storage_total_cost":-1.0}), total),
    ] {
        let dir = Scratch::new();
        let stopped = Arc::new(AtomicBool::new(false));
        let read = stopped.clone();
        let api = server(
            Router::new().route(
                "/instances/42/",
                get(move || {
                    let mut record = prices.clone();
                    let state = if read.load(SeqCst) {
                        "stopped"
                    } else {
                        "running"
                    };
                    record["actual_status"] = json!(state);
                    record["cur_state"] = json!(state);
                    record["dph_total"] = json!(total);
                    async move { Json(json!({"instances":record})) }
                })
                .put(move |Json(body): Json<Value>| {
                    assert_eq!(body["state"], "stopped");
                    stopped.store(true, SeqCst);
                    async { StatusCode::OK }
                }),
            ),
        )
        .await;
        let slot = json!({"provider":"vast","endpoint":floor,"instanceId":"42",
            "apiBase":api,"tokenFile":dir.credential(),"dphUsd":0.5});
        let f = fabric(
            &dir,
            &floor,
            slot,
            json!({"dailyBudgetUsd":10,"idleStopS":3,"drainGraceS":0}),
            None,
        )
        .await;
        step(&f, true).await;
        assert!((f.status()["estimated_dph_usd"].as_f64().unwrap() - expected).abs() < 1e-9);
        elapsed(3).await;
        for _ in 0..3 {
            step(&f, false).await;
        }
        let status = f.status();
        let receipt = events(&status, "tier1_auto_stopped")[0];
        assert_eq!(receipt["event"], "tier1_auto_stopped");
        assert!((receipt["saved_dph_usd"].as_f64().unwrap() - expected).abs() < 1e-9);
    }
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
                    Json(json!({"actual_status":"exited","cur_state":"stopped"})),
                )
            }
        }),
    ))
    .await;
    let primary = json!({"provider":"vast","dphUsd":1.0,"endpoint":floor,"instanceId":"42","apiBase":api,"tokenFile":dir.credential()});
    let mut fallback = primary.clone();
    fallback["instanceId"] = json!("43");
    let f = fabric(&dir, &floor, primary, json!({}), Some(fallback)).await;
    assert_eq!(calls.load(SeqCst), 1);
    elapsed(9).await;
    f.tick(1, true).await.unwrap();
    assert_eq!(calls.load(SeqCst), 1);
    elapsed(2).await;
    f.tick(1, true).await.unwrap();
    assert_eq!(calls.load(SeqCst), 2);
    elapsed(1).await;
    f.tick(1, true).await.unwrap();
    assert_eq!(calls.load(SeqCst), 2);
    f.tick(0, true).await.unwrap();
    assert_eq!(calls.load(SeqCst), 3);
    assert!(!f.lock().rentals[0].billable);
    f.tick(0, true).await.unwrap();
    assert!(!f.lock().rentals[0].billable);
    elapsed(2).await;
    f.tick(1, true).await.unwrap();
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
    let f=fabric(&dir,&floor,json!({"provider":"vast","dphUsd":1.0,"endpoint":floor,"instanceId":"42","apiBase":api,"tokenFile":dir.credential()}),json!({"dailyBudgetUsd":10,"idleStopS":3,"drainGraceS":0}),None).await;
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
    let slot = json!({"provider":"vast","dphUsd":1.0,"endpoint":floor,"instanceId":"42","apiBase":api,"tokenFile":dir.credential()});
    let f = fabric(
        &dir,
        &floor,
        slot,
        json!({"dailyBudgetUsd":10,"schedulingTimeoutS":2}),
        None,
    )
    .await;
    elapsed(2).await;
    step(&f, true).await;
    let lease = f.admit(false);
    assert_eq!(lease.burst, Some(0));
    *state.lock().unwrap() = "scheduling";
    for _ in 0..3 {
        elapsed(3).await;
        step(&f, true).await;
    }
    assert!(f.admit(true).burst.is_none());
    assert_eq!(*state.lock().unwrap(), "scheduling");
    assert_eq!(f.status()["active_streams"], 1);
    drop(lease);
    for _ in 0..4 {
        elapsed(3).await;
        step(&f, true).await;
    }
    assert_eq!(events(&f.status(), "slot_unschedulable").len(), 1);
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
    let f=fabric(&dir,&floor,json!({"provider":"vast","dphUsd":1.0,"endpoint":floor,"instanceId":"42","apiBase":api,"tokenFile":dir.credential()}),json!({"dailyBudgetUsd":10}),None).await;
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
    let f = fabric(
        &dir,
        &floor,
        mock(&endpoint),
        json!({"dailyBudgetUsd":10}),
        None,
    )
    .await;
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
    assert!(f.readiness(&serde_json::from_value(slot).unwrap()).await == Readiness::Unready);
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
        json!({"dailyBudgetUsd":10,"responseHeaderTimeoutS":1,"streamInactivityS":1,"bootGraceS":0,"zombieGraceS":0}),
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
        assert!(events(&f.status(), "zombie_auto_stopped").is_empty());
    }
    assert!(stream.chunk().await.is_err());
    assert_eq!(f.status()["active_streams"], 0);
    for _ in 0..3 {
        step(&f, true).await;
    }
    assert_eq!(
        f.status()["recent_receipts"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["event"],
        "zombie_auto_stopped"
    );
}

#[tokio::test]
async fn journal_repairs_torn_tail_and_write_failure_does_not_block_fallback() {
    let dir = Scratch::new();
    let path = dir.0.join("journal");
    let prefix = b"{\"event\":\"previous\"}\n";
    let mut damaged = prefix.to_vec();
    damaged.extend_from_slice(b"{\"event\":");
    fs::write(&path, damaged).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let floor = ok_server().await;
    let mut fallback = mock(&floor);
    fallback["instanceId"] = json!("alternative");
    fallback["dphUsd"] = json!(0);
    let mut primary = mock(&floor);
    primary["dphUsd"] = json!(0);
    let f = fabric(&dir, &floor, primary, json!({}), Some(fallback)).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while f.status()["journal"]["state"] == "opening" {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(fs::read(&path).unwrap(), prefix);
    // A read-only descriptor makes the actual write fail without affecting the host filesystem.
    let unwritable = fs::File::open(&path).unwrap();
    let journal = Journal::writer(unwritable, prefix.len() as u64);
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
        events(&f.status(), "slot_unschedulable")[0]["event"],
        "slot_unschedulable"
    );
}

#[test]
fn config_preflights_private_paths_identities_rates_and_control_targets() {
    use std::os::unix::fs::symlink;
    let dir = Scratch::new();
    let credential = dir.credential();
    let endpoint = "http://127.0.0.1:8080";
    let primary = json!({"provider":"vast","dphUsd":1.0,"instanceId":"42","endpoint":endpoint,"tokenFile":credential});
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

#[tokio::test]
async fn recovered_scheduling_cancels_first_stop() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let running = Arc::new(AtomicBool::new(false));
    let read = running.clone();
    let stops = Arc::new(AtomicUsize::new(0));
    let count = stops.clone();
    let api = server(
        Router::new().route(
            "/instances/42/",
            get(move || {
                let state = if read.load(SeqCst) {
                    "running"
                } else {
                    "scheduling"
                };
                async move { Json(json!({"actual_status":state,"cur_state":state})) }
            })
            .put(move || {
                count.fetch_add(1, SeqCst);
                async { StatusCode::OK }
            }),
        ),
    )
    .await;
    let slot = json!({"provider":"vast","dphUsd":1.0,"endpoint":floor,"instanceId":"42","apiBase":api,"tokenFile":dir.credential()});
    let f = fabric(
        &dir,
        &floor,
        slot,
        json!({"dailyBudgetUsd":10,"schedulingTimeoutS":1}),
        None,
    )
    .await;
    step(&f, false).await;
    assert_eq!(f.status()["tier1"]["state"], "stopping");
    running.store(true, SeqCst);
    step(&f, false).await;
    step(&f, false).await;
    assert_eq!(f.admit(false).burst, Some(0));
    assert_eq!(stops.load(SeqCst), 0);
}

#[tokio::test]
async fn independent_control_scopes_and_target_failures_allow_fallback_inspections() {
    let floor = ok_server().await;
    for (code, shared) in [
        (StatusCode::SERVICE_UNAVAILABLE, false),
        (StatusCode::NOT_FOUND, true),
    ] {
        let dir = Scratch::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        let fallback_route = get(move || {
            seen.fetch_add(1, SeqCst);
            async { Json(json!({"actual_status":"exited","cur_state":"stopped"})) }
        });
        let api = server(
            Router::new()
                .route("/instances/42/", get(move || async move { code }))
                .route("/instances/43/", fallback_route.clone()),
        )
        .await;
        let fallback_api = if shared {
            api.clone()
        } else {
            server(Router::new().route("/instances/43/", fallback_route)).await
        };
        let slot = |id, base| json!({"provider":"vast","dphUsd":1.0,"endpoint":floor,"instanceId":id,"apiBase":base,"tokenFile":dir.credential()});
        let f = fabric(
            &dir,
            &floor,
            slot("42", api),
            json!({"reconcileIntervalS":1}),
            Some(slot("43", fallback_api)),
        )
        .await;
        if !shared {
            assert_eq!(calls.load(SeqCst), 1);
        }
        // Drive the production scheduler through several shared pacing windows.
        let worker = {
            let f = f.clone();
            tokio::spawn(async move { f.run().await })
        };
        tokio::time::timeout(Duration::from_secs(7), async {
            while calls.load(SeqCst) < 2 || f.lock().rentals[1].billable {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        worker.abort();
        let _ = worker.await;
        // The abort can interrupt an inspection before it records any pacing.
        // Finish one here, so that the next tick must be deferred.
        elapsed(2).await;
        assert!(matches!(
            f.providers[1].inspect(f.slot(1), None, None).await,
            Ok(InspectOutcome::Observed(_))
        ));
        f.lock().rentals[1].failures = 7;
        f.tick(1, true).await.unwrap();
        let s = f.lock();
        assert!(!s.rentals[1].billable);
        assert_eq!(s.rentals[1].failures, 7);
    }
}

#[tokio::test]
async fn canary_requires_nonempty_completion_choices_without_an_error() {
    let dir = Scratch::new();
    let reply = Arc::new(Mutex::new(Value::Null));
    let read = reply.clone();
    let endpoint = server(
        Router::new()
            .route("/health", get(|| async { StatusCode::OK }))
            .route("/v1/models", models())
            .route(
                "/v1/chat/completions",
                post(move || {
                    let response = read.lock().unwrap().clone();
                    async move { Json(response) }
                }),
            ),
    )
    .await;
    let mut slot = mock(&endpoint);
    slot["canary"] = json!(true);
    let f = fabric(&dir, &endpoint, slot, json!({"dailyBudgetUsd":10}), None).await;
    drop(f.admit(true));
    step(&f, false).await;
    for invalid in [
        json!({"error":{"message":"fail"},"choices":{"0":{"message":{"content":"fake"}}}}),
        json!({"choices":{"0":{"text":"fake"}}}),
        json!({"error":{},"choices":[{"text":"fake"}]}),
        json!({"choices":[{"text":" "},{"message":{"content":[{"type":"text","text":" "}]}}]}),
    ] {
        *reply.lock().unwrap() = invalid;
        step(&f, false).await;
        assert!(f.admit(false).burst.is_none());
    }
    *reply.lock().unwrap() =
        json!({"error":null,"choices":[{},{"message":{"content":[{"type":"text","text":"OK"}]}}]});
    step(&f, false).await;
    assert_eq!(f.admit(false).burst, Some(0));
}

#[tokio::test]
async fn downstream_backpressure_expires_a_lease_with_the_client_still_connected() {
    let dir = Scratch::new();
    let health = Arc::new(AtomicBool::new(true));
    let read = health.clone();
    let endpoint = server(
        Router::new()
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
            .route("/v1/models", models())
            .route(
                "/v1/chat/completions",
                post(|| async {
                    let chunks = futures_util::stream::unfold(
                        Bytes::from(vec![b'x'; 65536]),
                        |bytes| async move {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                            Some((Ok::<_, Infallible>(bytes.clone()), bytes))
                        },
                    );
                    Body::from_stream(chunks)
                }),
            ),
    )
    .await;
    let mut slot = mock(&endpoint);
    slot["mockRunning"] = json!(true);
    let f = fabric(
        &dir,
        &endpoint,
        slot,
        json!({"dailyBudgetUsd":10,"streamInactivityS":1,"zombieGraceS":0,"bootGraceS":0}),
        None,
    )
    .await;
    step(&f, true).await;
    let gateway = server(inference_router(f.clone(), true)).await;
    let mut client = turn(&f.upstream, &gateway).await;
    assert!(!client.chunk().await.unwrap().unwrap().is_empty());
    health.store(false, SeqCst);
    step(&f, true).await;
    assert_eq!(f.status()["tier1"]["active_streams"], 1);
    tokio::time::timeout(Duration::from_secs(8), async {
        while f.status()["active_streams"] != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    for _ in 0..3 {
        step(&f, true).await;
    }
    assert_eq!(
        f.status()["recent_receipts"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["event"],
        "zombie_auto_stopped"
    );
    drop(client);
}

#[tokio::test]
async fn verda_create_reconciles_rejection_and_lost_ack_with_eventual_visibility() {
    let floor = ok_server().await;
    for (response, invisible_polls) in [
        (Some(StatusCode::BAD_REQUEST), 0),
        (Some(StatusCode::UNPROCESSABLE_ENTITY), 0),
        (Some(StatusCode::TOO_MANY_REQUESTS), 0),
        (None, 0),
        (None, 2),
        (Some(StatusCode::REQUEST_TIMEOUT), 4),
        (Some(StatusCode::INTERNAL_SERVER_ERROR), 4),
        (Some(StatusCode::BAD_GATEWAY), 4),
        (Some(StatusCode::SERVICE_UNAVAILABLE), 4),
        (Some(StatusCode::GATEWAY_TIMEOUT), 4),
    ] {
        let reject_first = matches!(
            response,
            Some(
                StatusCode::BAD_REQUEST
                    | StatusCode::UNPROCESSABLE_ENTITY
                    | StatusCode::TOO_MANY_REQUESTS
            )
        );
        let dir = Scratch::new();
        let submitted = Arc::new(Mutex::new(Vec::<String>::new()));
        let empty = Arc::new(AtomicUsize::new(0));
        let (read, write) = (submitted.clone(), submitted.clone());
        let api = server(
            Router::new().route(
                "/instances",
                get(move || {
                    let markers = read.lock().unwrap();
                    let visible = markers.len() > usize::from(reject_first)
                        && empty.fetch_add(1, SeqCst) >= invisible_polls;
                    let records = if visible {
                        json!([{"id":"00000000-0000-4000-8000-000000000002","os_volume_id":"volume",
                    "description":markers.last().unwrap(),"status":"running"}])
                    } else {
                        json!([])
                    };
                    async move { Json(records) }
                })
                .post(move |Json(body): Json<Value>| {
                    let attempts = write.clone();
                    async move {
                        let count = {
                            let mut attempts = attempts.lock().unwrap();
                            attempts.push(body["description"].as_str().unwrap().to_owned());
                            attempts.len()
                        };
                        if count == 1 {
                            match response {
                                Some(status) => return status,
                                None => return std::future::pending().await,
                            }
                        }
                        StatusCode::CREATED
                    }
                }),
            ),
        )
        .await;
        let slot = json!({"provider":"verda","instanceId":"00000000-0000-4000-8000-000000000001","endpoint":floor,
            "dphUsd":1.0,"tokenFile":dir.credential(),"apiBase":api,"deployment":{"osVolumeId":"volume",
            "instanceType":"gpu","locationCode":"zone","hostname":"burst"}});
        let f = fabric(
            &dir,
            &floor,
            slot,
            json!({"dailyBudgetUsd":10,"createReconcileS":15}),
            None,
        )
        .await;
        drop(f.admit(true));
        step(&f, false).await;
        if reject_first {
            step(&f, false).await;
            assert_eq!(submitted.lock().unwrap().len(), 1);
        }
        for _ in 0..6 {
            step(&f, false).await;
        }
        let actions = submitted.lock().unwrap();
        assert_eq!(actions.len(), if reject_first { 2 } else { 1 });
        assert!(
            actions
                .iter()
                .all(|marker| *marker == format!("fabric-{}-1", f.slot(0).instance_id))
        );
        assert_eq!(
            f.lock().rentals[0].receipt_id,
            "00000000-0000-4000-8000-000000000002"
        );
        assert_eq!(f.status()["generation"], 1);
        assert_eq!(f.admit(false).burst, Some(0));
    }
}

#[tokio::test]
async fn journal_startup_corruption_keeps_floor_serving_and_fails_preflight() {
    let dir = Scratch::new();
    let endpoint = ok_server().await;
    let journal = dir.0.join("journal");
    fs::write(&journal, b"broken\n{}\n").unwrap();
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
    let path = dir.0.join("config");
    let addr = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    fs::write(&path,json!({"listen":addr,"receiptsPath":journal,"tier0":{"provider":"owned","endpoint":endpoint},
        "tier1":mock(&endpoint)}).to_string()).unwrap();
    assert!(Config::load(path.to_str().unwrap()).is_err());
    let cfg = Config::load_for_serve(path.to_str().unwrap()).unwrap();
    let service = tokio::spawn(crate::serve(cfg));
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = Client::builder().no_proxy().build().unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let ready = client.get(format!("http://{addr}/ready")).send().await;
            if ready.is_ok_and(|r| r.status().is_success()) {
                let status: Value = client
                    .get(format!("http://{addr}/_arca/fabric/status"))
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                if status["journal"]["state"] == "degraded" {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    service.abort();
    assert_eq!(fs::read(&journal).unwrap(), b"broken\n{}\n");
}

#[cfg(target_os = "linux")]
#[test]
fn traverse_only_ancestors_and_hardlinked_credentials_are_checked_by_descriptor() {
    use crate::config::{FileUse, private_file, separate_files};
    let dir = Scratch::new();
    let credential = dir.credential();
    let journal = dir.0.join("journal");
    fs::hard_link(&credential, &journal).unwrap();
    for mode in [0o711, 0o111] {
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(mode)).unwrap();
        let opened = private_file(&journal, FileUse::JournalCheck)
            .unwrap()
            .unwrap();
        assert!(separate_files(&opened, std::iter::once(&credential)).is_err());
    }
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700)).unwrap();
}

#[tokio::test]
async fn floor_serves_inference_while_initial_provider_read_is_pending() {
    let dir = Scratch::new();
    let entered = Arc::new(Notify::new());
    let seen = entered.clone();
    let api = server(Router::new().route(
        "/instances/42/",
        get(move || {
            seen.notify_one();
            std::future::pending::<StatusCode>()
        }),
    ))
    .await;
    let floor = server(
        Router::new()
            .route("/health", get(|| async { StatusCode::OK }))
            .route("/v1/chat/completions", post(|| async { "floor" })),
    )
    .await;
    let addr = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let cfg:Config=serde_json::from_value(json!({"listen":addr,"receiptsPath":dir.0.join("journal"),
        "tier0":{"provider":"owned","endpoint":floor},"tier1":{"provider":"vast","dphUsd":1.0,"apiBase":api,"instanceId":"42",
        "tokenFile":dir.credential(),"endpoint":floor}})).unwrap();
    let service = tokio::spawn(crate::serve(cfg));
    tokio::time::timeout(Duration::from_secs(2), async {
        entered.notified().await;
        let client = Client::builder().no_proxy().build().unwrap();
        let base = format!("http://{addr}");
        assert_eq!(
            client
                .get(format!("{base}/ready"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(turn(&client, &base).await.text().await.unwrap(), "floor");
    })
    .await
    .unwrap();
    service.abort();
}

#[derive(Default)]
struct VastFixture {
    running: AtomicBool,
    prices: Mutex<(Option<f64>, Option<f64>)>,
    response: Mutex<Option<Value>>,
    absent: AtomicBool,
    starts: AtomicUsize,
    deletes: AtomicUsize,
}

async fn paid_vast(dir: &Scratch, endpoint: &str, running: bool) -> (Value, Arc<VastFixture>) {
    let fixture = Arc::new(VastFixture::default());
    fixture.running.store(running, SeqCst);
    let (read, start, delete) = (fixture.clone(), fixture.clone(), fixture.clone());
    let api = server(
        Router::new().route(
            "/instances/1001/",
            get(move || {
                let state = if read.running.load(SeqCst) {
                    "running"
                } else {
                    "stopped"
                };
                let code = if read.absent.load(SeqCst) {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::OK
                };
                let (compute, storage) = *read.prices.lock().unwrap();
                let body = read.response.lock().unwrap().clone().unwrap_or_else(|| {
                    json!({"actual_status":state,"cur_state":state,
                        "dph_base":compute,"storage_total_cost":storage})
                });
                async move { (code, Json(body)) }
            })
            .put(move |Json(body): Json<Value>| {
                assert_eq!(body, json!({"state":"running"}));
                start.starts.fetch_add(1, SeqCst);
                start.running.store(true, SeqCst);
                async { StatusCode::OK }
            })
            .delete(move || {
                delete.deletes.fetch_add(1, SeqCst);
                async { StatusCode::ACCEPTED }
            }),
        ),
    )
    .await;
    (
        json!({"provider":"vast","instanceId":"1001","endpoint":endpoint,"apiBase":api,
        "tokenFile":dir.credential(),"dphUsd":0.0036}),
        fixture,
    )
}

#[tokio::test]
async fn vast_unknown_preserves_active_lease_and_enforces_both_caps() {
    let floor = ok_server().await;
    for (policy, event) in [
        (
            json!({"dailyBudgetUsd":1,"leaseTtlS":2}),
            "lease_expired_destroyed",
        ),
        (
            json!({"dailyBudgetUsd":0.000002}),
            "budget_exhausted_destroyed",
        ),
    ] {
        let dir = Scratch::new();
        let (slot, api) = paid_vast(&dir, &floor, true).await;
        let f = fabric(&dir, &floor, slot, policy, None).await;
        let start = f.status()["tier1"]["lease_started_utc"].clone();
        *api.response.lock().unwrap() =
            Some(json!({"actual_status":"exited","cur_state":"running"}));
        step(&f, true).await;
        assert_eq!(api.deletes.load(SeqCst), 0);
        step(&f, true).await;
        assert_eq!(f.status()["tier1"]["lease_started_utc"], start);
        assert_eq!(api.deletes.load(SeqCst), 1);
        assert!(events(&f.status(), event).is_empty());
        *api.response.lock().unwrap() = Some(json!({"instances":null}));
        step(&f, false).await;
        let status = f.status();
        assert_eq!(events(&status, event).len(), 1);
        assert_eq!(status["tier1"]["billable"], false);
        assert!(status["tier1"]["lease_started_utc"].is_null());
        step(&f, true).await;
        assert_eq!(f.status()["budget"]["run_spent_micros"], 3);
    }
}

#[tokio::test]
async fn vast_unknown_cold_start_bills_compute_and_enforces_zero_budget() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let (slot, api) = paid_vast(&dir, &floor, true).await;
    *api.response.lock().unwrap() = Some(json!({"actual_status":"exited","cur_state":"running"}));
    let f = fabric(&dir, &floor, slot, json!({}), None).await;
    assert!(f.status()["tier1"]["lease_started_utc"].is_string());
    assert_eq!(events(&f.status(), "lease_started").len(), 1);
    step(&f, false).await;
    assert_eq!(events(&f.status(), "spend_tick")[0]["compute_micros"], 1);
    assert_eq!(api.deletes.load(SeqCst), 1);
    api.absent.store(true, SeqCst);
    step(&f, false).await;
    assert_eq!(events(&f.status(), "budget_exhausted_destroyed").len(), 1);
    assert_eq!(f.status()["tier1"]["billable"], false);
}

#[tokio::test]
async fn vast_unknown_preserves_stopped_clock_and_defers_disk_deletion() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let (slot, api) = paid_vast(&dir, &floor, false).await;
    let f = fabric(&dir, &floor, slot, json!({"stoppedDiskTtlS":1}), None).await;
    let since = f.status()["tier1"]["stopped_since_utc"].clone();
    *api.response.lock().unwrap() = Some(json!({"actual_status":"exited","cur_state":"running"}));
    step(&f, true).await;
    assert_eq!(api.deletes.load(SeqCst), 0);
    assert_eq!(f.status()["tier1"]["stopped_since_utc"], since);
    assert!(f.status()["tier1"]["lease_started_utc"].is_null());
    *api.response.lock().unwrap() = None;
    step(&f, true).await;
    assert_eq!(api.deletes.load(SeqCst), 1);
}

#[tokio::test]
async fn vast_null_requires_a_targeted_delete() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let (slot, api) = paid_vast(&dir, &floor, true).await;
    let f = fabric(&dir, &floor, slot, json!({"dailyBudgetUsd":1}), None).await;
    *api.response.lock().unwrap() = Some(json!({"instances":null}));
    elapsed(1).await;
    assert!(f.providers[0].inspect(f.slot(0), None, None).await.is_err());
    assert_eq!(api.deletes.load(SeqCst), 0);
}

#[tokio::test]
async fn vast_null_after_delete_stops_charges_and_spares_healthy_fallback() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let (mut slot, api) = paid_vast(&dir, &floor, true).await;
    slot["leaseTtlS"] = json!(1);
    let mut fallback = mock(&floor);
    fallback["mockRunning"] = json!(true);
    fallback["dphUsd"] = json!(0.0036);
    let f = fabric(
        &dir,
        &floor,
        slot,
        json!({"dailyBudgetUsd":0.000010}),
        Some(fallback),
    )
    .await;
    step(&f, false).await;
    assert_eq!(api.deletes.load(SeqCst), 1);
    *api.response.lock().unwrap() = Some(json!({"instances":null}));
    step(&f, false).await;
    assert_eq!(
        events(&f.status(), "lease_expired_destroyed")[0]["billable"],
        false
    );
    elapsed(5).await;
    f.tick(1, true).await.unwrap();
    // Two seconds for Vast plus seven for the fallback, at one micro per second each.
    assert_eq!(f.status()["budget"]["run_spent_micros"], 9);
    assert_eq!(f.status()["budget"]["blocked"], false);
    assert!(f.lock().rentals[1].phase == Phase::Ready);
}

#[tokio::test]
async fn vast_stopped_disk_bills_hourly_total_or_converts_monthly_price_with_size() {
    let floor = ok_server().await;
    for (mut record, micros) in [
        (
            json!({"storage_total_cost":0.0072,"storage_cost":0.2667,"disk_space":72}),
            2,
        ),
        (json!({"storage_cost":0.18,"disk_space":72}), 5),
        (json!({"storage_cost":0.2667}), 1),
        (
            json!({"storage_total_cost":-1,"storage_cost":0.18,"disk_space":72}),
            1,
        ),
    ] {
        let dir = Scratch::new();
        let (mut slot, api) = paid_vast(&dir, &floor, false).await;
        slot["storageDphUsd"] = json!(0.0036);
        record["actual_status"] = json!("stopped");
        record["cur_state"] = json!("stopped");
        *api.response.lock().unwrap() = Some(json!({"instances":record}));
        let f = fabric(&dir, &floor, slot, json!({"dailyBudgetUsd":1}), None).await;
        step(&f, true).await;
        assert_eq!(
            events(&f.status(), "spend_tick")[0]["storage_micros"],
            micros
        );
    }
}

#[tokio::test]
async fn vast_requires_positive_compute_with_or_without_paid_storage() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let (mut slot, _) = paid_vast(&dir, &floor, false).await;
    slot.as_object_mut().unwrap().remove("dphUsd");
    let validate = |slot: &Value| {
        let cfg: Config = serde_json::from_value(json!({"listen":"127.0.0.1:0",
            "receiptsPath":dir.0.join("journal"),"tier0":{"provider":"owned","endpoint":floor},
            "tier1":slot}))
        .unwrap();
        cfg.validate_service()
    };
    assert!(validate(&slot).is_err());
    slot["storageDphUsd"] = json!(0.1);
    slot["dphUsd"] = json!(0.0);
    assert!(validate(&slot).is_err());
    slot["dphUsd"] = json!(0.0036);
    assert!(validate(&slot).is_ok());
}

#[tokio::test]
async fn vast_accrues_the_higher_rate_until_compute_or_disk_expiry() {
    let floor = ok_server().await;
    for (running, event, initial, floor_rate, raised) in [
        (true, "lease_expired_destroyed", 4, 2, 6),
        (false, "stopped_disk_auto_destroyed", 5, 3, 7),
    ] {
        let dir = Scratch::new();
        let (mut slot, api) = paid_vast(&dir, &floor, running).await;
        slot["dphUsd"] = json!(0.0072);
        slot["storageDphUsd"] = json!(0.0108);
        *api.prices.lock().unwrap() = (Some(0.0144), Some(0.018));
        let policy = json!({"dailyBudgetUsd":1,"leaseTtlS":3,"stoppedDiskTtlS":3});
        let f = fabric(&dir, &floor, slot, policy, None).await;
        *api.prices.lock().unwrap() = (Some(0.0036), Some(0.0036));
        step(&f, true).await;
        assert_eq!(f.status()["budget"]["run_spent_micros"], initial);
        *api.prices.lock().unwrap() = (Some(0.0216), Some(0.0252));
        step(&f, true).await;
        assert_eq!(
            f.status()["budget"]["run_spent_micros"],
            initial + floor_rate
        );
        assert_eq!(api.deletes.load(SeqCst), 0);
        step(&f, true).await;
        assert_eq!(
            f.status()["budget"]["run_spent_micros"],
            initial + floor_rate + raised
        );
        assert_eq!(api.deletes.load(SeqCst), 1);
        api.absent.store(true, SeqCst);
        step(&f, false).await;
        assert_eq!(events(&f.status(), event).len(), 1);
    }
}

#[tokio::test]
async fn zero_budget_deduplicates_blocked_demand_and_keeps_the_floor_available() {
    let dir = Scratch::new();
    let floor = server(
        Router::new()
            .route("/health", get(|| async { "ok" }))
            .route("/v1/chat/completions", post(|| async { "floor" })),
    )
    .await;
    let (slot, api) = paid_vast(&dir, &floor, false).await;
    *api.prices.lock().unwrap() = (Some(1.0), None);
    let f = fabric(&dir, &floor, slot.clone(), json!({}), None).await;
    assert_eq!(f.status()["budget"]["daily_budget_micros"], 0);
    assert_eq!(f.status()["tier1"]["state"], "stopped");
    let gateway = server(inference_router(f.clone(), true)).await;
    for _ in 0..3 {
        let response = f
            .upstream
            .post(format!("{gateway}/v1/chat/completions"))
            .header("X-Arca-Tier", "1")
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.text().await.unwrap(), "floor");
        f.queue_pressure();
        step(&f, true).await;
    }
    assert_eq!(api.starts.load(SeqCst), 0);
    assert_eq!(events(&f.status(), "budget_blocked").len(), 1);
    assert_eq!(f.status()["generation"], 0);
    let second = Scratch::new();
    let allowed = fabric(&second, &floor, slot, json!({"dailyBudgetUsd":1}), None).await;
    drop(allowed.admit(true));
    step(&allowed, false).await;
    assert_eq!(api.starts.load(SeqCst), 1);
}

#[tokio::test]
async fn each_budget_warns_then_drains_and_verifies_vast_deletion() {
    let floor = ok_server().await;
    for (window, cap) in [
        ("daily", "dailyBudgetUsd"),
        ("weekly", "weeklyBudgetUsd"),
        ("run", "perRunBudgetUsd"),
    ] {
        let dir = Scratch::new();
        let (slot, api) = paid_vast(&dir, &floor, true).await;
        let mut policy = json!({"dailyBudgetUsd":1});
        policy[cap] = json!(0.00001);
        let f = fabric(&dir, &floor, slot, policy, None).await;
        step(&f, true).await;
        let stream = f.admit(false);
        assert_eq!(stream.burst, Some(0));
        elapsed(7).await;
        f.tick(0, false).await.unwrap();
        let status = f.status();
        assert_eq!(status["budget"]["daily_spent_micros"], 8);
        assert_eq!(events(&status, "budget_warning_80pct")[0]["window"], window);
        assert_eq!(status["budget"]["blocked"], false);
        elapsed(2).await;
        f.tick(0, false).await.unwrap();
        assert_eq!(f.status()["budget"]["weekly_spent_micros"], 10);
        assert_eq!(f.status()["tier1"]["state"], "draining");
        assert_eq!(f.admit(true).burst, None);
        assert_eq!(api.deletes.load(SeqCst), 0);
        drop(stream);
        step(&f, false).await;
        assert_eq!(api.deletes.load(SeqCst), 1);
        assert!(events(&f.status(), "budget_exhausted_destroyed").is_empty());
        api.absent.store(true, SeqCst);
        step(&f, false).await;
        let status = f.status();
        assert_eq!(events(&status, "budget_exhausted_destroyed").len(), 1);
        assert_eq!(events(&status, "budget_warning_80pct").len(), 1);
        assert_eq!(status["budget"]["blocked"], true);
        assert_eq!(status["tier1"]["billable"], false);
        assert_clean(&status);
    }
}

#[tokio::test]
async fn disk_expiry_honors_pin_and_dry_run_and_survives_restart() {
    let floor = ok_server().await;
    for (pinned, dry) in [(false, false), (true, false), (false, true)] {
        let dir = Scratch::new();
        let (mut slot, api) = paid_vast(&dir, &floor, false).await;
        slot["storageDphUsd"] = json!(0.0036);
        slot["stoppedDiskTtlS"] = json!(6);
        if pinned {
            slot["pinned"] = json!(true);
            slot["pinReason"] = json!("keep warm");
        }
        let policy = json!({"dailyBudgetUsd":0.000004,"dryRun":dry});
        let f = fabric(&dir, &floor, slot.clone(), policy.clone(), None).await;
        let since = f.status()["tier1"]["stopped_since_utc"].clone();
        elapsed(4).await;
        f.tick(0, true).await.unwrap();
        assert_eq!(f.status()["budget"]["daily_spent_micros"], 4);
        drop(f);
        wait_journal_closed(&dir.0.join("journal"));
        let f = fabric(&dir, &floor, slot, policy, None).await;
        let status = f.status();
        assert_eq!(status["tier1"]["stopped_since_utc"], since);
        assert_eq!(status["budget"]["weekly_spent_micros"], 4);
        assert_eq!(status["budget"]["daily_spent_micros"], 4);
        assert_eq!(status["budget"]["blocked"], true);
        assert_eq!(events(&status, "spend_tick")[0]["storage_micros"], 4);
        f.queue_pressure();
        assert_eq!(f.status()["generation"], 0);
        elapsed(6).await;
        step(&f, true).await;
        step(&f, true).await;
        if pinned || dry {
            assert_eq!(api.deletes.load(SeqCst), 0);
            if pinned {
                assert_eq!(f.status()["tier1"]["pin_reason"], "keep warm");
            }
            if dry {
                assert_eq!(events(&f.status(), "stopped_disk_destroy_dry_run").len(), 1);
            }
        } else {
            assert_eq!(api.deletes.load(SeqCst), 1);
            api.absent.store(true, SeqCst);
            step(&f, true).await;
            assert_eq!(events(&f.status(), "stopped_disk_auto_destroyed").len(), 1);
        }
    }
}

#[tokio::test]
async fn verda_offline_compute_stays_billable_until_budget_or_six_hour_deletion() {
    let floor = ok_server().await;
    let id = "00000000-0000-4000-8000-000000000001";
    for (status, pinned, exhaust) in [
        ("offline", false, true),
        ("offline", true, true),
        ("stopped", false, false),
        ("stopped", true, true),
        ("shutdown", false, false),
        ("exited", true, false),
        ("error", false, false),
    ] {
        let dir = Scratch::new();
        let deleted = Arc::new(AtomicBool::new(false));
        let (read, write) = (deleted.clone(), deleted.clone());
        let api = server(
            Router::new().route(
                "/instances",
                get(move || {
                    let listing = if read.load(SeqCst) {
                        json!([])
                    } else {
                        json!([{"id":id,"os_volume_id":"volume","status":status}])
                    };
                    async move { Json(listing) }
                })
                .put(move |Json(body): Json<Value>| {
                    assert_eq!(body["action"], "delete");
                    assert_eq!(body["id"], id);
                    write.store(true, SeqCst);
                    async { StatusCode::ACCEPTED }
                }),
            ),
        )
        .await;
        let mut slot = json!({"provider":"verda","instanceId":id,"endpoint":floor,
            "dphUsd":0.0036,"tokenFile":dir.credential(),"apiBase":api,
            "deployment":{"osVolumeId":"volume","instanceType":"gpu","locationCode":"zone","hostname":"burst"}});
        if pinned {
            slot["pinned"] = json!(true);
            slot["pinReason"] = json!("keep warm");
        }
        let mut policy = json!({"dailyBudgetUsd":1,"leaseTtlS":21600,"idleStopS":30000});
        if exhaust {
            policy["perRunBudgetUsd"] = json!(0.000002);
        }
        let f = fabric(&dir, &floor, slot, policy, None).await;
        let start = f.status()["tier1"]["lease_started_utc"].clone();
        assert!(start.is_string());
        step(&f, true).await;
        step(&f, true).await;
        let snapshot = f.status();
        assert_eq!(snapshot["tier1"]["lease_started_utc"], start);
        assert!(snapshot["tier1"]["stopped_since_utc"].is_null());
        assert_eq!(snapshot["budget"]["run_spent_micros"], 2);
        assert_eq!(events(&snapshot, "spend_tick")[0]["compute_micros"], 1);
        assert_eq!(snapshot["budget"]["blocked"], exhaust);
        assert_eq!(
            events(&snapshot, "budget_exhausted_pinned_alert").len(),
            usize::from(pinned && exhaust)
        );
        let event = if exhaust && !pinned {
            "budget_exhausted_destroyed"
        } else {
            elapsed(21600 - 2 - 1).await; // One second before the hard cap.
            f.tick(0, false).await.unwrap();
            assert!(!deleted.load(SeqCst));
            step(&f, true).await;
            assert_eq!(f.status()["budget"]["run_spent_micros"], 21600);
            "lease_expired_destroyed"
        };
        assert!(deleted.load(SeqCst));
        assert_eq!(f.status()["tier1"]["lease_started_utc"], start);
        step(&f, false).await;
        assert!(f.status()["tier1"]["lease_started_utc"].is_null());
        assert_eq!(events(&f.status(), event).len(), 1);
    }
}

#[tokio::test]
async fn pinned_budget_alert_cannot_override_a_mandatory_lease() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let mut slot = mock(&floor);
    slot["mockRunning"] = json!(true);
    slot["pinned"] = json!(true);
    slot["pinReason"] = json!("keep warm");
    slot["leaseTtlS"] = json!(5);
    let f = fabric(&dir, &floor, slot.clone(), json!({}), None).await;
    let start = f.status()["tier1"]["lease_started_utc"].clone();
    assert!(start.is_string());
    drop(f);
    wait_journal_closed(&dir.0.join("journal"));
    let f = fabric(&dir, &floor, slot, json!({}), None).await;
    step(&f, true).await;
    step(&f, true).await;
    assert_eq!(f.status()["tier1"]["lease_started_utc"], start);
    assert_eq!(
        events(&f.status(), "budget_exhausted_pinned_alert").len(),
        1
    );
    assert!(f.admit(true).burst.is_none());
    elapsed(6).await;
    step(&f, false).await;
    step(&f, false).await;
    assert_eq!(events(&f.status(), "lease_expired_destroyed").len(), 1);
    assert!(matches!(
        f.providers[0].inspect(f.slot(0), None, None).await.unwrap(),
        InspectOutcome::Observed(Inspection {
            status: ProviderStatus::Deleted,
            ..
        })
    ));
}

#[tokio::test]
async fn replay_accounts_for_transfers_outside_recent_history_and_repairs_tail() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let path = dir.0.join("journal");
    let mut log = format!(
        "{}\n",
        json!({"event":"transfer","transfer_micros":50,"timestamp_utc":chrono::Utc::now().to_rfc3339()})
    );
    for i in 0..70 {
        log.push_str(&format!("{}\n", json!({"index":i})));
    }
    fs::write(&path, format!("{log}{{")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let mut slot = mock(&floor);
    slot["dphUsd"] = json!(0);
    let f = fabric(&dir, &floor, slot, json!({"dailyBudgetUsd":0.00005}), None).await;
    let status = f.status();
    assert_eq!(status["recent_receipts"].as_array().unwrap().len(), 64);
    assert_eq!(status["recent_receipts"][0]["index"], 6);
    assert_eq!(status["budget"]["daily_spent_micros"], 50);
    assert_eq!(status["budget"]["weekly_spent_micros"], 50);
    assert_eq!(fs::read_to_string(&path).unwrap(), log);
    f.queue_pressure();
    assert_eq!(f.status()["generation"], 1);
}

#[test]
fn invalid_budget_pin_and_lifetime_settings_fail_closed() {
    let base = json!({"listen":"127.0.0.1:0","receiptsPath":"receipts.jsonl",
        "tier0":{"provider":"owned","endpoint":"http://127.0.0.1"},
        "tier1":mock("http://127.0.0.1"),"policy":{}});
    let valid =
        |v| serde_json::from_value::<Config>(v).is_ok_and(|cfg| cfg.validate_service().is_ok());
    for target in ["tier1", "policy"] {
        for (field, value) in [
            ("leaseTtlS", 0),
            ("leaseTtlS", 21601),
            ("stoppedDiskTtlS", 0),
        ] {
            let mut v = base.clone();
            v[target][field] = json!(value);
            assert!(!valid(v));
        }
    }
    for name in ["dailyBudgetUsd", "weeklyBudgetUsd", "perRunBudgetUsd"] {
        for amount in [-1.0, 1e30] {
            let mut v = base.clone();
            v["policy"][name] = json!(amount);
            assert!(!valid(v));
        }
    }
    for reason in [
        Value::Null,
        json!("  "),
        json!("new\nline"),
        json!("BeArEr"),
        json!("a".repeat(257)),
    ] {
        let mut v = base.clone();
        v["tier1"]["pinned"] = json!(true);
        v["tier1"]["pinReason"] = reason;
        assert!(!valid(v));
    }
    for (tier, key, value) in [
        ("tier1", "pinReason", json!("unpaired")),
        ("tier1", "storageDphUsd", json!(-1)),
        ("tier0", "storageDphUsd", json!(1)),
    ] {
        let mut v = base.clone();
        v[tier][key] = value;
        assert!(!valid(v));
    }
}

#[tokio::test]
async fn hydrated_overdue_deadlines_fire_without_a_new_grace_period() {
    let floor = ok_server().await;
    for (running, field, event) in [
        (true, "lease_started_utc", "lease_expired_destroyed"),
        (false, "stopped_since_utc", "stopped_disk_auto_destroyed"),
    ] {
        let dir = Scratch::new();
        let (slot, api) = paid_vast(&dir, &floor, running).await;
        let path = dir.0.join("journal");
        let old = (chrono::Utc::now() - chrono::TimeDelta::hours(3)).to_rfc3339();
        let receipt =
            json!({"provider":"vast","instance_id":"1001","timestamp_utc":old,(field):old});
        fs::write(&path, format!("{receipt}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let f = fabric(&dir, &floor, slot, json!({"dailyBudgetUsd":1}), None).await;
        assert_eq!(f.status()["tier1"][field], old);
        step(&f, false).await;
        assert_eq!(api.deletes.load(SeqCst), 1);
        api.absent.store(true, SeqCst);
        step(&f, false).await;
        assert_eq!(events(&f.status(), event).len(), 1);
    }
}

#[tokio::test]
async fn zero_budget_destroys_an_already_active_paid_slot() {
    let dir = Scratch::new();
    let endpoint = ok_server().await;
    let mut slot = mock(&endpoint);
    slot["mockRunning"] = json!(true);
    let f = fabric(&dir, &endpoint, slot, json!({}), None).await;
    step(&f, true).await;
    step(&f, false).await;
    assert_eq!(events(&f.status(), "budget_exhausted_destroyed").len(), 1);
    assert_eq!(f.status()["tier1"]["state"], "stopped");
}

#[tokio::test]
async fn split_spend_at_utc_day_and_iso_week_boundaries() {
    let endpoint = ok_server().await;
    for (date, weekly) in [("2026-01-04T23:59:58Z", 3), ("2026-01-05T23:59:58Z", 5)] {
        let dir = Scratch::new();
        let mut slot = mock(&endpoint);
        slot["dphUsd"] = json!(0.0036);
        slot["mockRunning"] = json!(true);
        let f = fabric(&dir, &endpoint, slot, json!({"dailyBudgetUsd":1}), None).await;
        let then = date.parse::<Time>().unwrap();
        {
            let mut s = f.lock();
            s.started_utc = then;
            s.rentals[0].meter.lease = Some(then);
            s.rentals[0].meter.through = Some(then);
        }
        elapsed(5).await;
        f.tick(0, false).await.unwrap();
        let status = f.status();
        assert_eq!(status["budget"]["daily_spent_micros"], 3);
        assert_eq!(status["budget"]["weekly_spent_micros"], weekly);
        assert_eq!(status["budget"]["run_spent_micros"], 5);
    }
}
