use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use arca_cx::firecracker::{CatalogClass, Firecracker, PoolConfig};
use arca_cx::{Budget, Error, Manager, SpawnRequest, handle, http};
use arca_kernel::identity::NodeKey;
use arca_mvm_engine::LaunchError;
use arca_mvm_engine::drain::DrainRouter;
use arca_mvm_engine::fake::FakeHelper;
use arca_mvm_engine::helper::Command;
use arca_mvm_engine::journal::JournalRecord;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const POOL: &str = "cx-test";
const TENANT: &str = "abcdefgh";
const SECRET: &str = "unique-tenant-fixture";
const ROOTFS: &str = "cx-fixture";

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let mut bytes = [0u8; 6];
        getrandom::fill(&mut bytes).unwrap();
        let id: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = std::env::temp_dir().join(format!("cx-{id}"));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
struct Rig {
    manager: Arc<Manager>,
    helper: FakeHelper,
    foreign: NodeKey,
    _scratch: Scratch,
}
impl Rig {
    fn new(router: Option<Arc<dyn DrainRouter + Send + Sync>>) -> Self {
        let scratch = Scratch::new();
        let helper = FakeHelper::new(&scratch.0);
        let cid = |generation: &str, image: &str| CatalogClass {
            rootfs_ref: image.into(),
            gen_id: generation.into(),
            gen_sha256: format!("sha256:{}", "a".repeat(64)),
            rootfs: format!("{image}.ext4"),
            vcpus: 1,
            ram_mib: 128,
            max_scratch_mib: 32,
        };
        let backend = Firecracker::new(
            POOL.into(),
            PoolConfig {
                tenant: TENANT.into(),
                subnet: "192.168.77.0/28".into(),
                uid_range: 17,
                dns: vec!["192.0.2.53".parse().unwrap()],
                kernel: "vmlinux".into(),
                helper: vec!["fake".into()],
                egress: vec![],
                classes: vec![cid("gen-0001", ROOTFS), cid("gen-0002", "cx-next")],
            },
            Arc::new(helper.clone()),
        )
        .unwrap()
        .with_health_probe(Arc::new(|_| true));
        let foreign = NodeKey::generate();
        let observed = helper.clone();
        let manager = Manager::open(
            &scratch.0.join("test"),
            "test-cluster".into(),
            NodeKey::generate(),
            vec![foreign.public()],
            vec![(
                backend,
                Budget {
                    max_instances: 2,
                    max_cpu: 2,
                    max_memory_mib: 256,
                    idle_ttl_seconds: 4,
                    max_lifetime_seconds: 10,
                },
            )],
            Arc::new(move |tenant, names| {
                assert_eq!(tenant, TENANT);
                assert!(
                    observed
                        .cx_calls()
                        .last()
                        .is_some_and(|(_, op)| *op == "identity")
                );
                Ok(names
                    .iter()
                    .map(|name| (name.clone(), SECRET.into()))
                    .collect())
            }),
        )
        .unwrap();
        let manager = if let Some(router) = router {
            manager.with_drain_router(router)
        } else {
            manager
        };
        Self {
            manager: Arc::new(manager),
            helper,
            foreign,
            _scratch: scratch,
        }
    }
    fn assert_empty(&self) {
        let status = self.manager.status(Some(TENANT), POOL).unwrap();
        assert_eq!(
            (
                status.instances,
                status.slots,
                status.cpu_milli,
                status.memory_mib
            ),
            (0, 0, 0, 0)
        );
        assert!(self.helper.jails().is_empty());
    }
    fn app(&self) -> axum::Router {
        http::router(
            self.manager.clone(),
            Arc::new(|headers| {
                let tenant = match headers.get("authorization")?.to_str().ok()? {
                    "Bearer fixture-tenant" => TENANT,
                    "Bearer other-tenant" => "hijklmnq",
                    _ => return None,
                };
                Some(http::Access {
                    tenant: Some(tenant.into()),
                    owner: false,
                    spawn: true,
                    touch: true,
                    close: true,
                    events: true,
                })
            }),
        )
    }
}

fn request(key: &str) -> SpawnRequest {
    serde_json::from_value(json!({
        "schema": "alex.fractal_cx.spawn.v1",
        "pool": POOL,
        "tenant_id": TENANT,
        "role": "cx",
        "person_key_hmac": format!("hmac:{}", "c".repeat(64)),
        "session_id": "cx-fixture-session",
        "idempotency_key": key,
        "rootfs_ref": ROOTFS,
        "gen_id": "gen-0001",
        "gen_sha256": format!("sha256:{}", "a".repeat(64)),
        "resources": {"vcpus": 1, "mem_mib": 128, "scratch_mib": 16, "idle_ttl_s": 4, "max_ttl_s": 10},
        "network_policy": "airgapped",
        "secret_names": ["FIXTURE_SECRET"],
    })).unwrap()
}

async fn http_call(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: &str,
    handle: Option<&str>,
    body: Value,
) -> axum::response::Response {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", token)
        .header("content-type", "application/json");
    if let Some(value) = handle {
        req = req.header(http::HANDLE_HEADER, value);
    }
    app.clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
}

async fn response_json(response: axum::response::Response) -> Value {
    serde_json::from_slice(&to_bytes(response.into_body(), 16_384).await.unwrap()).unwrap()
}

#[tokio::test]
async fn wire_admits_secret_free_classes_and_pins_follow_up_requests() {
    let rig = Rig::new(None);
    rig.manager.maintain();
    rig.assert_empty();
    let app = rig.app();
    let token = "Bearer fixture-tenant";
    let spawn = |key| serde_json::to_value(request(key)).unwrap();
    let response = http_call(
        &app,
        "POST",
        "/v1/microvms/spawn",
        token,
        None,
        spawn("first"),
    )
    .await;
    assert_eq!(response.status(), 201);
    let first = response_json(response).await;
    assert_eq!(first["state"], "ready");
    assert_eq!(first["handle"], first["session_handle"]);
    assert!(
        first["endpoint"]
            .as_str()
            .unwrap()
            .starts_with("http://192.168.77.")
    );
    assert!(first["expires_at"].as_str().unwrap().ends_with('Z'));
    let id = first["vm_id"].as_str().unwrap();
    let signed = first["session_handle"].as_str().unwrap();
    assert_eq!(
        response_json(
            http_call(
                &app,
                "POST",
                "/v1/microvms/spawn",
                token,
                None,
                spawn("first")
            )
            .await
        )
        .await["vm_id"],
        id
    );
    let mut next = spawn("second");
    next["rootfs_ref"] = "cx-next".into();
    next["gen_id"] = "gen-0002".into();
    let second = http_call(&app, "POST", "/v1/microvms/spawn", token, None, next).await;
    assert_eq!(second.status(), 201);
    let second = response_json(second).await;
    assert_eq!(
        http_call(
            &app,
            "POST",
            "/v1/microvms/spawn",
            token,
            None,
            spawn("third")
        )
        .await
        .status(),
        429
    );

    let commands = rig.helper.commands();
    let slots = |build| {
        commands
            .iter()
            .filter_map(|command| match command {
                Command::JailBoot { slot, .. } if build => Some(*slot),
                Command::JailRestore { slot, .. } if !build => Some(*slot),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(slots(true), vec![2, 3]);
    assert_eq!(slots(false), vec![0, 1]);
    let guest_calls = rig.helper.cx_calls();
    assert_eq!(guest_calls.len(), 4);
    for calls in guest_calls.chunks_exact(2) {
        assert_eq!(calls[0].0, calls[1].0);
        assert_eq!([calls[0].1, calls[1].1], ["identity", "start"]);
        assert!(!calls[0].0.contains("-cxb-"));
    }
    for call in rig.helper.api_calls() {
        assert!(!call.body.to_string().contains(SECRET));
        if call.path == "/drives/rootfs" {
            assert_eq!(call.body["is_read_only"], true);
        }
    }

    let touch = format!("/v1/microvms/{id}/touch");
    let ttl = json!({"idle_ttl_s": 4});
    assert_eq!(
        http_call(&app, "POST", &touch, token, None, ttl.clone())
            .await
            .status(),
        403
    );
    assert_eq!(
        http_call(
            &app,
            "POST",
            &touch,
            "Bearer other-tenant",
            Some(signed),
            ttl.clone()
        )
        .await
        .status(),
        403
    );
    assert_eq!(
        http_call(&app, "POST", &touch, token, Some(signed), ttl.clone())
            .await
            .status(),
        200
    );
    let foreign = handle::issue(
        &handle::Payload {
            cluster_id: "test-cluster".into(),
            node_id: rig.foreign.id(),
            pool: POOL.into(),
            instance_id: id.into(),
            tenant: TENANT.into(),
            exp_ms: first["expires_at_ms"].as_u64().unwrap(),
        },
        &rig.foreign,
    )
    .unwrap();
    let lost = http_call(&app, "POST", &touch, token, Some(&foreign), ttl.clone()).await;
    assert_eq!(lost.status(), 503);
    assert_eq!(response_json(lost).await["error"], "session_lost");
    assert_eq!(rig.helper.jails().len(), 2);
    let delete = format!("/v1/microvms/{id}");
    assert_eq!(
        http_call(&app, "DELETE", &delete, token, Some(signed), Value::Null)
            .await
            .status(),
        204
    );
    assert_eq!(
        http_call(&app, "POST", &touch, token, Some(signed), ttl)
            .await
            .status(),
        503
    );
    rig.manager
        .close(second["vm_id"].as_str().unwrap(), None, None, true)
        .unwrap();
    rig.assert_empty();

    let sse = http_call(&app, "GET", "/v1/microvms/events", token, None, Value::Null).await;
    assert_eq!(sse.status(), StatusCode::OK);
    assert_eq!(sse.headers()["content-type"], "text/event-stream");
    let mut body = sse.into_body().into_data_stream();
    use futures_util::StreamExt as _;
    let event = tokio::time::timeout(Duration::from_secs(2), body.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let event = std::str::from_utf8(&event).unwrap();
    assert!(event.contains("event: instance.lifecycle"));
    let data = event
        .lines()
        .find_map(|line| line.strip_prefix("data: "))
        .unwrap();
    let data: Value = serde_json::from_str(data).unwrap();
    let fields = data
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    assert_eq!(
        fields,
        [
            "atMs",
            "bootMs",
            "instanceId",
            "nodeId",
            "pool",
            "ramMib",
            "state"
        ]
    );
    assert_eq!(data["ramMib"], 128);
    for private in [
        SECRET,
        TENANT,
        signed,
        first["daemon_token"].as_str().unwrap(),
    ] {
        assert!(!event.contains(private));
    }
}

#[tokio::test]
async fn cancelled_spawn_and_failed_start_destroy_the_reserved_generation() {
    let rig = Rig::new(None);
    let (restoring, release) = rig.helper.gate("jail-restore");
    let manager = rig.manager.clone();
    let spawn = tokio::spawn(async move { manager.spawn(request("abandoned")).await });
    let command = tokio::task::spawn_blocking(move || {
        restoring.recv_timeout(Duration::from_secs(3)).unwrap()
    })
    .await
    .unwrap();
    assert!(matches!(command, Command::JailRestore { .. }));
    assert_eq!(rig.manager.status(None, POOL).unwrap().instances, 1);
    spawn.abort();
    assert!(matches!(spawn.await, Err(error) if error.is_cancelled()));
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while rig.manager.status(None, POOL).unwrap().instances > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    rig.assert_empty();
    rig.helper.fail_restores(1);
    assert!(matches!(
        rig.manager.spawn(request("restore-fail")).await,
        Err(Error::Unavailable)
    ));
    rig.assert_empty();
    rig.helper.fail_cx_starts(1);
    assert!(matches!(
        rig.manager.spawn(request("start-fail")).await,
        Err(Error::Unavailable)
    ));
    rig.assert_empty();
}

#[tokio::test]
async fn idle_reap_returns_cpu_memory_and_jails_to_zero() {
    let rig = Rig::new(None);
    rig.manager.maintain();
    let mut req = request("idle");
    req.resources.idle_ttl_s = 1;
    req.resources.max_ttl_s = 2;
    let session = rig.manager.spawn(req).await.unwrap();
    assert_eq!(rig.manager.status(None, POOL).unwrap().instances, 1);
    tokio::time::timeout(Duration::from_secs(4), async {
        while rig.manager.status(None, POOL).unwrap().instances > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        rig.manager
            .touch(&session.vm_id, &session.handle, Some(TENANT), 1),
        Err(Error::SessionLost)
    ));
    rig.assert_empty();
}

#[derive(Default)]
struct Streams {
    draining: tokio::sync::Notify,
    active: Mutex<bool>,
    release: Condvar,
}
impl DrainRouter for Streams {
    fn set_weight(&self, _: &JournalRecord, weight: u32) -> Result<(), LaunchError> {
        assert_eq!(weight, 0);
        self.draining.notify_one();
        Ok(())
    }
    fn active_streams(&self, _: &JournalRecord) -> Result<u64, LaunchError> {
        let active = self.active.lock().unwrap();
        let (active, _) = self
            .release
            .wait_timeout_while(active, Duration::from_secs(5), |active| *active)
            .unwrap();
        Ok(u64::from(*active))
    }
}

#[tokio::test]
async fn drain_wait_leaves_journal_open_for_concurrent_admission() {
    let streams = Arc::new(Streams::default());
    let rig = Rig::new(Some(streams.clone()));
    let first = rig.manager.spawn(request("first")).await.unwrap();
    *streams.active.lock().unwrap() = true;
    let manager = rig.manager.clone();
    let closed = tokio::task::spawn_blocking(move || {
        manager.close(&first.vm_id, Some(&first.handle), None, false)
    });
    tokio::time::timeout(Duration::from_secs(2), streams.draining.notified())
        .await
        .unwrap();
    let started = Instant::now();
    let second = tokio::time::timeout(
        Duration::from_secs(2),
        rig.manager.spawn(request("while-draining")),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(started.elapsed() < Duration::from_secs(2));
    *streams.active.lock().unwrap() = false;
    streams.release.notify_all();
    closed.await.unwrap().unwrap();
    rig.manager.close(&second.vm_id, None, None, true).unwrap();
    rig.assert_empty();
}
