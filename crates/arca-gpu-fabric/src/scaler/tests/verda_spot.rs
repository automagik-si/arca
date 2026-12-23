//! Spot rental, preemption, OAuth2 renewal and cold starts against a fake Verda API.
use super::*;
use arca_provider::compute_profile::ComputeProfileId;
use axum::{Extension, extract::State as Shared, http::HeaderMap, response::IntoResponse};
use std::collections::BTreeMap;

const FIRST: &str = "00000000-0000-4000-8000-000000000001";
const CLIENT_ID: &str = "fixture-client-id";
const CLIENT_SECRET: &str = "fixture-client-key";
const CHAT: &str = "/v1/chat/completions";
const IMAGE: &str = "24.04.cuda12.9-v100.docker";
const SCRIPT: &str = "#!/bin/bash\necho fixture-script-line\n";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Create {
    Accept,
    Refuse(u16),
    // Acknowledge the create, then list the machine as never placed.
    NoCapacity,
    // Create the machine, but lose the reply and hide the machine from some reads.
    Lose { hidden: usize },
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Volume {
    Attached,
    Detached,
    // Verda keeps billing a volume in the trash.
    Trash,
    DeletedPermanently,
}

struct Fake {
    create: Create,
    machines: Vec<Value>,
    hidden: usize,
    // Every volume that ever existed, with its state.
    volumes: BTreeMap<String, Volume>,
    // Whether the slot under test keeps the OS volume named `volume`.
    keeps: bool,
    // Keep listing a deleted machine as discontinued.
    linger: bool,
    posts: Vec<Value>,
    puts: Vec<Value>,
    calls: usize,
    unauthorized: usize,
    // OAuth2. Without a client, the API accepts the fixture bearer.
    oauth: bool,
    grants: Vec<Value>,
    grant_status: u16,
    expires_in: u64,
    // A fixed access token instead of a numbered one.
    token: Option<String>,
    valid: Option<String>,
    // Revoke the current token on the next request with this method.
    revoke_on: Option<Method>,
    // Every create must already be on record in this journal.
    journal: Option<PathBuf>,
}

type Api = Arc<Mutex<Fake>>;

fn machine(id: &str, status: &str) -> Value {
    json!({"id":id,"os_volume_id":"volume","status":status,"is_spot":true,"contract":"SPOT"})
}

impl Fake {
    fn authorize(&mut self, method: &Method, headers: &HeaderMap) -> bool {
        self.calls += 1;
        if self.revoke_on.as_ref() == Some(method) {
            self.revoke_on = None;
            self.valid = None;
        }
        let expected = if self.oauth {
            self.valid.as_ref().map(|t| format!("Bearer {t}"))
        } else {
            Some("Bearer fixture-provider-token".to_owned())
        };
        let ok = expected.is_some_and(|want| headers[header::AUTHORIZATION] == want);
        self.unauthorized += usize::from(!ok);
        ok
    }
    fn active(&self) -> Vec<&Value> {
        let live = |m: &&Value| m["status"] == "running";
        self.machines.iter().filter(live).collect()
    }
    fn volume_of(&mut self, machine: &Value) -> Option<&mut Volume> {
        self.volumes.get_mut(machine["os_volume_id"].as_str()?)
    }
    /// Volumes that still bill.
    fn live_volumes(&self) -> Vec<Volume> {
        let states = self.volumes.values().copied();
        states
            .filter(|v| *v != Volume::DeletedPermanently)
            .collect()
    }
    /// Evict every running machine, and keep listing it with this status.
    fn evict(&mut self, status: Option<&str>) {
        for mut m in std::mem::take(&mut self.machines) {
            if m["status"] == "running" {
                let left = match m["on_spot_discontinue"].as_str() {
                    None | Some("keep_detached") => Volume::Detached,
                    Some("delete_permanently") => Volume::DeletedPermanently,
                    Some(_) => Volume::Trash,
                };
                *self.volume_of(&m).unwrap() = left;
                let Some(status) = status else { continue };
                m["status"] = json!(status);
            }
            self.machines.push(m);
        }
    }
    /// Every create asked for spot compute only, and every request treated the OS
    /// volume as the disk mode of the slot demands.
    fn assert_safe(&self) {
        for post in &self.posts {
            assert_eq!(post["is_spot"], true, "{post}");
            assert_eq!(post["contract"], "SPOT", "{post}");
        }
        self.assert_disks();
    }
    fn assert_disks(&self) {
        assert!(self.active().len() <= 1);
        for post in &self.posts {
            if self.keeps {
                assert_eq!(post["image"], "volume", "{post}");
                assert!(post.get("os_volume").is_none(), "{post}");
            } else {
                assert_eq!(post["image"], IMAGE, "{post}");
                assert_eq!(
                    post["os_volume"],
                    json!({"name":"burst-os","size":100,"on_spot_discontinue":"delete_permanently"})
                );
            }
        }
        for put in &self.puts {
            let id = &put["id"];
            let expected = if self.keeps {
                json!({"action":"delete","id":id,"volume_ids":[],"delete_permanently":false})
            } else {
                json!({"action":"delete","id":id,"delete_permanently":true})
            };
            assert_eq!(*put, expected);
        }
        let used = !self.active().is_empty();
        let expected = match (self.keeps, used) {
            (_, true) => vec![Volume::Attached],
            (true, false) => vec![Volume::Detached],
            (false, false) => vec![],
        };
        assert_eq!(self.live_volumes(), expected);
    }
}

async fn list(Shared(api): Shared<Api>, headers: HeaderMap) -> axum::response::Response {
    let mut api = api.lock().unwrap();
    if !api.authorize(&Method::GET, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut machines = api.machines.clone();
    if api.hidden > 0 && machines.last().is_some_and(|m| m["status"] == "running") {
        api.hidden -= 1;
        machines.pop();
    }
    Json(machines).into_response()
}

async fn create(
    Shared(api): Shared<Api>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> StatusCode {
    let mut api = api.lock().unwrap();
    if !api.authorize(&Method::POST, &headers) {
        return StatusCode::UNAUTHORIZED;
    }
    if let Some(journal) = &api.journal {
        let journal = fs::read_to_string(journal).unwrap();
        let last: Value = serde_json::from_str(journal.lines().last().unwrap()).unwrap();
        let generation = &last["pending_create"]["generation"];
        let marker = format!("fabric-{}-{generation}", last["slot_id"].as_str().unwrap());
        assert_eq!(body["description"], marker);
    }
    api.posts.push(body.clone());
    if let Create::Refuse(status) = api.create {
        return StatusCode::from_u16(status).unwrap();
    }
    let id = format!("00000000-0000-4000-8000-{:012}", 100 + api.posts.len());
    let placed = api.create != Create::NoCapacity;
    let mut new = machine(&id, if placed { "running" } else { "no_capacity" });
    new["description"] = body["description"].clone();
    let volume = if let Some(os_volume) = body.get("os_volume") {
        new["on_spot_discontinue"] = os_volume["on_spot_discontinue"].clone();
        format!("os-{}", api.posts.len())
    } else {
        // Verda attaches an existing volume to one machine at a time.
        let volume = body["image"].as_str().unwrap().to_owned();
        assert_eq!(api.volumes[&volume], Volume::Detached);
        volume
    };
    new["os_volume_id"] = json!(volume);
    if placed {
        api.volumes.insert(volume, Volume::Attached);
    }
    api.machines.push(new);
    if let Create::Lose { hidden } = api.create {
        api.hidden = hidden;
        return StatusCode::BAD_GATEWAY;
    }
    StatusCode::CREATED
}

async fn act(Shared(api): Shared<Api>, headers: HeaderMap, Json(body): Json<Value>) -> StatusCode {
    let mut api = api.lock().unwrap();
    if !api.authorize(&Method::PUT, &headers) {
        return StatusCode::UNAUTHORIZED;
    }
    if body["action"] == "start" {
        api.puts.push(body);
        return StatusCode::ACCEPTED;
    }
    assert_eq!(body["action"], "delete");
    let at = api.machines.iter().position(|m| m["id"] == body["id"]);
    let mut gone = api.machines.remove(at.expect("a listed machine"));
    // Without a list, Verda deletes the OS volume. An explicit list replaces it.
    let deletes = match body.get("volume_ids") {
        None => true,
        Some(ids) => ids.as_array().unwrap().contains(&gone["os_volume_id"]),
    };
    *api.volume_of(&gone).unwrap() = match (deletes, body["delete_permanently"] == true) {
        (false, _) => Volume::Detached,
        (true, false) => Volume::Trash,
        (true, true) => Volume::DeletedPermanently,
    };
    if api.linger {
        gone["status"] = json!("discontinued");
        api.machines.push(gone);
    }
    api.puts.push(body);
    StatusCode::ACCEPTED
}

async fn grant(Shared(api): Shared<Api>, Json(body): Json<Value>) -> axum::response::Response {
    let mut api = api.lock().unwrap();
    api.grants.push(body);
    let status = StatusCode::from_u16(api.grant_status).unwrap();
    if status != StatusCode::OK {
        // A careless server may echo the credential.
        return (status, format!("{CLIENT_ID} {CLIENT_SECRET}")).into_response();
    }
    let numbered = format!("fixture-access-{}", api.grants.len());
    let token = api.token.clone().unwrap_or(numbered);
    api.valid = Some(token.clone());
    Json(json!({"access_token":token,"token_type":"Bearer","expires_in":api.expires_in}))
        .into_response()
}

/// A fake Verda that holds these machines and the retained OS volume of the slot.
async fn verda(machines: Vec<Value>) -> (String, Api) {
    let attached = machines.iter().any(|m| m["status"] == "running");
    let state = if attached {
        Volume::Attached
    } else {
        Volume::Detached
    };
    let api = Arc::new(Mutex::new(Fake {
        create: Create::Accept,
        machines,
        hidden: 0,
        volumes: [("volume".to_owned(), state)].into(),
        keeps: true,
        linger: false,
        posts: vec![],
        puts: vec![],
        calls: 0,
        unauthorized: 0,
        oauth: false,
        grants: vec![],
        grant_status: 200,
        expires_in: 3600,
        token: None,
        valid: None,
        revoke_on: None,
        journal: None,
    }));
    let url = server(
        Router::new()
            .route("/v1/instances", get(list).post(create).put(act))
            .route("/v1/oauth2/token", post(grant))
            .with_state(api.clone()),
    )
    .await;
    (format!("{url}/v1"), api)
}

async fn backend(name: &'static str) -> String {
    server(
        Router::new()
            .route("/health", get(|| async { StatusCode::OK }))
            .route(
                "/v1/models",
                get(move || async move { Json(json!({"data":[{"id":name}]})) }),
            )
            .route(CHAT, post(move || async move { name })),
    )
    .await
}

fn spot(dir: &Scratch, endpoint: &str, api: &str) -> Value {
    json!({"provider":"verda","instanceId":FIRST,"endpoint":endpoint,"model":"burst","dphUsd":3.6,
        "tokenFile":dir.credential(),"apiBase":api,"deployment":{"osVolumeId":"volume","spot":true,
        "instanceType":"gpu","locationCode":"zone","hostname":"burst"}})
}

/// The same slot without a retained OS volume.
fn no_disk(api: &Api, mut slot: Value) -> Value {
    let mut api = api.lock().unwrap();
    api.keeps = false;
    api.volumes.clear();
    let d = slot["deployment"].as_object_mut().unwrap();
    d.remove("osVolumeId");
    d.insert("image".into(), json!(IMAGE));
    d.insert("osVolume".into(), json!({"name":"burst-os","size":100}));
    slot
}

fn write_script(dir: &Scratch, script: impl AsRef<[u8]>) -> PathBuf {
    let path = dir.0.join("startup.sh");
    fs::write(&path, script).unwrap();
    path
}

fn write_client(dir: &Scratch, id: &str) -> PathBuf {
    let path = dir.0.join("client");
    let body = json!({"clientId":id,"clientSecret":CLIENT_SECRET});
    fs::write(&path, body.to_string()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn with_oauth(dir: &Scratch, api: &Api, mut slot: Value) -> Value {
    api.lock().unwrap().oauth = true;
    slot.as_object_mut().unwrap().remove("tokenFile");
    slot["oauthCredentialsFile"] = json!(write_client(dir, CLIENT_ID));
    slot
}

fn state(f: &Fabric) -> String {
    let status = f.status();
    status["tier1"]["state"].as_str().unwrap().to_owned()
}

fn assert_not_billing(f: &Fabric) {
    let status = f.status();
    assert_eq!(status["tier1"]["billable"], false);
    assert_eq!(status["estimated_dph_usd"], 0.0);
    assert!(status["tier1"]["lease_started_utc"].is_null());
    let spent = status["budget"]["run_spent_micros"].clone();
    f.lock().account();
    assert_eq!(f.status()["budget"]["run_spent_micros"], spent);
}

async fn until(f: &Fabric, wanted: &str, limit: usize) {
    for _ in 0..limit {
        if state(f) == wanted {
            return;
        }
        step(f, false).await;
    }
    assert_eq!(state(f), wanted);
}

/// Wait until the slot accepts that its machine is gone. Only a machine that Verda
/// lists as ended is certainly gone. Any other may just be missing from the list.
async fn settle_eviction(f: &Fabric, listed: Option<&str>, window: usize) {
    let mut waited = 0;
    while state(f) != "stopped" {
        assert_eq!(f.status()["tier1"]["billable"], true);
        step(f, waited == 0).await;
        waited += 1;
        assert!(waited <= window + 5);
    }
    if listed.is_some() {
        assert_eq!(waited, 1);
    } else {
        assert!(waited >= window, "{waited}");
    }
}

fn events_of(f: &Fabric, name: &str) -> usize {
    events(&f.status(), name).len()
}

fn starting(f: &Fabric) -> Option<u64> {
    f.starting(None, Some("burst"), &HashSet::new())
}

/// The slot telemetry that names a machine which the slot refuses to use.
fn alert(f: &Fabric) -> Value {
    f.status()["slots"][1]["alert"].clone()
}

async fn ask(f: &Fabric, url: &str, model: &str) -> (StatusCode, Option<u64>, String) {
    let request = f.upstream.post(format!("{url}{CHAT}"));
    let response = request.json(&json!({"model":model})).send().await.unwrap();
    let after = response.headers().get(header::RETRY_AFTER);
    let after = after.map(|v| v.to_str().unwrap().parse().unwrap());
    (response.status(), after, response.text().await.unwrap())
}

fn assert_starting(reply: &(StatusCode, Option<u64>, String), minutes: u64) {
    assert_eq!(reply.0, StatusCode::SERVICE_UNAVAILABLE);
    let after = reply.1.unwrap();
    assert!(after >= 1 && after.div_ceil(60) == minutes, "{after}");
    assert_eq!(
        serde_json::from_str::<Value>(&reply.2).unwrap(),
        json!({"error":format!("starting, try again in {minutes} minutes")})
    );
}

#[tokio::test]
async fn refused_spot_capacity_never_becomes_on_demand_or_keeps_billing() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    let refusals = [400, 409, 422, 429, 500, 503].map(Create::Refuse);
    let cases = refusals.into_iter().chain([Create::NoCapacity]);
    for (create, keeps) in cases.flat_map(|create| [(create, true), (create, false)]) {
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        api.lock().unwrap().create = create;
        let policy = json!({"dailyBudgetUsd":50,"bootGraceS":60,"createReconcileS":5});
        let mut slot = spot(&dir, &burst, &url);
        if !keeps {
            slot = no_disk(&api, slot);
        }
        let f = fabric(&dir, &floor, slot, policy, None).await;
        drop(f.route(Some("burst"), false));
        step(&f, false).await;
        if matches!(create, Create::Refuse(400..=499)) {
            // The refused create itself opened no lease and left nothing billable.
            assert_not_billing(&f);
            assert!(events(&f.status(), "lease_started").is_empty());
        }
        // Retries back off, then end with the demand that caused them.
        until(&f, "stopped", 120).await;
        assert_not_billing(&f);
        let attempts = api.lock().unwrap().posts.len();
        assert!((2..=8).contains(&attempts), "{create:?} {attempts}");
        for _ in 0..70 {
            step(&f, false).await;
        }
        assert_eq!(api.lock().unwrap().posts.len(), attempts);
        api.lock().unwrap().assert_safe();
        assert!(!f.lock().rentals[0].retired);

        // Capacity returns, and the next demand rents exactly one spot machine.
        api.lock().unwrap().create = Create::Accept;
        drop(f.route(Some("burst"), false));
        until(&f, "ready", 10).await;
        let api = api.lock().unwrap();
        assert_eq!(api.posts.len(), attempts + 1);
        assert_eq!(api.active().len(), 1);
        api.assert_safe();
    }
}

#[tokio::test]
async fn an_on_demand_deployment_keeps_its_payload_and_its_strict_statuses() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let mut slot = spot(&dir, &burst, &url);
    slot["deployment"].as_object_mut().unwrap().remove("spot");
    let f = fabric(&dir, &floor, slot, json!({"dailyBudgetUsd":50}), None).await;
    drop(f.route(Some("burst"), false));
    step(&f, false).await;
    assert_eq!(
        api.lock().unwrap().posts[0],
        json!({"instance_type":"gpu","hostname":"burst","description":format!("fabric-{FIRST}-1"),
            "location_code":"zone","image":"volume","ssh_key_ids":[]})
    );
    for (status, expected) in [
        ("discontinued", ProviderStatus::Deleted),
        ("notfound", ProviderStatus::Deleted),
        // Only a spot machine is known to hold no compute in this state.
        ("no_capacity", ProviderStatus::Unknown),
        ("deleted", ProviderStatus::Unknown),
    ] {
        api.lock().unwrap().machines =
            vec![json!({"id":FIRST,"os_volume_id":"volume","status":status})];
        elapsed(2).await;
        let inspected = f.providers[0].inspect(f.slot(0), None, None).await;
        let Ok(InspectOutcome::Observed(info)) = inspected else {
            panic!("inspection deferred");
        };
        assert_eq!(info.status, expected, "{status}");
    }
}

#[tokio::test]
async fn no_disk_deletions_leave_no_machine_and_no_volume() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    let grace = json!({"dailyBudgetUsd":50,"idleStopS":30,"drainGraceS":0});
    for (policy, event) in [
        (grace, "tier1_auto_stopped"),
        (json!({"dailyBudgetUsd":0.02}), "budget_exhausted_destroyed"),
        (
            json!({"dailyBudgetUsd":50,"leaseTtlS":25}),
            "lease_expired_destroyed",
        ),
    ] {
        for (script, linger) in [
            (None, false),
            (Some("startupScriptId"), true),
            (Some("startupScriptFile"), false),
            (Some("startupScriptFile"), true),
        ] {
            let dir = Scratch::new();
            let (url, api) = verda(vec![]).await;
            api.lock().unwrap().linger = linger;
            let mut slot = no_disk(&api, spot(&dir, &burst, &url));
            let mut created = json!({"instance_type":"gpu","hostname":"burst",
                "description":format!("fabric-{FIRST}-1"),"location_code":"zone",
                "ssh_key_ids":[],"is_spot":true,"contract":"SPOT","image":IMAGE,
                "os_volume":{"name":"burst-os","size":100,
                    "on_spot_discontinue":"delete_permanently"}});
            match script {
                Some("startupScriptId") => {
                    slot["deployment"]["startupScriptId"] = json!("fixture-script");
                    created["startup_script_id"] = json!("fixture-script");
                }
                Some(_) => {
                    slot["deployment"]["startupScriptFile"] = json!(write_script(&dir, SCRIPT));
                    created["startup_script"] = json!(SCRIPT);
                }
                None => {}
            }
            let f = fabric(&dir, &floor, slot, policy.clone(), None).await;
            drop(f.route(Some("burst"), false));
            until(&f, "ready", 5).await;
            let id = {
                let api = api.lock().unwrap();
                assert_eq!(api.posts, [created]);
                assert_eq!(api.live_volumes(), [Volume::Attached]);
                api.active()[0]["id"].clone()
            };

            elapsed(31).await;
            until(&f, "stopped", 5).await;
            assert_not_billing(&f);
            let status = f.status();
            let stopped = events(&status, event);
            assert_eq!(stopped.len(), 1, "{event}");
            assert_eq!(stopped[0]["instance_id"], id);
            {
                let api = api.lock().unwrap();
                assert_eq!(
                    api.puts,
                    [json!({"action":"delete","id":id,"delete_permanently":true})]
                );
                assert_eq!(api.machines.len(), usize::from(linger));
                assert!(api.active().is_empty());
                assert!(api.live_volumes().is_empty());
                api.assert_safe();
            }
            drop(f);
            wait_journal_closed(&dir.0.join("journal"));
            let journal = fs::read_to_string(dir.0.join("journal")).unwrap();
            for text in [status.to_string(), journal] {
                assert!(!text.contains("fixture-script"));
                assert!(!text.contains("startup.sh"));
            }
        }
    }
}

#[tokio::test]
async fn an_on_demand_no_disk_machine_also_takes_its_volume_along() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    api.lock().unwrap().linger = true;
    let mut slot = no_disk(&api, spot(&dir, &burst, &url));
    slot["deployment"]["spot"] = json!(false);
    let policy = json!({"dailyBudgetUsd":50,"idleStopS":30,"drainGraceS":0});
    let f = fabric(&dir, &floor, slot, policy, None).await;
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    elapsed(31).await;
    until(&f, "stopped", 5).await;
    assert_not_billing(&f);
    let api = api.lock().unwrap();
    assert_eq!((api.posts.len(), api.puts.len()), (1, 1));
    assert!(api.posts[0].get("is_spot").is_none());
    assert!(api.posts[0].get("contract").is_none());
    assert!(api.live_volumes().is_empty());
    api.assert_disks();
}

#[tokio::test]
async fn a_startup_script_is_read_for_every_create() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let mut slot = no_disk(&api, spot(&dir, &burst, &url));
    slot["deployment"]["startupScriptFile"] = json!(write_script(&dir, SCRIPT));
    let policy = json!({"dailyBudgetUsd":50,"bootGraceS":60});
    let f = fabric(&dir, &floor, slot, policy, None).await;
    // A script that became unusable stops the create before it reaches Verda.
    write_script(&dir, "echo no interpreter");
    drop(f.route(Some("burst"), false));
    until(&f, "stopped", 120).await;
    assert_not_billing(&f);
    assert!(api.lock().unwrap().posts.is_empty());

    let edited = "#!/bin/sh\ntrue\n";
    write_script(&dir, edited);
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    let api = api.lock().unwrap();
    assert_eq!(api.posts.len(), 1);
    assert_eq!(api.posts[0]["startup_script"], edited);
    api.assert_safe();
}

#[tokio::test]
async fn no_disk_preemption_leaves_no_volume_and_demand_rents_one_replacement() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    let lost = [0, 1, 4].map(|hidden| Create::Lose { hidden });
    for listed in [Some("discontinued"), Some("notfound"), None] {
        for create in [Create::Accept].into_iter().chain(lost) {
            let dir = Scratch::new();
            // An ended machine of an earlier gateway run carries the first marker too.
            let mut old = machine(FIRST, "discontinued");
            old["description"] = json!(format!("fabric-{FIRST}-1"));
            let (url, api) = verda(vec![old]).await;
            let slot = no_disk(&api, spot(&dir, &burst, &url));
            let policy = json!({"dailyBudgetUsd":50,"createReconcileS":15});
            let f = fabric(&dir, &floor, slot, policy, None).await;
            for attempt in 1..=2 {
                api.lock().unwrap().create = create;
                drop(f.route(Some("burst"), false));
                step(&f, false).await;
                assert_eq!(
                    matches!(f.lock().rentals[0].phase, Phase::CreatePending { .. }),
                    create != Create::Accept
                );
                until(&f, "ready", 10).await;
                for _ in 0..20 {
                    step(&f, true).await;
                }
                assert_eq!(state(&f), "ready");
                {
                    let mut api = api.lock().unwrap();
                    assert_eq!(api.posts.len(), attempt, "{listed:?} {create:?}");
                    assert_eq!(api.active().len(), 1);
                    api.assert_safe();
                    api.evict(listed);
                    assert!(api.live_volumes().is_empty());
                }
                settle_eviction(&f, listed, 15).await;
                assert_not_billing(&f);
                assert!(!f.lock().rentals[0].retired);
                // No demand, no replacement, and nothing left to delete.
                step(&f, true).await;
                let api = api.lock().unwrap();
                assert_eq!(api.posts.len(), attempt);
                assert!(api.puts.is_empty());
                api.assert_safe();
            }
        }
    }
}

#[tokio::test]
async fn a_no_disk_slot_deletes_only_machines_that_carry_its_marker() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    let named = |id: &str, volume: &str, description: Value| {
        let mut m = machine(id, "running");
        m["os_volume_id"] = json!(volume);
        m["description"] = description;
        m
    };
    let ours = "00000000-0000-4000-8000-000000000002";
    let other = "00000000-0000-4000-8000-000000000003";
    let marker = |g| json!(format!("fabric-{FIRST}-{g}"));
    let foreign = named(other, "foreign", json!(format!("fabric-{other}-1")));
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let slot = no_disk(&api, spot(&dir, &burst, &url));
    {
        let mut api = api.lock().unwrap();
        api.machines = vec![foreign.clone(), named(ours, "os", marker(7))];
        for volume in ["foreign", "os"] {
            api.volumes.insert(volume.into(), Volume::Attached);
        }
    }
    // A restarted gateway adopts its machine and later deletes only that one.
    let policy = json!({"dailyBudgetUsd":50,"idleStopS":30,"drainGraceS":0});
    let f = fabric(&dir, &floor, slot, policy, None).await;
    step(&f, true).await;
    assert_eq!(state(&f), "ready");
    elapsed(31).await;
    until(&f, "stopped", 5).await;
    {
        let api = api.lock().unwrap();
        assert_eq!(api.puts.len(), 1);
        assert_eq!(api.puts[0]["id"], ours);
        assert_eq!(api.machines, [foreign]);
        assert_eq!(api.volumes["os"], Volume::DeletedPermanently);
        assert_eq!(api.volumes["foreign"], Volume::Attached);
    }

    let twin = named(other, "twin", marker(2));
    for (machines, target, generation, expected) in [
        // Two live machines of one slot, and a configured ID without the marker.
        (
            vec![named(ours, "os", marker(1)), twin.clone()],
            None,
            None,
            None,
        ),
        (vec![named(FIRST, "os", Value::Null)], None, None, None),
        // An unanswered create accepts only its own marker.
        (vec![named(ours, "os", marker(1))], None, Some(2), None),
        (
            vec![named(ours, "os", marker(2))],
            None,
            Some(2),
            Some((ProviderStatus::Running, false)),
        ),
        // A deletion follows its own target.
        (
            vec![named(ours, "os", marker(1)), twin.clone()],
            Some(ours),
            None,
            Some((ProviderStatus::Running, true)),
        ),
        (
            vec![twin],
            Some(ours),
            None,
            Some((ProviderStatus::Deleted, true)),
        ),
    ] {
        api.lock().unwrap().machines = machines;
        elapsed(65).await;
        let seen = f.providers[0].inspect(f.slot(0), target, generation).await;
        let seen = match seen {
            Ok(InspectOutcome::Observed(info)) => Some((info.status, info.replacement_present)),
            Ok(InspectOutcome::Deferred) => panic!("inspection deferred"),
            Err(_) => None,
        };
        assert_eq!(seen, expected);
    }
}

#[test]
fn a_verda_slot_selects_exactly_one_disk_mode() {
    use std::os::unix::fs::symlink;
    let dir = Scratch::new();
    let endpoint = "http://127.0.0.1:8080";
    let keep = spot(&dir, endpoint, "http://127.0.0.1:9");
    let with = |changes: Value| {
        let mut slot = keep.clone();
        let d = slot["deployment"].as_object_mut().unwrap();
        for (key, value) in changes.as_object().unwrap() {
            d.insert(key.clone(), value.clone());
        }
        slot
    };
    let ephemeral = |changes: Value| {
        let mut all = json!({"osVolumeId":null,"image":IMAGE,"osVolume":{"name":"os","size":50}});
        for (key, value) in changes.as_object().unwrap() {
            all[key] = value.clone();
        }
        with(all)
    };
    let pair = |tier1: &Value, fallback: Value| {
        let cfg = json!({"listen":"127.0.0.1:0","receiptsPath":dir.0.join("journal"),
            "tier0":{"provider":"owned","endpoint":endpoint},"tier1":tier1,"fallback":fallback});
        serde_json::from_value::<Config>(cfg).is_ok_and(|cfg| cfg.validate().is_ok())
    };
    let valid = |slot: &Value| pair(slot, Value::Null);

    let script = write_script(&dir, SCRIPT);
    let volume = |on_evict: &str| json!({"name":"os","size":50,"onSpotDiscontinue":on_evict});
    for (slot, ok) in [
        (with(json!({})), true),
        (with(json!({"spot":false})), true),
        (with(json!({"osVolumeId":""})), false),
        (with(json!({"osVolumeId":null})), false),
        (with(json!({"image":IMAGE})), false),
        (with(json!({"osVolume":{"name":"os","size":50}})), false),
        (with(json!({"startupScriptId":"script"})), false),
        (with(json!({"startupScriptFile":script})), false),
        (ephemeral(json!({})), true),
        (ephemeral(json!({"spot":false})), true),
        (ephemeral(json!({"osVolumeId":"volume"})), false),
        (ephemeral(json!({"image":FIRST})), true),
        (ephemeral(json!({"image":""})), false),
        (ephemeral(json!({"image":"an image"})), false),
        (ephemeral(json!({"image":"../image"})), false),
        (ephemeral(json!({"osVolume":null})), false),
        (ephemeral(json!({"osVolume":{"size":50}})), false),
        (ephemeral(json!({"osVolume":{"name":" ","size":50}})), false),
        (ephemeral(json!({"osVolume":{"name":"os"}})), false),
        (ephemeral(json!({"osVolume":{"name":"os","size":0}})), false),
        (
            ephemeral(json!({"osVolume":{"name":"os","size":-1}})),
            false,
        ),
        (
            ephemeral(json!({"osVolume":volume("delete_permanently")})),
            true,
        ),
        (
            ephemeral(json!({"osVolume":volume("move_to_trash")})),
            false,
        ),
        (
            ephemeral(json!({"osVolume":volume("keep_detached")})),
            false,
        ),
        (ephemeral(json!({"osVolume":volume("unknown")})), false),
        // Verda never evicts an on-demand machine.
        (
            ephemeral(json!({"osVolume":volume("keep_detached"),"spot":false})),
            true,
        ),
        (
            ephemeral(json!({"osVolume":{"name":"os","size":50,
                "on_spot_discontinue":"delete_permanently"}})),
            true,
        ),
        (ephemeral(json!({"startupScriptId":FIRST})), true),
        (ephemeral(json!({"startupScriptId":""})), false),
        (ephemeral(json!({"startupScriptFile":script})), true),
        (
            ephemeral(json!({"startupScriptId":FIRST,"startupScriptFile":script})),
            false,
        ),
        (ephemeral(json!({"startupScriptFile":dir.0})), false),
        (
            ephemeral(json!({"startupScriptFile":dir.0.join("missing")})),
            false,
        ),
    ] {
        assert_eq!(valid(&slot), ok, "{}", slot["deployment"]);
    }

    let slot = ephemeral(json!({"startupScriptFile":script}));
    let filled = |len: usize| format!("#!{}", "x".repeat(len - 2)).into_bytes();
    for (body, ok) in [
        (filled(65536), true),
        (filled(65537), false),
        (b"echo".to_vec(), false),
        (b"\n#!/bin/sh".to_vec(), false),
        (vec![], false),
        (b"#!\xff".to_vec(), false),
    ] {
        write_script(&dir, &body);
        assert_eq!(valid(&slot), ok, "{} bytes", body.len());
    }
    write_script(&dir, SCRIPT);
    let alias = dir.0.join("alias");
    symlink(&script, &alias).unwrap();
    assert!(!valid(&ephemeral(json!({"startupScriptFile":alias}))));

    // Two slots may share an image, but neither an identity nor a retained volume.
    let second = |mut slot: Value| {
        slot["instanceId"] = json!("00000000-0000-4000-8000-000000000002");
        slot
    };
    let plain = ephemeral(json!({}));
    assert!(pair(&plain, second(plain.clone())));
    assert!(pair(&plain, second(keep.clone())));
    assert!(!pair(&plain, plain.clone()));
    assert!(!pair(&plain, keep.clone()));
    assert!(!pair(&keep, second(keep.clone())));
    let borrowed = ephemeral(json!({"image":"volume"}));
    assert!(!pair(&keep, second(borrowed.clone())));
    assert!(!pair(&borrowed, second(keep.clone())));
}

#[tokio::test]
async fn preemption_stops_billing_and_demand_rents_one_replacement() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    for (listed, detached) in [
        (Some("discontinued"), false),
        (Some("discontinued"), true),
        (Some("notfound"), false),
        (None, false),
    ] {
        let dir = Scratch::new();
        let (url, api) = verda(vec![machine(FIRST, "running")]).await;
        let policy = json!({"dailyBudgetUsd":50,"idleStopS":30,"drainGraceS":0});
        let f = fabric(&dir, &floor, spot(&dir, &burst, &url), policy, None).await;
        let gateway = server(inference_router(f.clone(), false)).await;
        step(&f, true).await;
        assert_eq!(state(&f), "ready");
        assert_eq!(f.status()["tier1"]["billable"], true);

        api.lock().unwrap().evict(listed);
        if detached {
            api.lock().unwrap().machines[0]["os_volume_id"] = Value::Null;
        }
        settle_eviction(&f, listed, 60).await;
        assert_not_billing(&f);
        assert!(!f.lock().rentals[0].retired);
        assert_eq!(events(&f.status(), "rental_deleted").len(), 1);
        assert!(api.lock().unwrap().puts.is_empty());
        assert_eq!(api.lock().unwrap().volumes["volume"], Volume::Detached);
        // No demand, no replacement.
        step(&f, true).await;
        assert!(api.lock().unwrap().posts.is_empty());

        let asked = (0..8).map(|_| ask(&f, &gateway, "burst"));
        for reply in futures_util::future::join_all(asked).await {
            assert_starting(&reply, 5);
        }
        until(&f, "ready", 10).await;
        for _ in 0..3 {
            step(&f, true).await;
        }
        assert_eq!(state(&f), "ready");
        assert_eq!(
            ask(&f, &gateway, "burst").await,
            (StatusCode::OK, None, "burst".into())
        );
        let replacement = {
            let api = api.lock().unwrap();
            assert_eq!(api.posts.len(), 1);
            assert_eq!(api.machines.len(), 1 + usize::from(listed.is_some()));
            api.assert_safe();
            api.active()[0]["id"].clone()
        };
        assert_eq!(f.lock().rentals[0].receipt_id, replacement);

        // An idle stop deletes only the replacement and keeps the volume again.
        elapsed(31).await;
        until(&f, "stopped", 5).await;
        assert_not_billing(&f);
        let api = api.lock().unwrap();
        assert_eq!(api.puts.len(), 1);
        assert_eq!(api.puts[0]["id"], replacement);
        api.assert_safe();
    }
}

#[tokio::test]
async fn a_lost_create_reply_after_preemption_never_rents_twice() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    // The ended machine may carry the same marker when the gateway restarted since.
    for listed in [None, Some("discontinued")] {
        for hidden in [0, 1, 4] {
            let dir = Scratch::new();
            let mut old = machine(FIRST, "running");
            old["description"] = json!(format!("fabric-{FIRST}-1"));
            let (url, api) = verda(vec![old]).await;
            let policy = json!({"dailyBudgetUsd":50,"createReconcileS":15});
            let f = fabric(&dir, &floor, spot(&dir, &burst, &url), policy, None).await;
            step(&f, true).await;
            {
                let mut api = api.lock().unwrap();
                api.evict(listed);
                api.create = Create::Lose { hidden };
            }
            settle_eviction(&f, listed, 15).await;
            drop(f.route(Some("burst"), false));
            step(&f, false).await;
            for _ in 0..=hidden {
                assert!(matches!(
                    f.lock().rentals[0].phase,
                    Phase::CreatePending { .. }
                ));
                drop(f.route(Some("burst"), false));
                step(&f, false).await;
            }
            until(&f, "ready", 3).await;
            for _ in 0..20 {
                step(&f, true).await;
            }
            {
                let mut api = api.lock().unwrap();
                assert_eq!(api.posts.len(), 1, "{listed:?} {hidden}");
                assert_eq!(api.active().len(), 1);
                api.assert_safe();
                // Two live machines on one volume are still an error.
                api.machines.push(machine(FIRST, "running"));
            }
            elapsed(2).await;
            assert!(f.providers[0].inspect(f.slot(0), None, None).await.is_err());
        }
    }
}

#[tokio::test]
async fn a_machine_evicted_during_its_boot_is_replaced_once() {
    let (floor, booting) = (backend("floor").await, server(Router::new()).await);
    let modes = [Some("discontinued"), Some("notfound"), None];
    let cases = modes.into_iter().flat_map(|m| [(m, true), (m, false)]);
    for ((listed, seen), keeps) in cases.flat_map(|c| [(c, true), (c, false)]) {
        let case = format!("{listed:?} seen={seen} keeps={keeps}");
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        let policy = json!({"dailyBudgetUsd":50,"bootGraceS":600,"createReconcileS":15});
        let mut slot = spot(&dir, &booting, &url);
        if !keeps {
            slot = no_disk(&api, slot);
        }
        let f = fabric(&dir, &floor, slot, policy, None).await;
        drop(f.route(Some("burst"), false));
        step(&f, false).await;
        if seen {
            step(&f, false).await;
        }
        assert_eq!(state(&f), "waking");
        assert_eq!(f.status()["tier1"]["billable"], true);
        assert_eq!(api.lock().unwrap().posts.len(), 1);

        api.lock().unwrap().evict(listed);
        let mut waited = 0;
        while f.status()["tier1"]["billable"] == true {
            step(&f, false).await;
            waited += 1;
            assert!(waited <= 20, "{case}");
        }
        // A machine that is only missing from the list can still appear, so wait for it.
        if listed.is_none() {
            assert!(waited >= 15, "{case} {waited}");
        } else {
            assert_eq!(waited, 1, "{case}");
        }
        assert_eq!(state(&f), "waking");
        assert_not_billing(&f);
        assert_eq!(events(&f.status(), "rental_deleted").len(), 1);
        let spent = f.status()["budget"]["run_spent_micros"].as_u64().unwrap();
        assert!(spent <= 21_000, "{case} {spent}");
        assert_eq!(api.lock().unwrap().posts.len(), 1);

        for _ in 0..40 {
            step(&f, false).await;
        }
        assert_eq!(state(&f), "waking");
        assert_eq!(f.status()["tier1"]["billable"], true);
        assert_eq!(f.status()["generation"], 1);
        let api = api.lock().unwrap();
        assert_eq!(api.posts.len(), 2, "{case}");
        assert_eq!(api.active().len(), 1);
        api.assert_safe();
    }
}

#[tokio::test]
async fn an_acknowledged_machine_that_is_listed_late_is_not_replaced() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let policy = json!({"dailyBudgetUsd":50,"createReconcileS":15});
    let slot = no_disk(&api, spot(&dir, &burst, &url));
    let f = fabric(&dir, &floor, slot, policy, None).await;
    drop(f.route(Some("burst"), false));
    step(&f, false).await;
    api.lock().unwrap().hidden = 10;
    for _ in 0..10 {
        step(&f, false).await;
        assert_eq!(state(&f), "waking");
        assert_eq!(f.status()["tier1"]["billable"], true);
    }
    until(&f, "ready", 2).await;
    assert_eq!(events(&f.status(), "lease_started").len(), 1);
    assert!(events(&f.status(), "rental_deleted").is_empty());
    let api = api.lock().unwrap();
    assert_eq!(api.posts.len(), 1);
    api.assert_safe();
}

#[tokio::test]
async fn a_wake_that_cannot_inspect_ends_with_its_boot_time() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    // The second boot time ends inside a long back-off between two inspections.
    for grace in [60_u64, 100] {
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        let slot = with_oauth(&dir, &api, spot(&dir, &burst, &url));
        let policy = json!({"dailyBudgetUsd":50,"bootGraceS":grace});
        let f = fabric(&dir, &floor, slot, policy, None).await;
        let gateway = server(inference_router(f.clone(), false)).await;
        {
            let mut api = api.lock().unwrap();
            api.valid = None;
            api.grant_status = 401;
        }
        assert_starting(&ask(&f, &gateway, "burst").await, grace.div_ceil(60));
        for _ in 0..grace - 5 {
            step(&f, false).await;
        }
        assert_eq!(state(&f), "waking");
        for _ in 0..10 {
            step(&f, false).await;
        }
        let ended = || {
            assert_eq!(state(&f), "stopped", "{grace}");
            assert_not_billing(&f);
            assert_eq!(f.starting(None, Some("burst"), &HashSet::new()), None);
            assert!(api.lock().unwrap().posts.is_empty());
        };
        ended();

        // Without new demand, the slot asks for no more tokens.
        let grants = api.lock().unwrap().grants.len();
        for _ in 0..200 {
            step(&f, false).await;
        }
        assert_eq!(api.lock().unwrap().grants.len(), grants);
        // The periodic reconcile still reads. Its failure implies no machine.
        step(&f, true).await;
        assert_eq!(api.lock().unwrap().grants.len(), grants + 1);
        ended();

        // Working credentials do not revive the old demand.
        api.lock().unwrap().grant_status = 200;
        elapsed(65).await;
        for watchdog in [false, true, false, true] {
            step(&f, watchdog).await;
        }
        ended();
        assert_starting(&ask(&f, &gateway, "burst").await, grace.div_ceil(60));
        until(&f, "ready", 5).await;
        let api = api.lock().unwrap();
        assert_eq!(api.posts.len(), 1);
        assert_eq!(api.active().len(), 1);
        api.assert_safe();
    }
}

#[tokio::test]
async fn a_wake_older_than_its_boot_time_rents_nothing() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let policy = json!({"dailyBudgetUsd":50,"bootGraceS":60});
    let f = fabric(&dir, &floor, spot(&dir, &burst, &url), policy, None).await;
    drop(f.route(Some("burst"), false));
    // No inspection ran in the meantime, so no attempt has failed either.
    elapsed(60).await;
    step(&f, false).await;
    assert_eq!(state(&f), "stopped");
    assert_not_billing(&f);
    assert!(api.lock().unwrap().posts.is_empty());
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    assert_eq!(api.lock().unwrap().posts.len(), 1);
}

#[tokio::test]
async fn a_stop_in_progress_accepts_the_eviction_of_its_machine() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    let dir = Scratch::new();
    let (url, api) = verda(vec![machine(FIRST, "running")]).await;
    let policy = json!({"dailyBudgetUsd":50});
    let f = fabric(&dir, &floor, spot(&dir, &burst, &url), policy, None).await;
    {
        let r = &mut f.lock().rentals[0];
        r.phase = Phase::Stopping(Stop::Idle);
        r.stop_target = Some(FIRST.into());
        r.stop_sent = Some(Instant::now());
    }
    api.lock().unwrap().evict(Some("discontinued"));
    step(&f, false).await;
    assert_eq!(state(&f), "stopped");
    assert_not_billing(&f);
    let stopped = f.status();
    let stopped = events(&stopped, "tier1_auto_stopped");
    assert_eq!(stopped[0]["instance_id"], FIRST);
}

#[tokio::test]
async fn oauth_tokens_are_shared_cached_and_renewed_before_expiry() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    let dir = Scratch::new();
    let (url, api) = verda(vec![machine(FIRST, "running")]).await;
    let slot = with_oauth(&dir, &api, spot(&dir, &burst, &url));
    // A quarter of a short lifetime is the safety margin, so this one lasts six seconds.
    api.lock().unwrap().expires_in = 8;
    // Only inspections may ask for a token, so nothing may end this rental.
    let policy = json!({"dailyBudgetUsd":50,"idleStopS":20000,"leaseTtlS":21600});
    let f = fabric(&dir, &floor, slot, policy, None).await;
    for _ in 0..4 {
        step(&f, true).await;
    }
    {
        let api = api.lock().unwrap();
        assert_eq!(api.calls, 5);
        assert_eq!(
            api.grants,
            [
                json!({"grant_type":"client_credentials","client_id":CLIENT_ID,
                "client_secret":CLIENT_SECRET})
            ]
        );
    }
    api.lock().unwrap().expires_in = 3600;
    elapsed(3).await;
    // Concurrent calls find the token due and share its renewal.
    let calls = (0..8).map(|_| f.providers[0].prepare_stop(f.slot(0), FIRST));
    let prepared = futures_util::future::join_all(calls).await;
    assert!(prepared.iter().all(|r| matches!(r, Ok(Some(_)))));
    assert_eq!(api.lock().unwrap().grants.len(), 2);
    elapsed(3539).await;
    step(&f, true).await;
    assert_eq!(api.lock().unwrap().grants.len(), 3); // One minute before expiry.

    // A token without any lifetime serves only the call that fetched it.
    api.lock().unwrap().expires_in = 0;
    elapsed(3541).await;
    for grants in 4..6 {
        step(&f, true).await;
        assert_eq!(api.lock().unwrap().grants.len(), grants);
    }
    assert_eq!(api.lock().unwrap().unauthorized, 0);
}

#[tokio::test]
async fn an_expired_oauth_token_never_blocks_an_inspection_create_or_deletion() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    for (method, policy, event) in [
        (Method::GET, json!({"dailyBudgetUsd":50}), None),
        (Method::POST, json!({"dailyBudgetUsd":50}), None),
        (
            Method::PUT,
            json!({"dailyBudgetUsd":50,"idleStopS":3,"drainGraceS":0}),
            Some("tier1_auto_stopped"),
        ),
        (
            Method::PUT,
            json!({"dailyBudgetUsd":0.002}),
            Some("budget_exhausted_destroyed"),
        ),
    ] {
        let dir = Scratch::new();
        let running = method != Method::POST;
        let machines = running.then(|| machine(FIRST, "running"));
        let (url, api) = verda(machines.into_iter().collect()).await;
        let slot = with_oauth(&dir, &api, spot(&dir, &burst, &url));
        let f = fabric(&dir, &floor, slot, policy, None).await;
        api.lock().unwrap().revoke_on = Some(method.clone());
        if running {
            step(&f, true).await;
        } else {
            drop(f.route(Some("burst"), false));
        }
        if let Some(event) = event {
            elapsed(3).await;
            until(&f, "stopped", 5).await;
            assert_eq!(events(&f.status(), event).len(), 1);
            assert_not_billing(&f);
            assert_eq!(api.lock().unwrap().puts.len(), 1);
        } else {
            until(&f, "ready", 5).await;
        }
        let api = api.lock().unwrap();
        assert_eq!((api.unauthorized, api.grants.len()), (1, 2), "{method}");
        assert_eq!(api.posts.len(), usize::from(!running));
        api.assert_safe();
    }
}

#[tokio::test]
async fn rejected_oauth_credentials_back_off_and_stay_secret() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    // The token endpoint refuses the client, or the API refuses every token.
    for grant_status in [401, 200] {
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        let slot = with_oauth(&dir, &api, spot(&dir, &burst, &url));
        let f = fabric(&dir, &floor, slot, json!({"dailyBudgetUsd":50}), None).await;
        api.lock().unwrap().grant_status = grant_status;
        drop(f.route(Some("burst"), false));
        let before = api.lock().unwrap().grants.len();
        for _ in 0..60 {
            // Refuse the token of every earlier step, so that each step renews again.
            api.lock().unwrap().valid = None;
            step(&f, false).await;
        }
        {
            let api = api.lock().unwrap();
            if grant_status == 401 {
                assert!(api.grants.len() - before <= 7, "{}", api.grants.len());
                assert!(api.posts.is_empty());
            } else {
                // Each call renews at most once.
                assert!(api.grants.len() - before <= api.unauthorized);
            }
        }
        if grant_status == 401 {
            elapsed(65).await;
            let refused = f.providers[0].inspect(f.slot(0), None, None).await;
            assert_eq!(refused.err(), Some("cannot renew access token"));
        }
        let status = f.status().to_string();
        drop(f);
        wait_journal_closed(&dir.0.join("journal"));
        let journal = fs::read_to_string(dir.0.join("journal")).unwrap();
        for text in [status, journal] {
            for hidden in [CLIENT_ID, CLIENT_SECRET, "fixture-access-"] {
                assert!(!text.contains(hidden));
            }
        }
    }
}

#[tokio::test]
async fn receipts_replace_a_machine_id_that_holds_an_oauth_secret() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    let adopted = "00000000-0000-4000-8000-000000000002";
    for as_token in [true, false] {
        let dir = Scratch::new();
        let (url, api) = verda(vec![machine(adopted, "running")]).await;
        let slot = with_oauth(&dir, &api, spot(&dir, &burst, &url));
        if as_token {
            api.lock().unwrap().token = Some(adopted.into());
        } else {
            write_client(&dir, adopted);
        }
        let policy = json!({"dailyBudgetUsd":50,"idleStopS":3,"drainGraceS":0});
        let f = fabric(&dir, &floor, slot, policy, None).await;
        step(&f, true).await;
        elapsed(4).await;
        until(&f, "stopped", 5).await;
        assert_eq!(api.lock().unwrap().puts[0]["id"], adopted);
        let status = f.status();
        let stopped = events(&status, "tier1_auto_stopped");
        assert_eq!(stopped[0]["instance_id"], "burst-slot");
        assert!(!status.to_string().contains(adopted));
    }
}

#[tokio::test]
async fn a_cold_start_tells_the_caller_when_to_return() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let policy = json!({"dailyBudgetUsd":50,"bootGraceS":600});
    let f = fabric(&dir, &floor, spot(&dir, &burst, &url), policy, None).await;
    let legacy = server(inference_router(f.clone(), false)).await;
    let profile = ComputeProfile::builtin(ComputeProfileId::DevEvalCheap);
    let profiled =
        server(inference_router(f.clone(), false).layer(Extension(Arc::new(profile)))).await;

    assert_starting(&ask(&f, &legacy, "burst").await, 10);
    step(&f, false).await;
    assert_eq!(f.status()["generation"], 1);
    assert_eq!(state(&f), "waking");
    // Another caller of the same boot gets the remaining time.
    elapsed(330).await;
    for gateway in [&legacy, &profiled] {
        assert_starting(&ask(&f, gateway, "burst").await, 5);
    }
    // The floor keeps serving its own model, and an unknown model gets no promise.
    for (gateway, model, expected) in [
        (&legacy, "floor", StatusCode::OK),
        (&profiled, "floor", StatusCode::OK),
        (&legacy, "unknown", StatusCode::OK),
        (&profiled, "unknown", StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let reply = ask(&f, gateway, model).await;
        assert_eq!((reply.0, reply.1), (expected, None), "{model}");
        assert!(!reply.2.contains("starting"));
    }
    // Past the boot time, nobody is told to wait any longer.
    elapsed(600).await;
    for gateway in [&legacy, &profiled] {
        let reply = ask(&f, gateway, "burst").await;
        assert_eq!((reply.0, reply.1), (StatusCode::SERVICE_UNAVAILABLE, None));
        assert!(!reply.2.contains("starting"));
    }
    assert_eq!(f.status()["generation"], 1);
    until(&f, "ready", 5).await;
    for gateway in [&legacy, &profiled] {
        let reply = ask(&f, gateway, "burst").await;
        assert_eq!(reply, (StatusCode::OK, None, "burst".into()));
    }
    assert_eq!(api.lock().unwrap().posts.len(), 1);

    // A request during a stop waits for the whole next boot.
    f.lock().rentals[0].phase = Phase::Stopping(Stop::Idle);
    assert_starting(&ask(&f, &legacy, "burst").await, 10);
    // Once the budget is spent, nothing is starting any more.
    f.lock().rentals[0].phase = Phase::Waking;
    f.lock().budget.totals.daily.spent = u64::MAX;
    for gateway in [&legacy, &profiled] {
        let reply = ask(&f, gateway, "burst").await;
        assert_eq!(reply.1, None);
        assert!(!reply.2.contains("starting"));
    }
}

#[tokio::test]
async fn a_cold_start_does_not_keep_another_rental_warm() {
    let (floor, other) = (backend("floor").await, backend("other").await);
    let dir = Scratch::new();
    let (mut ready, mut cold) = (mock(&other), mock(&other));
    ready["model"] = json!("other");
    cold["model"] = json!("burst");
    cold["instanceId"] = json!("cold");
    let policy = json!({"dailyBudgetUsd":50,"idleStopS":30});
    let f = fabric(&dir, &floor, ready, policy, Some(cold)).await;
    drop(f.route(Some("other"), false));
    until(&f, "ready", 5).await;
    let before = f.lock().rentals[0].activity;
    elapsed(31).await;
    let lease = f.route(Some("burst"), false).unwrap();
    assert!(lease.starting.is_some());
    assert_eq!(f.status()["active_streams"], 0);
    drop(lease);
    assert_eq!(f.status()["active_streams"], 0);
    assert_eq!(f.lock().rentals[0].activity, before);
    step(&f, false).await;
    assert_eq!(state(&f), "draining");
}

#[tokio::test]
async fn an_exhausted_budget_never_wakes_or_promises_a_machine() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let policy = json!({"dailyBudgetUsd":0});
    let f = fabric(&dir, &floor, spot(&dir, &burst, &url), policy, None).await;
    let legacy = server(inference_router(f.clone(), false)).await;
    let profile = ComputeProfile::builtin(ComputeProfileId::DevEvalCheap);
    let profiled =
        server(inference_router(f.clone(), false).layer(Extension(Arc::new(profile)))).await;
    for gateway in [&legacy, &profiled] {
        let reply = ask(&f, gateway, "burst").await;
        assert_eq!(reply.1, None);
        assert!(!reply.2.contains("starting"));
        step(&f, true).await;
    }
    assert_eq!(f.status()["generation"], 0);
    assert_eq!(state(&f), "stopped");
    assert!(api.lock().unwrap().posts.is_empty());
}

#[tokio::test]
async fn the_floor_answers_a_shared_model_until_it_fails() {
    let (floor, burst) = (backend("floor").await, backend("floor").await);
    let dir = Scratch::new();
    let (url, _) = verda(vec![]).await;
    let mut slot = spot(&dir, &burst, &url);
    slot["model"] = json!("floor");
    let f = fabric(&dir, &floor, slot, json!({"dailyBudgetUsd":50}), None).await;
    let gateway = server(inference_router(f.clone(), false)).await;
    let request = f.upstream.post(format!("{gateway}{CHAT}"));
    let response = request
        .header("x-arca-tier", "1")
        .json(&json!({"model":"floor"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(state(&f), "waking");
    assert_eq!(ask(&f, &gateway, "floor").await.0, StatusCode::OK);
    f.lock().floor_healthy = false;
    assert_starting(&ask(&f, &gateway, "floor").await, 5);
}

#[test]
fn oauth_credentials_are_private_exclusive_and_well_formed() {
    use std::os::unix::fs::symlink;
    let dir = Scratch::new();
    let endpoint = "http://127.0.0.1:8080";
    let path = write_client(&dir, CLIENT_ID);
    let mut slot = spot(&dir, endpoint, "http://127.0.0.1:9");
    let token = slot.as_object_mut().unwrap().remove("tokenFile").unwrap();
    slot["oauthCredentialsFile"] = json!(path);
    let config = |slot: &Value| {
        json!({"listen":"127.0.0.1:0","receiptsPath":dir.0.join("journal"),
            "tier0":{"provider":"owned","endpoint":endpoint},"tier1":slot})
    };
    let valid = |slot: &Value| {
        serde_json::from_value::<Config>(config(slot)).is_ok_and(|cfg| cfg.validate().is_ok())
    };
    let changed = |key: &str, value: Value| {
        let mut slot = slot.clone();
        slot[key] = value;
        slot
    };
    assert!(valid(&slot));
    let cfg: Config = serde_json::from_value(config(&slot)).unwrap();
    assert_eq!(cfg.credential_paths().collect::<Vec<_>>(), [&path]);

    for (mode, ok) in [(0o600, true), (0o400, true), (0o644, false), (0o640, false)] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(valid(&slot), ok, "{mode:o}");
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&path, dir.0.join("alias")).unwrap();
    assert!(!valid(&changed(
        "oauthCredentialsFile",
        json!(dir.0.join("alias"))
    )));

    // Verda takes exactly one credential file.
    assert!(!valid(&changed("tokenFile", token.clone())));
    assert!(!valid(&changed("oauthCredentialsFile", Value::Null)));
    // No other provider takes this one.
    let vast = json!({"provider":"vast","dphUsd":1,"instanceId":"42","endpoint":endpoint});
    for (base, own) in [(vast, Some(token)), (mock(endpoint), None)] {
        let mut other = base;
        if let Some(own) = own {
            other["tokenFile"] = own;
        }
        assert!(valid(&other));
        other["oauthCredentialsFile"] = json!(path);
        assert!(!valid(&other));
        other.as_object_mut().unwrap().remove("tokenFile");
        assert!(!valid(&other));
    }

    let oversized = "k".repeat(8193);
    for (body, ok) in [
        (r#"{"client_id":"a-client","client_secret":"a-key"}"#, true),
        (r#"{"clientId":"a-client","clientSecret":"a-key"}"#, true),
        ("a-bare-token", false),
        (r#"{"clientId":"a-client"}"#, false),
        (r#"{"clientId":"","clientSecret":"a-key"}"#, false),
        (r#"{"clientId":"a-client","clientSecret":"a key"}"#, false),
        (r#"{"clientId":"a","clientSecret":"b","scope":"c"}"#, false),
        // The slot must not repeat either value in public fields.
        (r#"{"clientId":"4000-8000","clientSecret":"a-key"}"#, false),
        (r#"{"clientId":"a-client","clientSecret":"4000"}"#, false),
        (oversized.as_str(), false),
    ] {
        fs::write(&path, body).unwrap();
        assert_eq!(valid(&slot), ok, "{body:.60}");
    }
    write_client(&dir, CLIENT_ID);
    let mut pinned = changed("pinned", json!(true));
    pinned["pinReason"] = json!(format!("held for {CLIENT_ID}"));
    assert!(!valid(&pinned));

    // The journal cannot alias the credential file.
    fs::hard_link(&path, dir.0.join("journal")).unwrap();
    assert!(!valid(&slot));
}

#[tokio::test]
async fn a_short_boot_grace_is_not_stretched_by_the_scheduling_timeout() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let slot = with_oauth(&dir, &api, spot(&dir, &backend("burst").await, &url));
    // The scheduling timeout keeps its default of 45 seconds.
    let policy = json!({"dailyBudgetUsd":50,"bootGraceS":5});
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    drop(f.route(Some("burst"), false));
    {
        let mut api = api.lock().unwrap();
        api.valid = None;
        api.grant_status = 401;
    }
    for _ in 0..6 {
        step(&f, false).await;
    }
    assert_eq!(state(&f), "stopped");
    assert_eq!(starting(&f), None);
    api.lock().unwrap().grant_status = 200;
    for _ in 0..40 {
        step(&f, true).await;
    }
    assert!(api.lock().unwrap().posts.is_empty());
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 4).await;
    assert_eq!(api.lock().unwrap().posts.len(), 1);
}

#[tokio::test]
async fn losing_access_after_a_create_ends_the_promise_but_not_the_cleanup() {
    for create in [Create::Accept, Create::Refuse(503)] {
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        let slot = with_oauth(&dir, &api, spot(&dir, &backend("burst").await, &url));
        let policy = json!({"dailyBudgetUsd":50,"bootGraceS":60,"createReconcileS":15,
            "idleStopS":30,"drainGraceS":0});
        let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
        let gateway = server(inference_router(f.clone(), false)).await;
        api.lock().unwrap().create = create;
        drop(f.route(Some("burst"), false));
        step(&f, false).await;
        {
            let mut api = api.lock().unwrap();
            api.valid = None;
            api.grant_status = 401;
        }
        for second in 1..=130 {
            step(&f, false).await;
            if second >= 60 {
                assert_ne!(state(&f), "waking", "{create:?} {second}");
                assert_eq!(starting(&f), None);
            }
        }
        let reply = ask(&f, &gateway, "burst").await;
        assert_eq!((reply.0, reply.1), (StatusCode::SERVICE_UNAVAILABLE, None));
        assert!(!reply.2.contains("starting"));
        // A machine may be running, so the slot stays metered.
        assert_eq!(f.status()["tier1"]["billable"], true);
        let spent = &f.status()["budget"]["run_spent_micros"];
        assert_eq!(*spent, 130_000);

        // Once access returns, the slot resolves the create without renting again.
        {
            let mut api = api.lock().unwrap();
            api.grant_status = 200;
            api.create = Create::Accept;
        }
        elapsed(65).await;
        for _ in 0..40 {
            step(&f, true).await;
        }
        assert_eq!(state(&f), "stopped", "{create:?}");
        assert_not_billing(&f);
        let created = usize::from(create == Create::Accept);
        {
            let api = api.lock().unwrap();
            assert_eq!((api.posts.len(), api.puts.len()), (1, created));
            api.assert_safe();
        }
        drop(f.route(Some("burst"), false));
        until(&f, "ready", 5).await;
        assert_eq!(api.lock().unwrap().posts.len(), 2);
        api.lock().unwrap().assert_safe();
    }
}

#[tokio::test]
async fn a_gap_in_the_list_never_rents_a_second_machine_or_loses_the_first() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let booting = server(Router::new()).await;
    let slot = no_disk(&api, spot(&dir, &booting, &url));
    let policy = json!({"dailyBudgetUsd":50,"createReconcileS":60,"leaseTtlS":15});
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    drop(f.route(Some("burst"), false));
    step(&f, false).await;
    step(&f, false).await;
    let machine = api.lock().unwrap().active()[0]["id"].clone();
    assert_eq!(
        f.lock().rentals[0].meter.machine.as_ref().unwrap().id,
        machine
    );
    api.lock().unwrap().hidden = 3;
    for _ in 0..90 {
        step(&f, false).await;
        assert!(api.lock().unwrap().active().len() <= 1);
    }
    assert_eq!(events_of(&f, "lease_started"), 1);
    assert_eq!(events_of(&f, "lease_expired_destroyed"), 1);
    assert_not_billing(&f);
    let api = api.lock().unwrap();
    assert_eq!((api.posts.len(), api.puts.len()), (1, 1));
    assert!(api.live_volumes().is_empty());
    api.assert_safe();
}

#[tokio::test]
async fn a_ready_or_stopping_machine_survives_a_gap_in_the_list() {
    for stopping in [false, true] {
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        let slot = no_disk(&api, spot(&dir, &backend("burst").await, &url));
        let policy = json!({"dailyBudgetUsd":50,"idleStopS":30,"drainGraceS":0});
        let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
        drop(f.route(Some("burst"), false));
        until(&f, "ready", 5).await;
        if stopping {
            elapsed(31).await;
            step(&f, false).await;
            assert_eq!(state(&f), "draining");
        }
        api.lock().unwrap().hidden = 5;
        for _ in 0..5 {
            step(&f, true).await;
            assert_eq!(f.status()["tier1"]["billable"], true);
        }
        assert_eq!(events_of(&f, "rental_deleted"), 0);
        if stopping {
            // The deletion waits until the machine is back in the list.
            until(&f, "stopped", 5).await;
            assert_not_billing(&f);
        } else {
            step(&f, true).await;
            assert_eq!(state(&f), "ready");
            assert_eq!(f.route(Some("burst"), false).unwrap().burst, Some(0));
        }
        let api = api.lock().unwrap();
        assert_eq!(
            (api.posts.len(), api.puts.len()),
            (1, usize::from(stopping))
        );
        api.assert_safe();
    }
}

#[tokio::test]
async fn an_unanswered_deletion_needs_more_than_one_empty_reading() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![machine(FIRST, "running")]).await;
    let policy = json!({"dailyBudgetUsd":50,"createReconcileS":15});
    let slot = spot(&dir, &backend("burst").await, &url);
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    {
        let r = &mut f.lock().rentals[0];
        r.phase = Phase::Stopping(Stop::Idle);
        r.stop_target = Some(FIRST.into());
        r.stop_sent = Some(Instant::now());
    }
    api.lock().unwrap().hidden = 3;
    drop(f.route(Some("burst"), false));
    for _ in 0..3 {
        step(&f, false).await;
        assert_eq!(state(&f), "stopping");
        assert_eq!(f.status()["tier1"]["billable"], true);
    }
    until(&f, "ready", 20).await;
    let api = api.lock().unwrap();
    assert_eq!((api.posts.len(), api.puts.len()), (1, 1));
    api.assert_safe();
}

#[tokio::test]
async fn a_restart_remembers_a_create_without_an_answer() {
    let floor = backend("floor").await;
    // A machine that shows up late, and a create that never made one.
    for create in [Create::Lose { hidden: 2 }, Create::Refuse(502)] {
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        let slot = no_disk(&api, spot(&dir, &backend("burst").await, &url));
        let policy = json!({"dailyBudgetUsd":50,"createReconcileS":15});
        {
            let mut api = api.lock().unwrap();
            api.create = create;
            api.journal = Some(dir.0.join("journal"));
        }
        let f = fabric(&dir, &floor, slot.clone(), policy.clone(), None).await;
        drop(f.route(Some("burst"), false));
        step(&f, false).await;
        assert!(matches!(
            f.lock().rentals[0].phase,
            Phase::CreatePending { .. }
        ));
        drop(f);
        wait_journal_closed(&dir.0.join("journal"));
        api.lock().unwrap().create = Create::Accept;

        let f = fabric(&dir, &floor, slot, policy, None).await;
        assert_eq!(state(&f), "waking");
        assert_eq!(f.status()["tier1"]["billable"], true);
        assert!(f.status()["tier1"]["lease_started_utc"].is_string());
        // New demand joins the unanswered create.
        for _ in 0..2 {
            drop(f.route(Some("burst"), false));
            step(&f, false).await;
            assert_eq!(api.lock().unwrap().posts.len(), 1);
        }
        until(&f, "ready", 25).await;
        let api = api.lock().unwrap();
        let creates = 1 + usize::from(create == Create::Refuse(502));
        assert_eq!(api.posts.len(), creates, "{create:?}");
        assert_eq!(api.live_volumes().len(), 1);
        api.assert_safe();
    }
}

#[tokio::test]
async fn a_restart_keeps_the_deadline_and_the_marker_sequence() {
    let floor = backend("floor").await;
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let slot = no_disk(&api, spot(&dir, &backend("burst").await, &url));
    let policy = json!({"dailyBudgetUsd":50,"createReconcileS":15,"bootGraceS":60});
    // The service stopped after it recorded the create, a minute ago.
    let at = |s: i64| (chrono::Utc::now() - chrono::TimeDelta::seconds(s)).to_rfc3339();
    let receipt = json!({"event":"create_requested","provider":"verda","slot_id":FIRST,
        "timestamp_utc":at(60),"lease_started_utc":null,"generation":4,"pending_create":{
        "generation":4,"started_utc":at(60),"demanded_utc":at(65),"disk_mode":"ephemeral",
        "before":[]}});
    let path = dir.0.join("journal");
    fs::write(&path, format!("{receipt}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let f = fabric(&dir, &floor, slot, policy, None).await;
    assert_eq!(state(&f), "unready");
    assert_eq!(starting(&f), None);
    // The time without the service is billed too.
    let spent = &f.status()["budget"]["run_spent_micros"];
    assert!(spent.as_u64().unwrap() >= 59_000, "{spent}");
    for _ in 0..12 {
        drop(f.route(Some("burst"), false));
        step(&f, false).await;
        assert!(api.lock().unwrap().posts.is_empty());
    }
    until(&f, "stopped", 10).await;
    assert_not_billing(&f);
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    let api = api.lock().unwrap();
    assert_eq!(api.posts.len(), 1);
    assert_eq!(api.posts[0]["description"], format!("fabric-{FIRST}-5"));
}

#[tokio::test]
async fn a_create_that_cannot_be_recorded_is_never_sent() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let slot = spot(&dir, &backend("burst").await, &url);
    let policy = json!({"dailyBudgetUsd":50});
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    let path = dir.0.join("broken");
    let options = fs::File::options()
        .append(true)
        .create_new(true)
        .open(&path);
    let write = |_: &mut fs::File, _: &[u8]| Err(std::io::Error::other("injected"));
    f.lock().journal = Journal::with_write(options.unwrap(), 0, write);
    drop(f.route(Some("burst"), false));
    step(&f, false).await;
    assert!(f.lock().rentals[0].meter.create.is_none());
    assert_not_billing(&f);
    assert!(api.lock().unwrap().posts.is_empty());
}

#[tokio::test]
async fn a_forced_stop_deletes_every_machine_of_the_slot_and_no_other() {
    let id = |n: u32| format!("00000000-0000-4000-8000-{n:012}");
    let marked = |n: u32, marker: String| {
        let mut m = machine(&id(n), "running");
        m["description"] = json!(marker);
        m
    };
    for (keeps, policy, event) in [
        (false, json!({"leaseTtlS":15}), "lease_expired_destroyed"),
        (true, json!({"leaseTtlS":15}), "lease_expired_destroyed"),
        (
            false,
            json!({"dailyBudgetUsd":0.01}),
            "budget_exhausted_destroyed",
        ),
    ] {
        let dir = Scratch::new();
        let mut others = vec![
            marked(5, format!("fabric-{FIRST}-backup")),
            marked(6, format!("fabric-{}-1", id(9))),
        ];
        for other in &mut others {
            other["os_volume_id"] = json!("foreign");
        }
        let pair = [2, 3].map(|n| marked(n, format!("fabric-{FIRST}-{n}")));
        let machines = pair.into_iter().chain(others.clone()).collect();
        let (url, api) = verda(machines).await;
        let mut slot = spot(&dir, &backend("burst").await, &url);
        if !keeps {
            slot = no_disk(&api, slot);
        }
        for volume in ["volume", "foreign"] {
            let mut api = api.lock().unwrap();
            api.volumes.insert(volume.into(), Volume::Attached);
        }
        let mut all = json!({"dailyBudgetUsd":50});
        for (key, value) in policy.as_object().unwrap() {
            all[key] = value.clone();
        }
        let f = fabric(&dir, &backend("floor").await, slot, all, None).await;
        // The slot cannot tell which machine is its own, but it meters and limits both.
        assert!(f.status()["tier1"]["lease_started_utc"].is_string());
        assert_eq!(alert(&f), "ambiguous Verda compute identity");
        for _ in 0..40 {
            step(&f, false).await;
        }
        assert_eq!(state(&f), "stopped", "{keeps} {event}");
        assert_not_billing(&f);
        assert_eq!(events_of(&f, event), 1);
        let api = api.lock().unwrap();
        assert!(api.posts.is_empty());
        let deleted: Vec<_> = api.puts.iter().map(|p| p["id"].clone()).collect();
        assert_eq!(deleted, [id(2), id(3)]);
        assert_eq!(api.machines, others);
        assert_eq!(api.volumes["foreign"], Volume::Attached);
        let kept = if keeps {
            Volume::Detached
        } else {
            Volume::DeletedPermanently
        };
        assert_eq!(api.volumes["volume"], kept);
    }
}

#[tokio::test]
async fn only_an_exact_marker_lets_the_slot_adopt_and_delete_a_machine() {
    let machine_id = "00000000-0000-4000-8000-000000000003";
    let ours = format!("fabric-{FIRST}-");
    for (description, owned) in [
        (format!("{ours}1"), true),
        (format!("{ours}{}", u64::MAX), true),
        (ours.clone(), false),
        (format!("{ours}backup"), false),
        (format!("{ours}999999999999999999999999"), false),
        (format!("{ours}1-old"), false),
        (format!("{ours}1 "), false),
        (format!("{ours} 1"), false),
        (format!("{ours}+1"), false),
        (format!("{ours}-1"), false),
        (format!("{ours}01"), false),
        (format!("{ours}0"), false),
        (format!("{ours}\u{661}"), false),
        (format!("fabric-{machine_id}-1"), false),
        (format!("x{ours}1"), false),
        (format!("Fabric-{FIRST}-1"), false),
    ] {
        let dir = Scratch::new();
        let mut other = machine(machine_id, "running");
        other["description"] = json!(description);
        let (url, api) = verda(vec![other]).await;
        let slot = no_disk(&api, spot(&dir, &backend("burst").await, &url));
        api.lock().unwrap().volumes = [("volume".into(), Volume::Attached)].into();
        let policy = json!({"dailyBudgetUsd":50,"idleStopS":3,"drainGraceS":0});
        let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
        step(&f, true).await;
        assert_eq!(state(&f) == "ready", owned, "{description:?}");
        let malformed = !owned && description.starts_with(&ours);
        assert_eq!(alert(&f).is_string(), malformed, "{description:?}");
        elapsed(5).await;
        for _ in 0..5 {
            step(&f, false).await;
        }
        assert_eq!(state(&f), "stopped");
        assert_not_billing(&f);
        let api = api.lock().unwrap();
        assert!(api.posts.is_empty());
        assert_eq!(api.puts.len(), usize::from(owned), "{description:?}");
        let left = if owned {
            Volume::DeletedPermanently
        } else {
            Volume::Attached
        };
        assert_eq!(api.volumes["volume"], left, "{description:?}");
    }
}

#[tokio::test]
async fn a_changed_disk_mode_never_deletes_the_retained_volume() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let keep = spot(&dir, &burst, &url);
    let policy = json!({"dailyBudgetUsd":50,"idleStopS":3,"drainGraceS":0,"leaseTtlS":30});
    let f = fabric(&dir, &floor, keep.clone(), policy.clone(), None).await;
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    drop(f);
    wait_journal_closed(&dir.0.join("journal"));

    // The machine carries a valid marker, but the journal ties it to the kept volume.
    let slot = no_disk(&api, keep);
    api.lock().unwrap().volumes = [("volume".into(), Volume::Attached)].into();
    let f = fabric(&dir, &floor, slot, policy, None).await;
    drop(f.route(Some("burst"), false));
    for _ in 0..60 {
        step(&f, true).await;
    }
    assert_eq!(
        alert(&f),
        "the Verda machine was rented in another disk mode"
    );
    assert_eq!(f.status()["tier1"]["billable"], true);
    let api = api.lock().unwrap();
    assert_eq!((api.posts.len(), api.puts.len()), (1, 0));
    assert_eq!(api.volumes["volume"], Volume::Attached);
}

#[tokio::test]
async fn traffic_for_the_floor_model_never_keeps_a_paid_rental_awake() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let slot = spot(&dir, &backend("burst").await, &url);
    let policy = json!({"dailyBudgetUsd":50,"idleStopS":3,"drainGraceS":0});
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    let gateway = server(inference_router(f.clone(), false)).await;
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    // A stream for the rental's own model still protects it.
    let stream = f.route(Some("burst"), false).unwrap();
    assert_eq!(stream.burst, Some(0));
    // One open floor stream and a steady flow of short ones.
    let floor = f.route(Some("floor"), false).unwrap();
    assert!(floor.floor());
    for _ in 0..12 {
        assert_eq!(ask(&f, &gateway, "floor").await.2, "floor");
        step(&f, false).await;
    }
    assert_eq!(state(&f), "ready");
    drop(stream);
    for _ in 0..8 {
        assert_eq!(ask(&f, &gateway, "floor").await.2, "floor");
        step(&f, false).await;
    }
    assert_eq!(state(&f), "stopped");
    assert_eq!(f.status()["active_streams"], 1);
    drop(floor);
    assert_not_billing(&f);
    let api = api.lock().unwrap();
    assert_eq!((api.posts.len(), api.puts.len()), (1, 1));
    api.assert_safe();
}

#[tokio::test]
async fn a_spot_slot_never_starts_or_serves_a_machine_that_is_not_spot() {
    for (is_spot, contract) in [
        (json!(false), json!("ON_DEMAND")),
        (json!(false), json!("SPOT")),
        (json!(true), json!("ON_DEMAND")),
        (json!(false), Value::Null),
        (Value::Null, json!("SPOT")),
        (Value::Null, Value::Null),
    ] {
        for status in ["stopped", "running"] {
            let case = format!("{is_spot} {contract} {status}");
            let dir = Scratch::new();
            let (url, api) = verda(vec![]).await;
            let slot = spot(&dir, &backend("burst").await, &url);
            let policy = json!({"dailyBudgetUsd":50,"idleStopS":30,"drainGraceS":5,
                "bootGraceS":20});
            let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
            let gateway = server(inference_router(f.clone(), false)).await;
            let mut found = machine(FIRST, status);
            found["is_spot"] = is_spot.clone();
            found["contract"] = contract.clone();
            {
                let mut api = api.lock().unwrap();
                api.machines.push(found);
                api.volumes.insert("volume".into(), Volume::Attached);
            }
            for _ in 0..20 {
                let reply = ask(&f, &gateway, "burst").await;
                assert_eq!(reply.0, StatusCode::SERVICE_UNAVAILABLE, "{case}");
                step(&f, true).await;
                assert_eq!(state(&f), "unready", "{case}");
            }
            assert_eq!(alert(&f), NOT_SPOT);
            // The machine bills, so the slot meters it.
            assert_eq!(f.status()["tier1"]["billable"], true);
            assert!(api.lock().unwrap().puts.is_empty(), "{case}");

            // The usual idle stop removes it, even while requests keep coming.
            for _ in 0..30 {
                drop(f.route(Some("burst"), false));
                step(&f, true).await;
            }
            until(&f, "ready", 10).await;
            assert_eq!(alert(&f), Value::Null);
            let api = api.lock().unwrap();
            assert_eq!((api.posts.len(), api.puts.len()), (1, 1), "{case}");
            assert_eq!(api.puts[0]["id"], FIRST);
            api.assert_safe();
        }
    }
}

#[tokio::test]
async fn a_spot_slot_restarts_its_own_stopped_spot_machine() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let slot = spot(&dir, &backend("burst").await, &url);
    let policy = json!({"dailyBudgetUsd":50});
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    api.lock().unwrap().machines.push(machine(FIRST, "stopped"));
    drop(f.route(Some("burst"), false));
    step(&f, false).await;
    let api = api.lock().unwrap();
    assert_eq!(api.puts, [json!({"action":"start","id":FIRST})]);
    assert!(api.posts.is_empty());
}

#[tokio::test]
async fn an_exhausted_budget_never_sends_a_burst_model_to_the_floor() {
    let served = Arc::new(AtomicUsize::new(0));
    let count = served.clone();
    let floor = server(
        Router::new()
            .route("/health", get(|| async { StatusCode::OK }))
            .route(
                CHAT,
                post(move || async move {
                    count.fetch_add(1, SeqCst);
                    "floor"
                }),
            ),
    )
    .await;
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let slot = spot(&dir, &backend("burst").await, &url);
    let f = fabric(&dir, &floor, slot, json!({"dailyBudgetUsd":0}), None).await;
    let gateway = server(inference_router(f.clone(), false)).await;
    let reply = ask(&f, &gateway, "burst").await;
    assert_eq!((reply.0, reply.1), (StatusCode::SERVICE_UNAVAILABLE, None));
    assert!(!reply.2.contains("starting"));
    assert_eq!(served.load(SeqCst), 0);
    assert_eq!(f.status()["active_streams"], 0);
    assert!(api.lock().unwrap().posts.is_empty());
    // The floor still answers for its own model, and for one without an owner.
    for model in ["floor", "unknown"] {
        assert_eq!(ask(&f, &gateway, model).await.2, "floor");
    }
    assert_eq!(served.load(SeqCst), 2);

    // A floor that declares no model may serve any of them.
    let dir = Scratch::new();
    let slot = spot(&dir, &backend("burst").await, &url);
    let cfg = json!({"listen":"127.0.0.1:0","receiptsPath":dir.0.join("journal"),
        "tier0":{"provider":"owned","endpoint":floor},"tier1":slot});
    let f = Fabric::new(serde_json::from_value(cfg).unwrap()).unwrap();
    f.initialize().await;
    let gateway = server(inference_router(f.clone(), false)).await;
    assert_eq!(ask(&f, &gateway, "burst").await.2, "floor");
}

#[tokio::test]
async fn a_slow_token_renewal_never_revives_an_expired_create() {
    // The renewal outlasts the boot time, or the budget runs out meanwhile.
    for exhaust in [false, true] {
        let fabric_slot = Arc::new(Mutex::new(None::<Arc<Fabric>>));
        let during = fabric_slot.clone();
        let slow = move |Shared(a): Shared<Api>, body: Json<Value>| {
            let during = during.clone();
            async move {
                let fabric = during.lock().unwrap().clone();
                if let Some(f) = fabric {
                    if exhaust {
                        f.lock().budget.totals.daily.spent = u64::MAX;
                    } else {
                        elapsed(2).await;
                    }
                }
                grant(Shared(a), body).await
            }
        };
        let dir = Scratch::new();
        let (_, api) = verda(vec![]).await;
        let url = server(
            Router::new()
                .route("/v1/instances", get(list).post(create).put(act))
                .route("/v1/oauth2/token", post(slow))
                .with_state(api.clone()),
        )
        .await;
        let burst = backend("burst").await;
        let slot = with_oauth(&dir, &api, spot(&dir, &burst, &format!("{url}/v1")));
        let grace = if exhaust { 60 } else { 2 };
        let policy = json!({"dailyBudgetUsd":50,"bootGraceS":grace,"schedulingTimeoutS":1});
        let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
        drop(f.route(Some("burst"), false));
        *fabric_slot.lock().unwrap() = Some(f.clone());
        api.lock().unwrap().revoke_on = Some(Method::POST);
        step(&f, false).await;
        for _ in 0..5 {
            step(&f, false).await;
        }
        assert_eq!(state(&f), "stopped");
        assert_eq!(starting(&f), None);
        {
            let api = api.lock().unwrap();
            assert_eq!(api.unauthorized, 1);
            assert!(api.posts.is_empty());
        }
        assert!(f.lock().rentals[0].meter.create.is_none());
        *fabric_slot.lock().unwrap() = None;

        // Demand after that rents exactly one machine.
        f.lock().budget.totals.daily.spent = 0;
        drop(f.route(Some("burst"), false));
        step(&f, false).await;
        assert_eq!(api.lock().unwrap().posts.len(), 1);
    }
}

#[tokio::test]
async fn an_unhealthy_machine_is_deleted_as_its_disk_mode_demands() {
    for keeps in [true, false] {
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        let mut slot = spot(&dir, &server(Router::new()).await, &url);
        if !keeps {
            slot = no_disk(&api, slot);
        }
        let policy = json!({"dailyBudgetUsd":50,"bootGraceS":3,"schedulingTimeoutS":1,
            "zombieGraceS":2});
        let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
        drop(f.route(Some("burst"), false));
        for _ in 0..12 {
            step(&f, true).await;
        }
        assert_eq!(events_of(&f, "zombie_auto_stopped"), 1);
        assert_not_billing(&f);
        let api = api.lock().unwrap();
        assert_eq!((api.posts.len(), api.puts.len()), (1, 1));
        assert!(api.active().is_empty());
        api.assert_safe();
    }
}

#[tokio::test]
async fn demand_that_waits_for_a_stop_keeps_its_own_deadline() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let slot = with_oauth(&dir, &api, spot(&dir, &backend("burst").await, &url));
    let policy = json!({"dailyBudgetUsd":50,"idleStopS":3,"drainGraceS":0,"bootGraceS":60});
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    elapsed(4).await;
    step(&f, false).await;
    step(&f, false).await;
    assert_eq!(state(&f), "stopping");
    assert_eq!(api.lock().unwrap().puts.len(), 1);
    {
        let mut api = api.lock().unwrap();
        api.valid = None;
        api.grant_status = 401;
    }
    drop(f.route(Some("burst"), false));
    assert_eq!(starting(&f), Some(60));
    for _ in 0..30 {
        step(&f, false).await;
    }
    // The hint counts down, and another caller does not restart it.
    drop(f.route(Some("burst"), false));
    assert!(starting(&f).is_some_and(|s| (28..=30).contains(&s)));
    for _ in 0..40 {
        step(&f, false).await;
    }
    assert_eq!(state(&f), "stopping");
    assert_eq!(starting(&f), None);
    api.lock().unwrap().grant_status = 200;
    elapsed(65).await;
    for _ in 0..3 {
        step(&f, false).await;
    }
    assert_eq!(state(&f), "stopped");
    assert_not_billing(&f);
    assert_eq!(api.lock().unwrap().posts.len(), 1);

    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    let api = api.lock().unwrap();
    assert_eq!(api.posts.len(), 2);
    api.assert_safe();
}

#[tokio::test]
async fn the_history_of_ended_machines_stays_bounded() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let slot = no_disk(&api, spot(&dir, &backend("burst").await, &url));
    let policy = json!({"dailyBudgetUsd":5000,"createReconcileS":2});
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    for rental in 1..=40 {
        drop(f.route(Some("burst"), false));
        until(&f, "ready", 5).await;
        api.lock().unwrap().evict(Some("discontinued"));
        step(&f, true).await;
        assert_eq!(state(&f), "stopped");
        // Verda lists an ended machine for a while, then forgets it.
        let forgotten = std::mem::take(&mut api.lock().unwrap().machines);
        assert_eq!(forgotten.len(), 1);
        step(&f, true).await;
        assert!(f.providers[0].remembered() <= 1, "{rental}");
    }
    // An old machine that shows up again cannot answer for a newer create.
    let mut old = machine("00000000-0000-4000-8000-000000000101", "discontinued");
    old["description"] = json!(format!("fabric-{FIRST}-1"));
    {
        let mut api = api.lock().unwrap();
        api.machines.push(old);
        api.create = Create::Lose { hidden: 1 };
    }
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    let api = api.lock().unwrap();
    assert_eq!(api.posts.len(), 41);
    assert_eq!(api.active().len(), 1);
}

#[tokio::test]
async fn an_ended_machine_answers_for_only_one_create_of_its_wake() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let booting = server(Router::new()).await;
    let slot = no_disk(&api, spot(&dir, &booting, &url));
    let policy = json!({"dailyBudgetUsd":50,"bootGraceS":600,"createReconcileS":5});
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    // The first create never shows its machine, so the same wake creates again.
    drop(f.route(Some("burst"), false));
    step(&f, false).await;
    let first = std::mem::take(&mut api.lock().unwrap().machines);
    api.lock().unwrap().volumes.clear();
    while api.lock().unwrap().posts.len() < 2 {
        step(&f, false).await;
    }
    // Now the first machine appears as ended, while the second is not visible yet.
    let mut late = first[0].clone();
    late["status"] = json!("discontinued");
    {
        let mut api = api.lock().unwrap();
        api.machines.insert(0, late);
        api.hidden = 3;
    }
    for _ in 0..20 {
        step(&f, false).await;
    }
    let api = api.lock().unwrap();
    assert_eq!(api.posts.len(), 2);
    assert_eq!(api.active().len(), 1);
    api.assert_safe();
}

#[tokio::test]
async fn short_oauth_grants_are_renewed_before_they_expire() {
    let advance = |ms: u64| async move {
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(ms)).await;
        tokio::time::resume();
    };
    for life in [1_u64, 2, 3, 5] {
        let dir = Scratch::new();
        let (url, api) = verda(vec![machine(FIRST, "running")]).await;
        let slot = with_oauth(&dir, &api, spot(&dir, &backend("burst").await, &url));
        api.lock().unwrap().expires_in = life;
        let policy = json!({"dailyBudgetUsd":50});
        let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
        let grants = || api.lock().unwrap().grants.len();
        assert_eq!(grants(), 1);
        advance(life * 500).await;
        assert!(f.providers[0].prepare_stop(f.slot(0), FIRST).await.is_ok());
        assert_eq!(grants(), 1, "{life}");
        // Four fifths of the lifetime, so the token has not expired yet.
        advance(life * 300).await;
        assert!(f.providers[0].prepare_stop(f.slot(0), FIRST).await.is_ok());
        assert_eq!(grants(), 2, "{life}");
    }
}
