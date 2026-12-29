//! Spot rental, preemption, OAuth2 renewal and cold starts against a fake Verda API.
use super::*;
use arca_provider::compute_profile::ComputeProfileId;
use axum::{Extension, extract::State as Shared, http::HeaderMap, response::IntoResponse};
use std::collections::BTreeMap;

mod floor_fallback;
mod live_price;
mod restarts;
mod watchdog;

const FIRST: &str = "00000000-0000-4000-8000-000000000001";
/// A machine that the slot never created.
const FOREIGN: &str = "00000000-0000-4000-8000-000000000008";
/// The ID that the fake gives to its first machine.
const CREATED: &str = "00000000-0000-4000-8000-000000000101";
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
    // Create the machine at once, but acknowledge it only after this many seconds.
    Slow(u64),
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Volume {
    Attached,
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
    json!({"id":id,"os_volume_id":format!("os-{id}"),"status":status,"is_spot":true,
        "contract":"SPOT","on_spot_discontinue":"delete_permanently"})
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
                let left = if m["on_spot_discontinue"] == "delete_permanently" {
                    Volume::DeletedPermanently
                } else {
                    Volume::Trash
                };
                *self.volume_of(&m).unwrap() = left;
                let Some(status) = status else { continue };
                m["status"] = json!(status);
            }
            self.machines.push(m);
        }
    }
    /// The slot rented only spot machines without a kept disk, never two at once, and each
    /// under a marker of its own. It deleted whole machines and nothing else.
    fn assert_safe(&self) {
        let mut markers = HashSet::new();
        for post in &self.posts {
            assert_eq!(post["is_spot"], true, "{post}");
            assert_eq!(post["contract"], "SPOT", "{post}");
            assert_eq!(post["image"], IMAGE, "{post}");
            assert_eq!(
                post["os_volume"],
                json!({"name":"burst-os","size":100,"on_spot_discontinue":"delete_permanently"})
            );
            let marker = post["description"].as_str().unwrap();
            assert!(!marker.ends_with("-0") && markers.insert(marker), "{post}");
        }
        for put in &self.puts {
            let id = &put["id"];
            assert_eq!(
                *put,
                json!({"action":"delete","id":id,"delete_permanently":true})
            );
        }
        assert!(self.active().len() <= 1);
        assert_eq!(
            self.live_volumes(),
            vec![Volume::Attached; self.active().len()]
        );
    }
    /// The exact IDs that the slot asked to delete.
    fn deleted(&self) -> Vec<&str> {
        self.puts
            .iter()
            .map(|p| p["id"].as_str().unwrap())
            .collect()
    }
    /// Add a running machine that the slot did not create, with a disk of its own.
    fn add(&mut self, id: &str, description: &str) {
        let mut m = machine(id, "running");
        m["description"] = json!(description);
        self.volumes.insert(format!("os-{id}"), Volume::Attached);
        self.machines.push(m);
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
) -> (StatusCode, String) {
    let (reply, delay) = answer_create(&mut api.lock().unwrap(), &headers, &body);
    tokio::time::sleep(Duration::from_secs(delay)).await;
    reply
}

/// The reply to a create, and the seconds until it is sent.
fn answer_create(api: &mut Fake, headers: &HeaderMap, body: &Value) -> ((StatusCode, String), u64) {
    let empty = |status| ((status, String::new()), 0);
    if !api.authorize(&Method::POST, headers) {
        return empty(StatusCode::UNAUTHORIZED);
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
        return empty(StatusCode::from_u16(status).unwrap());
    }
    let id = format!("00000000-0000-4000-8000-{:012}", 100 + api.posts.len());
    let placed = api.create != Create::NoCapacity;
    let mut new = machine(&id, if placed { "running" } else { "no_capacity" });
    new["description"] = body["description"].clone();
    new["on_spot_discontinue"] = body["os_volume"]["on_spot_discontinue"].clone();
    let volume = format!("os-{id}");
    if placed {
        api.volumes.insert(volume, Volume::Attached);
    }
    api.machines.push(new);
    if let Create::Lose { hidden } = api.create {
        api.hidden = hidden;
        return empty(StatusCode::BAD_GATEWAY);
    }
    match api.create {
        Create::Slow(seconds) => ((StatusCode::ACCEPTED, id), seconds),
        _ => ((StatusCode::CREATED, id), 0),
    }
}

async fn act(Shared(api): Shared<Api>, headers: HeaderMap, Json(body): Json<Value>) -> StatusCode {
    let mut api = api.lock().unwrap();
    if !api.authorize(&Method::PUT, &headers) {
        return StatusCode::UNAUTHORIZED;
    }
    assert_eq!(body["action"], "delete");
    assert!(body.get("volume_ids").is_none());
    let at = api.machines.iter().position(|m| m["id"] == body["id"]);
    let mut gone = api.machines.remove(at.expect("a listed machine"));
    *api.volume_of(&gone).unwrap() = if body["delete_permanently"] == true {
        Volume::DeletedPermanently
    } else {
        Volume::Trash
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

/// A fake Verda that holds these machines and their OS volumes.
async fn verda(machines: Vec<Value>) -> (String, Api) {
    let running = machines.iter().filter(|m| m["status"] == "running");
    let volumes = running.map(|m| m["os_volume_id"].as_str().unwrap().to_owned());
    let volumes = volumes.map(|v| (v, Volume::Attached)).collect();
    let api = Arc::new(Mutex::new(Fake {
        create: Create::Accept,
        machines,
        hidden: 0,
        volumes,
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
        "tokenFile":dir.credential(),"apiBase":api,"deployment":{"spot":true,"image":IMAGE,
        "osVolume":{"name":"burst-os","size":100},"instanceType":"gpu","locationCode":"zone",
        "hostname":"burst"}})
}

fn at(seconds_ago: i64) -> String {
    (chrono::Utc::now() - chrono::TimeDelta::seconds(seconds_ago)).to_rfc3339()
}

fn write_journal(dir: &Scratch, receipt: &Value) {
    let path = dir.0.join("journal");
    fs::write(&path, format!("{receipt}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
}

/// Put this machine on record, as if the slot had created it before a restart.
fn own(dir: &Scratch, id: &str) {
    write_journal(
        dir,
        &json!({"event":"lease_started","provider":"verda","slot_id":FIRST,"generation":1,
            "timestamp_utc":at(0),"lease_started_utc":at(0),"stopped_since_utc":null,
            "machines":1,"creates":1,"machine":{"generation":1,"started_utc":at(3600),
            "demanded_utc":at(3600),"id":id}}),
    );
}

/// Put a create without an answer on record. Its demand arrived `age` seconds ago.
fn own_pending(dir: &Scratch, generation: u64, age: i64) {
    write_journal(
        dir,
        &json!({"event":"create_requested","provider":"verda","slot_id":FIRST,
            "timestamp_utc":at(age - 5),"lease_started_utc":null,"generation":generation,
            "pending_create":{"generation":generation,"started_utc":at(age - 5),
            "demanded_utc":at(age),"id":null}}),
    );
}

/// A gateway with one Verda slot for the model `burst`, and a floor for `floor`.
async fn single(dir: &Scratch, url: &str, policy: Value) -> Arc<Fabric> {
    let slot = spot(dir, &backend("burst").await, url);
    fabric(dir, &backend("floor").await, slot, policy, None).await
}

fn config(dir: &Scratch, slot: Value) -> Config {
    let cfg = json!({"listen":"127.0.0.1:0","receiptsPath":dir.0.join("journal"),
        "tier0":{"provider":"owned","endpoint":"http://127.0.0.1:8080","model":"floor"},
        "tier1":slot,"policy":{"dailyBudgetUsd":50}});
    serde_json::from_value(cfg).unwrap()
}

fn spent(f: &Fabric) -> u64 {
    f.status()["budget"]["run_spent_micros"].as_u64().unwrap()
}

fn marker(generation: u64) -> String {
    format!("fabric-{FIRST}-{generation}")
}

/// Whether the slot waits for the machine of a create without an answer.
fn uncertain(f: &Fabric) -> bool {
    let s = f.lock();
    let create = s.rentals[0].meter.created.create.as_ref();
    create.is_some_and(|c| c.id.is_none())
}

/// Everything that the slot remembers about machines and creates.
fn remembered(f: &Fabric) -> u64 {
    let s = f.lock();
    let created = &s.rentals[0].meter.created;
    u64::from(created.create.is_some())
        + created.formers.len() as u64
        + u64::from(created.quarantined.is_some())
        + s.rentals[0].strangers
}

/// The earlier machines that the slot may delete.
fn formers(f: &Fabric) -> Vec<String> {
    let formers = f.created(0).formers.into_iter();
    formers.map(|former| former.id).collect()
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
    for status in [400, 403, 422, 429] {
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        api.lock().unwrap().create = Create::Refuse(status);
        let policy = json!({"dailyBudgetUsd":50,"bootGraceS":150,"createReconcileS":5});
        let f = fabric(&dir, &floor, spot(&dir, &burst, &url), policy, None).await;
        drop(f.route(Some("burst"), false));
        step(&f, false).await;
        // The refused create itself opened no lease and left nothing billable.
        assert_not_billing(&f);
        assert!(events(&f.status(), "lease_started").is_empty());
        // Verda created nothing, so the same demand retries with a delay until it ends.
        until(&f, "stopped", 160).await;
        assert_not_billing(&f);
        let attempts = api.lock().unwrap().posts.len();
        assert_eq!(attempts, 3, "{status}");
        for _ in 0..70 {
            step(&f, false).await;
        }
        assert_eq!(api.lock().unwrap().posts.len(), attempts);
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
async fn deletions_leave_no_machine_and_no_volume() {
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
            let mut slot = spot(&dir, &burst, &url);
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
async fn a_startup_script_is_read_for_every_create() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let mut slot = spot(&dir, &burst, &url);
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
async fn an_eviction_leaves_no_volume_and_only_demand_rents_a_replacement() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    for listed in [Some("discontinued"), Some("notfound"), None] {
        {
            let dir = Scratch::new();
            // An ended machine of an earlier gateway run carries the first marker too.
            let mut old = machine(FIRST, "discontinued");
            old["description"] = json!(marker(1));
            let (url, api) = verda(vec![old]).await;
            let slot = spot(&dir, &burst, &url);
            let policy = json!({"dailyBudgetUsd":50,"createReconcileS":15});
            let f = fabric(&dir, &floor, slot, policy, None).await;
            for attempt in 1..=2 {
                drop(f.route(Some("burst"), false));
                step(&f, false).await;
                assert!(!uncertain(&f));
                until(&f, "ready", 10).await;
                for _ in 0..20 {
                    step(&f, true).await;
                }
                assert_eq!(state(&f), "ready");
                {
                    let mut api = api.lock().unwrap();
                    assert_eq!(api.posts.len(), attempt, "{listed:?}");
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

#[test]
fn a_verda_slot_takes_only_spot_machines_without_a_kept_disk() {
    use std::os::unix::fs::symlink;
    let dir = Scratch::new();
    let endpoint = "http://127.0.0.1:8080";
    let plain = spot(&dir, endpoint, "http://127.0.0.1:9");
    let with = |changes: Value| {
        let mut slot = plain.clone();
        let d = slot["deployment"].as_object_mut().unwrap();
        for (key, value) in changes.as_object().unwrap() {
            d.insert(key.clone(), value.clone());
        }
        slot
    };
    let check = |tier1: &Value, fallback: Value| {
        let cfg = json!({"listen":"127.0.0.1:0","receiptsPath":dir.0.join("journal"),
            "tier0":{"provider":"owned","endpoint":endpoint},"tier1":tier1,"fallback":fallback});
        serde_json::from_value::<Config>(cfg)
            .map_err(|_| "unreadable")
            .and_then(|cfg| cfg.validate())
    };
    let kept = Err("a Verda slot never keeps a disk: use image and osVolume");
    let spot_only = Err("a Verda slot rents spot machines only: set spot to true");
    let both = Err("Verda requires image and osVolume");
    let volume = Err("osVolume requires a name and a positive size");
    let image = Err("invalid Verda image");
    let on_evict = |action: &str| json!({"name":"os","size":50,"onSpotDiscontinue":action});
    let evicted = Err("a spot osVolume requires delete_permanently");
    let script = write_script(&dir, SCRIPT);
    for (changes, expected) in [
        (json!({}), Ok(())),
        (json!({"osVolumeId":"volume"}), kept),
        (json!({"osVolumeId":""}), kept),
        (
            json!({"osVolumeId":"volume","image":null,"osVolume":null}),
            kept,
        ),
        (json!({"osVolumeId":"volume","spot":false}), kept),
        (json!({"diskMode":"keep"}), kept),
        (json!({"osVolumeId":null}), kept),
        (json!({"diskMode":null}), kept),
        (json!({"spot":false}), spot_only),
        (json!({"image":null}), both),
        (json!({"osVolume":null}), both),
        (json!({"image":""}), image),
        (json!({"image":"an image"}), image),
        (json!({"image":"../image"}), image),
        // This could be a volume that somebody still needs.
        (
            json!({"image":FIRST}),
            Err("a Verda image requires a name, not an ID"),
        ),
        (json!({"osVolume":{"size":50}}), Err("unreadable")),
        (json!({"osVolume":{"name":"os"}}), Err("unreadable")),
        (
            json!({"osVolume":{"name":"os","size":-1}}),
            Err("unreadable"),
        ),
        (json!({"osVolume":{"name":" ","size":50}}), volume),
        (json!({"osVolume":{"name":"os","size":0}}), volume),
        (json!({"osVolume":on_evict("delete_permanently")}), Ok(())),
        (json!({"osVolume":on_evict("move_to_trash")}), evicted),
        (json!({"osVolume":on_evict("keep_detached")}), evicted),
        (json!({"osVolume":on_evict("unknown")}), Err("unreadable")),
        (json!({"startupScriptId":FIRST}), Ok(())),
        (
            json!({"startupScriptId":""}),
            Err("invalid startupScriptId"),
        ),
        (json!({"startupScriptFile":script}), Ok(())),
        (
            json!({"startupScriptId":FIRST,"startupScriptFile":script}),
            Err("set only one of startupScriptId and startupScriptFile"),
        ),
        (
            json!({"startupScriptFile":dir.0.join("missing")}),
            Err("cannot open startup script"),
        ),
    ] {
        let slot = with(changes.clone());
        assert_eq!(check(&slot, Value::Null), expected, "{changes}");
    }

    let slot = with(json!({"startupScriptFile":script}));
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
        assert_eq!(
            check(&slot, Value::Null).is_ok(),
            ok,
            "{} bytes",
            body.len()
        );
    }
    write_script(&dir, SCRIPT);
    let alias = dir.0.join("alias");
    symlink(&script, &alias).unwrap();
    for path in [alias, dir.0.clone()] {
        assert!(check(&with(json!({"startupScriptFile":path})), Value::Null).is_err());
    }

    // Two slots may share an image, but never an identity.
    let mut second = plain.clone();
    assert!(check(&plain, second.clone()).is_err());
    second["instanceId"] = json!("00000000-0000-4000-8000-000000000002");
    assert_eq!(check(&plain, second), Ok(()));
}

#[tokio::test]
async fn preemption_stops_billing_and_demand_rents_one_replacement() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    for listed in [Some("discontinued"), Some("notfound"), None] {
        let dir = Scratch::new();
        own(&dir, FIRST);
        let (url, api) = verda(vec![machine(FIRST, "running")]).await;
        let policy = json!({"dailyBudgetUsd":50,"idleStopS":30,"drainGraceS":0});
        let f = fabric(&dir, &floor, spot(&dir, &burst, &url), policy, None).await;
        let gateway = server(inference_router(f.clone(), false)).await;
        step(&f, true).await;
        assert_eq!(state(&f), "ready");
        assert_eq!(f.status()["tier1"]["billable"], true);

        api.lock().unwrap().evict(listed);
        settle_eviction(&f, listed, 60).await;
        assert_not_billing(&f);
        assert!(!f.lock().rentals[0].retired);
        assert_eq!(events(&f.status(), "rental_deleted").len(), 1);
        assert!(api.lock().unwrap().puts.is_empty());
        assert!(api.lock().unwrap().live_volumes().is_empty());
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

        // An idle stop deletes only the replacement.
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
    for listed in [None, Some("discontinued")] {
        for hidden in [0, 1, 4] {
            let dir = Scratch::new();
            own(&dir, FIRST);
            let mut old = machine(FIRST, "running");
            old["description"] = json!(marker(1));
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
            // The machine shows up, but nothing proves that this create made it.
            for _ in 0..25 {
                assert!(uncertain(&f));
                assert_eq!(state(&f), "unready");
                assert_eq!(alert(&f), verda::UNRESOLVED);
                drop(f.route(Some("burst"), false));
                step(&f, true).await;
            }
            assert_eq!(f.status()["estimated_dph_usd"], 3.6);
            let api = api.lock().unwrap();
            assert!(api.puts.is_empty());
            assert_eq!(api.posts.len(), 1, "{listed:?} {hidden}");
            assert_eq!(api.active().len(), 1);
            api.assert_safe();
        }
    }
}

#[tokio::test]
async fn a_machine_that_ends_during_its_boot_is_replaced_only_for_fresh_demand() {
    let (floor, booting) = (backend("floor").await, server(Router::new()).await);
    let ends = [
        Some("discontinued"),
        Some("notfound"),
        Some("no_capacity"),
        None,
    ];
    for (listed, seen) in ends.into_iter().flat_map(|m| [(m, true), (m, false)]) {
        let case = format!("{listed:?} seen={seen}");
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        let policy = json!({"dailyBudgetUsd":50,"bootGraceS":600,"createReconcileS":15});
        let f = fabric(&dir, &floor, spot(&dir, &booting, &url), policy, None).await;
        drop(f.route(Some("burst"), false));
        step(&f, false).await;
        if seen {
            step(&f, false).await;
        }
        assert_eq!(state(&f), "waking");
        assert_eq!(f.status()["tier1"]["billable"], true);

        api.lock().unwrap().evict(listed);
        let mut waited = 0;
        while state(&f) != "stopped" {
            assert_eq!(f.status()["tier1"]["billable"], true);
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
        assert_not_billing(&f);
        assert_eq!(starting(&f), None);
        assert_eq!(events_of(&f, "rental_deleted"), 1);
        for _ in 0..40 {
            step(&f, true).await;
        }
        assert_eq!(state(&f), "stopped");
        assert_eq!(api.lock().unwrap().posts.len(), 1, "{case}");

        drop(f.route(Some("burst"), false));
        for _ in 0..5 {
            step(&f, false).await;
        }
        assert_eq!(state(&f), "waking");
        let api = api.lock().unwrap();
        assert_eq!(api.posts.len(), 2, "{case}");
        assert_eq!(api.posts[1]["description"], marker(2));
        api.assert_safe();
    }
}

#[tokio::test]
async fn an_acknowledged_machine_that_is_listed_late_is_not_replaced() {
    let (floor, burst) = (backend("floor").await, backend("burst").await);
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let policy = json!({"dailyBudgetUsd":50,"createReconcileS":15});
    let slot = spot(&dir, &burst, &url);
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
    own(&dir, FIRST);
    let (url, api) = verda(vec![machine(FIRST, "running")]).await;
    let policy = json!({"dailyBudgetUsd":50});
    let f = fabric(&dir, &floor, spot(&dir, &burst, &url), policy, None).await;
    {
        let r = &mut f.lock().rentals[0];
        r.phase = Phase::Stopping(Stop::Idle);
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
    own(&dir, FIRST);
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
        if running {
            own(&dir, FIRST);
        }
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
            let refused = f.providers[0].inspect(f.slot(0), &f.created(0)).await;
            assert_eq!(refused.err().unwrap().message, "cannot renew access token");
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
async fn a_machine_id_that_holds_an_oauth_secret_is_never_recorded_or_used() {
    for as_token in [true, false] {
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        let slot = with_oauth(&dir, &api, spot(&dir, &backend("burst").await, &url));
        if as_token {
            api.lock().unwrap().token = Some(CREATED.into());
        } else {
            write_client(&dir, CREATED);
        }
        let policy = json!({"dailyBudgetUsd":50,"idleStopS":3,"drainGraceS":0,"leaseTtlS":5});
        let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
        drop(f.route(Some("burst"), false));
        for _ in 0..12 {
            step(&f, true).await;
        }
        // Without an ID that may be on record, only an operator can resolve the create.
        assert_eq!(alert(&f), verda::UNRESOLVED);
        assert_eq!(state(&f), "unready");
        assert_eq!(f.status()["estimated_dph_usd"], 3.6);
        assert!(api.lock().unwrap().puts.is_empty());
        assert!(!f.status().to_string().contains(CREATED));
        drop(f);
        wait_journal_closed(&dir.0.join("journal"));
        let journal = fs::read_to_string(dir.0.join("journal")).unwrap();
        assert!(!journal.contains(CREATED));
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
        // Without any trace of a machine, the create stays open and blocks the next one.
        assert_eq!(uncertain(&f), created == 0);
        {
            let api = api.lock().unwrap();
            assert_eq!((api.posts.len(), api.puts.len()), (1, created));
            api.assert_safe();
        }
        drop(f.route(Some("burst"), false));
        for _ in 0..5 {
            step(&f, false).await;
        }
        assert_eq!(state(&f) == "ready", created == 1);
        assert_eq!(api.lock().unwrap().posts.len(), 1 + created);
        api.lock().unwrap().assert_safe();
    }
}

#[tokio::test]
async fn a_gap_in_the_list_never_rents_a_second_machine_or_loses_the_first() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let booting = server(Router::new()).await;
    let slot = spot(&dir, &booting, &url);
    let policy = json!({"dailyBudgetUsd":50,"createReconcileS":60,"leaseTtlS":15});
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    drop(f.route(Some("burst"), false));
    step(&f, false).await;
    step(&f, false).await;
    let machine = api.lock().unwrap().active()[0]["id"].clone();
    assert_eq!(f.created(0).id(), machine.as_str());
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
        let slot = spot(&dir, &backend("burst").await, &url);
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
    own(&dir, FIRST);
    let (url, api) = verda(vec![machine(FIRST, "running")]).await;
    let policy = json!({"dailyBudgetUsd":50,"createReconcileS":15});
    let slot = spot(&dir, &backend("burst").await, &url);
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    {
        let r = &mut f.lock().rentals[0];
        r.phase = Phase::Stopping(Stop::Idle);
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
        let slot = spot(&dir, &backend("burst").await, &url);
        let policy = json!({"dailyBudgetUsd":50,"createReconcileS":15});
        {
            let mut api = api.lock().unwrap();
            api.create = create;
            api.journal = Some(dir.0.join("journal"));
        }
        let f = fabric(&dir, &floor, slot.clone(), policy.clone(), None).await;
        drop(f.route(Some("burst"), false));
        step(&f, false).await;
        assert!(uncertain(&f));
        drop(f);
        wait_journal_closed(&dir.0.join("journal"));
        api.lock().unwrap().create = Create::Accept;

        let f = fabric(&dir, &floor, slot.clone(), policy.clone(), None).await;
        assert_eq!(state(&f), "unready");
        assert_eq!(f.status()["tier1"]["billable"], true);
        assert!(f.status()["tier1"]["lease_started_utc"].is_string());
        // New demand never creates another machine.
        for _ in 0..2 {
            drop(f.route(Some("burst"), false));
            step(&f, false).await;
            assert_eq!(api.lock().unwrap().posts.len(), 1);
        }
        if create == Create::Refuse(502) {
            // Nothing proves that no machine exists, so not even another restart creates.
            until(&f, "stopped", 25).await;
            assert_not_billing(&f);
            drop(f);
            wait_journal_closed(&dir.0.join("journal"));
            let f = fabric(&dir, &floor, slot, policy, None).await;
            for _ in 0..40 {
                drop(f.route(Some("burst"), false));
                step(&f, true).await;
                assert_eq!(starting(&f), None);
            }
            assert_eq!(state(&f), "stopped");
            assert_not_billing(&f);
            assert_eq!(alert(&f), verda::UNRESOLVED);
        } else {
            // The machine shows up. It counts, but nothing proves whose it is.
            for _ in 0..25 {
                step(&f, true).await;
            }
            assert!(uncertain(&f));
            assert_eq!(state(&f), "unready");
            assert_eq!(alert(&f), verda::UNRESOLVED);
            assert_eq!(f.status()["estimated_dph_usd"], 3.6);
        }
        let api = api.lock().unwrap();
        assert_eq!(api.posts.len(), 1, "{create:?}");
        assert!(api.puts.is_empty());
        api.assert_safe();
    }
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
    assert!(f.lock().rentals[0].meter.created.create.is_none());
    assert_not_billing(&f);
    assert!(api.lock().unwrap().posts.is_empty());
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
            own(&dir, FIRST);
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
                let volume = found["os_volume_id"].as_str().unwrap().to_owned();
                api.volumes.insert(volume, Volume::Attached);
                api.machines.push(found);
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
        assert!(f.lock().rentals[0].meter.created.create.is_none());
        *fabric_slot.lock().unwrap() = None;

        // Demand after that rents exactly one machine.
        f.lock().budget.totals.daily.spent = 0;
        drop(f.route(Some("burst"), false));
        step(&f, false).await;
        assert_eq!(api.lock().unwrap().posts.len(), 1);
    }
}

#[tokio::test]
async fn an_unhealthy_machine_is_deleted_with_its_disk() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let slot = spot(&dir, &server(Router::new()).await, &url);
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
async fn short_oauth_grants_are_renewed_before_they_expire() {
    let advance = |ms: u64| async move {
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(ms)).await;
        tokio::time::resume();
    };
    for life in [1_u64, 2, 3, 5] {
        let dir = Scratch::new();
        own(&dir, FIRST);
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

#[tokio::test]
async fn the_status_of_a_machine_on_record_decides_whether_it_ended() {
    let dir = Scratch::new();
    own(&dir, FIRST);
    let (url, api) = verda(vec![]).await;
    let slot = spot(&dir, &backend("burst").await, &url);
    let policy = json!({"dailyBudgetUsd":50});
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    let created = f.created(0);
    for (status, expected, ended) in [
        ("running", ProviderStatus::Running, false),
        ("offline", ProviderStatus::Stopped, false),
        ("discontinued", ProviderStatus::Deleted, true),
        ("notfound", ProviderStatus::Deleted, true),
        ("no_capacity", ProviderStatus::Deleted, true),
        // Verda still works on this deletion.
        ("deleted", ProviderStatus::Unknown, false),
    ] {
        api.lock().unwrap().machines = vec![machine(FIRST, status)];
        elapsed(2).await;
        let Ok(InspectOutcome::Observed(info)) = f.providers[0].inspect(f.slot(0), &created).await
        else {
            panic!("inspection failed");
        };
        assert_eq!(
            (info.status, info.fleet.ended),
            (expected, ended),
            "{status}"
        );
        assert_eq!(info.id, FIRST);
        assert_eq!(info.fleet.strangers, 0);
    }
    // No create leaves without a marker that the slot can recognize.
    let zero = f.providers[0].create(f.slot(0), 0, &|| true).await;
    assert_eq!(zero.err(), Some("refused an invalid Verda create marker"));
    assert!(api.lock().unwrap().posts.is_empty());
    // A list that names one machine twice proves nothing.
    api.lock().unwrap().machines = vec![machine(FIRST, "running"), machine(FIRST, "discontinued")];
    elapsed(2).await;
    let unclear = f.providers[0].inspect(f.slot(0), &created).await;
    assert_eq!(
        unclear.err().unwrap().message,
        "ambiguous active compute list"
    );
}

#[tokio::test]
async fn an_unrecorded_machine_is_never_adopted_used_deleted_or_joined_by_another() {
    let machine_id = "00000000-0000-4000-8000-000000000003";
    let ours = format!("fabric-{FIRST}-");
    for (description, status, named) in [
        (format!("{ours}8"), "scheduling", true),
        (format!("{ours}8"), "running", true),
        (format!("{ours}8"), "offline", true),
        (format!("{ours}{}", u64::MAX), "running", true),
        (format!("{ours}0"), "running", true),
        (format!("{ours}01"), "running", true),
        (format!("{ours}backup"), "running", true),
        (ours.clone(), "running", true),
        // These carry another name, so they are none of this slot's business.
        (format!("fabric-{machine_id}-1"), "running", false),
        (format!("x{ours}1"), "running", false),
        (format!("Fabric-{FIRST}-1"), "running", false),
    ] {
        let case = format!("{description:?} {status}");
        let dir = Scratch::new();
        let mut other = machine(machine_id, status);
        other["description"] = json!(description);
        let (url, api) = verda(vec![other.clone()]).await;
        let slot = spot(&dir, &backend("burst").await, &url);
        let policy = json!({"dailyBudgetUsd":50,"idleStopS":3,"drainGraceS":0,"leaseTtlS":20,
            "bootGraceS":30,"createReconcileS":3});
        let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
        let gateway = server(inference_router(f.clone(), false)).await;
        for second in 0..60 {
            if named || second == 0 {
                let reply = ask(&f, &gateway, "burst").await;
                assert_eq!(reply.0, StatusCode::SERVICE_UNAVAILABLE, "{case}");
                assert_eq!(reply.1.is_some(), !named, "{case}");
            }
            step(&f, true).await;
        }
        {
            let api = api.lock().unwrap();
            assert_eq!(api.machines[0], other, "{case}");
            assert!(!api.deleted().contains(&machine_id), "{case}");
            assert_eq!(api.posts.len(), usize::from(!named), "{case}");
        }
        if !named {
            assert_eq!(alert(&f), Value::Null, "{case}");
            continue;
        }
        assert_eq!(state(&f), "unready", "{case}");
        assert_eq!(alert(&f), verda::UNRECORDED, "{case}");
        assert_eq!(events_of(&f, "verda_alarm"), 1);
        // It costs money, so it counts against the budget.
        let status = f.status();
        assert_eq!(status["tier1"]["billable"], true);
        assert_eq!(status["estimated_dph_usd"], 3.6);
        assert_eq!(status["budget"]["run_spent_micros"], 60_000);
        assert_eq!(ask(&f, &gateway, "floor").await.2, "floor");

        // Once somebody removed it, fresh demand gets a machine with a later marker.
        api.lock().unwrap().machines.clear();
        api.lock().unwrap().volumes.clear();
        step(&f, true).await;
        assert_eq!(state(&f), "unready", "{case}");
        until(&f, "stopped", 8).await;
        assert_not_billing(&f);
        assert_eq!(alert(&f), Value::Null);
        assert!(api.lock().unwrap().posts.is_empty());
        drop(f.route(Some("burst"), false));
        until(&f, "ready", 5).await;
        let api = api.lock().unwrap();
        let next = if description == format!("{ours}8") {
            9
        } else {
            1
        };
        assert_eq!(api.posts[0]["description"], marker(next), "{case}");
        api.assert_safe();
    }
}

#[tokio::test]
async fn a_copied_marker_blocks_the_slot_but_never_authorizes_a_deletion() {
    let copy = "00000000-0000-4000-8000-000000000008";
    for (policy, event) in [
        (json!({"leaseTtlS":15}), "lease_expired_destroyed"),
        (
            json!({"idleStopS":15,"drainGraceS":0}),
            "tier1_auto_stopped",
        ),
        (json!({"dailyBudgetUsd":0.02}), "budget_exhausted_destroyed"),
    ] {
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        let mut all = json!({"dailyBudgetUsd":50,"createReconcileS":3});
        for (key, value) in policy.as_object().unwrap() {
            all[key] = value.clone();
        }
        let slot = spot(&dir, &backend("burst").await, &url);
        let f = fabric(&dir, &backend("floor").await, slot, all, None).await;
        let gateway = server(inference_router(f.clone(), false)).await;
        drop(f.route(Some("burst"), false));
        until(&f, "ready", 5).await;
        assert_eq!(ask(&f, &gateway, "burst").await.0, StatusCode::OK);
        let own = {
            let mut api = api.lock().unwrap();
            api.add(copy, &marker(1));
            api.machines[0]["id"].as_str().unwrap().to_owned()
        };
        step(&f, true).await;
        assert_eq!(alert(&f), verda::AMBIGUOUS);
        for _ in 0..40 {
            let reply = ask(&f, &gateway, "burst").await;
            assert_eq!((reply.0, reply.1), (StatusCode::SERVICE_UNAVAILABLE, None));
            step(&f, true).await;
            let api = api.lock().unwrap();
            assert!(!api.deleted().contains(&copy), "{event}: deleted it");
        }
        assert_eq!(events_of(&f, event), 1);
        // Its own machine is gone. The copy still counts, and still blocks a create.
        assert_eq!(state(&f), "unready");
        assert_eq!(alert(&f), verda::UNRECORDED);
        assert_eq!(f.status()["estimated_dph_usd"], 3.6);
        let api = api.lock().unwrap();
        assert_eq!(api.deleted(), [own], "{event}");
        assert_eq!(api.posts.len(), 1);
        assert_eq!(api.machines.len(), 1);
        assert_eq!(api.volumes[&format!("os-{copy}")], Volume::Attached);
    }
}

#[tokio::test]
async fn an_ambiguous_slot_serves_nothing_and_charges_every_machine() {
    let other = "00000000-0000-4000-8000-000000000008";
    // An on-demand machine next to its own, an unknown contract, and a second spot machine.
    for (is_spot, contract) in [
        (json!(false), json!("ON_DEMAND")),
        (Value::Null, Value::Null),
        (json!(true), json!("SPOT")),
    ] {
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        let slot = spot(&dir, &backend("burst").await, &url);
        let policy = json!({"dailyBudgetUsd":0.03,"createReconcileS":3});
        let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
        let gateway = server(inference_router(f.clone(), false)).await;
        drop(f.route(Some("burst"), false));
        until(&f, "ready", 5).await;
        {
            let mut api = api.lock().unwrap();
            api.add(other, &marker(8));
            api.machines[1]["is_spot"] = is_spot;
            api.machines[1]["contract"] = contract;
        }
        step(&f, true).await;
        let spent = || f.status()["budget"]["run_spent_micros"].as_u64().unwrap();
        let start = spent();
        for second in 1..=10 {
            assert_eq!(
                ask(&f, &gateway, "burst").await.0,
                StatusCode::SERVICE_UNAVAILABLE
            );
            assert_eq!(f.status()["estimated_dph_usd"], 7.2);
            step(&f, false).await;
            assert_eq!(spent() - start, second * 2_000);
        }
        // Twice the rate exhausts the budget in half the time.
        for _ in 0..5 {
            step(&f, true).await;
        }
        assert_eq!(events_of(&f, "budget_exhausted_destroyed"), 1);
        assert_eq!(f.status()["estimated_dph_usd"], 3.6);
        let api = api.lock().unwrap();
        assert_eq!((api.posts.len(), api.puts.len()), (1, 1));
        assert_ne!(api.deleted(), [other]);
        assert_eq!(api.machines[0]["id"], other);
    }
}

#[tokio::test]
async fn a_restart_keeps_charging_every_machine_of_an_ambiguous_slot() {
    let dir = Scratch::new();
    let pair = [2, 3].map(|n| {
        let mut m = machine(&format!("00000000-0000-4000-8000-{n:012}"), "running");
        m["description"] = json!(marker(n));
        m
    });
    let (url, api) = verda(pair.to_vec()).await;
    let slot = spot(&dir, &backend("burst").await, &url);
    let policy = json!({"dailyBudgetUsd":0.01,"createReconcileS":15});
    let floor = backend("floor").await;
    let f = fabric(&dir, &floor, slot.clone(), policy.clone(), None).await;
    assert_eq!(alert(&f), verda::UNRECORDED);
    for _ in 0..4 {
        step(&f, false).await;
    }
    assert_eq!(f.status()["estimated_dph_usd"], 7.2);
    f.flush();
    assert_eq!(f.status()["budget"]["run_spent_micros"], 8_000);
    drop(f);
    wait_journal_closed(&dir.0.join("journal"));

    // One reading without them does not clear the slot or reduce the charge.
    let listed = std::mem::take(&mut api.lock().unwrap().machines);
    let f = fabric(&dir, &floor, slot, policy, None).await;
    drop(f.route(Some("burst"), false));
    step(&f, false).await;
    assert_eq!(f.status()["estimated_dph_usd"], 7.2);
    api.lock().unwrap().machines = listed;
    for _ in 0..5 {
        step(&f, true).await;
    }
    let status = f.status();
    assert_eq!(status["estimated_dph_usd"], 7.2);
    assert!(status["budget"]["run_spent_micros"].as_u64().unwrap() >= 18_000);
    assert_eq!(status["budget"]["blocked"], true);
    let api = api.lock().unwrap();
    assert!(api.posts.is_empty() && api.puts.is_empty());
    assert_eq!(api.live_volumes().len(), 2);
}

#[tokio::test]
async fn a_lost_create_reply_is_never_followed_by_a_second_create() {
    // Verda refused in a way that proves nothing, or hides the machine past the window.
    for create in [500, 502, 503]
        .map(Create::Refuse)
        .into_iter()
        .chain([Create::Lose { hidden: 30 }])
    {
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        api.lock().unwrap().create = create;
        let slot = spot(&dir, &backend("burst").await, &url);
        let policy = json!({"dailyBudgetUsd":50,"bootGraceS":20,"createReconcileS":10});
        let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
        let gateway = server(inference_router(f.clone(), false)).await;
        drop(f.route(Some("burst"), false));
        step(&f, false).await;
        assert!(uncertain(&f));
        until(&f, "stopped", 15).await;
        assert_not_billing(&f);
        assert_eq!(alert(&f), verda::UNRESOLVED);
        api.lock().unwrap().create = Create::Accept;
        for _ in 0..15 {
            let reply = ask(&f, &gateway, "burst").await;
            assert_eq!((reply.0, reply.1), (StatusCode::SERVICE_UNAVAILABLE, None));
            step(&f, true).await;
        }
        assert_eq!(api.lock().unwrap().posts.len(), 1, "{create:?}");
        if !matches!(create, Create::Lose { .. }) {
            assert_eq!(state(&f), "stopped");
            assert!(api.lock().unwrap().puts.is_empty());
            assert!(uncertain(&f));
            continue;
        }
        // The machine appears at last. The charge covers all the time since its create, but
        // the gateway neither uses nor deletes it.
        for _ in 0..15 {
            let reply = ask(&f, &gateway, "burst").await;
            assert_eq!(reply.0, StatusCode::SERVICE_UNAVAILABLE);
            step(&f, true).await;
        }
        assert_eq!(state(&f), "unready");
        assert_eq!(alert(&f), verda::UNRESOLVED);
        assert_eq!(events_of(&f, "machine_returned"), 1);
        assert!((38_000..=42_000).contains(&spent(&f)), "{}", spent(&f));
        let api = api.lock().unwrap();
        assert_eq!((api.posts.len(), api.puts.len()), (1, 0));
        api.assert_safe();
    }
}

#[tokio::test]
async fn a_late_record_of_an_old_machine_never_answers_for_a_newer_create() {
    let id = "00000000-0000-4000-8000-000000000008";
    let dir = Scratch::new();
    let mut old = machine(id, "running");
    old["description"] = json!(marker(1));
    let (url, api) = verda(vec![old.clone()]).await;
    let slot = spot(&dir, &backend("burst").await, &url);
    let policy = json!({"dailyBudgetUsd":50,"createReconcileS":15});
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    step(&f, true).await;
    assert_eq!(alert(&f), verda::UNRECORDED);
    // It disappears. After that, a create loses its reply and stays hidden for a while.
    api.lock().unwrap().evict(None);
    settle_eviction(&f, None, 15).await;
    api.lock().unwrap().create = Create::Lose { hidden: 3 };
    drop(f.route(Some("burst"), false));
    step(&f, false).await;
    old["status"] = json!("discontinued");
    {
        let mut api = api.lock().unwrap();
        assert_eq!(api.posts.len(), 1);
        assert_eq!(api.posts[0]["description"], marker(2));
        api.machines.insert(0, old);
        api.create = Create::Accept;
    }
    for _ in 0..20 {
        step(&f, false).await;
        assert!(uncertain(&f));
        assert_eq!(state(&f), "unready");
        assert_eq!(alert(&f), verda::UNRESOLVED);
    }
    let api = api.lock().unwrap();
    assert_eq!((api.posts.len(), api.puts.len()), (1, 0));
    api.assert_safe();
}

/// Run one tick that sends a create, for this many seconds after Verda got it.
async fn create_for(f: &Fabric, api: &Api, seconds: &[u64], check: impl Fn(u64)) {
    // Verda allows another read of the list only after a second.
    elapsed(1).await;
    let clock = async {
        let sent = async {
            while api.lock().unwrap().posts.is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let sent = tokio::time::timeout(Duration::from_secs(5), sent).await;
        assert!(sent.is_ok(), "no create");
        for &s in seconds {
            elapsed(s).await;
            // Let a reply or a timeout that is now due arrive.
            tokio::time::sleep(Duration::from_millis(50)).await;
            check(s);
        }
    };
    let (ticked, ()) = tokio::join!(f.tick(0, false), clock);
    ticked.unwrap();
}

#[tokio::test]
async fn a_create_may_take_a_minute_to_answer() {
    for (delay, seconds) in [(6, [5, 2]), (20, [15, 6]), (90, [50, 11])] {
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        api.lock().unwrap().create = Create::Slow(delay);
        let f = single(&dir, &url, json!({"dailyBudgetUsd":50})).await;
        drop(f.route(Some("burst"), false));
        create_for(&f, &api, &seconds, |s| {
            if s == seconds[0] {
                assert_eq!(alert(&f), Value::Null, "{delay}");
                assert_eq!(events_of(&f, "machine_confirmed"), 0);
            }
        })
        .await;
        let answered = delay < 60;
        assert_eq!(uncertain(&f), !answered);
        assert_eq!(events_of(&f, "machine_confirmed"), usize::from(answered));
        assert_eq!(f.created(0).id(), answered.then_some(CREATED));
        if answered {
            assert_eq!(alert(&f), Value::Null);
            until(&f, "ready", 5).await;
        } else {
            assert_eq!(alert(&f), verda::UNRESOLVED);
            for _ in 0..5 {
                step(&f, true).await;
            }
            assert_eq!(state(&f), "unready");
        }
        let api = api.lock().unwrap();
        assert_eq!((api.posts.len(), api.puts.len()), (1, 0));
        api.assert_safe();
    }
}

#[tokio::test]
async fn a_create_without_an_answer_accepts_no_machine() {
    let id = "00000000-0000-4000-8000-000000000008";
    let other = "00000000-0000-4000-8000-000000000009";
    let found = |id: &str, generation: u64, is_spot: Value, contract: Value| {
        let mut m = machine(id, "running");
        m["description"] = json!(marker(generation));
        m["is_spot"] = is_spot;
        m["contract"] = contract;
        m
    };
    let spot_one = |id: &str, generation| found(id, generation, json!(true), json!("SPOT"));
    for (case, machines, charged) in [
        ("exact", vec![spot_one(id, 4)], 1),
        ("two claims", vec![spot_one(id, 4), spot_one(other, 4)], 2),
        (
            "another machine",
            vec![spot_one(id, 4), spot_one(other, 3)],
            2,
        ),
        ("older", vec![spot_one(id, 3)], 2),
        (
            "on demand",
            vec![found(id, 4, json!(false), json!("ON_DEMAND"))],
            1,
        ),
        (
            "contradiction",
            vec![found(id, 4, json!(true), json!("ON_DEMAND"))],
            1,
        ),
        (
            "no contract",
            vec![found(id, 4, Value::Null, Value::Null)],
            1,
        ),
    ] {
        let dir = Scratch::new();
        let mut receipt = json!({"event":"create_requested","provider":"verda","slot_id":FIRST,
            "timestamp_utc":at(1),"lease_started_utc":null,"generation":4});
        receipt["pending_create"] = json!({"generation":4,"started_utc":at(1),
            "demanded_utc":at(1),"id":null});
        write_journal(&dir, &receipt);
        let (url, api) = verda(machines).await;
        let slot = spot(&dir, &backend("burst").await, &url);
        let policy = json!({"dailyBudgetUsd":50,"createReconcileS":30,"leaseTtlS":15});
        let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
        for _ in 0..20 {
            drop(f.route(Some("burst"), false));
            step(&f, true).await;
            assert_eq!(state(&f), "unready", "{case}");
            assert_eq!(starting(&f), None);
        }
        assert!(uncertain(&f));
        assert_eq!(alert(&f), verda::UNRESOLVED, "{case}");
        assert_eq!(
            f.status()["estimated_dph_usd"],
            3.6 * f64::from(charged),
            "{case}"
        );
        {
            let api = api.lock().unwrap();
            assert!(api.posts.is_empty() && api.puts.is_empty(), "{case}");
        }
        if case == "two claims" {
            // The marker proves nothing any more, even when one of them is gone.
            api.lock().unwrap().machines.pop();
            for _ in 0..40 {
                step(&f, true).await;
            }
            assert!(uncertain(&f));
            assert!(api.lock().unwrap().puts.is_empty());
        }
    }
}

#[tokio::test]
async fn scheduling_recovery_never_renews_the_demand() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let slot = spot(&dir, &backend("burst").await, &url);
    let policy = json!({"dailyBudgetUsd":50,"bootGraceS":6,"schedulingTimeoutS":1});
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    drop(f.route(Some("burst"), false));
    assert_eq!(starting(&f), Some(6));
    step(&f, false).await;
    api.lock().unwrap().machines[0]["status"] = json!("scheduling");
    step(&f, false).await;
    step(&f, false).await;
    assert_eq!(state(&f), "stopping");
    // It runs after all, but Verda evicts it before it serves.
    f.lock().rentals[0].started = true;
    api.lock().unwrap().machines[0]["status"] = json!("running");
    step(&f, false).await;
    assert_eq!(state(&f), "waking");
    assert!(starting(&f).is_some_and(|s| s <= 2));
    api.lock().unwrap().evict(Some("discontinued"));
    for _ in 0..20 {
        step(&f, true).await;
        assert_eq!(state(&f), "stopped");
        assert_eq!(starting(&f), None);
    }
    assert_not_billing(&f);
    assert_eq!(api.lock().unwrap().posts.len(), 1);
}

#[tokio::test]
async fn a_scheduling_timeout_deletes_the_machine_and_waits_for_fresh_demand() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let slot = spot(&dir, &backend("burst").await, &url);
    let policy = json!({"dailyBudgetUsd":50,"bootGraceS":600,"schedulingTimeoutS":3});
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    drop(f.route(Some("burst"), false));
    step(&f, false).await;
    api.lock().unwrap().machines[0]["status"] = json!("scheduling");
    for _ in 0..40 {
        step(&f, true).await;
    }
    assert_eq!(events_of(&f, "slot_unschedulable"), 1);
    assert_eq!(state(&f), "stopped");
    assert_not_billing(&f);
    {
        let api = api.lock().unwrap();
        assert_eq!((api.posts.len(), api.puts.len()), (1, 1));
        assert!(api.live_volumes().is_empty());
    }
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    let api = api.lock().unwrap();
    assert_eq!(api.posts.len(), 2);
    api.assert_safe();
}

#[tokio::test]
async fn a_restart_keeps_the_deadline_and_the_marker_sequence() {
    let floor = backend("floor").await;
    // The service stopped a minute ago, after it recorded the machine or only the create.
    for (status, answered) in [
        ("scheduling", true),
        ("discontinued", true),
        ("discontinued", false),
    ] {
        let case = format!("{status} {answered}");
        let dir = Scratch::new();
        if answered {
            write_journal(
                &dir,
                &json!({"event":"machine_confirmed","provider":"verda","slot_id":FIRST,
                    "timestamp_utc":at(60),"lease_started_utc":at(60),"generation":4,
                    "machine":{"generation":4,"started_utc":at(60),"demanded_utc":at(65),
                    "id":FOREIGN}}),
            );
        } else {
            own_pending(&dir, 4, 65);
        }
        let mut m = machine(FOREIGN, status);
        m["description"] = json!(marker(4));
        let (url, api) = verda(vec![]).await;
        let slot = spot(&dir, &backend("burst").await, &url);
        let policy = json!({"dailyBudgetUsd":50,"createReconcileS":15,"bootGraceS":60,
            "schedulingTimeoutS":5});
        let f = fabric(&dir, &floor, slot, policy, None).await;
        assert_eq!(state(&f), "unready", "{case}");
        assert_eq!(starting(&f), None);
        // The time without the service is billed too.
        assert!(spent(&f) >= 59_000, "{case} {}", spent(&f));
        {
            let mut api = api.lock().unwrap();
            if status == "scheduling" {
                let volume = m["os_volume_id"].as_str().unwrap().to_owned();
                api.volumes.insert(volume, Volume::Attached);
            }
            api.machines.push(m);
        }
        for _ in 0..20 {
            step(&f, true).await;
            assert_eq!(starting(&f), None);
            assert!(api.lock().unwrap().posts.is_empty());
        }
        assert_eq!(state(&f), "stopped", "{case}");
        assert_not_billing(&f);
        assert_eq!(uncertain(&f), !answered, "{case}");
        let deletions = usize::from(status == "scheduling");
        assert_eq!(api.lock().unwrap().puts.len(), deletions);
        drop(f.route(Some("burst"), false));
        if !answered {
            step(&f, true).await;
            assert_eq!(alert(&f), verda::UNRESOLVED);
            assert!(api.lock().unwrap().posts.is_empty());
            continue;
        }
        until(&f, "ready", 5).await;
        let api = api.lock().unwrap();
        assert_eq!(api.posts.len(), 1);
        assert_eq!(api.posts[0]["description"], marker(5));
        api.assert_safe();
    }
}

#[tokio::test]
async fn a_list_that_fails_before_a_create_sends_nothing() {
    let failing = Arc::new(Mutex::new(None::<&'static str>));
    let dir = Scratch::new();
    let (_, api) = verda(vec![]).await;
    let fail = failing.clone();
    let reads = move |api: Shared<Api>, headers: HeaderMap| {
        let body = *fail.lock().unwrap();
        async move {
            match body {
                Some("") => StatusCode::BAD_GATEWAY.into_response(),
                Some(body) => body.into_response(),
                None => list(api, headers).await,
            }
        }
    };
    let url = server(
        Router::new()
            .route("/v1/instances", get(reads).post(create).put(act))
            .with_state(api.clone()),
    )
    .await;
    let slot = spot(&dir, &backend("burst").await, &format!("{url}/v1"));
    let policy = json!({"dailyBudgetUsd":50,"bootGraceS":30,"idleStopS":40,"drainGraceS":0});
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    let gateway = server(inference_router(f.clone(), false)).await;
    let mut alarms = 0;
    // An error, no JSON, no list, and a record without an ID.
    for body in ["", "oops", "{}", r#"[{"status":"running"}]"#] {
        *failing.lock().unwrap() = Some(body);
        drop(f.route(Some("burst"), false));
        for _ in 0..31 {
            step(&f, false).await;
        }
        assert!(alert(&f).is_string(), "{body}");
        // The journal records the failure once, however often the read repeats.
        alarms += 1;
        assert_eq!(events_of(&f, "verda_alarm"), alarms, "{body}");
        assert_eq!(state(&f), "stopped");
        assert_not_billing(&f);
        assert_eq!(starting(&f), None);
        assert_eq!(ask(&f, &gateway, "floor").await.2, "floor");
        assert!(api.lock().unwrap().posts.is_empty(), "{body}");
        *failing.lock().unwrap() = None;
        elapsed(65).await;
        step(&f, true).await;
        assert_eq!(alert(&f), Value::Null);
    }

    // The same failure while a machine serves blocks new requests at once.
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    *failing.lock().unwrap() = Some("oops");
    step(&f, true).await;
    assert_eq!(
        ask(&f, &gateway, "burst").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(f.status()["tier1"]["billable"], true);
    *failing.lock().unwrap() = None;
    until(&f, "ready", 5).await;
    assert_eq!(ask(&f, &gateway, "burst").await.0, StatusCode::OK);
    // The gateway still deletes its own exact ID at the idle stop.
    *failing.lock().unwrap() = Some("oops");
    step(&f, true).await;
    for _ in 0..150 {
        step(&f, false).await;
    }
    let api = api.lock().unwrap();
    assert_eq!((api.posts.len(), api.puts.len()), (1, 1));
    api.assert_safe();
}

#[tokio::test]
async fn an_earlier_machine_that_returns_is_deleted_by_its_recorded_id() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let slot = spot(&dir, &backend("burst").await, &url);
    let policy = json!({"dailyBudgetUsd":50,"createReconcileS":5});
    let floor = backend("floor").await;
    let f = fabric(&dir, &floor, slot.clone(), policy.clone(), None).await;
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    // Verda loses the first machine from its list for longer than the window.
    let first = std::mem::take(&mut api.lock().unwrap().machines);
    settle_eviction(&f, None, 5).await;
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    assert_eq!(remembered(&f), 2);
    drop(f);
    wait_journal_closed(&dir.0.join("journal"));

    let f = fabric(&dir, &floor, slot, policy, None).await;
    let gateway = server(inference_router(f.clone(), false)).await;
    until(&f, "ready", 5).await;
    api.lock().unwrap().machines.extend(first.clone());
    assert_eq!(api.lock().unwrap().active().len(), 2);
    step(&f, true).await;
    assert_eq!(alert(&f), verda::AMBIGUOUS);
    assert_eq!(f.status()["estimated_dph_usd"], 7.2);
    assert_eq!(
        ask(&f, &gateway, "burst").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    until(&f, "ready", 3).await;
    assert_eq!(alert(&f), Value::Null);
    assert_eq!(f.status()["estimated_dph_usd"], 3.6);
    assert_eq!(ask(&f, &gateway, "burst").await.0, StatusCode::OK);
    assert_eq!(remembered(&f), 2);
    let api = api.lock().unwrap();
    assert_eq!(api.deleted(), [first[0]["id"].as_str().unwrap()]);
    assert_eq!(api.posts.len(), 2);
    api.assert_safe();
}

#[tokio::test]
async fn the_history_of_creates_stays_bounded() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let slot = spot(&dir, &backend("burst").await, &url);
    let policy = json!({"dailyBudgetUsd":5000,"createReconcileS":2,"bootGraceS":3600});
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    api.lock().unwrap().create = Create::NoCapacity;
    for attempt in 1..=40 {
        drop(f.route(Some("burst"), false));
        // The delay between creates without capacity grows to about a minute.
        for _ in 0..70 {
            step(&f, false).await;
            assert!(remembered(&f) <= 1, "{attempt}");
            if state(&f) == "stopped" {
                break;
            }
        }
        assert_eq!(state(&f), "stopped");
        assert_eq!(api.lock().unwrap().posts.len(), attempt);
        assert_eq!(remembered(&f), 0);
        assert_not_billing(&f);
    }
    // Every ended record is still listed, and a machine that ends unseen adds none.
    api.lock().unwrap().create = Create::Accept;
    for _ in 0..5 {
        drop(f.route(Some("burst"), false));
        until(&f, "ready", 70).await;
        api.lock().unwrap().evict(None);
        settle_eviction(&f, None, 2).await;
        // The last machine, and at most four before it.
        assert!(remembered(&f) <= 5);
    }
    api.lock().unwrap().assert_safe();
    assert_eq!(api.lock().unwrap().posts.len(), 45);
    drop(f);
    wait_journal_closed(&dir.0.join("journal"));
    let journal = fs::read_to_string(dir.0.join("journal")).unwrap();
    let longest = journal.lines().map(str::len).max().unwrap();
    assert!(longest < 4096, "{longest}");
}

#[tokio::test]
async fn a_machine_that_kept_its_disk_is_never_taken_over_from_an_old_journal() {
    let dir = Scratch::new();
    write_journal(
        &dir,
        &json!({"event":"machine_confirmed","provider":"verda","slot_id":FIRST,
            "timestamp_utc":at(5),"lease_started_utc":at(5),
            "machine":{"id":FIRST,"disk_mode":"keep"}}),
    );
    let mut kept = machine(FIRST, "running");
    kept["description"] = json!(marker(1));
    let (url, api) = verda(vec![kept]).await;
    let slot = spot(&dir, &backend("burst").await, &url);
    let cfg = json!({"listen":"127.0.0.1:0","receiptsPath":dir.0.join("journal"),
        "tier0":{"provider":"owned","endpoint":backend("floor").await,"model":"floor"},
        "tier1":slot,"policy":{"dailyBudgetUsd":50,"idleStopS":3,"leaseTtlS":15}});
    let cfg: Config = serde_json::from_value(cfg).unwrap();
    assert!(cfg.validate().is_err());
    let f = Fabric::new(cfg).unwrap();
    f.initialize().await;
    for _ in 0..30 {
        drop(f.route(Some("burst"), false));
        step(&f, true).await;
    }
    let api = api.lock().unwrap();
    assert!(api.posts.is_empty() && api.puts.is_empty());
    assert_eq!(api.live_volumes(), [Volume::Attached]);
}

#[tokio::test]
async fn a_long_retry_delay_never_postpones_a_due_deletion() {
    let limited = Arc::new(AtomicBool::new(false));
    let dir = Scratch::new();
    let (_, api) = verda(vec![]).await;
    let limit = limited.clone();
    let reads = move |api: Shared<Api>, headers: HeaderMap| {
        let limited = limit.load(SeqCst);
        async move {
            if limited {
                let wait = [(header::RETRY_AFTER, "86400")];
                return (StatusCode::TOO_MANY_REQUESTS, wait).into_response();
            }
            list(api, headers).await
        }
    };
    let url = server(
        Router::new()
            .route("/v1/instances", get(reads).post(create).put(act))
            .with_state(api.clone()),
    )
    .await;
    let slot = spot(&dir, &backend("burst").await, &format!("{url}/v1"));
    let policy = json!({"dailyBudgetUsd":50,"leaseTtlS":30});
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    limited.store(true, SeqCst);
    step(&f, true).await;
    for _ in 0..40 {
        step(&f, false).await;
    }
    let api = api.lock().unwrap();
    assert_eq!((api.posts.len(), api.puts.len()), (1, 1));
    api.assert_safe();
}

#[tokio::test]
async fn a_deleted_machine_that_returns_is_deleted_again() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let slot = spot(&dir, &backend("burst").await, &url);
    let policy = json!({"dailyBudgetUsd":50,"idleStopS":5,"drainGraceS":0});
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    let machine = api.lock().unwrap().machines[0].clone();
    elapsed(6).await;
    until(&f, "stopped", 6).await;
    assert_not_billing(&f);
    // Verda acknowledged the deletion, but the machine is still there.
    {
        let mut api = api.lock().unwrap();
        let volume = machine["os_volume_id"].as_str().unwrap().to_owned();
        api.volumes.insert(volume, Volume::Attached);
        api.machines.push(machine.clone());
    }
    for _ in 0..3 {
        step(&f, true).await;
    }
    assert_eq!(state(&f), "stopped");
    assert_not_billing(&f);
    let api = api.lock().unwrap();
    assert_eq!(api.deleted(), [machine["id"].as_str().unwrap(); 2]);
    assert_eq!(api.posts.len(), 1);
    api.assert_safe();
}

// Regression tests for the review of #640. Each `r640_` name matches a probe in that review.

/// A lost reply leaves the slot blocked, even if exactly one machine fits the create.
#[tokio::test]
async fn r640_sole_copy() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    api.lock().unwrap().create = Create::Lose { hidden: 60 };
    let f = single(&dir, &url, json!({"dailyBudgetUsd":50,"leaseTtlS":15})).await;
    let gateway = server(inference_router(f.clone(), false)).await;
    drop(f.route(Some("burst"), false));
    step(&f, false).await;
    assert!(uncertain(&f));
    assert_eq!(alert(&f), verda::UNRESOLVED);
    {
        // The real machine stays hidden while a copy takes its description.
        let mut api = api.lock().unwrap();
        let description = api.posts[0]["description"].as_str().unwrap().to_owned();
        api.add(FOREIGN, &description);
        api.machines.swap(0, 1);
    }
    for _ in 0..25 {
        let reply = ask(&f, &gateway, "burst").await;
        assert_eq!((reply.0, reply.1), (StatusCode::SERVICE_UNAVAILABLE, None));
        step(&f, true).await;
    }
    assert_eq!(f.created(0).id(), None);
    assert_eq!(alert(&f), verda::UNRESOLVED);
    assert_eq!(f.status()["estimated_dph_usd"], 3.6);
    assert_eq!(ask(&f, &gateway, "floor").await.2, "floor");
    let api = api.lock().unwrap();
    assert_eq!((api.posts.len(), api.puts.len()), (1, 0));
    assert_eq!(api.volumes[&format!("os-{FOREIGN}")], Volume::Attached);
}

/// An ended machine with the description of a lost create proves nothing about that create.
#[tokio::test]
async fn r640_terminal_copy() {
    for (is_spot, contract) in [(false, "ON_DEMAND"), (true, "SPOT")] {
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        api.lock().unwrap().create = Create::Lose { hidden: 5 };
        let policy = json!({"dailyBudgetUsd":50,"createReconcileS":15});
        let f = single(&dir, &url, policy).await;
        drop(f.route(Some("burst"), false));
        step(&f, false).await;
        {
            let mut api = api.lock().unwrap();
            let mut copy = machine(FOREIGN, "discontinued");
            copy["description"] = api.posts[0]["description"].clone();
            copy["is_spot"] = json!(is_spot);
            copy["contract"] = json!(contract);
            api.machines.insert(0, copy);
            api.create = Create::Accept;
        }
        for _ in 0..30 {
            step(&f, true).await;
            drop(f.route(Some("burst"), false));
            assert!(uncertain(&f));
            assert_eq!(alert(&f), verda::UNRESOLVED);
            assert_eq!(f.status()["tier1"]["billable"], true);
        }
        let api = api.lock().unwrap();
        assert_eq!((api.posts.len(), api.puts.len()), (1, 0));
        assert_eq!(api.active().len(), 1);
    }
}

/// The end of its own machine never stops the charge for another one.
#[tokio::test]
async fn r640_after_stop() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let policy = json!({"dailyBudgetUsd":50,"leaseTtlS":15});
    let f = single(&dir, &url, policy.clone()).await;
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    api.lock().unwrap().add(FOREIGN, &marker(1));
    for _ in 0..20 {
        step(&f, true).await;
        if events_of(&f, "lease_expired_destroyed") > 0 {
            break;
        }
    }
    assert_eq!(events_of(&f, "lease_expired_destroyed"), 1);
    assert_eq!(api.lock().unwrap().deleted(), [CREATED]);
    let before = spent(&f);
    for _ in 0..10 {
        step(&f, false).await;
    }
    assert_eq!(spent(&f) - before, 10_000);
    assert!(f.status()["tier1"]["lease_started_utc"].is_string());
    assert_eq!(f.status()["estimated_dph_usd"], 3.6);
    // A restart continues the same charge.
    f.flush();
    drop(f);
    wait_journal_closed(&dir.0.join("journal"));
    let f = single(&dir, &url, policy).await;
    let before = spent(&f);
    for _ in 0..10 {
        step(&f, false).await;
    }
    assert_eq!(spent(&f) - before, 10_000);
    assert_eq!(api.lock().unwrap().puts.len(), 1);
}

/// Only an exact ID that is on disk may be deleted. A failed write keeps the machine
/// charged and blocks the slot until the journal holds the ID.
#[tokio::test]
async fn r640_sync_id() {
    use std::io::Write;
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let f = single(&dir, &url, json!({"dailyBudgetUsd":50,"leaseTtlS":15})).await;
    let gateway = server(inference_router(f.clone(), false)).await;
    let path = dir.0.join("partial");
    let mut options = fs::File::options();
    let file = options.append(true).create_new(true).open(&path).unwrap();
    let broken = Arc::new(AtomicBool::new(true));
    let fail = broken.clone();
    f.lock().journal = Journal::with_write(file, 0, move |file, line| {
        let receipt: Value = serde_json::from_slice(line).unwrap();
        if receipt["machine"].is_object() && fail.load(SeqCst) {
            return Err(std::io::Error::other("injected"));
        }
        file.write_all(line)?;
        file.sync_data()
    });
    drop(f.route(Some("burst"), false));
    for _ in 0..20 {
        step(&f, true).await;
        assert_eq!(
            ask(&f, &gateway, "burst").await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
    assert!(!fs::read_to_string(&path).unwrap().contains(CREATED));
    assert_eq!(alert(&f), verda::UNSAVED);
    assert_eq!(events_of(&f, "verda_alarm"), 1);
    assert_eq!(f.status()["tier1"]["billable"], true);
    assert!(spent(&f) >= 19_000);
    {
        let api = api.lock().unwrap();
        assert_eq!((api.posts.len(), api.puts.len()), (1, 0));
    }

    // Once the journal holds the ID, the overdue deletion follows.
    broken.store(false, SeqCst);
    let synced = {
        let s = f.lock();
        let create = s.rentals[0].meter.created.create.as_ref().unwrap();
        s.journal.synced(create.saved)
    };
    assert!(synced.await);
    until(&f, "stopped", 5).await;
    assert!(fs::read_to_string(&path).unwrap().contains(CREATED));
    assert_eq!(api.lock().unwrap().deleted(), [CREATED]);
}

/// A restart before the ID reached the disk leaves only the create without an answer.
#[tokio::test]
async fn r640_restart_before_the_id_is_synced() {
    let dir = Scratch::new();
    own_pending(&dir, 1, 5);
    let (url, api) = verda(vec![]).await;
    api.lock().unwrap().add(CREATED, &marker(1));
    let policy = json!({"dailyBudgetUsd":50,"leaseTtlS":10,"createReconcileS":3});
    let f = single(&dir, &url, policy).await;
    for _ in 0..20 {
        drop(f.route(Some("burst"), false));
        step(&f, true).await;
        assert_eq!(state(&f), "unready");
        assert_eq!(alert(&f), verda::UNRESOLVED);
    }
    assert_eq!(f.status()["estimated_dph_usd"], 3.6);
    let api = api.lock().unwrap();
    assert!(api.posts.is_empty() && api.puts.is_empty());
}

/// A placeholder or any other text in the journal never becomes a target.
#[tokio::test]
async fn r640_invalid_recorded_ids_are_quarantined() {
    let upper = "0000000A-0000-4000-8000-000000000101";
    for id in [
        "burst-slot",
        "",
        upper,
        "00000000-0000-4000-8000-000000000101/x",
    ] {
        let dir = Scratch::new();
        write_journal(
            &dir,
            &json!({"event":"lease_started","provider":"verda","slot_id":FIRST,"generation":1,
                "timestamp_utc":at(9),"lease_started_utc":at(9),"former_machine":id,
                "machine":{"generation":1,"started_utc":at(9),"demanded_utc":at(9),"id":id}}),
        );
        let (url, api) = verda(vec![]).await;
        let policy = json!({"dailyBudgetUsd":50,"leaseTtlS":3,"createReconcileS":3});
        let f = single(&dir, &url, policy).await;
        assert_eq!(f.created(0).id(), None, "{id}");
        assert_eq!(formers(&f), [""; 0], "{id}");
        assert_eq!(f.created(0).quarantined, None, "{id}");
        for _ in 0..10 {
            drop(f.route(Some("burst"), false));
            step(&f, true).await;
        }
        assert_eq!(alert(&f), verda::UNRESOLVED, "{id}");
        let api = api.lock().unwrap();
        assert!(api.posts.is_empty() && api.puts.is_empty(), "{id}");
    }
}

/// Only these replies name the machine of a create. Any other success stays unresolved.
#[tokio::test]
async fn r640_only_a_direct_answer_names_the_machine() {
    // Verda documents 202 for this request.
    for (code, named) in [
        (200, true),
        (201, true),
        (202, true),
        (203, false),
        (206, false),
        (207, false),
        (302, false),
    ] {
        let dir = Scratch::new();
        let (_, api) = verda(vec![]).await;
        let answer = move |api: Shared<Api>, headers: HeaderMap, body: Json<Value>| async move {
            let (_, id) = create(api, headers, body).await;
            (StatusCode::from_u16(code).unwrap(), id)
        };
        let routes = get(list).post(answer).put(act);
        let router = Router::new().route("/v1/instances", routes);
        let url = server(router.with_state(api.clone())).await;
        let f = single(&dir, &format!("{url}/v1"), json!({"dailyBudgetUsd":50})).await;
        drop(f.route(Some("burst"), false));
        for _ in 0..4 {
            step(&f, true).await;
        }
        assert_eq!(f.created(0).id().is_some(), named, "{code}");
        assert_eq!(state(&f), if named { "ready" } else { "unready" }, "{code}");
        assert_eq!(api.lock().unwrap().posts.len(), 1, "{code}");
    }
}

/// Demand from during a cancelled stop is served by the recovered machine, not by another.
#[tokio::test]
async fn r640_recovered_pending() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let policy = json!({"dailyBudgetUsd":50,"bootGraceS":60,"schedulingTimeoutS":1,
        "idleStopS":5,"drainGraceS":0});
    let f = single(&dir, &url, policy).await;
    drop(f.route(Some("burst"), false));
    step(&f, false).await;
    api.lock().unwrap().machines[0]["status"] = json!("scheduling");
    step(&f, false).await;
    step(&f, false).await;
    assert_eq!(state(&f), "stopping");
    drop(f.route(Some("burst"), false));
    assert!(f.lock().rentals[0].wake_pending.is_some());
    api.lock().unwrap().machines[0]["status"] = json!("running");
    step(&f, false).await;
    assert!(f.lock().rentals[0].wake_pending.is_none());
    until(&f, "ready", 4).await;
    let gateway = server(inference_router(f.clone(), false)).await;
    assert_eq!(ask(&f, &gateway, "burst").await.0, StatusCode::OK);
    for _ in 0..14 {
        step(&f, true).await;
    }
    assert_eq!(state(&f), "stopped");
    let api = api.lock().unwrap();
    assert_eq!((api.posts.len(), api.puts.len()), (1, 1));
    assert!(api.active().is_empty());
}

/// Only a plain, complete 200 proves which machines exist.
#[tokio::test]
async fn r640_partial_list() {
    for (code, ranged) in [
        (206, true),
        (206, false),
        (200, true),
        (201, false),
        (202, false),
        (203, false),
        (207, false),
        (302, false),
        (304, false),
    ] {
        let dir = Scratch::new();
        let (_, api) = verda(vec![]).await;
        let reads = move || async move {
            let mut reply = Json(json!([machine(FOREIGN, "running")])).into_response();
            *reply.status_mut() = StatusCode::from_u16(code).unwrap();
            if ranged {
                let range = "items 0-0/2".parse().unwrap();
                reply.headers_mut().insert(header::CONTENT_RANGE, range);
            }
            reply
        };
        let routes = get(reads).post(create).put(act);
        let router = Router::new().route("/v1/instances", routes);
        let url = server(router.with_state(api.clone())).await;
        let f = single(&dir, &format!("{url}/v1"), json!({"dailyBudgetUsd":50})).await;
        // The machine on the missing page.
        let missing = "00000000-0000-4000-8000-000000000009";
        api.lock().unwrap().add(missing, &marker(4));
        drop(f.route(Some("burst"), false));
        for _ in 0..5 {
            step(&f, false).await;
        }
        assert_eq!(alert(&f), "incomplete active compute list", "{code}");
        assert_eq!(events_of(&f, "verda_alarm"), 1, "{code}");
        assert!(api.lock().unwrap().posts.is_empty(), "{code}");
    }
}

/// A refused token never repeats a create. The slot reads a fresh list first.
#[tokio::test]
async fn r640_oauth() {
    for appears in [true, false] {
        let dir = Scratch::new();
        let (_, api) = verda(vec![]).await;
        let renew = move |api: Shared<Api>, body: Json<Value>| async move {
            let renewal = !api.0.lock().unwrap().grants.is_empty();
            if appears && renewal {
                api.0.lock().unwrap().add(FOREIGN, &marker(8));
            }
            grant(api, body).await
        };
        let router = Router::new()
            .route("/v1/instances", get(list).post(create).put(act))
            .route("/v1/oauth2/token", post(renew));
        let url = server(router.with_state(api.clone())).await;
        let slot = spot(&dir, &backend("burst").await, &format!("{url}/v1"));
        let slot = with_oauth(&dir, &api, slot);
        let policy = json!({"dailyBudgetUsd":50,"bootGraceS":60});
        let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
        api.lock().unwrap().revoke_on = Some(Method::POST);
        drop(f.route(Some("burst"), false));
        step(&f, false).await;
        {
            let api = api.lock().unwrap();
            assert_eq!((api.unauthorized, api.grants.len()), (1, 2));
            assert!(api.posts.is_empty());
        }
        // The same demand continues, with its own deadline.
        assert_eq!(starting(&f), Some(59));
        for _ in 0..5 {
            step(&f, false).await;
        }
        let api = api.lock().unwrap();
        if appears {
            assert_eq!(alert(&f), verda::UNRECORDED);
            assert!(api.posts.is_empty() && api.puts.is_empty());
        } else {
            assert_eq!(state(&f), "ready");
            assert_eq!((api.posts.len(), api.grants.len()), (1, 2));
        }
    }
}

/// The receipt that a released version wrote for a machine, without its later fields.
fn legacy(id: &str, disk: &str) -> Value {
    json!({"event":"machine_confirmed","provider":"verda","slot_id":FIRST,"generation":3,
        "timestamp_utc":at(60),"lease_started_utc":at(61),"stopped_since_utc":null,
        "daily_total_micros":7,"weekly_total_micros":7,"run_total_micros":7,
        "pending_create":null,"machine":{"id":id,"disk_mode":disk}})
}

/// The history of a released version stays readable once its machine is gone.
#[tokio::test]
async fn r640_legacy() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let last = json!({"event":"rental_deleted","provider":"verda","slot_id":FIRST,
        "generation":3,"timestamp_utc":at(30),"lease_started_utc":null,"machine":null,
        "weekly_total_micros":31_000,"run_total_micros":31_000,"pending_create":null});
    write_journal(&dir, &legacy(FOREIGN, "ephemeral"));
    let mut journal = fs::File::options();
    let mut journal = journal.append(true).open(dir.0.join("journal")).unwrap();
    std::io::Write::write_all(&mut journal, format!("{last}\n").as_bytes()).unwrap();
    drop(journal);
    let f = single(&dir, &url, json!({"dailyBudgetUsd":50})).await;
    assert_ne!(f.status()["journal"]["state"], "degraded");
    assert_eq!(remembered(&f), 0);
    assert_eq!(alert(&f), Value::Null);
    assert!(f.status()["budget"]["weekly_spent_micros"].as_u64() >= Some(31_000));
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    let api = api.lock().unwrap();
    assert_eq!(api.posts[0]["description"], marker(4));
    api.assert_safe();
}

/// A released version could take a machine over by its description. Such a machine counts,
/// but the slot neither uses nor deletes it, whatever its description says now.
#[tokio::test]
async fn r640_legacy_active() {
    for description in [json!(marker(3)), Value::Null] {
        let dir = Scratch::new();
        write_journal(&dir, &legacy(FOREIGN, "ephemeral"));
        let mut old = machine(FOREIGN, "running");
        old["description"] = description.clone();
        let (url, api) = verda(vec![old]).await;
        let policy = json!({"dailyBudgetUsd":50,"leaseTtlS":15,"createReconcileS":3,
            "idleStopS":3,"drainGraceS":0});
        // The second round restores the receipts that this version wrote.
        for _ in 0..2 {
            let f = single(&dir, &url, policy.clone()).await;
            let before = spent(&f);
            for _ in 0..20 {
                assert!(f.route(Some("burst"), false).is_none());
                step(&f, true).await;
            }
            assert_eq!(alert(&f), verda::UNRESOLVED, "{description}");
            assert_eq!(f.status()["estimated_dph_usd"], 3.6, "{description}");
            assert_eq!(spent(&f) - before, 20_000, "{description}");
            f.flush();
            drop(f);
            wait_journal_closed(&dir.0.join("journal"));
        }
        let api = api.lock().unwrap();
        assert!(api.posts.is_empty() && api.puts.is_empty(), "{description}");
    }
}

/// Only the disk mode decides here. The rest of the record is valid.
#[test]
fn r640_legacy_keep() {
    let restore = |record: Value| {
        let mut receipt = legacy(FOREIGN, "ephemeral");
        receipt["machine"] = record;
        let mut meter = crate::budget::Meter::default();
        meter.restore(&receipt, chrono::Utc::now())
    };
    let kept = Err("a Verda machine in the journal kept its disk");
    for (mode, expected) in [("ephemeral", Ok(())), ("keep", kept)] {
        let short = json!({"id":FOREIGN,"disk_mode":mode});
        let full = json!({"id":FOREIGN,"disk_mode":mode,"generation":1,"started_utc":at(9),
            "demanded_utc":at(9),"before":[]});
        assert_eq!(restore(short), expected);
        assert_eq!(restore(full), expected);
    }
    // A record of this version needs all of its fields.
    assert!(restore(json!({"id":FOREIGN})).is_err());
}

#[test]
fn r640_null_keys() {
    let dir = Scratch::new();
    for keys in [
        &["osVolumeId"][..],
        &["diskMode"],
        &["osVolumeId", "diskMode"],
    ] {
        let mut slot = spot(&dir, "http://127.0.0.1:8080", "http://127.0.0.1:9");
        assert_eq!(config(&dir, slot.clone()).validate(), Ok(()));
        for key in keys {
            slot["deployment"][key] = Value::Null;
        }
        assert_eq!(
            config(&dir, slot).validate(),
            Err("a Verda slot never keeps a disk: use image and osVolume")
        );
    }
}

/// A machine from before the create that takes over its description stays untouched.
#[tokio::test]
async fn r640_before() {
    let dir = Scratch::new();
    let old = (1..=17).map(|n| {
        let mut m = machine(
            &format!("00000000-0000-4000-8000-{:012}", 200 + n),
            "discontinued",
        );
        m["description"] = json!(marker(n));
        m
    });
    let (url, api) = verda(old.collect()).await;
    api.lock().unwrap().create = Create::Refuse(503);
    let f = single(&dir, &url, json!({"dailyBudgetUsd":50,"leaseTtlS":15})).await;
    drop(f.route(Some("burst"), false));
    step(&f, false).await;
    {
        let mut api = api.lock().unwrap();
        api.machines[16]["description"] = api.posts[0]["description"].clone();
        api.machines[16]["status"] = json!("running");
        let volume = api.machines[16]["os_volume_id"]
            .as_str()
            .unwrap()
            .to_owned();
        api.volumes.insert(volume, Volume::Attached);
    }
    for _ in 0..20 {
        drop(f.route(Some("burst"), false));
        step(&f, true).await;
    }
    assert_eq!(alert(&f), verda::UNRESOLVED);
    assert_eq!(state(&f), "unready");
    f.flush();
    drop(f);
    wait_journal_closed(&dir.0.join("journal"));
    let journal = fs::read_to_string(dir.0.join("journal")).unwrap();
    assert!(!journal.contains("\"before\""));
    let api = api.lock().unwrap();
    assert_eq!((api.posts.len(), api.puts.len()), (1, 0));
}

/// A read limit that another slot met neither hides from this one nor delays its deletion.
#[tokio::test]
async fn r640_shared_rate_limit() {
    let dir = Scratch::new();
    let (_, api) = verda(vec![]).await;
    let limited = Arc::new(AtomicBool::new(false));
    let limit = limited.clone();
    let reads = move |api: Shared<Api>, headers: HeaderMap| {
        let limited = limit.load(SeqCst);
        async move {
            if limited {
                let wait = [(header::RETRY_AFTER, "86400")];
                return (StatusCode::TOO_MANY_REQUESTS, wait).into_response();
            }
            list(api, headers).await
        }
    };
    let router = Router::new().route("/v1/instances", get(reads).post(create).put(act));
    let url = server(router.with_state(api.clone())).await;
    let slot = spot(&dir, &backend("burst").await, &format!("{url}/v1"));
    let mut second = slot.clone();
    second["instanceId"] = json!(FOREIGN);
    second["model"] = json!("spare");
    let policy = json!({"dailyBudgetUsd":50,"leaseTtlS":15,"drainGraceS":60});
    let f = fabric(&dir, &backend("floor").await, slot, policy, Some(second)).await;
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    let stream = f.route(Some("burst"), false).unwrap();
    assert_eq!(stream.burst, Some(0));
    elapsed(2).await;
    limited.store(true, SeqCst);
    assert!(f.tick(1, true).await.unwrap());
    step(&f, true).await;
    assert_eq!(alert(&f), RATE_LIMITED);
    // The open stream still gets its drain time.
    for _ in 0..30 {
        step(&f, true).await;
    }
    assert!(api.lock().unwrap().puts.is_empty());
    drop(stream);
    for _ in 0..70 {
        step(&f, true).await;
    }
    assert_eq!(events_of(&f, "verda_alarm"), 2);
    let api = api.lock().unwrap();
    // One acknowledged deletion, without a repeat.
    assert_eq!(api.deleted(), [CREATED]);
    assert!(api.active().is_empty());
}

/// A recorded machine that returns counts and blocks, whatever its description says now.
#[tokio::test]
async fn r640_former_renamed() {
    let dir = Scratch::new();
    let (_, api) = verda(vec![]).await;
    let refuse = Arc::new(AtomicBool::new(true));
    let refused = refuse.clone();
    let delete = move |api: Shared<Api>, headers: HeaderMap, body: Json<Value>| {
        // Verda deletes the later machine, but refuses to delete the first one.
        let refused = refused.load(SeqCst) && body["id"] == CREATED;
        async move {
            if refused {
                return StatusCode::BAD_GATEWAY;
            }
            act(api, headers, body).await
        }
    };
    let router = Router::new().route("/v1/instances", get(list).post(create).put(delete));
    let url = server(router.with_state(api.clone())).await;
    let policy = json!({"dailyBudgetUsd":50,"createReconcileS":3,"leaseTtlS":30});
    let f = single(&dir, &format!("{url}/v1"), policy).await;
    let gateway = server(inference_router(f.clone(), false)).await;
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    let mut first = api.lock().unwrap().machines.pop().unwrap();
    settle_eviction(&f, None, 3).await;
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    first["description"] = Value::Null;
    api.lock().unwrap().machines.push(first);
    step(&f, true).await;
    let before = spent(&f);
    for _ in 0..3 {
        step(&f, true).await;
    }
    assert_eq!(spent(&f) - before, 6_000);
    assert_eq!(f.status()["estimated_dph_usd"], 7.2);
    assert_eq!(alert(&f), verda::AMBIGUOUS);
    assert_eq!(
        ask(&f, &gateway, "burst").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    // The lease of the later machine ends first. The earlier one still counts.
    for _ in 0..40 {
        step(&f, true).await;
    }
    assert_eq!(api.lock().unwrap().puts.len(), 1);
    assert_eq!(formers(&f)[0], CREATED);
    assert_eq!(f.status()["estimated_dph_usd"], 3.6);
    refuse.store(false, SeqCst);
    for _ in 0..15 {
        step(&f, true).await;
    }
    assert_not_billing(&f);
    let api = api.lock().unwrap();
    assert_eq!(api.deleted().last(), Some(&CREATED));
    assert!(api.active().is_empty());
}

/// An old record close to the size limit is readable now, and at every later start.
#[tokio::test]
async fn r640_oversize() {
    let dir = Scratch::new();
    let (url, _api) = verda(vec![]).await;
    let before: Vec<_> = (1..=1665)
        .map(|n| format!("00000000-0000-4000-8000-{n:012}"))
        .collect();
    write_journal(
        &dir,
        &json!({"event":"create_requested","provider":"verda","slot_id":FIRST,"generation":4,
            "timestamp_utc":at(5),"lease_started_utc":null,"pending_create":{"generation":4,
            "started_utc":at(5),"demanded_utc":at(6),"before":before,"disk_mode":"ephemeral"}}),
    );
    let path = dir.0.join("journal");
    assert!(fs::metadata(&path).unwrap().len() > 65_000);
    for _ in 0..3 {
        let f = single(&dir, &url, json!({"dailyBudgetUsd":50})).await;
        step(&f, true).await;
        assert!(uncertain(&f));
        f.flush();
        drop(f);
        wait_journal_closed(&path);
    }
    let journal = fs::read_to_string(&path).unwrap();
    let lengths: Vec<_> = journal.lines().skip(1).map(|line| line.len() + 1).collect();
    assert!(
        !lengths.is_empty() && lengths.iter().all(|n| *n < 4096),
        "{lengths:?}"
    );
}

/// A marker that Verda lists moves the next one on. The gateway never uses one twice.
#[tokio::test]
async fn r640_positive_generation() {
    let dir = Scratch::new();
    let mut m = machine(FOREIGN, "scheduling");
    m["description"] = json!(marker(8));
    let (url, api) = verda(vec![m]).await;
    let policy = json!({"dailyBudgetUsd":50,"bootGraceS":30,"createReconcileS":3,
        "leaseTtlS":15});
    let f = single(&dir, &url, policy).await;
    api.lock().unwrap().machines[0]["status"] = json!("discontinued");
    for _ in 0..60 {
        step(&f, true).await;
    }
    assert!(api.lock().unwrap().posts.is_empty());
    drop(f.route(Some("burst"), false));
    for _ in 0..23 {
        step(&f, true).await;
    }
    let api = api.lock().unwrap();
    assert_eq!((api.posts.len(), api.puts.len()), (1, 1));
    assert_eq!(api.posts[0]["description"], marker(9));
    assert!(api.active().is_empty());
}

/// Refused creates leave nothing behind, however many one request makes.
#[tokio::test]
async fn r640_positive_history() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    api.lock().unwrap().create = Create::Refuse(422);
    let policy = json!({"dailyBudgetUsd":50,"bootGraceS":3600,"createReconcileS":2});
    let f = single(&dir, &url, policy).await;
    drop(f.route(Some("burst"), false));
    for n in 1..=40 {
        elapsed(65).await;
        step(&f, false).await;
        assert_eq!(remembered(&f), 0);
        let api = api.lock().unwrap();
        assert_eq!(api.posts.len(), n);
        assert_eq!(api.posts[n - 1]["description"], marker(n as u64));
    }
    drop(f);
    wait_journal_closed(&dir.0.join("journal"));
    let journal = fs::read_to_string(dir.0.join("journal")).unwrap();
    assert!(journal.lines().all(|line| line.len() < 4096));
}

/// The journal knows a slot by its UUID alone, so no two slots may share one.
#[test]
fn r640_duplicate_slot() {
    let dir = Scratch::new();
    let endpoint = "http://127.0.0.1:8080";
    let slot = spot(&dir, endpoint, "http://127.0.0.1:9");
    let mut peer = spot(&dir, endpoint, "http://127.0.0.1:10");
    let check = |peer: &Value| {
        let mut cfg = config(&dir, slot.clone());
        cfg.fallback = Some(serde_json::from_value(peer.clone()).unwrap());
        cfg.validate()
    };
    assert_eq!(check(&peer), Err("fallback requires a distinct instance"));
    peer["instanceId"] = json!(FOREIGN);
    assert_eq!(check(&peer), Ok(()));
}

/// A failed read is an alarm in the journal. It repeats only after a recovery.
#[tokio::test]
async fn r640_read_failure_alarm() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let slot = with_oauth(&dir, &api, spot(&dir, &backend("burst").await, &url));
    // Every read needs a new token, so every failure has the same cause.
    api.lock().unwrap().expires_in = 0;
    let policy = json!({"dailyBudgetUsd":50});
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    for round in 1..=2 {
        api.lock().unwrap().grant_status = 500;
        for _ in 0..10 {
            step(&f, true).await;
        }
        assert_eq!(alert(&f), "cannot renew access token");
        let status = f.status();
        let alarms = events(&status, "verda_alarm");
        assert_eq!(alarms.len(), round);
        assert_eq!(alarms[round - 1]["alert"], "cannot renew access token");
        api.lock().unwrap().grant_status = 200;
        elapsed(65).await;
        step(&f, true).await;
        assert_eq!(alert(&f), Value::Null);
        assert_eq!(events_of(&f, "verda_alarm"), round);
    }
    f.flush();
    drop(f);
    wait_journal_closed(&dir.0.join("journal"));
    let journal = fs::read_to_string(dir.0.join("journal")).unwrap();
    assert_eq!(journal.matches(r#""event":"verda_alarm""#).count(), 2);
}

// Regression tests for the second review of #640. Each `rr_` name matches its probe there.

/// A fake Verda with a handler of its own for creates.
macro_rules! verda_with_create {
    ($api:expr, $answer:expr) => {{
        let routes = get(list).post($answer).put(act);
        let router = Router::new()
            .route("/v1/instances", routes)
            .route("/v1/oauth2/token", post(grant));
        format!("{}/v1", server(router.with_state($api.clone())).await)
    }};
}

/// Stop the gateway and wait until its journal is complete.
fn close(f: Arc<Fabric>, dir: &Scratch) -> Vec<Value> {
    f.flush();
    drop(f);
    let path = dir.0.join("journal");
    wait_journal_closed(&path);
    let journal = fs::read_to_string(path).unwrap();
    let lines = journal.lines().map(serde_json::from_str);
    lines.collect::<std::result::Result<_, _>>().unwrap()
}

/// A reply with two IDs names no machine, whichever comes first.
#[tokio::test]
async fn rr_duplicate_202() {
    for code in [200, 201, 202] {
        for foreign_first in [false, true] {
            let case = format!("{code} {foreign_first}");
            let dir = Scratch::new();
            let (_, api) = verda(vec![machine(FOREIGN, "running")]).await;
            let answer = move |api: Shared<Api>, headers: HeaderMap, body: Json<Value>| async move {
                let (_, id) = create(api, headers, body).await;
                let (first, last) = if foreign_first {
                    (FOREIGN, id.as_str())
                } else {
                    (id.as_str(), FOREIGN)
                };
                let body = format!(r#"{{"id":"{first}","id":"{last}"}}"#);
                (StatusCode::from_u16(code).unwrap(), body)
            };
            let url = verda_with_create!(api, answer);
            let f = single(&dir, &url, json!({"dailyBudgetUsd":50,"leaseTtlS":8})).await;
            drop(f.route(Some("burst"), false));
            for _ in 0..12 {
                step(&f, true).await;
                assert!(f.route(Some("burst"), false).is_none(), "{case}");
                assert!(uncertain(&f), "{case}");
                assert_eq!(alert(&f), verda::UNRESOLVED, "{case}");
            }
            for receipt in close(f, &dir) {
                assert_eq!(receipt["machine"], Value::Null, "{case}");
            }
            let api = api.lock().unwrap();
            assert_eq!((api.posts.len(), api.puts.len()), (1, 0), "{case}");
            assert_eq!(api.live_volumes(), [Volume::Attached; 2], "{case}");
        }
    }
}

/// Earlier drafts could take the ID of an earlier machine from a description. Such an ID
/// counts, but it never authorizes a deletion, not even after more receipts and restarts.
#[tokio::test]
async fn rr_old_former() {
    let pending = json!({"generation":2,"started_utc":at(10),"demanded_utc":at(11),"id":null,
        "before":[],"contested":false,"unseen_since_utc":null});
    for (pending, reason, rate) in [
        (pending, verda::UNRESOLVED, 7.2),
        (Value::Null, verda::UNRECORDED, 3.6),
    ] {
        let dir = Scratch::new();
        write_journal(
            &dir,
            &json!({"event":"create_requested","provider":"verda","slot_id":FIRST,
                "generation":2,"creates":2,"timestamp_utc":at(10),"lease_started_utc":null,
                "machine":null,"former_machine":FOREIGN,"pending_create":pending}),
        );
        let (url, api) = verda(vec![machine(FOREIGN, "running")]).await;
        let policy = json!({"dailyBudgetUsd":50,"leaseTtlS":5,"createReconcileS":60});
        for _ in 0..3 {
            let f = single(&dir, &url, policy.clone()).await;
            for _ in 0..12 {
                assert!(f.route(Some("burst"), false).is_none());
                step(&f, true).await;
                assert_eq!(alert(&f), reason);
                assert_eq!(f.status()["estimated_dph_usd"], rate);
            }
            assert_eq!(formers(&f), [""; 0]);
            assert_eq!(f.created(0).quarantined.as_deref(), Some(FOREIGN));
            let last = close(f, &dir).pop().unwrap();
            assert_eq!(last["quarantined_machine"], FOREIGN);
            assert_eq!(last["former_machines"], json!([]));
        }
        let api = api.lock().unwrap();
        assert!(api.posts.is_empty() && api.puts.is_empty());
        assert_eq!(api.live_volumes(), [Volume::Attached]);
    }
}

/// The quarantine outlives a later machine of the slot. The ID of that machine, which this
/// version saved, still authorizes its deletion after a restart.
#[tokio::test]
async fn rr_new_former() {
    let dir = Scratch::new();
    write_journal(
        &dir,
        &json!({"event":"rental_deleted","provider":"verda","slot_id":FIRST,"generation":2,
            "timestamp_utc":at(10),"lease_started_utc":null,"machine":null,
            "former_machine":FOREIGN,"pending_create":null}),
    );
    let (url, api) = verda(vec![]).await;
    let policy = json!({"dailyBudgetUsd":50,"idleStopS":5,"drainGraceS":0});
    let f = single(&dir, &url, policy.clone()).await;
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    let own = api.lock().unwrap().machines[0].clone();
    elapsed(6).await;
    until(&f, "stopped", 6).await;
    assert_eq!(api.lock().unwrap().deleted(), [CREATED]);
    close(f, &dir);

    let f = single(&dir, &url, policy).await;
    assert_eq!(formers(&f), [CREATED]);
    // Both come back without a description.
    for mut m in [own, machine(FOREIGN, "running")] {
        m["description"] = Value::Null;
        let mut api = api.lock().unwrap();
        let volume = m["os_volume_id"].as_str().unwrap().to_owned();
        api.volumes.insert(volume, Volume::Attached);
        api.machines.push(m);
    }
    for _ in 0..25 {
        step(&f, true).await;
    }
    assert_eq!(alert(&f), verda::UNRECORDED);
    assert_eq!(f.status()["estimated_dph_usd"], 3.6);
    let api = api.lock().unwrap();
    assert_eq!(api.deleted(), [CREATED; 2]);
    assert_eq!(api.volumes[&format!("os-{FOREIGN}")], Volume::Attached);
}

/// A receipt that was written but never synced authorizes nothing, before or after a restart.
#[tokio::test]
async fn rr_failed_sync_restart() {
    use std::io::Write;
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let policy = json!({"dailyBudgetUsd":50,"leaseTtlS":15});
    let f = single(&dir, &url, policy.clone()).await;
    let path = dir.0.join("journal");
    let file = fs::File::options().append(true).open(&path).unwrap();
    let synced = Arc::new(AtomicUsize::new(0));
    let count = synced.clone();
    f.lock().journal = Journal::with_write(file, 0, move |file, line| {
        file.write_all(line)?;
        let receipt: Value = serde_json::from_slice(line).unwrap();
        if receipt["machine"].is_object() {
            return Err(std::io::Error::other("injected at the sync"));
        }
        file.sync_data()?;
        count.fetch_add(1, SeqCst);
        Ok(())
    });
    drop(f.route(Some("burst"), false));
    for _ in 0..19 {
        step(&f, true).await;
        assert_eq!(alert(&f), verda::UNSAVED);
        assert!(f.lock().saved_id(0).is_none());
        assert!(f.route(Some("burst"), false).is_none());
    }
    assert!(api.lock().unwrap().puts.is_empty());
    drop(f);
    // The writer drops its counter when it ends.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while Arc::strong_count(&synced) > 1 {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    let journal = fs::read_to_string(&path).unwrap();
    assert_eq!((synced.load(SeqCst), journal.lines().count()), (1, 1));
    assert!(!journal.contains(CREATED));

    let f = single(&dir, &url, policy).await;
    let gateway = server(inference_router(f.clone(), false)).await;
    for _ in 0..22 {
        let reply = ask(&f, &gateway, "burst").await;
        assert_eq!(reply.0, StatusCode::SERVICE_UNAVAILABLE);
        step(&f, true).await;
        assert_eq!(alert(&f), verda::UNRESOLVED);
    }
    let api = api.lock().unwrap();
    assert_eq!((api.posts.len(), api.puts.len()), (1, 0));
}

/// A start syncs even a clean journal before it trusts any ID in it.
#[test]
fn rr_unsynced_prefix() {
    let dir = Scratch::new();
    own(&dir, CREATED);
    let cfg = config(
        &dir,
        spot(&dir, "http://127.0.0.1:8080", "http://127.0.0.1:9"),
    );
    let path = dir.0.join("journal");
    let before = fs::read(&path).unwrap();
    for works in [false, true] {
        let mut syncs = 0;
        let (journal, state) = Journal::open_with(&cfg, |_| {
            syncs += 1;
            works
                .then_some(())
                .ok_or_else(|| std::io::Error::other("injected"))
        });
        assert_eq!(syncs, 1);
        assert_eq!(journal.unavailable(), !works);
        let restored = state.meters[0].created.id();
        assert_eq!(restored, works.then_some(CREATED));
        drop(journal);
        wait_journal_closed(&path);
        assert_eq!(fs::read(&path).unwrap(), before);
    }
}

/// One reading without an earlier machine never forgets it, whatever ends meanwhile.
#[tokio::test]
async fn rr_former_gap() {
    let dir = Scratch::new();
    let (_, api) = verda(vec![]).await;
    let delete = |api: Shared<Api>, headers: HeaderMap, body: Json<Value>| async move {
        // Verda refuses to delete the first machine.
        if body["id"] == CREATED {
            return StatusCode::BAD_GATEWAY;
        }
        act(api, headers, body).await
    };
    let router = Router::new().route("/v1/instances", get(list).post(create).put(delete));
    let url = format!("{}/v1", server(router.with_state(api.clone())).await);
    let policy = json!({"dailyBudgetUsd":50,"createReconcileS":3,"leaseTtlS":20});
    let f = single(&dir, &url, policy.clone()).await;
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    let mut first = api.lock().unwrap().machines.pop().unwrap();
    settle_eviction(&f, None, 3).await;
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    first["description"] = Value::Null;
    let second = api.lock().unwrap().machines[0].clone();
    api.lock().unwrap().machines.push(first);
    for _ in 0..25 {
        step(&f, true).await;
        if !api.lock().unwrap().puts.is_empty() {
            break;
        }
    }
    let later = second["id"].as_str().unwrap();
    assert_eq!(api.lock().unwrap().deleted(), [later]);
    // Only the first list after the acknowledged deletion leaves the first machine out.
    api.lock().unwrap().hidden = 1;
    drop(f.route(Some("burst"), false));
    step(&f, true).await;
    assert_eq!(formers(&f), [CREATED, later]);
    let blocked = async |f: &Arc<Fabric>| {
        let before = spent(f);
        for _ in 0..5 {
            assert!(f.route(Some("burst"), false).is_none());
            step(f, true).await;
            assert_eq!(alert(f), verda::AMBIGUOUS);
            assert_eq!(f.status()["estimated_dph_usd"], 3.6);
        }
        assert_eq!(spent(f) - before, 5_000);
        assert_eq!(api.lock().unwrap().posts.len(), 2);
    };
    blocked(&f).await;

    // The later machine returns, and its deletion works in the same reading that leaves the
    // first one out again.
    {
        let mut api = api.lock().unwrap();
        api.volumes.insert(format!("os-{later}"), Volume::Attached);
        api.machines.insert(0, second.clone());
    }
    step(&f, true).await;
    assert_eq!(api.lock().unwrap().deleted(), [later; 2]);
    api.lock().unwrap().hidden = 1;
    step(&f, true).await;
    assert_eq!(f.status()["estimated_dph_usd"], 3.6);
    blocked(&f).await;

    // A restart in the middle of a gap forgets nothing either.
    api.lock().unwrap().hidden = 2;
    step(&f, true).await;
    close(f, &dir);
    let f = single(&dir, &url, policy).await;
    assert_eq!(formers(&f), [CREATED, later]);
    blocked(&f).await;
}

/// The slot creates nothing that it could not remember, and forgets only machines that are
/// certainly missing.
#[tokio::test]
async fn rr_former_limit() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let policy = json!({"dailyBudgetUsd":50,"createReconcileS":600,"idleStopS":3,
        "drainGraceS":0});
    let f = single(&dir, &url, policy.clone()).await;
    for _ in 0..4 {
        drop(f.route(Some("burst"), false));
        until(&f, "ready", 5).await;
        elapsed(4).await;
        until(&f, "stopped", 6).await;
    }
    let ids = formers(&f);
    assert_eq!(ids.len(), 4);
    close(f, &dir);
    let f = single(&dir, &url, policy).await;
    assert_eq!(formers(&f), ids);
    for _ in 0..10 {
        drop(f.route(Some("burst"), false));
        assert_eq!(starting(&f), None);
        step(&f, true).await;
        assert_eq!(alert(&f), verda::CROWDED);
    }
    assert_eq!(api.lock().unwrap().posts.len(), 4);
    assert_not_billing(&f);

    elapsed(600).await;
    step(&f, true).await;
    assert_eq!(alert(&f), Value::Null);
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    // The oldest one gave up its place for the new machine.
    assert_eq!(formers(&f), ids[1..]);
    let api = api.lock().unwrap();
    assert_eq!(api.posts.len(), 5);
    api.assert_safe();
}

// Verda makes a machine, but the connection breaks before its answer.
async fn cut(api: Shared<Api>, headers: HeaderMap, body: Json<Value>) -> StatusCode {
    let _ = create(api, headers, body).await;
    panic!("the fixture drops this connection")
}

/// Only a documented refusal proves that Verda created nothing. After any other answer the
/// slot never sends a second create, not even after a restart.
#[tokio::test]
async fn rr_codes() {
    let unresolved = [
        203, 204, 206, 207, 301, 302, 307, 402, 404, 405, 408, 409, 410, 499, 500, 502, 503, 504,
    ];
    let policy = json!({"dailyBudgetUsd":50,"bootGraceS":60,"createReconcileS":3});
    for code in unresolved.map(Some).into_iter().chain([None]) {
        let dir = Scratch::new();
        let (mut url, api) = verda(vec![]).await;
        match code {
            Some(code) => api.lock().unwrap().create = Create::Refuse(code),
            None => url = verda_with_create!(api, cut),
        }
        let mut f = single(&dir, &url, policy.clone()).await;
        for restarted in [false, true] {
            for _ in 0..8 {
                drop(f.route(Some("burst"), false));
                step(&f, true).await;
                assert!(uncertain(&f), "{code:?} {restarted}");
                assert_eq!(alert(&f), verda::UNRESOLVED, "{code:?} {restarted}");
            }
            assert_eq!(events_of(&f, "create_refused"), 0, "{code:?}");
            assert_eq!(api.lock().unwrap().posts.len(), 1, "{code:?} {restarted}");
            if !restarted {
                close(f, &dir);
                f = single(&dir, &url, policy.clone()).await;
            }
        }
        assert!(api.lock().unwrap().puts.is_empty(), "{code:?}");
    }
}

/// A refusal clears the create, and no demand sends another one for a minute.
#[tokio::test]
async fn rr_refusals() {
    // 401 is a refusal too, since no renewal can follow it with a token file.
    for code in [400, 401, 403, 422, 429] {
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        api.lock().unwrap().create = Create::Refuse(code);
        // New demand replaces the first one while the delay still runs.
        let policy = json!({"dailyBudgetUsd":50,"bootGraceS":20,"createReconcileS":3});
        let f = single(&dir, &url, policy).await;
        for _ in 0..50 {
            drop(f.route(Some("burst"), false));
            step(&f, true).await;
            assert_eq!(remembered(&f), 0, "{code}");
            assert_eq!(alert(&f), Value::Null, "{code}");
            assert_eq!(events_of(&f, "create_refused"), 1, "{code}");
            assert_not_billing(&f);
            assert_eq!(api.lock().unwrap().posts.len(), 1, "{code}");
        }
        api.lock().unwrap().create = Create::Accept;
        for _ in 0..15 {
            drop(f.route(Some("burst"), false));
            step(&f, true).await;
        }
        assert_eq!(state(&f), "ready", "{code}");
        assert_eq!(api.lock().unwrap().posts.len(), 2, "{code}");
        api.lock().unwrap().assert_safe();
    }
}

/// A renewed token gets one early retry. If Verda refuses that too, the slot waits.
#[tokio::test]
async fn rr_repeated_401() {
    let dir = Scratch::new();
    let (_, api) = verda(vec![]).await;
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = attempts.clone();
    let answer = move || {
        count.fetch_add(1, SeqCst);
        async { StatusCode::UNAUTHORIZED }
    };
    let url = verda_with_create!(api, answer);
    let slot = with_oauth(&dir, &api, spot(&dir, &backend("burst").await, &url));
    let policy = json!({"dailyBudgetUsd":50,"bootGraceS":300});
    let f = fabric(&dir, &backend("floor").await, slot, policy, None).await;
    let initial = api.lock().unwrap().grants.len();
    drop(f.route(Some("burst"), false));
    for second in 1..=55 {
        step(&f, true).await;
        assert!(!uncertain(&f));
        if second >= 5 {
            assert_eq!(attempts.load(SeqCst), 2);
            assert_eq!(api.lock().unwrap().grants.len() - initial, 1);
            // Only the second answer starts the long delay.
            assert_eq!(events_of(&f, "create_unauthorized"), 1);
            assert_eq!(events_of(&f, "create_refused"), 1);
        }
    }
    for _ in 0..15 {
        step(&f, true).await;
    }
    assert_eq!(attempts.load(SeqCst), 3);
    assert_eq!(api.lock().unwrap().grants.len() - initial, 1);
    assert_not_billing(&f);
}

/// Every charge in the journal, which must add up to the recorded total.
fn itemized(receipts: &[Value]) -> u64 {
    let charges = receipts.iter().map(|r| r["compute_micros"].as_u64());
    charges.map(Option::unwrap_or_default).sum()
}

/// A machine that comes back is charged for all of its time, even if another one kept the
/// lease open meanwhile.
#[tokio::test]
async fn rr_late_overlap() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    api.lock().unwrap().create = Create::Lose { hidden: 14 };
    let policy = json!({"dailyBudgetUsd":50,"createReconcileS":3});
    let f = single(&dir, &url, policy.clone()).await;
    drop(f.route(Some("burst"), false));
    step(&f, true).await;
    {
        let mut api = api.lock().unwrap();
        api.add(FOREIGN, &marker(7));
        api.machines.swap(0, 1);
    }
    step(&f, true).await;
    let before = spent(&f);
    for _ in 0..20 {
        step(&f, true).await;
    }
    assert_eq!(api.lock().unwrap().active().len(), 2);
    assert_eq!(events_of(&f, "machine_missing"), 1);
    assert_eq!(events_of(&f, "machine_returned"), 1);
    assert_eq!(f.status()["estimated_dph_usd"], 7.2);
    assert_eq!(alert(&f), verda::UNRESOLVED);
    assert_eq!(spent(&f) - before, 40_000);

    // A replay finds the same total and does not charge the gap again.
    f.flush();
    let total = spent(&f);
    let receipts = close(f, &dir);
    assert_eq!(receipts.last().unwrap()["run_total_micros"], total);
    assert_eq!(itemized(&receipts), total);
    let f = single(&dir, &url, policy).await;
    let restored = spent(&f) - total;
    assert!(restored <= 10_000, "{restored}");
    let before = spent(&f);
    for _ in 0..5 {
        step(&f, true).await;
    }
    assert_eq!(spent(&f) - before, 10_000);
    assert_eq!(events_of(&f, "machine_returned"), 1);
}

/// The same holds for an earlier machine, while its replacement kept the lease open.
#[tokio::test]
async fn rr_late_former() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let policy = json!({"dailyBudgetUsd":50,"createReconcileS":3});
    let f = single(&dir, &url, policy).await;
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    let before = spent(&f);
    let first = api.lock().unwrap().machines.pop().unwrap();
    let mut second = 0;
    while state(&f) != "stopped" {
        step(&f, true).await;
        second += 1;
    }
    drop(f.route(Some("burst"), false));
    step(&f, true).await;
    second += 1;
    let replaced = second;
    for _ in 0..10 {
        step(&f, true).await;
        second += 1;
    }
    api.lock().unwrap().machines.push(first);
    step(&f, true).await;
    second += 1;
    assert_eq!(events_of(&f, "former_returned"), 1);
    assert_eq!(api.lock().unwrap().deleted(), [CREATED]);
    // The first machine for all of the time, and the second one since its create.
    assert_eq!(spent(&f) - before, (second + second - replaced) * 1_000);
}

/// The time of a gap counts in the day in which it passed.
#[tokio::test]
async fn rr_late_midnight() {
    let dir = Scratch::new();
    let hours = 26;
    write_journal(
        &dir,
        &json!({"event":"machine_missing","provider":"verda","slot_id":FIRST,"generation":4,
            "timestamp_utc":at(hours * 3600),"lease_started_utc":null,
            "pending_create":{"generation":4,"started_utc":at(hours * 3600 + 60),
            "demanded_utc":at(hours * 3600 + 60),"id":null,
            "unseen_since_utc":at(hours * 3600)}}),
    );
    let (url, api) = verda(vec![]).await;
    api.lock().unwrap().add(CREATED, &marker(4));
    let f = single(&dir, &url, json!({"dailyBudgetUsd":50})).await;
    let now = f.lock().budget.now;
    let midnight = now.date_naive().and_time(chrono::NaiveTime::MIN).and_utc();
    let today = (now - midnight).num_seconds() as u64 * 1_000;
    let total = hours as u64 * 3_600_000;
    let budget = f.status()["budget"].clone();
    // The fixture has fractions of a second, which the gateway leaves out.
    assert!(
        (total - 1_000..=total + 5_000).contains(&spent(&f)),
        "{budget}"
    );
    assert_eq!(budget["daily_spent_micros"], today);
    let spent = spent(&f);
    let receipts = close(f, &dir);
    assert!(itemized(&receipts) >= spent);
    let date = now.date_naive().to_string();
    let of_today = |r: &&Value| r["timestamp_utc"].as_str().unwrap().starts_with(&date);
    let of_today: Vec<_> = receipts.iter().filter(of_today).cloned().collect();
    assert!((today..=today + 5_000).contains(&itemized(&of_today)));
    // A restart after only a part of the charge continues with the rest.
    for r in receipts.iter().filter(|r| r["compute_micros"] != 0) {
        let left = &r["pending_create"]["unseen_since_utc"];
        assert_eq!(left.is_null(), of_today.contains(r), "{r}");
    }
}

/// Demand from during a scheduling stop has rented nothing yet, so another slot takes it
/// over with its own deadline. The demand behind the stopped machine ends.
#[tokio::test]
async fn rr_queued_fallback() {
    for (model, fresh, expected) in [
        ("burst", true, (1, 1)),
        ("burst", false, (1, 0)),
        // The fallback cannot serve it, so the first slot tries again.
        ("spare", true, (2, 0)),
    ] {
        let case = format!("{model} {fresh}");
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        let (other, peer) = verda(vec![]).await;
        let slot = spot(&dir, &backend("burst").await, &url);
        let mut second = spot(&dir, &backend("burst").await, &other);
        second["instanceId"] = json!(FOREIGN);
        second["model"] = json!(model);
        let policy = json!({"dailyBudgetUsd":50,"bootGraceS":60,"schedulingTimeoutS":1});
        let floor = backend("floor").await;
        let f = fabric(&dir, &floor, slot, policy, Some(second)).await;
        drop(f.route(Some("burst"), false));
        step(&f, false).await;
        api.lock().unwrap().machines[0]["status"] = json!("scheduling");
        for _ in 0..3 {
            step(&f, false).await;
        }
        assert_eq!(api.lock().unwrap().puts.len(), 1, "{case}");
        assert_eq!(f.lock().rentals[0].phase.label(), "stopping", "{case}");
        let original = f.lock().rentals[0].demand;
        if fresh {
            drop(f.route(Some("burst"), false));
            assert_eq!(starting(&f), Some(60), "{case}");
        }
        let queued = f.lock().rentals[0].wake_pending;
        assert_eq!(queued.is_some(), fresh, "{case}");
        assert_ne!(queued, original, "{case}");
        step(&f, true).await;
        let taker = usize::from(model == "burst");
        assert_eq!(f.lock().rentals[taker].demand, queued, "{case}");
        assert_eq!(starting(&f).is_some(), fresh, "{case}");
        for _ in 0..8 {
            f.tick(1, true).await.unwrap();
            step(&f, true).await;
        }
        let posts = [&api, &peer].map(|api| api.lock().unwrap().posts.len());
        assert_eq!((posts[0], posts[1]), expected, "{case}");
        let phase = f.lock().rentals[taker].phase.label();
        assert_eq!(phase == "ready", fresh, "{case}");
        for api in [api, peer] {
            api.lock().unwrap().assert_safe();
        }
    }
}

// Regression tests for the third review of #640.

/// A fake Verda with a handler of its own for deletions.
macro_rules! verda_with_delete {
    ($api:expr, $answer:expr) => {{
        let routes = get(list).post(create).put($answer);
        let router = Router::new().route("/v1/instances", routes);
        format!("{}/v1", server(router.with_state($api.clone())).await)
    }};
}

/// Move every time in the journal back, by the seconds that a test only simulated.
fn rewind(dir: &Scratch, seconds: i64) {
    fn shift(v: &mut Value, by: chrono::TimeDelta) {
        match v {
            Value::Object(map) => map.values_mut().for_each(|v| shift(v, by)),
            Value::Array(list) => list.iter_mut().for_each(|v| shift(v, by)),
            Value::String(s) => {
                if let Ok(at) = chrono::DateTime::parse_from_rfc3339(s) {
                    *s = (at - by).to_rfc3339();
                }
            }
            _ => {}
        }
    }
    let path = dir.0.join("journal");
    let mut journal = String::new();
    for line in fs::read_to_string(&path).unwrap().lines() {
        let mut receipt = serde_json::from_str(line).unwrap();
        shift(&mut receipt, chrono::TimeDelta::seconds(seconds));
        journal += &format!("{receipt}\n");
    }
    fs::write(path, journal).unwrap();
}

/// The end of one stranger never takes an earlier machine out of the count, which only one
/// reading missed. That holds across a restart in the middle, too.
#[tokio::test]
async fn r4_staggered() {
    for restart in [false, true] {
        let dir = Scratch::new();
        let (_, api) = verda(vec![]).await;
        let url = verda_with_delete!(api, || async { StatusCode::BAD_GATEWAY });
        let policy = json!({"dailyBudgetUsd":50,"createReconcileS":3});
        let mut f = single(&dir, &url, policy.clone()).await;
        drop(f.route(Some("burst"), false));
        until(&f, "ready", 5).await;
        let mut first = api.lock().unwrap().machines.pop().unwrap();
        settle_eviction(&f, None, 3).await;
        drop(f.route(Some("burst"), false));
        until(&f, "ready", 5).await;
        first["description"] = Value::Null;
        {
            let mut api = api.lock().unwrap();
            api.machines.push(first);
            api.add(FOREIGN, &marker(7));
        }
        step(&f, true).await;
        assert_eq!(alert(&f), verda::AMBIGUOUS);
        assert_eq!(f.status()["estimated_dph_usd"], 10.8);

        // The stranger leaves. Three readings show the other two machines.
        api.lock().unwrap().machines.pop();
        for second in 0..3 {
            if restart && second == 2 {
                close(f, &dir);
                f = single(&dir, &url, policy.clone()).await;
                // The confirmation of the decrease began again with the first reading.
                step(&f, true).await;
            }
            step(&f, true).await;
            assert_eq!(alert(&f), verda::AMBIGUOUS);
            assert_eq!(f.status()["estimated_dph_usd"], 10.8);
        }
        // The next one confirms the decrease, but misses the earlier machine.
        api.lock().unwrap().hidden = 1;
        step(&f, true).await;
        assert!(f.route(Some("burst"), false).is_none());
        if !restart {
            // This server keeps the gateway alive, so no restart can follow.
            let gateway = server(inference_router(f.clone(), false)).await;
            let code = ask(&f, &gateway, "burst").await.0;
            assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
        }
        assert_eq!(alert(&f), verda::AMBIGUOUS);
        assert_eq!(f.status()["estimated_dph_usd"], 7.2);
        let before = spent(&f);
        step(&f, true).await;
        assert_eq!(spent(&f) - before, 2_000);
        assert_eq!(f.status()["estimated_dph_usd"], 7.2);

        if !restart {
            continue;
        }
        // A restart whose first reading misses it as well keeps the block and the charge.
        api.lock().unwrap().hidden = 2;
        step(&f, true).await;
        close(f, &dir);
        let f = single(&dir, &url, policy).await;
        assert_eq!(api.lock().unwrap().hidden, 0);
        assert!(f.route(Some("burst"), false).is_none());
        assert_eq!(alert(&f), verda::AMBIGUOUS);
        assert_eq!(f.status()["estimated_dph_usd"], 7.2);
        assert_eq!(api.lock().unwrap().posts.len(), 2);
    }
}

/// A reading that confirms the end of one earlier machine proves nothing about another one
/// that it misses for the first time.
#[tokio::test]
async fn r4_second_former() {
    let dir = Scratch::new();
    let other = "00000000-0000-4000-8000-000000000102";
    let earlier = |id| json!({"id":id,"unseen_since_utc":at(9),"unbilled_since_utc":at(9)});
    write_journal(
        &dir,
        &json!({"event":"rental_deleted","provider":"verda","slot_id":FIRST,"generation":2,
            "timestamp_utc":at(5),"lease_started_utc":null,"machine":null,"pending_create":null,
            "former_machines":[earlier(CREATED),earlier(other)]}),
    );
    let (_, api) = verda(vec![machine(CREATED, "running"), machine(other, "running")]).await;
    let url = verda_with_delete!(api, || async { StatusCode::BAD_GATEWAY });
    let f = single(
        &dir,
        &url,
        json!({"dailyBudgetUsd":50,"createReconcileS":3}),
    )
    .await;
    assert_eq!(f.lock().rentals[0].strangers, 2);
    assert_eq!(f.status()["estimated_dph_usd"], 7.2);

    api.lock().unwrap().machines.remove(0);
    // A missing machine is followed at every step, not only by the slow watchdog.
    for watchdog in [true, false, false] {
        step(&f, watchdog).await;
        assert_eq!(f.lock().rentals[0].strangers, 2);
    }
    api.lock().unwrap().hidden = 1;
    step(&f, false).await;
    assert_eq!(events_of(&f, "former_missing"), 1);
    assert_eq!(f.lock().rentals[0].strangers, 1);
    assert_eq!(alert(&f), verda::AMBIGUOUS);
    assert_eq!(f.status()["estimated_dph_usd"], 3.6);
    for _ in 0..5 {
        drop(f.route(Some("burst"), false));
        assert_ne!(state(&f), "waking");
        step(&f, true).await;
        assert_eq!(f.status()["estimated_dph_usd"], 3.6);
    }
    assert!(api.lock().unwrap().posts.is_empty());
}

/// Without any earlier machine, the count of strangers falls only to the most that the
/// readings found. The next decrease needs readings of its own.
#[tokio::test]
async fn r4_strangers_peak() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    api.lock().unwrap().add(FOREIGN, &marker(7));
    api.lock().unwrap().add(CREATED, &marker(8));
    let policy = json!({"dailyBudgetUsd":50,"createReconcileS":3});
    let f = single(&dir, &url, policy).await;
    assert_eq!(f.status()["estimated_dph_usd"], 7.2);
    api.lock().unwrap().machines.remove(0);
    for _ in 0..3 {
        step(&f, true).await;
        assert_eq!(f.status()["estimated_dph_usd"], 7.2);
    }
    api.lock().unwrap().machines.clear();
    for _ in 0..3 {
        step(&f, true).await;
        assert_eq!(f.status()["estimated_dph_usd"], 3.6);
        assert_eq!(alert(&f), verda::UNRECORDED);
        drop(f.route(Some("burst"), false));
        assert_eq!(state(&f), "unready");
    }
    step(&f, true).await;
    assert_eq!(alert(&f), Value::Null);
    assert_not_billing(&f);
}

/// A gateway whose only machine left the list right after Verda acknowledged its deletion.
/// The machine still runs, and stays off the list for `gap` seconds in total.
async fn deleted_but_running(dir: &Scratch, url: &str, api: &Api, policy: &Value) -> Arc<Fabric> {
    let f = single(dir, url, policy.clone()).await;
    drop(f.route(Some("burst"), false));
    until(&f, "ready", 5).await;
    elapsed(6).await;
    for _ in 0..4 {
        step(&f, true).await;
        if f.lock().rentals[0].stop_acked {
            break;
        }
    }
    assert!(f.lock().rentals[0].stop_acked);
    api.lock().unwrap().hidden = usize::MAX;
    step(&f, true).await;
    assert_eq!(state(&f), "stopped");
    f
}

/// An acknowledged deletion ends the charge at once. If the machine returns, it is charged
/// for all of the time since, whether or not its absence was confirmed by then.
#[tokio::test]
async fn r4_acknowledged_gap() {
    for (gap, window) in [(20, 60), (7, 3), (70, 60)] {
        for restart in [false, true] {
            let case = format!("{gap} {window} {restart}");
            let dir = Scratch::new();
            let (_, api) = verda(vec![]).await;
            let url = verda_with_delete!(api, || async { StatusCode::ACCEPTED });
            let policy = json!({"dailyBudgetUsd":50,"idleStopS":5,"drainGraceS":0,
                "createReconcileS":window});
            let started = tokio::time::Instant::now();
            let mut f = deleted_but_running(&dir, &url, &api, &policy).await;
            let mut before = spent(&f);
            for second in 1..gap {
                step(&f, true).await;
                assert_not_billing(&f);
                assert_eq!(spent(&f), before, "{case}");
                if restart && second == gap / 2 {
                    let last = close(f, &dir).pop().unwrap();
                    let former = &last["former_machines"][0];
                    assert!(former["unbilled_since_utc"].is_string(), "{case}");
                    rewind(&dir, started.elapsed().as_secs() as i64);
                    f = single(&dir, &url, policy.clone()).await;
                    before = spent(&f);
                }
            }
            api.lock().unwrap().hidden = 0;
            step(&f, true).await;
            assert_eq!(events_of(&f, "former_returned"), 1, "{case}");
            assert_eq!(f.status()["estimated_dph_usd"], 3.6, "{case}");
            assert_eq!(alert(&f), verda::AMBIGUOUS, "{case}");
            let charged = spent(&f) - before;
            let full = gap as u64 * 1_000;
            // The restart itself takes a moment, and its fixture drops fractions of a second.
            let slack = if restart { 3_000 } else { 0 };
            assert!((full..=full + slack).contains(&charged), "{case} {charged}");

            // Its next deletion is acknowledged too, and it disappears and returns again.
            api.lock().unwrap().hidden = 5;
            step(&f, true).await;
            assert_not_billing(&f);
            let before = spent(&f);
            for _ in 0..5 {
                step(&f, true).await;
            }
            assert_eq!(events_of(&f, "former_returned"), 2, "{case}");
            assert_eq!(spent(&f) - before, 5_000, "{case}");
            let api = api.lock().unwrap();
            assert_eq!(api.posts.len(), 1, "{case}");
            assert!(api.deleted().iter().all(|id| *id == CREATED), "{case}");
        }
    }
}

/// The same gap is charged on top of the machine that replaced the deleted one.
#[tokio::test]
async fn r4_acknowledged_overlap() {
    for (gap, window) in [(6, 60), (7, 3)] {
        let case = format!("{gap} {window}");
        let dir = Scratch::new();
        let (_, api) = verda(vec![]).await;
        let url = verda_with_delete!(api, || async { StatusCode::ACCEPTED });
        let policy = json!({"dailyBudgetUsd":50,"idleStopS":5,"drainGraceS":0,
            "createReconcileS":window});
        let f = deleted_but_running(&dir, &url, &api, &policy).await;
        let before = spent(&f);
        drop(f.route(Some("burst"), false));
        step(&f, true).await;
        assert_eq!(api.lock().unwrap().posts.len(), 2, "{case}");
        // The fake hides its last machine.
        api.lock().unwrap().machines.swap(0, 1);
        for _ in 2..gap {
            step(&f, true).await;
            assert_eq!(f.status()["estimated_dph_usd"], 3.6, "{case}");
        }
        api.lock().unwrap().hidden = 0;
        step(&f, true).await;
        assert_eq!(events_of(&f, "former_returned"), 1, "{case}");
        assert_eq!(f.status()["estimated_dph_usd"], 7.2, "{case}");
        assert_eq!(alert(&f), verda::AMBIGUOUS, "{case}");
        // The second machine started one second into the gap.
        assert_eq!(spent(&f) - before, (gap + gap - 1) * 1_000, "{case}");
        let total = spent(&f);
        assert_eq!(itemized(&close(f, &dir)), total, "{case}");
    }
}

/// The end of the charge survives a restart, over midnight, and in records without the field.
#[tokio::test]
async fn r4_recorded_gap() {
    let hours = 26;
    let gone = at(hours * 3600);
    for former in [
        json!({"id":CREATED,"unseen_since_utc":null,"unbilled_since_utc":gone}),
        json!({"id":CREATED,"unseen_since_utc":at(60),"unbilled_since_utc":gone}),
        // Earlier drafts recorded only the confirmed absence, or neither.
        json!({"id":CREATED,"unseen_since_utc":gone}),
        json!({"id":CREATED,"unseen_since_utc":null}),
    ] {
        let dir = Scratch::new();
        write_journal(
            &dir,
            &json!({"event":"create_settled","provider":"verda","slot_id":FIRST,"generation":4,
                "timestamp_utc":gone,"lease_started_utc":null,"machine":null,
                "pending_create":null,"former_machines":[former]}),
        );
        let (url, _api) = verda(vec![machine(CREATED, "running")]).await;
        let f = single(&dir, &url, json!({"dailyBudgetUsd":500})).await;
        assert_eq!(events_of(&f, "former_returned"), 1, "{former}");
        let now = f.lock().budget.now;
        let midnight = now.date_naive().and_time(chrono::NaiveTime::MIN).and_utc();
        let today = (now - midnight).num_seconds() as u64 * 1_000;
        let budget = f.status()["budget"].clone();
        assert_eq!(budget["daily_spent_micros"], today, "{former}");
        let (total, charged) = (hours as u64 * 3_600_000, spent(&f));
        assert!(
            (total - 1_000..=total + 5_000).contains(&charged),
            "{former} {charged}"
        );
        let r = f.created(0).formers.remove(0);
        assert!(r.unseen.is_none() && r.unbilled.is_none(), "{former}");
        let receipts = close(f, &dir);
        assert_eq!(itemized(&receipts), charged, "{former}");
        // A restart after only a part of the charge continues with the rest.
        let date = now.date_naive().to_string();
        for r in receipts
            .iter()
            .filter(|r| r["compute_micros"].as_u64() > Some(0))
        {
            let today = r["timestamp_utc"].as_str().unwrap().starts_with(&date);
            let left = &r["former_machines"][0]["unbilled_since_utc"];
            assert!(today || left.is_string(), "{r}");
        }
    }
}

/// The last receipt can hold a machine that returned without the lease that charges it. A
/// restart opens that lease, even if its first reading misses the machine.
#[tokio::test]
async fn r4_held_without_lease() {
    for machines in [vec![], vec![machine(CREATED, "running")]] {
        let dir = Scratch::new();
        write_journal(
            &dir,
            &json!({"event":"spend_tick","provider":"verda","slot_id":FIRST,"generation":4,
                "timestamp_utc":at(30),"accounted_utc":at(30),"lease_started_utc":null,
                "machine":null,"pending_create":null,"former_machines":[
                {"id":CREATED,"unseen_since_utc":null,"unbilled_since_utc":null}]}),
        );
        let (_, api) = verda(machines).await;
        let url = verda_with_delete!(api, || async { StatusCode::BAD_GATEWAY });
        let f = single(&dir, &url, json!({"dailyBudgetUsd":50})).await;
        assert_eq!(alert(&f), verda::AMBIGUOUS);
        assert_eq!(f.status()["estimated_dph_usd"], 3.6);
        assert!((29_000..=33_000).contains(&spent(&f)), "{}", spent(&f));
        assert!(f.route(Some("burst"), false).is_none());
    }
}

/// Requests follow the first slot while a stranger blocks the second one, even if an earlier
/// failure had moved them there.
#[tokio::test]
async fn r4_barred_fallback() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let (other, peer) = verda(vec![machine(FOREIGN, "running")]).await;
    let slot = spot(&dir, &backend("burst").await, &url);
    let mut second = spot(&dir, &backend("burst").await, &other);
    second["instanceId"] = json!(FOREIGN);
    let policy = json!({"dailyBudgetUsd":50,"bootGraceS":60,"schedulingTimeoutS":1});
    let floor = backend("floor").await;
    let f = fabric(&dir, &floor, slot, policy, Some(second)).await;
    let gateway = server(inference_router(f.clone(), false)).await;
    assert!(f.lock().barred(1));
    drop(f.route(Some("burst"), false));
    step(&f, false).await;
    api.lock().unwrap().machines[0]["status"] = json!("scheduling");
    for _ in 0..3 {
        step(&f, false).await;
    }
    assert_eq!(api.lock().unwrap().puts.len(), 1);
    drop(f.route(Some("burst"), false));
    assert_eq!(starting(&f), Some(60));
    for _ in 0..8 {
        step(&f, true).await;
        f.tick(1, true).await.unwrap();
    }
    assert_eq!(f.lock().selected, 0);
    assert_eq!(state(&f), "ready");
    assert_eq!(ask(&f, &gateway, "burst").await.0, StatusCode::OK);
    f.lock().selected = 1;
    let reply = ask(&f, &gateway, "burst").await;
    assert_eq!((reply.0, reply.2.as_str()), (StatusCode::OK, "burst"));
    assert!(f.lock().barred(1));
    let posts = [&api, &peer].map(|api| api.lock().unwrap().posts.len());
    assert_eq!(posts, [2, 0]);
    assert!(peer.lock().unwrap().puts.is_empty());
    api.lock().unwrap().assert_safe();
}

/// A first slot that can never wake again still gives way to a blocked second one, so that
/// requests reach it once it is free.
#[tokio::test]
async fn r4_retired_primary() {
    let dir = Scratch::new();
    let status = Arc::new(Mutex::new("stopped"));
    let (read, write) = (status.clone(), status.clone());
    let routes = get(move || async move {
        let status = *read.lock().unwrap();
        Json(json!({"instances":{"actual_status":status,"cur_state":status,"dph_total":1.0}}))
    })
    .put(move |Json(body): Json<Value>| async move {
        let running = body["state"] == "running";
        *write.lock().unwrap() = if running { "scheduling" } else { "stopped" };
        StatusCode::OK
    });
    let vast = server(Router::new().route("/instances/42/", routes)).await;
    let (url, peer) = verda(vec![machine(FOREIGN, "running")]).await;
    let slot = json!({"provider":"vast","dphUsd":1.0,"endpoint":backend("burst").await,
        "instanceId":"42","model":"burst","apiBase":vast,"tokenFile":dir.credential()});
    let mut second = spot(&dir, &backend("burst").await, &url);
    second["instanceId"] = json!(FOREIGN);
    let policy = json!({"dailyBudgetUsd":50,"schedulingTimeoutS":1,"createReconcileS":3});
    let f = fabric(&dir, &backend("floor").await, slot, policy, Some(second)).await;
    drop(f.route(Some("burst"), false));
    for _ in 0..12 {
        step(&f, false).await;
        f.tick(1, true).await.unwrap();
    }
    assert!(f.lock().rentals[0].retired && f.lock().barred(1));
    assert_eq!(f.lock().selected, 1);
    peer.lock().unwrap().machines.clear();
    for _ in 0..5 {
        step(&f, true).await;
        f.tick(1, true).await.unwrap();
    }
    drop(f.route(Some("burst"), false));
    for _ in 0..5 {
        step(&f, true).await;
        f.tick(1, true).await.unwrap();
    }
    assert_eq!(f.route(Some("burst"), false).unwrap().burst, Some(1));
    assert_eq!(peer.lock().unwrap().posts.len(), 1);
}

/// A create without an answer shows its alert from the start, before the slot gets its turn
/// at an API that two slots share, and while no reading works.
#[tokio::test]
async fn r4_shared_alarm() {
    let dir = Scratch::new();
    let limited = Arc::new(AtomicBool::new(false));
    let limit = limited.clone();
    let (_, api) = verda(vec![]).await;
    let reads = move |api: Shared<Api>, headers: HeaderMap| {
        let limited = limit.load(SeqCst);
        async move {
            if limited {
                return StatusCode::TOO_MANY_REQUESTS.into_response();
            }
            list(api, headers).await
        }
    };
    let router = Router::new().route("/v1/instances", get(reads).post(create).put(act));
    let url = format!("{}/v1", server(router.with_state(api.clone())).await);
    let slot = spot(&dir, &backend("burst").await, &url);
    let mut second = spot(&dir, &backend("spare").await, &url);
    second["instanceId"] = json!(FOREIGN);
    second["model"] = json!("spare");
    let policy = json!({"dailyBudgetUsd":50,"createReconcileS":3});
    let floor = backend("floor").await;
    api.lock().unwrap().create = Create::Refuse(409);
    let start = async || {
        let (slot, second) = (slot.clone(), Some(second.clone()));
        fabric(&dir, &floor, slot, policy.clone(), second).await
    };
    let shown = |f: &Fabric| {
        let s = f.lock();
        assert!(s.barred(1));
        s.rentals[1].alert
    };
    let f = start().await;
    elapsed(1).await;
    f.tick(1, true).await.unwrap();
    drop(f.route(Some("spare"), false));
    for _ in 0..9 {
        elapsed(1).await;
        f.tick(1, true).await.unwrap();
    }
    assert_eq!(shown(&f), Some(verda::UNRESOLVED));
    close(f, &dir);

    let f = start().await;
    assert_eq!(shown(&f), Some(verda::UNRESOLVED));
    assert_eq!(f.lock().rentals[0].alert, None);
    f.tick(0, true).await.unwrap();
    assert!(!f.tick(1, true).await.unwrap());
    assert_eq!(shown(&f), Some(verda::UNRESOLVED));
    limited.store(true, SeqCst);
    for _ in 0..10 {
        elapsed(1).await;
        f.tick(1, true).await.unwrap();
        assert_eq!(shown(&f), Some(verda::UNRESOLVED));
    }
    assert!(f.lock().rentals[1].unread);
    // One alarm for each start of the gateway. The failed readings add none.
    let status = f.status();
    let alarms = events(&status, "verda_alarm");
    assert_eq!(alarms.len(), 2);
    assert!(alarms.iter().all(|r| r["alert"] == verda::UNRESOLVED));
    assert_eq!(api.lock().unwrap().posts.len(), 1);
}
