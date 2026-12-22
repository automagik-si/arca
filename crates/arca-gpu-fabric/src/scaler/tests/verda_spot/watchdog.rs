//! The deadman watchdog against the same fake Verda API.
use super::floor_fallback::{LARGE, SMALL, Upstream, VOICE, burst_slot, floor_slot, open};
use super::*;
use crate::watchdog::{Watchdog, WatchdogConfig};
use chrono::{DateTime, TimeDelta, Utc};

const STATUS: &str = "/_arca/fabric/status";
const OURS: &str = "00000000-0000-4000-8000-000000000011";
const TWIN: &str = "00000000-0000-4000-8000-000000000012";
const FOREIGN: &str = "00000000-0000-4000-8000-000000000921";

/// What the fabric answers: a status code and a body.
type Answer = Arc<Mutex<(StatusCode, String)>>;

struct Bench {
    dir: Scratch,
    api: Api,
    fabric: Answer,
    cfg: Value,
    now: DateTime<Utc>,
}

impl Bench {
    async fn new() -> Self {
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        let healthy = json!({"budget":{},"tier1":{}}).to_string();
        let fabric: Answer = Arc::new(Mutex::new((StatusCode::OK, healthy)));
        let answer = fabric.clone();
        let status = get(move || async move { answer.lock().unwrap().clone() });
        let fabric_url = server(Router::new().route(STATUS, status)).await;
        let cfg = json!({"fabricStatusUrl":format!("{fabric_url}{STATUS}"),
            "statePath":dir.0.join("state"),"apiBase":url,"tokenFile":dir.credential(),
            "markerPrefix":format!("fabric-{FIRST}-")});
        Self {
            dir,
            api,
            fabric,
            cfg,
            now: Utc::now(),
        }
    }
    /// A running machine with its own OS volume.
    fn add(&self, id: &str, description: Value, age_s: i64) {
        let created = self.now - TimeDelta::seconds(age_s);
        let mut m = machine(id, "running");
        m["os_volume_id"] = json!(format!("os-{id}"));
        m["description"] = description;
        m["created_at"] = json!(created.to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
        let mut api = self.api.lock().unwrap();
        api.volumes.insert(format!("os-{id}"), Volume::Attached);
        api.machines.push(m);
    }
    /// Machines that the fabric did not create, some of them old and oddly recorded.
    fn add_foreign(&self) -> usize {
        let descriptions = [
            Value::Null,
            json!(""),
            json!("fabric-"),
            json!(format!("fabric-{FIRST}")),
            json!(format!("my fabric-{FIRST}-1")),
            json!(format!("FABRIC-{FIRST}-1")),
            json!(format!("fabric-{TWIN}-1")),
            // The fabric writes a plain positive number after the prefix, and nothing else.
            json!(format!("fabric-{FIRST}-")),
            json!(format!("fabric-{FIRST}-0")),
            json!(format!("fabric-{FIRST}-01")),
            json!(format!("fabric-{FIRST}-+1")),
            json!(format!("fabric-{FIRST}--1")),
            json!(format!("fabric-{FIRST}-1 ")),
            json!(format!("fabric-{FIRST}-1-2")),
            json!(format!("fabric-{FIRST}-notes")),
            json!(format!("fabric-{FIRST}-18446744073709551616")),
        ];
        let count = descriptions.len();
        for (i, description) in descriptions.into_iter().enumerate() {
            let id = format!("{}{i:02}", &FOREIGN[..34]);
            self.add(&id, description, 90_000);
        }
        let mut api = self.api.lock().unwrap();
        api.machines.push(json!({"id":7,"odd":true}));
        count + 1
    }
    fn answer(&self, status: u16, body: &str) {
        *self.fabric.lock().unwrap() = (StatusCode::from_u16(status).unwrap(), body.into());
    }
    fn config(&self) -> WatchdogConfig {
        let cfg: WatchdogConfig = serde_json::from_value(self.cfg.clone()).unwrap();
        cfg.validate().unwrap();
        cfg
    }
    /// One `--once` run in a process of its own, this many seconds after the start.
    async fn once(&self, at_s: i64) -> Value {
        let now = self.now + TimeDelta::seconds(at_s);
        Watchdog::new(self.config()).unwrap().pass(now).await
    }
    fn ids(&self) -> Vec<Value> {
        let api = self.api.lock().unwrap();
        api.machines.iter().map(|m| m["id"].clone()).collect()
    }
    /// These machines went with their disks, and nothing else changed.
    fn assert_deleted(&self, before: &[Value], gone: &[&str]) {
        let mut left = before.to_vec();
        left.retain(|id| !gone.iter().any(|g| id == g));
        assert_eq!(self.ids(), left);
        let api = self.api.lock().unwrap();
        let wanted: Vec<_> = gone
            .iter()
            .map(|id| json!({"action":"delete","id":id,"delete_permanently":true}))
            .collect();
        assert_eq!(api.puts, wanted);
        assert!(api.posts.is_empty());
        for (volume, state) in &api.volumes {
            let ours = gone.iter().any(|id| *volume == format!("os-{id}"));
            let expected = if ours {
                Volume::DeletedPermanently
            } else {
                Volume::Attached
            };
            assert_eq!(*state, expected, "{volume}");
        }
    }
}

fn marker(generation: u64) -> Value {
    json!(format!("fabric-{FIRST}-{generation}"))
}

fn deleted(id: &str, reason: &str) -> Value {
    json!({"id":id,"reason":reason})
}

#[tokio::test]
async fn a_healthy_fabric_with_one_young_machine_is_left_alone() {
    let b = Bench::new().await;
    let foreign = b.add_foreign();
    b.add(OURS, marker(1), 3600);
    let before = b.ids();
    for at in [0, 60, 10_799] {
        assert_eq!(
            b.once(at).await,
            json!({"fabric_healthy":true,"fabric_silent_s":0,"checked":1,"deleted":[],
                "ignored_unmarked_count":foreign,"problems":[]})
        );
    }
    b.assert_deleted(&before, &[]);
}

#[tokio::test]
async fn a_silent_fabric_loses_only_its_own_machine_across_separate_runs() {
    let healthy = json!({"budget":{},"tier1":{}}).to_string();
    let without_budget = json!({"tier1":{}}).to_string();
    for (status, body) in [
        (500, healthy.as_str()),
        (404, ""),
        (302, healthy.as_str()),
        (200, "a login page"),
        (200, "[]"),
        (200, without_budget.as_str()),
    ] {
        // The fabric died after the watchdog saw it, or before.
        for seen in [true, false] {
            let b = Bench::new().await;
            let foreign = b.add_foreign();
            b.add(OURS, marker(3), 1000);
            let before = b.ids();
            if seen {
                assert_eq!(b.once(0).await["fabric_healthy"], true);
            }
            b.answer(status, body);
            for at in [0, 60, 899] {
                let summary = b.once(at).await;
                assert_eq!(summary["fabric_healthy"], false, "{status} {body}");
                assert_eq!(summary["fabric_silent_s"], at);
                assert_eq!(summary["deleted"], json!([]));
            }
            assert_eq!(
                b.once(900).await,
                json!({"fabric_healthy":false,"fabric_silent_s":900,"checked":1,
                    "deleted":[deleted(OURS, "fabric_silent")],
                    "ignored_unmarked_count":foreign,"problems":[]})
            );
            b.assert_deleted(&before, &[OURS]);
            // Nothing is left to delete, and an answer ends the silence.
            assert_eq!(b.once(960).await["checked"], 0);
            b.answer(200, &healthy);
            assert_eq!(b.once(1000).await["fabric_silent_s"], 0);
            b.answer(500, "");
            assert_eq!(b.once(1060).await["fabric_silent_s"], 60);
            b.assert_deleted(&before, &[OURS]);
        }
    }
}

#[tokio::test]
async fn one_answer_restarts_the_silence() {
    let b = Bench::new().await;
    b.add(OURS, marker(1), 0);
    let healthy = b.fabric.lock().unwrap().1.clone();
    b.answer(500, "");
    b.once(0).await;
    b.once(800).await;
    b.answer(200, &healthy);
    b.once(860).await;
    b.answer(500, "");
    assert_eq!(b.once(1700).await["deleted"], json!([]));
    assert_eq!(
        b.once(1760).await["deleted"],
        json!([deleted(OURS, "fabric_silent")])
    );
}

#[tokio::test]
async fn an_old_machine_goes_even_while_the_fabric_answers() {
    let b = Bench::new().await;
    b.add_foreign();
    b.add(OURS, marker(1), 0);
    let before = b.ids();
    assert_eq!(b.once(14_399).await["deleted"], json!([]));
    b.assert_deleted(&before, &[]);
    let summary = b.once(14_400).await;
    assert_eq!(summary["fabric_healthy"], true);
    assert_eq!(summary["deleted"], json!([deleted(OURS, "max_age")]));
    b.assert_deleted(&before, &[OURS]);
}

#[tokio::test]
async fn only_the_newest_of_several_marked_machines_stays() {
    let third = "00000000-0000-4000-8000-000000000013";
    for (ages, at, expected) in [
        // The list order does not matter.
        (
            [600, 60, 300],
            0,
            [Some("duplicate"), None, Some("duplicate")],
        ),
        (
            [60, 600, 300],
            0,
            [None, Some("duplicate"), Some("duplicate")],
        ),
        // An old machine goes for its age, and the newest one can be too old as well.
        (
            [15_000, 60, 300],
            0,
            [Some("max_age"), None, Some("duplicate")],
        ),
        ([3, 2, 1], 14_400, [Some("max_age"); 3]),
    ] {
        let b = Bench::new().await;
        b.add_foreign();
        for (id, age) in [OURS, TWIN, third].into_iter().zip(ages) {
            b.add(id, marker(1), age);
        }
        let before = b.ids();
        let summary = b.once(at).await;
        let gone: Vec<_> = [OURS, TWIN, third]
            .into_iter()
            .zip(expected)
            .filter_map(|(id, reason)| reason.map(|reason| (id, reason)))
            .collect();
        let wanted: Vec<_> = gone
            .iter()
            .map(|(id, reason)| deleted(id, reason))
            .collect();
        assert_eq!(summary["deleted"], json!(wanted), "{ages:?}");
        assert_eq!(summary["checked"], 3);
        b.assert_deleted(&before, &gone.iter().map(|(id, _)| *id).collect::<Vec<_>>());
        let left = 3 - gone.len();
        assert_eq!(b.once(at).await["checked"], left);
    }
    // A silent fabric keeps none of them.
    let b = Bench::new().await;
    b.add(OURS, marker(1), 60);
    b.add(TWIN, marker(2), 30);
    let before = b.ids();
    b.answer(500, "");
    b.once(0).await;
    b.api.lock().unwrap().puts.clear();
    let b2 = b.once(900).await;
    assert_eq!(b2["checked"], 1);
    assert_eq!(b2["deleted"], json!([deleted(TWIN, "fabric_silent")]));
    assert_eq!(b.ids(), before[..0]);
}

#[tokio::test]
async fn ended_machines_are_no_duplicates_and_unreadable_ones_are_reported() {
    let b = Bench::new().await;
    b.add(OURS, marker(2), 60);
    for status in ["discontinued", "deleted", "notfound", "no_capacity"] {
        let mut ended = machine(FOREIGN, status);
        ended["description"] = marker(1);
        ended["created_at"] = json!("2020-01-01T00:00:00Z");
        b.api.lock().unwrap().machines.push(ended);
    }
    let summary = b.once(0).await;
    assert_eq!(
        (&summary["checked"], &summary["problems"]),
        (&json!(1), &json!([]))
    );

    // An unreadable age never protects a machine from the other two rules.
    b.add(TWIN, marker(3), 0);
    for created in [Value::Null, json!("yesterday")] {
        {
            let mut api = b.api.lock().unwrap();
            api.machines.last_mut().unwrap()["created_at"] = created;
            api.puts.clear();
        }
        let summary = b.once(0).await;
        assert_eq!(summary["deleted"], json!([deleted(TWIN, "duplicate")]));
        let problem = format!("cannot read the age of machine {TWIN}");
        assert_eq!(summary["problems"], json!([problem]));
        b.add(TWIN, marker(3), 0);
    }
    // A record without a usable ID cannot be deleted, and must not hide the others.
    {
        let mut api = b.api.lock().unwrap();
        api.machines.retain(|m| m["id"] == OURS);
        for id in [json!(5), json!("../1"), Value::Null] {
            api.machines
                .push(json!({"id":id,"status":"running","description":marker(4)}));
        }
        api.puts.clear();
    }
    let summary = b.once(14_400).await;
    assert_eq!(summary["deleted"], json!([deleted(OURS, "max_age")]));
    assert_eq!(summary["problems"].as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn only_a_complete_list_authorizes_a_deletion() {
    let mut b = Bench::new().await;
    b.add(OURS, marker(1), 20_000);
    let machines = json!(b.api.lock().unwrap().machines).to_string();
    let elsewhere = format!("{}/instances", b.cfg["apiBase"].as_str().unwrap());
    let puts = Arc::new(AtomicUsize::new(0));
    let odd = |status: u16, name: &'static str, value: String, body: &str| {
        (status, name, value, body.to_owned())
    };
    for (status, name, value, body) in [
        odd(206, "x-part", "1".into(), &machines),
        odd(200, "content-range", "items 0-0/2".into(), &machines),
        odd(202, "x-part", "1".into(), &machines),
        odd(203, "x-part", "1".into(), &machines),
        odd(302, "location", elsewhere, &machines),
        odd(429, "retry-after", "60".into(), &machines),
        odd(503, "x-part", "1".into(), &machines),
        odd(
            200,
            "x-part",
            "1".into(),
            &format!(r#"{{"data":{machines}}}"#),
        ),
        odd(200, "x-part", "1".into(), &machines[..machines.len() - 1]),
    ] {
        let puts = puts.clone();
        let status = StatusCode::from_u16(status).unwrap();
        let answer = move || async move { (status, [(name, value)], body) };
        let act = move || async move {
            puts.fetch_add(1, SeqCst);
            StatusCode::ACCEPTED
        };
        let app = Router::new().route("/v1/instances", get(answer).put(act));
        b.cfg["apiBase"] = json!(format!("{}/v1", server(app).await));
        let summary = b.once(0).await;
        assert_eq!(summary["deleted"], json!([]), "{status} {name}");
        assert_eq!(summary["checked"], 0);
        assert_eq!(summary["problems"].as_array().unwrap().len(), 1);
    }
    assert_eq!(puts.load(SeqCst), 0);
    // The redirect led nowhere.
    assert_eq!(b.api.lock().unwrap().calls, 0);
}

#[tokio::test]
async fn an_id_that_is_also_listed_without_the_marker_is_left_alone() {
    let b = Bench::new().await;
    b.add(TWIN, marker(1), 20_000);
    b.add(OURS, marker(2), 20_000);
    {
        let mut api = b.api.lock().unwrap();
        let mut other = machine(TWIN, "running");
        other["description"] = json!("somebody else");
        api.machines.push(other);
        // Two records with the marker still name one machine of the fabric.
        let again = api.machines[1].clone();
        api.machines.push(again);
    }
    let summary = b.once(0).await;
    assert_eq!(summary["deleted"], json!([deleted(OURS, "max_age")]));
    assert_eq!(summary["problems"].as_array().unwrap().len(), 2);
    assert_eq!(b.api.lock().unwrap().deleted(), [OURS]);
}

#[tokio::test]
async fn the_watchdog_renews_a_rejected_token_and_keeps_every_secret() {
    for method in [Method::GET, Method::PUT] {
        let mut b = Bench::new().await;
        b.cfg.as_object_mut().unwrap().remove("tokenFile");
        b.cfg["oauthCredentialsFile"] = json!(write_client(&b.dir, CLIENT_ID));
        b.api.lock().unwrap().oauth = true;
        b.api.lock().unwrap().revoke_on = Some(method.clone());
        b.add(OURS, marker(1), 20_000);
        let summary = b.once(0).await;
        assert_eq!(summary["deleted"], json!([deleted(OURS, "max_age")]));
        assert_eq!(summary["problems"], json!([]));
        let api = b.api.lock().unwrap();
        assert_eq!((api.unauthorized, api.grants.len()), (1, 2), "{method}");
        assert_eq!(api.puts.len(), 1);
    }
    // Verda keeps refusing the deletion: one renewal, one repeat, then the next pass.
    let mut b = Bench::new().await;
    b.cfg.as_object_mut().unwrap().remove("tokenFile");
    b.cfg["oauthCredentialsFile"] = json!(write_client(&b.dir, CLIENT_ID));
    b.add(OURS, marker(1), 20_000);
    let list = json!(b.api.lock().unwrap().machines);
    let (grants, puts) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (granted, put) = (grants.clone(), puts.clone());
    let refusing = Router::new()
        .route(
            "/v1/instances",
            get(move || async move { Json(list) }).put(move || async move {
                put.fetch_add(1, SeqCst);
                StatusCode::UNAUTHORIZED
            }),
        )
        .route(
            "/v1/oauth2/token",
            post(move || async move {
                let n = granted.fetch_add(1, SeqCst);
                Json(json!({"access_token":format!("fixture-access-{n}"),"expires_in":3600}))
            }),
        );
    b.cfg["apiBase"] = json!(format!("{}/v1", server(refusing).await));
    let summary = b.once(0).await;
    assert_eq!(summary["deleted"], json!([]));
    let problem = format!("cannot delete machine {OURS} (max_age)");
    assert_eq!(summary["problems"], json!([problem]));
    let sent = |n: &AtomicUsize| n.load(SeqCst);
    assert_eq!((sent(&grants), sent(&puts)), (2, 2));

    // Refused credentials end the pass after one renewal, and name no secret.
    let mut b = Bench::new().await;
    b.cfg.as_object_mut().unwrap().remove("tokenFile");
    b.cfg["oauthCredentialsFile"] = json!(write_client(&b.dir, CLIENT_ID));
    b.api.lock().unwrap().oauth = true;
    b.api.lock().unwrap().grant_status = 401;
    b.add(OURS, marker(1), 20_000);
    let summary = b.once(0).await;
    assert_eq!(summary["problems"], json!(["cannot renew access token"]));
    assert_eq!(b.api.lock().unwrap().grants.len(), 1);
    for hidden in [CLIENT_ID, CLIENT_SECRET] {
        assert!(!summary.to_string().contains(hidden));
    }
    // An ID that repeats a secret is deleted under its real name and shown under none.
    write_client(&b.dir, OURS);
    b.api.lock().unwrap().grant_status = 200;
    let summary = b.once(0).await;
    assert_eq!(
        summary["deleted"],
        json!([deleted("burst-slot", "max_age")])
    );
    assert_eq!(b.api.lock().unwrap().puts[0]["id"], OURS);
}

#[tokio::test]
async fn a_failed_call_is_reported_and_tried_again() {
    let mut b = Bench::new().await;
    b.add(OURS, marker(1), 20_000);
    let url = b.cfg["apiBase"].clone();
    b.cfg["apiBase"] = json!(format!("{}/missing", url.as_str().unwrap()));
    let summary = b.once(0).await;
    assert_eq!(summary["problems"], json!(["cannot inspect compute"]));
    assert_eq!(summary["deleted"], json!([]));

    // Verda lists the machine but refuses to delete it.
    let list = json!([b.api.lock().unwrap().machines[0]]);
    let refusing = Router::new().route(
        "/v1/instances",
        get(move || async move { Json(list) }).put(|| async { StatusCode::CONFLICT }),
    );
    b.cfg["apiBase"] = json!(format!("{}/v1", server(refusing).await));
    let summary = b.once(0).await;
    let problem = format!("cannot delete machine {OURS} (max_age)");
    assert_eq!(summary["problems"], json!([problem]));
    assert_eq!(summary["deleted"], json!([]));
    b.cfg["apiBase"] = url;
    assert_eq!(
        b.once(60).await["deleted"],
        json!([deleted(OURS, "max_age")])
    );
}

#[tokio::test]
async fn the_state_file_is_private_and_never_postpones_the_silence() {
    let b = Bench::new().await;
    let path = b.dir.0.join("state");
    b.add(OURS, marker(1), 0);
    b.once(0).await;
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        format!("{}\n", b.now.timestamp())
    );
    assert_eq!(fs::read_dir(&b.dir.0).unwrap().count(), 2); // It and the credential.

    // A damaged or future timestamp starts a new count instead of an endless one.
    b.answer(500, "");
    let future = (b.now.timestamp() + 1_000_000).to_string();
    for (text, problems) in [("garbage", 1), (future.as_str(), 0)] {
        fs::write(&path, text).unwrap();
        let summary = b.once(0).await;
        assert_eq!(summary["fabric_silent_s"], 0);
        assert_eq!(summary["problems"].as_array().unwrap().len(), problems);
        assert_eq!(b.once(899).await["fabric_silent_s"], 899);
    }

    // A process that stays up remembers the count when the file disappears.
    let mut running = Watchdog::new(b.config()).unwrap();
    running.pass(b.now).await;
    fs::remove_file(&path).unwrap();
    let later = b.now + TimeDelta::seconds(900);
    assert_eq!(
        running.pass(later).await["deleted"],
        json!([deleted(OURS, "fabric_silent")])
    );

    // Without a usable directory, the other rules still apply.
    let mut b = Bench::new().await;
    b.add(OURS, marker(1), 20_000);
    b.cfg["statePath"] = json!(b.dir.0.join("gone/state"));
    let cfg = serde_json::from_value(b.cfg.clone()).unwrap();
    let summary = Watchdog::new(cfg).unwrap().pass(b.now).await;
    assert_eq!(summary["deleted"], json!([deleted(OURS, "max_age")]));
    assert_eq!(summary["problems"].as_array().unwrap().len(), 1);
}

/// A gateway that uses the same fake Verda. The watchdog reads its real status.
async fn gateway(b: &mut Bench, policy: Value) -> Arc<Fabric> {
    let (floor_url, _) = Upstream::start("floor", &[SMALL]).await;
    let (burst_url, _) = Upstream::start("burst", &[LARGE, VOICE]).await;
    let slot = burst_slot(&b.dir, &burst_url, b.cfg["apiBase"].as_str().unwrap());
    let f = open(&b.dir, floor_slot(&floor_url), slot, policy).await;
    let url = server(inference_router(f.clone(), true)).await;
    b.cfg["fabricStatusUrl"] = json!(format!("{url}{STATUS}"));
    f
}

#[tokio::test]
async fn the_watchdog_unblocks_a_fabric_beside_an_older_machine() {
    let mut b = Bench::new().await;
    b.add(OURS, marker(1), 60);
    b.add(TWIN, marker(2), 5);
    own(&b.dir, TWIN);
    let policy = json!({"dailyBudgetUsd":50,"idleStopS":30,"drainGraceS":0,"createReconcileS":3});
    let f = gateway(&mut b, policy).await;
    for _ in 0..5 {
        step(&f, true).await;
    }
    assert_eq!(state(&f), "unready");
    assert_eq!(alert(&f), verda::AMBIGUOUS);
    let summary = b.once(0).await;
    assert_eq!(summary["fabric_healthy"], true);
    assert_eq!(summary["deleted"], json!([deleted(OURS, "duplicate")]));
    for _ in 0..6 {
        step(&f, true).await;
    }
    assert_eq!((state(&f).as_str(), alert(&f)), ("ready", Value::Null));
    elapsed(31).await;
    until(&f, "stopped", 5).await;
    let api = b.api.lock().unwrap();
    assert_eq!(api.deleted(), [OURS, TWIN]);
    assert!(api.posts.is_empty() && api.machines.is_empty());
    assert!(api.live_volumes().is_empty());
}

#[tokio::test]
async fn the_machine_of_an_unanswered_create_goes_at_its_age_limit() {
    let mut b = Bench::new().await;
    b.api.lock().unwrap().create = Create::Lose { hidden: 0 };
    let f = gateway(&mut b, json!({"dailyBudgetUsd":50})).await;
    drop(f.route(Some(LARGE), false));
    step(&f, true).await;
    b.api.lock().unwrap().machines[0]["created_at"] = json!(b.now.to_rfc3339());
    assert_eq!(b.once(14_399).await["deleted"], json!([]));
    let summary = b.once(14_400).await;
    assert_eq!(summary["deleted"], json!([deleted(CREATED, "max_age")]));
    // Only an operator unblocks the slot.
    drop(f.route(Some(LARGE), false));
    step(&f, true).await;
    assert_eq!(alert(&f), verda::UNRESOLVED);
    let api = b.api.lock().unwrap();
    assert_eq!(api.posts.len(), 1);
    assert!(api.machines.is_empty() && api.live_volumes().is_empty());
}

#[tokio::test]
async fn the_watchdog_loop_repeats_its_passes() {
    let mut b = Bench::new().await;
    b.cfg["pollIntervalS"] = json!(5);
    b.add(OURS, marker(1), 20_000);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let watch = crate::watch(b.config(), move |summary| tx.send(summary).unwrap());
    let watch = tokio::spawn(watch);
    let first = rx.recv().await.unwrap();
    assert_eq!(first["deleted"], json!([deleted(OURS, "max_age")]));
    elapsed(5).await;
    assert_eq!(rx.recv().await.unwrap()["checked"], 0);
    watch.abort();
}

#[test]
fn the_watchdog_configuration_is_strict() {
    use std::os::unix::fs::symlink;
    let dir = Scratch::new();
    let credential = dir.credential();
    let client = write_client(&dir, CLIENT_ID);
    let state = dir.0.join("state");
    let base = json!({"fabricStatusUrl":format!("http://gateway.internal:8090{STATUS}"),
        "statePath":state,"tokenFile":credential,"markerPrefix":format!("fabric-{FIRST}-")});
    let path = dir.0.join("watchdog.json");
    let valid = |changes: Value| {
        let mut cfg = base.clone();
        for (key, value) in changes.as_object().unwrap() {
            cfg[key] = value.clone();
        }
        fs::write(&path, cfg.to_string()).unwrap();
        WatchdogConfig::load(path.to_str().unwrap()).is_ok()
    };
    assert!(valid(json!({})));
    assert!(!state.exists());
    for prefix in [
        "".to_owned(),
        "-".into(),
        "fabric-".into(),
        "fabric--".into(),
        "fabric-0-".into(),
        format!("fabric-{FIRST}"),
        format!("{FIRST}-"),
        format!("other-{FIRST}-"),
        format!("fabric-{}-", FIRST.to_uppercase().replace('0', "A")),
        format!("fabric-{FIRST}-1-"),
        format!(" fabric-{FIRST}-"),
    ] {
        assert!(!valid(json!({"markerPrefix":prefix})), "{prefix}");
    }
    for (changes, ok) in [
        (json!({"tokenFile":null}), false),
        (json!({"oauthCredentialsFile":client}), false),
        (
            json!({"tokenFile":null,"oauthCredentialsFile":client}),
            true,
        ),
        (json!({"tokenFile":dir.0.join("missing")}), false),
        (
            json!({"fabricSilenceS":60,"maxAgeS":60,"pollIntervalS":5}),
            true,
        ),
        (json!({"fabricSilenceS":59}), false),
        (json!({"maxAgeS":59}), false),
        (json!({"pollIntervalS":4}), false),
        (json!({"unknown":1}), false),
        // A Verda slot never keeps a disk.
        (json!({"deletePermanently":true}), true),
        (json!({"deletePermanently":false}), false),
        (json!({"apiBase":"http://api.example.com/v1"}), false),
        (json!({"apiBase":"https://api.example.com/v1"}), true),
        (
            json!({"fabricStatusUrl":"https://user@example.com/"}),
            false,
        ),
        (json!({"fabricStatusUrl":"http://127.0.0.1/?key=1"}), false),
        (json!({"fabricStatusUrl":"http://127.0.0.1/#part"}), false),
        (json!({"fabricStatusUrl":"file:///status"}), false),
        (json!({"statePath":dir.0.join("missing/state")}), false),
        // A healthy pass would replace the credential.
        (json!({"statePath":credential}), false),
    ] {
        assert_eq!(valid(changes.clone()), ok, "{changes}");
    }
    for key in ["markerPrefix", "statePath", "fabricStatusUrl"] {
        assert!(!valid(json!({key:null})), "{key}");
    }
    symlink(&credential, dir.0.join("alias")).unwrap();
    assert!(!valid(json!({"tokenFile":dir.0.join("alias")})));
    assert!(!valid(json!({"statePath":dir.0.join("alias")})));
    fs::write(&state, "1\n").unwrap();
    for (mode, ok) in [(0o644, false), (0o600, true)] {
        fs::set_permissions(&state, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(valid(json!({})), ok, "{mode:o}");
    }
    for (mode, ok) in [(0o644, false), (0o640, false), (0o400, true)] {
        fs::set_permissions(&credential, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(valid(json!({})), ok, "{mode:o}");
    }
}
