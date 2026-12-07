//! The Automagik follower against a fake Incus and a fake HTTP source: a service of Automagik's server image moves to a
//! newer release by itself, never to an older one, and every change is journalled. Every value is synthetic.
use super::*;
use arca::handlers::{FollowEdges, Follower, UpdateOptions, service_handlers_updating};
use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

const IMAGE: &str = "ghcr.io/automagik-si/automagik-server";
const LANE: &str =
    "https://github.com/automagik-si/automagik/releases/download/server-lane/server-image.json";
const RELEASES: &str = "https://api.github.com/repos/automagik-si/automagik/releases?per_page=10";
const D_NEW: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const D_NEWER: &str = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn release_url(tag: &str) -> String {
    format!("https://github.com/automagik-si/automagik/releases/download/{tag}/server-image.json")
}

fn record(version: &str, digest: &str) -> String {
    json!({
        "image": IMAGE,
        "digest": digest,
        "ref": format!("{IMAGE}:{version}"),
        "version": version,
        "revision": "0123456789abcdef0123456789abcdef01234567",
        "tag": format!("v{version}"),
    })
    .to_string()
}

fn release(tag: &str, asset: bool) -> Value {
    json!({
        "tag_name": tag,
        "draft": false,
        "prerelease": false,
        "assets": if asset { json!([{ "name": "server-image.json" }]) } else { json!([]) },
    })
}

/// A fake source of HTTP bodies: an address with no answer fails as a 404 would.
#[derive(Clone)]
struct Source {
    answers: Arc<Mutex<BTreeMap<String, Result<String, String>>>>,
    asked: Arc<Mutex<Vec<String>>>,
    verify: Arc<Mutex<Result<String, String>>>,
}

impl Source {
    fn new() -> Self {
        Self {
            answers: Arc::default(),
            asked: Arc::default(),
            verify: Arc::new(Mutex::new(Ok("verified".into()))),
        }
    }

    fn set(&self, url: &str, body: &str) {
        self.answers
            .lock()
            .unwrap()
            .insert(url.to_string(), Ok(body.to_string()));
    }

    fn edges(&self) -> FollowEdges {
        let answers = Arc::clone(&self.answers);
        let asked = Arc::clone(&self.asked);
        let verify = Arc::clone(&self.verify);
        FollowEdges {
            fetch: Arc::new(move |url| {
                asked.lock().unwrap().push(url.to_string());
                answers
                    .lock()
                    .unwrap()
                    .get(url)
                    .cloned()
                    .unwrap_or_else(|| Err("curl failed: HTTP 404".into()))
            }),
            verify: Arc::new(move |_| verify.lock().unwrap().clone()),
        }
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

fn templates(rig: &Rig) {
    rig.template(
        "automagik-server",
        json!({
            "name": "automagik-server",
            "kind": "oci",
            "image": IMAGE,
            "digest": DIGEST,
            "ports": [3081],
            "data": { "path": "/data", "uid": 1000, "gid": 1000 },
            "lan": { "port": 3081 },
            "env": {},
            "publishable": false
        }),
    );
    rig.template(
        "app",
        json!({
            "name": "app",
            "kind": "oci",
            "image": "registry.example/app",
            "digest": DIGEST,
            "ports": [8080],
            "data": { "path": "/data", "uid": 1000, "gid": 1000 },
            "env": {},
            "publishable": false
        }),
    );
}

/// A node with the services `automagik` (made from the automagik-server template, running DIGEST) and `app`.
fn rig(up: &Arc<AtomicBool>) -> Rig {
    let mut rig = Rig::with(
        FakeState {
            server: json!({}),
            projects: vec![],
            instances: vec![],
            networks: vec![],
            pools: vec![("pool1".into(), json!({}))],
        },
        vec![PROJECT.to_string()],
        Some("192.0.2.0/24"),
    );
    templates(&rig);
    for (name, template) in [("automagik", "automagik-server"), ("app", "app")] {
        rig.call(
            "service_create",
            json!({ "name": name, "template": template }),
        )
        .expect("create");
    }
    let path = format!("/1.0/projects/{PROJECT}");
    let mut config = rig.get(&path).expect("the project")["config"].clone();
    config["restricted.snapshots"] = json!("allow");
    rig.edit("PATCH", &path, json!({ "config": config }));
    let answers = Arc::clone(up);
    rig.handlers = service_handlers_updating(
        rig.kernel.clone(),
        Arc::new(|| NOW),
        rig.cfg.clone(),
        None,
        update_options(answers),
    )
    .into_iter()
    .collect();
    rig
}

fn update_options(up: Arc<AtomicBool>) -> UpdateOptions {
    UpdateOptions {
        probe: Arc::new(move |_, _, _, _, _| up.load(Ordering::SeqCst)),
        pace: Duration::from_millis(10),
    }
}

fn follower(rig: &Rig, up: &Arc<AtomicBool>, source: &Source) -> Follower {
    follower_with(
        rig,
        up,
        source,
        &arca::handlers::service_handlers(rig.kernel.clone(), Arc::new(|| NOW), rig.cfg.clone()),
    )
}

/// The follower beside the service handlers `handlers`, whose exec handle's hung marks its updates clear.
fn follower_with(
    rig: &Rig,
    up: &Arc<AtomicBool>,
    source: &Source,
    handlers: &arca::handlers::ServiceHandlers,
) -> Follower {
    // Give successive updates distinct journal IDs.
    static TICKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(NOW);
    Follower::new(
        rig.kernel.clone(),
        Arc::new(|| TICKS.fetch_add(1, Ordering::SeqCst)),
        rig.cfg.clone(),
        update_options(Arc::clone(up)),
        source.edges(),
        handlers,
    )
    .with_health_seconds(1)
    .with_pins(vec![(DIGEST.to_string(), "3.136.4".to_string())])
}

fn alias(rig: &Rig, name: &str) -> String {
    rig.entries()
        .into_iter()
        .find(|entry| entry.id.0 == format!("service-{name}"))
        .expect("the record")
        .config["source"]["alias"]
        .as_str()
        .expect("alias")
        .to_string()
}

fn journal(rig: &Rig) -> Vec<Value> {
    fs::read_to_string(rig.dir.join("service-updates.jsonl"))
        .map(|text| {
            text.lines()
                .map(|line| serde_json::from_str(line).expect("a JSON line"))
                .collect()
        })
        .unwrap_or_default()
}

fn record_group_for_following(rig: &Rig, coordinator_is_local: bool) {
    use arca::desired_store::EntryChange;
    use arca_kernel::identity::NodeId;

    let mut kernel = rig.kernel.lock().unwrap();
    let node = kernel.node_id();
    let peer = NodeId([2; 32]);
    let coordinator = if coordinator_is_local { node } else { peer };
    let group = arca::handlers::service_entry(
        "group-web",
        "arca.group",
        json!({
            "id": "grp_0123456789abcdef0123456789abcdef", "name": "web", "mode": "active",
            "coordinator": coordinator, "generation": 1,
            "members": [{"node": node, "service": "automagik"}, {"node": peer, "service": "web"}],
            "rollout": {"order": [node, peer], "settleSeconds": 0},
        }),
    );
    kernel.propose(vec![EntryChange::Put(group)], NOW).unwrap();
}

#[test]
fn a_group_follower_on_a_non_coordinator_holds_once_per_digest() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    record_group_for_following(&rig, false);
    let source = Source::new();
    let follower = follower(&rig, &up, &source);
    for (digest, version) in [(D_NEW, "3.137.0"), (D_NEWER, "3.138.0")] {
        source.set(LANE, &record(version, digest));
        assert!(follower.tick().is_empty());
        assert!(follower.tick().is_empty());
    }
    assert!(rig.fake.rebuilds(PROJECT, "automagik").is_empty());
    assert!(!rig.dir.join("group-rollouts.jsonl").exists());
    let rows = journal(&rig);
    let held: Vec<_> = rows
        .iter()
        .filter(|row| row["step"] == "follow held: group web")
        .collect();
    assert_eq!(held.len(), 2);
    assert_eq!(held[0]["detail"]["to"], D_NEW);
    assert_eq!(held[1]["detail"]["to"], D_NEWER);
}

#[test]
fn a_coordinator_follower_refuses_a_degraded_group_and_does_not_retry() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    record_group_for_following(&rig, true);
    let source = Source::new();
    source.set(LANE, &record("3.137.0", D_NEW));
    let follower = follower(&rig, &up, &source);
    let tried = follower.tick();
    assert_eq!(tried.len(), 1);
    assert!(tried[0].outcome.is_err());
    assert!(follower.tick().is_empty());
    assert!(rig.fake.rebuilds(PROJECT, "automagik").is_empty());
    let rows = journal(&rig);
    let start = rows.iter().find(|row| row["step"] == "follow").unwrap();
    assert_eq!(start["detail"]["attestation"]["result"], "verified");
    let ends: Vec<_> = rows
        .iter()
        .filter(|row| row["step"] == "follow end")
        .collect();
    assert_eq!(ends.len(), 1);
    assert_eq!(ends[0]["detail"]["code"], "GroupDegraded");
}

fn steps(rig: &Rig) -> Vec<String> {
    journal(rig)
        .iter()
        .map(|row| row["step"].as_str().expect("step").to_string())
        .collect()
}

/// The releases the node can see: v3.136.4 is what the template pinned (DIGEST).
fn history(source: &Source) {
    source.set(
        RELEASES,
        &json!([
            release("v3.136.4", true),
            release("v3.136.3", true),
            release("server-lane", true),
        ])
        .to_string(),
    );
    source.set(&release_url("v3.136.4"), &record("3.136.4", DIGEST));
    source.set(
        &release_url("v3.136.3"),
        &record(
            "3.136.3",
            "sha256:9999999999999999999999999999999999999999999999999999999999999999",
        ),
    );
}

#[test]
fn a_service_of_the_automagik_template_moves_to_a_newer_lane_record_and_the_change_is_journalled() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    history(&source);
    source.set(LANE, &record("3.137.0", D_NEW));

    let done = follower(&rig, &up, &source).tick();
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].service, "automagik");
    assert_eq!(done[0].version, "3.137.0");
    assert_eq!(done[0].outcome, Ok(()));
    assert_eq!(
        alias(&rig, "automagik"),
        format!("automagik-si/automagik-server@{D_NEW}")
    );
    assert_eq!(
        alias(&rig, "app"),
        format!("app@{DIGEST}"),
        "another template is left alone"
    );

    let steps = steps(&rig);
    assert_eq!(
        steps,
        [
            "follow",
            "begin",
            "stop",
            "rebuild",
            "empty /run",
            "start",
            "health",
            "record",
            "end",
            "follow end"
        ]
    );
    let first = &journal(&rig)[0];
    assert_eq!(first["detail"]["from"], DIGEST);
    assert_eq!(first["detail"]["fromVersion"], "3.136.4");
    assert_eq!(first["detail"]["to"], D_NEW);
    assert_eq!(first["detail"]["version"], "3.137.0");
    assert_eq!(first["detail"]["tag"], "v3.137.0");
    assert_eq!(
        first["detail"]["revision"],
        "0123456789abcdef0123456789abcdef01234567"
    );
    assert_eq!(first["detail"]["attestation"]["result"], "verified");
    assert!(
        source.asked().iter().all(|url| !url.contains("latest")),
        "releases/latest is never read: {:?}",
        source.asked()
    );

    // The next look finds the service on the record's digest: nothing changes and nothing is journalled.
    let before = journal(&rig).len();
    assert!(follower(&rig, &up, &source).tick().is_empty());
    assert_eq!(journal(&rig).len(), before);
}

#[test]
fn a_record_whose_version_is_not_newer_never_moves_a_service() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    history(&source);
    // The lane names an older version than the service runs, and another digest.
    source.set(LANE, &record("3.136.3", D_NEW));
    assert!(follower(&rig, &up, &source).tick().is_empty());
    // The same version under another digest does not move it either.
    source.set(LANE, &record("3.136.4", D_NEW));
    assert!(follower(&rig, &up, &source).tick().is_empty());
    assert_eq!(
        alias(&rig, "automagik"),
        format!("automagik-si/automagik-server@{DIGEST}")
    );
    assert!(
        journal(&rig).is_empty(),
        "a look that changes nothing is not journalled"
    );
}

#[test]
fn until_the_lane_exists_the_newest_release_with_the_asset_is_read() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    source.set(
        RELEASES,
        &json!([
            release("v3.136.4", true),
            release("v3.138.0", false),
            release("v3.137.0", true),
            release("not-a-version", true),
        ])
        .to_string(),
    );
    source.set(&release_url("v3.136.4"), &record("3.136.4", DIGEST));
    source.set(&release_url("v3.137.0"), &record("3.137.0", D_NEW));
    // The lane answers 404, as it does until it exists.
    let done = follower(&rig, &up, &source).tick();
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].version, "3.137.0");
    let asked = source.asked();
    assert_eq!(asked[0], LANE);
    assert!(
        !asked.contains(&release_url("v3.138.0")),
        "a release without the asset is skipped"
    );
    assert!(asked.iter().all(|url| !url.contains("latest")));
}

#[test]
fn a_service_that_said_follow_false_stays_and_one_that_says_true_follows_again() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    history(&source);
    source.set(LANE, &record("3.137.0", D_NEW));

    let said = rig
        .call(
            "service_update",
            json!({ "name": "automagik", "follow": false }),
        )
        .expect("opt out");
    assert_eq!(said["follow"], false);
    let status = rig
        .call("service_status", json!({ "name": "automagik" }))
        .expect("status");
    assert_eq!(status["follow"], false);
    assert!(follower(&rig, &up, &source).tick().is_empty());
    assert!(
        source.asked().is_empty(),
        "no service follows, so nothing is asked of the network"
    );
    assert_eq!(
        alias(&rig, "automagik"),
        format!("automagik-si/automagik-server@{DIGEST}")
    );
    assert_eq!(steps(&rig), ["follow set"]);

    rig.call(
        "service_update",
        json!({ "name": "automagik", "follow": true }),
    )
    .expect("opt in");
    assert_eq!(follower(&rig, &up, &source).tick().len(), 1);
    assert_eq!(
        alias(&rig, "automagik"),
        format!("automagik-si/automagik-server@{D_NEW}")
    );
}

#[test]
fn follow_is_refused_for_a_service_that_cannot_follow_and_never_with_a_digest() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let refusal = rig
        .call("service_update", json!({ "name": "app", "follow": true }))
        .expect_err("app is not Automagik's image");
    let CallError::Refused { message, .. } = refusal else {
        panic!("a refusal");
    };
    assert!(message.contains("Nothing was changed"), "{message}");
    assert!(matches!(
        rig.call(
            "service_update",
            json!({ "name": "automagik", "follow": true, "digest": D_NEW })
        ),
        Err(CallError::Invalid(_))
    ));
    // A service that is not Automagik's is never followed, whatever its record says.
    assert!(
        rig.call("service_status", json!({ "name": "app" }))
            .expect("status")
            .get("follow")
            .is_none()
    );
}

#[test]
fn a_failed_provenance_check_is_logged_in_the_journal_and_never_stops_the_update() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    history(&source);
    source.set(LANE, &record("3.137.0", D_NEW));
    *source.verify.lock().unwrap() = Err("gh could not run".into());

    let done = follower(&rig, &up, &source).tick();
    assert_eq!(done[0].outcome, Ok(()));
    let first = &journal(&rig)[0];
    assert_eq!(first["detail"]["attestation"]["result"], "failed");
    assert!(
        first["detail"]["attestation"]["detail"]
            .as_str()
            .expect("words")
            .contains("gh could not run")
    );
}

#[test]
fn an_attestation_the_api_lists_is_journalled_as_found_when_gh_cannot_check() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    history(&source);
    source.set(LANE, &record("3.137.0", D_NEW));
    *source.verify.lock().unwrap() = Err("gh is not installed".into());
    source.set(
        &format!("https://api.github.com/repos/automagik-si/automagik/attestations/{D_NEW}"),
        &json!({ "attestations": [{ "bundle": {} }] }).to_string(),
    );
    follower(&rig, &up, &source).tick();
    assert_eq!(
        journal(&rig)[0]["detail"]["attestation"]["result"],
        "found, not verified"
    );
}

#[test]
fn an_update_that_fails_is_rolled_back_journalled_and_not_tried_again_for_the_same_digest() {
    let up = Arc::new(AtomicBool::new(false));
    let rig = rig(&up);
    let source = Source::new();
    history(&source);
    source.set(LANE, &record("3.137.0", D_NEW));
    let follower = follower(&rig, &up, &source);

    let done = follower.tick();
    assert_eq!(done.len(), 1);
    let why = done[0]
        .outcome
        .clone()
        .expect_err("the port never answered");
    assert!(why.contains("rolled back"), "{why}");
    assert_eq!(
        alias(&rig, "automagik"),
        format!("automagik-si/automagik-server@{DIGEST}")
    );
    let steps = steps(&rig);
    assert_eq!(steps.last().map(String::as_str), Some("follow end"));
    assert_eq!(journal(&rig).last().expect("a line")["ok"], false);

    let lines = journal(&rig).len();
    assert!(
        follower.tick().is_empty(),
        "the same digest is not tried again"
    );
    assert_eq!(journal(&rig).len(), lines);

    // A newer record is tried.
    up.store(true, Ordering::SeqCst);
    source.set(LANE, &record("3.137.1", D_NEWER));
    let done = follower.tick();
    assert_eq!(done[0].outcome, Ok(()));
    assert_eq!(
        alias(&rig, "automagik"),
        format!("automagik-si/automagik-server@{D_NEWER}")
    );
}

#[test]
fn a_record_for_another_image_or_with_a_bad_digest_moves_nothing() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    history(&source);
    for body in [
        json!({ "image": "ghcr.io/other/image", "digest": D_NEW, "ref": "r", "version": "9.0.0", "revision": "x", "tag": "t" }),
        json!({ "image": IMAGE, "digest": "sha256:xyz", "ref": "r", "version": "9.0.0", "revision": "x", "tag": "t" }),
        json!({ "image": IMAGE, "digest": D_NEW, "ref": "r", "version": "latest", "revision": "x", "tag": "t" }),
    ] {
        source.set(LANE, &body.to_string());
        assert!(follower(&rig, &up, &source).tick().is_empty());
    }
    assert!(journal(&rig).is_empty());
}

/// The steps of the journal that are the follower's own.
fn followed_lines(rig: &Rig) -> Vec<Value> {
    journal(rig)
        .into_iter()
        .filter(|row| {
            row["step"]
                .as_str()
                .is_some_and(|step| step.starts_with("follow"))
        })
        .collect()
}

#[test]
fn a_service_moves_however_many_releases_have_been_cut_since_its_image_was_pinned() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    // Automagik cut dozens of releases since: the API's first page names none that carries a record for DIGEST.
    let many: Vec<Value> = (1..=40)
        .map(|n| release(&format!("v3.200.{n}"), false))
        .collect();
    source.set(RELEASES, &Value::Array(many).to_string());
    source.set(LANE, &record("3.137.0", D_NEW));
    let done = follower(&rig, &up, &source).tick();
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].outcome, Ok(()));
    assert_eq!(
        alias(&rig, "automagik"),
        format!("automagik-si/automagik-server@{D_NEW}")
    );
}

#[test]
fn the_version_a_service_runs_is_kept_in_its_record_and_survives_a_restart_of_the_follower() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    source.set(LANE, &record("3.137.0", D_NEW));
    assert_eq!(follower(&rig, &up, &source).tick().len(), 1);

    // A new follower knows nothing from memory, and no pin names D_NEW: the record says 3.137.0.
    source.set(LANE, &record("3.137.1", D_NEWER));
    let restarted = follower(&rig, &up, &source).with_pins(Vec::new());
    let done = restarted.tick();
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].outcome, Ok(()));
    assert_eq!(
        alias(&rig, "automagik"),
        format!("automagik-si/automagik-server@{D_NEWER}")
    );
}

#[test]
fn a_service_on_the_lanes_own_digest_has_its_version_seeded_from_the_record() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    // The lane names the digest the service runs, as 3.136.4. No pin is known and no release is listed.
    source.set(LANE, &record("3.136.4", DIGEST));
    assert!(
        follower(&rig, &up, &source)
            .with_pins(Vec::new())
            .tick()
            .is_empty()
    );
    // Later the lane moves on: the seeded version orders the service, on another follower with no memory.
    source.set(LANE, &record("3.137.0", D_NEW));
    let done = follower(&rig, &up, &source).with_pins(Vec::new()).tick();
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].outcome, Ok(()));
}

#[test]
fn a_version_nobody_knows_is_journalled_once_as_the_reason_nothing_moved() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    source.set(LANE, &record("3.137.0", D_NEW));
    let follower = follower(&rig, &up, &source).with_pins(Vec::new());
    assert!(follower.tick().is_empty());
    assert!(follower.tick().is_empty());
    let lines = followed_lines(&rig);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["step"], "follow skipped");
    assert!(
        lines[0]["detail"]["why"]
            .as_str()
            .expect("words")
            .contains("version"),
        "{lines:?}"
    );
    assert_eq!(
        alias(&rig, "automagik"),
        format!("automagik-si/automagik-server@{DIGEST}")
    );
}

#[test]
fn a_service_whose_update_is_still_unsettled_in_incus_is_held_and_moves_once_incus_is_idle() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    source.set(LANE, &record("3.137.0", D_NEW));
    let operation = rig.fake.hold_operation(&arca_kernel::ownership::ObjectRef {
        kind: arca_kernel::ownership::IncusKind::Instance,
        project: PROJECT.to_string(),
        parent: None,
        name: "automagik".to_string(),
        uuid: None,
    });
    let follower = follower(&rig, &up, &source);
    assert!(follower.tick().is_empty());
    assert!(follower.tick().is_empty());
    assert!(rig.fake.rebuilds(PROJECT, "automagik").is_empty());
    let lines = followed_lines(&rig);
    assert_eq!(lines.len(), 1, "the hold is journalled once: {lines:?}");
    assert_eq!(lines[0]["step"], "follow held");

    rig.fake.release_operation(&operation);
    let done = follower.tick();
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].outcome, Ok(()));
}

#[test]
fn a_stopped_service_is_not_started_by_the_follower_and_moves_once_it_runs() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    source.set(LANE, &record("3.137.0", D_NEW));
    rig.edit(
        "PUT",
        &format!("/1.0/instances/automagik/state?project={PROJECT}"),
        json!({ "action": "stop", "force": true }),
    );
    assert_eq!(
        rig.get(&format!("/1.0/instances/automagik?project={PROJECT}"))
            .expect("instance")["status"],
        "Stopped"
    );
    let follower = follower(&rig, &up, &source);
    assert!(follower.tick().is_empty());
    assert!(follower.tick().is_empty());
    assert!(rig.fake.rebuilds(PROJECT, "automagik").is_empty());
    assert_eq!(
        rig.get(&format!("/1.0/instances/automagik?project={PROJECT}"))
            .expect("instance")["status"],
        "Stopped",
        "the owner's stop stands"
    );
    let lines = followed_lines(&rig);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["step"], "follow skipped");
    assert!(
        lines[0]["detail"]["why"]
            .as_str()
            .expect("words")
            .contains("stopped")
    );

    rig.edit(
        "PUT",
        &format!("/1.0/instances/automagik/state?project={PROJECT}"),
        json!({ "action": "start" }),
    );
    let done = follower.tick();
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].outcome, Ok(()));
}

#[test]
fn the_image_a_move_leaves_unused_is_deleted_from_the_image_store() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    source.set(LANE, &record("3.137.0", D_NEW));
    // Incus records on a container the image it was made from; the fake leaves that to a rebuild, so say it here.
    let old = arca_kernel::canon::Digest::of(
        format!("https://ghcr.io|automagik-si/automagik-server@{DIGEST}").as_bytes(),
    )
    .to_hex();
    rig.fake
        .set_instance_config(PROJECT, "automagik", "volatile.base_image", &old);
    let before = rig.fake.images();
    assert!(
        before.iter().any(|(_, fingerprint)| *fingerprint == old),
        "the old image is in the store: {before:?} {old}"
    );
    assert!(
        !before.is_empty(),
        "the create fetched the image: {before:?}"
    );
    assert_eq!(follower(&rig, &up, &source).tick().len(), 1);
    let after = rig.fake.images();
    let gone: Vec<_> = before.iter().filter(|old| !after.contains(old)).collect();
    let added: Vec<_> = after.iter().filter(|new| !before.contains(new)).collect();
    assert_eq!(
        gone.len(),
        1,
        "the image the service left is gone: {before:?} then {after:?}; steps {:?} config {:?}",
        steps(&rig),
        rig.get(&format!("/1.0/instances/automagik?project={PROJECT}"))
            .map(|v| v["config"].clone())
    );
    assert_eq!(
        added.len(),
        1,
        "the image it runs now is kept: {before:?} then {after:?}"
    );
    assert!(steps(&rig).contains(&"follow image".to_string()));
}

#[test]
fn github_down_or_answering_with_something_that_is_not_json_moves_nothing_and_writes_nothing() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    // Nothing answers: the lane and the releases both fail.
    assert!(follower(&rig, &up, &source).tick().is_empty());
    // Both answer with a page that is not JSON.
    source.set(LANE, "<html>unicorn</html>");
    source.set(RELEASES, "<html>unicorn</html>");
    assert!(follower(&rig, &up, &source).tick().is_empty());
    assert!(journal(&rig).is_empty());
    assert_eq!(
        alias(&rig, "automagik"),
        format!("automagik-si/automagik-server@{DIGEST}")
    );
}

#[test]
fn an_opt_out_survives_a_restart_of_the_follower() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    source.set(LANE, &record("3.137.0", D_NEW));
    rig.call(
        "service_update",
        json!({ "name": "automagik", "follow": false }),
    )
    .expect("opt out");
    assert!(follower(&rig, &up, &source).tick().is_empty());
    assert!(follower(&rig, &up, &source).tick().is_empty());
    assert_eq!(
        alias(&rig, "automagik"),
        format!("automagik-si/automagik-server@{DIGEST}")
    );
}

/// Issue #307: the follower's update stops the service, and the mark the service verbs obey is cleared by it, since the
/// follower runs on the node's own exec handle.
#[test]
fn the_followers_update_clears_the_hung_mark_the_service_verbs_obey() {
    bounded(|| {
        use arca::service_exec::{DeclaredCommand, ExecTarget};
        use arca_incus::fake::ExecScript;
        use std::time::Instant;
        let up = Arc::new(AtomicBool::new(true));
        let mut rig = rig(&up);
        let served = service_handlers_updating(
            rig.kernel.clone(),
            Arc::new(|| NOW),
            rig.cfg.clone(),
            None,
            update_options(Arc::clone(&up)),
        );
        let exec = arca::handlers::service_exec(&served);
        let source = Source::new();
        let follower = follower_with(&rig, &up, &source, &served);
        rig.handlers = served.into_iter().collect();
        let service = rig.service_config("automagik");
        let target = {
            let kernel = rig.kernel.lock().unwrap();
            let entry = EntryId("service-automagik".into());
            ExecTarget {
                uuid: kernel.service_uuid(&entry, "automagik"),
                entry,
                service,
                retained: kernel.retained_entries().unwrap(),
            }
        };
        // A declared command Incus never answers marks the container (Rule 82).
        let formula: arca::app_formula::AppUpdate = serde_json::from_value(json!({
            "health": { "command": ["/usr/bin/curl", "--fail", "http://localhost/ready"], "seconds": 300 },
            "version": { "command": ["/usr/bin/cat", "/opt/app/version.txt"] }
        }))
        .unwrap();
        let version = DeclaredCommand::version(&formula, "oci").expect("the version reader");
        let mut held = ExecScript::new(version.argv(), 0, "");
        held.held = true;
        rig.fake.script_exec(held);
        let _ = exec.run_formula(
            &target,
            "doctor",
            "app_update",
            &version,
            Some(Instant::now() + Duration::from_secs(2)),
        );
        assert!(exec.hung(&target));
        history(&source);
        source.set(LANE, &record("3.137.0", D_NEW));
        let done = follower.tick();
        assert_eq!(done.len(), 1, "{done:?}");
        assert_eq!(done[0].outcome, Ok(()));
        assert!(steps(&rig).contains(&"stop".to_string()));
        assert_eq!(
            rig.kernel
                .lock()
                .unwrap()
                .service_uuid(&EntryId("service-automagik".into()), "automagik"),
            target.uuid,
            "the same instance: only its stop can have cleared the mark"
        );
        assert!(!exec.hung(&target), "the follower's update stopped it");
    });
}

/// Review 2's N3: the follower is handed the service handlers themselves, as `arca serve` builds it, and takes their
/// exec handle: it can clear no marks but the ones `service_logs` obeys.
#[test]
fn the_follower_clears_marks_on_the_exec_handle_of_the_handlers_it_is_given() {
    bounded(|| {
        let up = Arc::new(AtomicBool::new(true));
        let rig = rig(&up);
        let served =
            arca::handlers::service_handlers(rig.kernel.clone(), Arc::new(|| NOW), rig.cfg.clone());
        let follower = follower_with(&rig, &up, &Source::new(), &served);
        assert!(Arc::ptr_eq(
            &follower.exec(),
            &arca::handlers::service_exec(&served)
        ));
    });
}

/// The follower whose verify edge first runs `meanwhile`, once: another update of the service that lands after the
/// follower read its records and decided to move it, before its own update takes the service's claim.
fn follower_racing(
    rig: &Rig,
    up: &Arc<AtomicBool>,
    source: &Source,
    meanwhile: impl Fn() + Send + Sync + 'static,
) -> Follower {
    let mut edges = source.edges();
    let verify = Arc::clone(&edges.verify);
    let once = AtomicBool::new(false);
    edges.verify = Arc::new(move |digest| {
        if !once.swap(true, Ordering::SeqCst) {
            meanwhile();
        }
        verify(digest)
    });
    Follower::new(
        rig.kernel.clone(),
        Arc::new(|| NOW),
        rig.cfg.clone(),
        update_options(Arc::clone(up)),
        edges,
        &arca::handlers::service_handlers(rig.kernel.clone(), Arc::new(|| NOW), rig.cfg.clone()),
    )
    .with_health_seconds(1)
    .with_pins(vec![
        (DIGEST.to_string(), "3.136.4".to_string()),
        (D_NEW.to_string(), "3.137.0".to_string()),
        (D_NEWER.to_string(), "3.138.0".to_string()),
    ])
}

/// A direct update of `automagik` to `digest` through the node's own handler, as another caller makes it.
fn update_elsewhere(rig: &Rig, digest: &'static str) -> impl Fn() + Send + Sync + 'static {
    let update = Arc::clone(&rig.handlers["service_update"]);
    move || {
        update
            .call(
                json!({ "name": "automagik", "digest": digest }),
                &Caller {
                    token_id: "doctor".into(),
                    scope: Scope::Doctor,
                    tools: None,
                    limits: Default::default(),
                },
            )
            .expect("the other update moves the service");
    }
}

/// Round 12 (Astra HIGH #3): the follower read the service's record naming A and decided to move it to B; meanwhile
/// another update installed and recorded B. Its update takes the service's claim and reads the record again under it:
/// the service already runs B, so nothing is rebuilt a second time.
#[test]
fn a_follower_move_decided_on_a_stale_record_takes_the_shortcut_the_record_says_now() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    history(&source);
    source.set(LANE, &record("3.137.0", D_NEW));
    let follower = follower_racing(&rig, &up, &source, update_elsewhere(&rig, D_NEW));
    let done = follower.tick();
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].outcome, Ok(()), "{done:?}");
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "automagik").len(),
        1,
        "the other update's rebuild alone: the record read under the claim already names B"
    );
    assert_eq!(
        alias(&rig, "automagik"),
        format!("automagik-si/automagik-server@{D_NEW}")
    );
}

/// Round 12 (Astra HIGH #3): as above, but the follower moves to C, whose health check fails. Its rollback rebuilds the
/// image the record names under the claim (B, which the other update installed), never the A of its stale read: the
/// record names B again and the root, rebuilt healthy from it, is not left in doubt.
#[test]
fn a_follower_rollback_decided_on_a_stale_record_puts_back_the_image_recorded_under_the_claim() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    history(&source);
    source.set(LANE, &record("3.138.0", D_NEWER));
    let elsewhere = update_elsewhere(&rig, D_NEW);
    let health = Arc::clone(&up);
    let follower = follower_racing(&rig, &up, &source, move || {
        elsewhere();
        // The new version will not answer: the follower's own update rolls back.
        health.store(false, Ordering::SeqCst);
    });
    let done = follower.tick();
    assert_eq!(done.len(), 1, "{done:?}");
    let failed = done[0].outcome.clone().expect_err("rolled back");
    assert!(
        failed.contains("rolled_back") || failed.contains("rolled back"),
        "{failed}"
    );
    assert_eq!(
        alias(&rig, "automagik"),
        format!("automagik-si/automagik-server@{D_NEW}"),
        "the record names B, the image it ran when the claim was taken"
    );
    // The run's own account of the image it moved from, and so rebuilt back: the record read under the claim (B).
    let begin = journal(&rig)
        .into_iter()
        .rev()
        .find(|row| row["step"] == "begin" && row["detail"]["to"] == D_NEWER)
        .expect("the follower's update began");
    assert_eq!(
        begin["detail"]["from"],
        format!("automagik-si/automagik-server@{D_NEW}"),
        "{begin}"
    );
    let steps = steps(&rig);
    assert!(steps.contains(&"rebuild back".to_string()), "{steps:?}");
}

/// The state changes `automagik`'s instance took, and its rebuilds.
fn writes_of(rig: &Rig) -> (usize, usize) {
    (
        rig.fake.state_actions(PROJECT, "automagik").len(),
        rig.fake.rebuilds(PROJECT, "automagik").len(),
    )
}

/// Round 13 (Astra HIGH #4): the follower read the service's record naming A and decided to move it to B; meanwhile
/// another update installed the newer C. Under the claim the follower's update reads C, which is not older than B: the
/// move is withdrawn with nothing sent, so C is never downgraded to B.
#[test]
fn a_follower_move_overtaken_by_a_newer_update_is_withdrawn_under_the_claim() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    history(&source);
    source.set(LANE, &record("3.137.0", D_NEW));
    let follower = follower_racing(&rig, &up, &source, update_elsewhere(&rig, D_NEWER));
    let done = follower.tick();
    assert!(done.is_empty(), "nothing moved: {done:?}");
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "automagik").len(),
        1,
        "the other update's rebuild alone"
    );
    assert_eq!(
        alias(&rig, "automagik"),
        format!("automagik-si/automagik-server@{D_NEWER}"),
        "C is kept"
    );
    assert!(
        steps(&rig).contains(&"follow withdrawn".to_string()),
        "{:?}",
        steps(&rig)
    );
}

/// Round 13 (Astra HIGH #4): the follower decided to move the service while it ran and followed Automagik; meanwhile
/// its owner stopped it, or turned following off. Under the claim the follower's update sees that, and the move is
/// withdrawn: no rebuild and no start.
#[test]
fn a_follower_move_after_a_stop_or_an_opt_out_is_withdrawn_under_the_claim() {
    for stop in [true, false] {
        let up = Arc::new(AtomicBool::new(true));
        let rig = rig(&up);
        let source = Source::new();
        history(&source);
        source.set(LANE, &record("3.137.0", D_NEW));
        let fake = Arc::clone(&rig.fake);
        let update = Arc::clone(&rig.handlers["service_update"]);
        let follower = follower_racing(&rig, &up, &source, move || {
            if stop {
                fake.set_instance_status(PROJECT, "automagik", "Stopped");
            } else {
                update
                    .call(
                        json!({ "name": "automagik", "follow": false }),
                        &Caller {
                            token_id: "doctor".into(),
                            scope: Scope::Doctor,
                            tools: None,
                            limits: Default::default(),
                        },
                    )
                    .expect("following turned off");
            }
        });
        let before = writes_of(&rig);
        let done = follower.tick();
        assert!(done.is_empty(), "stop {stop}: nothing moved: {done:?}");
        assert_eq!(
            writes_of(&rig),
            before,
            "stop {stop}: no rebuild and no start"
        );
        assert_eq!(
            alias(&rig, "automagik"),
            format!("automagik-si/automagik-server@{DIGEST}"),
            "stop {stop}"
        );
        assert!(
            steps(&rig).contains(&"follow withdrawn".to_string()),
            "stop {stop}: {:?}",
            steps(&rig)
        );
    }
}

/// Round 14 (Astra HIGH #6): the follower decided to move the service to B; meanwhile another update installed B, the
/// owner stopped the service, and its template turned no-new-privileges on. Under the claim the follower's gate sees
/// the service stopped before any route: no "already runs" success, no version recorded, no image removed, and no key
/// PATCH of the stopped service.
#[test]
fn a_follower_move_onto_a_stopped_service_already_at_its_target_is_withdrawn_before_any_route() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    rig.allow_low_level();
    let source = Source::new();
    history(&source);
    source.set(LANE, &record("3.137.0", D_NEW));
    let elsewhere = update_elsewhere(&rig, D_NEW);
    let fake = Arc::clone(&rig.fake);
    let template = rig.dir.join("templates").join("automagik-server.json");
    let follower = follower_racing(&rig, &up, &source, move || {
        elsewhere();
        fake.set_instance_status(PROJECT, "automagik", "Stopped");
        let mut strict: Value =
            serde_json::from_str(&fs::read_to_string(&template).expect("the template"))
                .expect("a template");
        strict["noNewPrivileges"] = json!(true);
        fs::write(&template, strict.to_string()).expect("written");
    });
    let version =
        serde_json::to_value(rig.service_config("automagik").follow_version).expect("the version");
    let done = follower.tick();
    assert!(done.is_empty(), "nothing moved: {done:?}");
    let steps = steps(&rig);
    assert!(steps.contains(&"follow withdrawn".to_string()), "{steps:?}");
    assert!(!steps.contains(&"follow end".to_string()), "{steps:?}");
    assert!(!steps.contains(&"follow image".to_string()), "{steps:?}");
    assert_eq!(
        serde_json::to_value(rig.service_config("automagik").follow_version).expect("the version"),
        version,
        "no version recorded"
    );
    let instance = rig
        .get(&format!("/1.0/instances/automagik?project={PROJECT}"))
        .expect("the instance");
    assert!(
        instance["config"].get("raw.lxc").is_none(),
        "no key PATCH: {instance}"
    );
    assert!(!rig.service_config("automagik").no_new_privileges);
    assert_eq!(instance["status"], "Stopped");
}

/// Round 14 (Astra HIGH #6, Neon note 3): turning following off takes the service's claim, as every update of it does.
/// While the follower's move holds it (its health check runs under it), the opt-out is refused with nothing changed;
/// once the move ended, it is taken.
#[test]
fn an_opt_out_while_a_follower_move_holds_the_claim_is_refused() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    history(&source);
    source.set(LANE, &record("3.137.0", D_NEW));
    let opt_out = |update: &Arc<dyn ToolHandler>| {
        update.call(
            json!({ "name": "automagik", "follow": false }),
            &Caller {
                token_id: "doctor".into(),
                scope: Scope::Doctor,
                tools: None,
                limits: Default::default(),
            },
        )
    };
    let update = Arc::clone(&rig.handlers["service_update"]);
    let during: Arc<Mutex<Option<String>>> = Arc::default();
    let seen = Arc::clone(&during);
    let follower = Follower::new(
        rig.kernel.clone(),
        Arc::new(|| NOW),
        rig.cfg.clone(),
        UpdateOptions {
            probe: Arc::new(move |_, _, _, _, _| {
                let mut seen = seen.lock().expect("the answer");
                if seen.is_none() {
                    *seen = Some(match opt_out(&update) {
                        Ok(done) => format!("taken: {done}"),
                        Err(error) => format!("{error:?}"),
                    });
                }
                true
            }),
            pace: Duration::from_millis(10),
        },
        source.edges(),
        &arca::handlers::service_handlers(rig.kernel.clone(), Arc::new(|| NOW), rig.cfg.clone()),
    )
    .with_health_seconds(1)
    .with_pins(vec![
        (DIGEST.to_string(), "3.136.4".to_string()),
        (D_NEW.to_string(), "3.137.0".to_string()),
    ]);
    let done = follower.tick();
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].outcome, Ok(()), "{done:?}");
    let during = during
        .lock()
        .expect("the answer")
        .clone()
        .expect("asked during the move");
    assert!(
        during.contains("another update of this service is running"),
        "{during}"
    );
    assert!(
        rig.service_config("automagik").follows_automagik(),
        "nothing changed"
    );
    opt_out(&rig.handlers["service_update"]).expect("taken once the move ended");
    assert!(!rig.service_config("automagik").follows_automagik());
}

/// Round 15 (Astra HIGH #6): a guest that reports `Ready` is live, as every other check takes it: the follower's first
/// look moves it as it moves a `Running` one.
#[test]
fn a_follower_moves_a_healthy_ready_guest() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let source = Source::new();
    history(&source);
    source.set(LANE, &record("3.137.0", D_NEW));
    rig.fake.set_instance_status(PROJECT, "automagik", "Ready");
    let done = follower(&rig, &up, &source).tick();
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].outcome, Ok(()), "{done:?}");
    assert_eq!(
        alias(&rig, "automagik"),
        format!("automagik-si/automagik-server@{D_NEW}")
    );
    assert!(
        !steps(&rig).contains(&"follow skipped".to_string()),
        "{:?}",
        steps(&rig)
    );
}

/// Round 15 (Astra HIGH #6): the follower decided to move the service to B; meanwhile another update installed B and
/// the template turned no-new-privileges on. The follower's gate reads the service live, and its owner stops it before
/// the key route's own read: that read sees it stopped and the move is withdrawn, with no key PATCH.
#[test]
fn a_follower_key_change_onto_a_service_stopped_after_its_gate_is_withdrawn() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    rig.allow_low_level();
    let source = Source::new();
    history(&source);
    source.set(LANE, &record("3.137.0", D_NEW));
    let elsewhere = update_elsewhere(&rig, D_NEW);
    let fake = Arc::clone(&rig.fake);
    let template = rig.dir.join("templates").join("automagik-server.json");
    let path = format!("/1.0/instances/automagik?project={PROJECT}");
    let read = path.clone();
    let follower = follower_racing(&rig, &up, &source, move || {
        elsewhere();
        let mut strict: Value =
            serde_json::from_str(&fs::read_to_string(&template).expect("the template"))
                .expect("a template");
        strict["noNewPrivileges"] = json!(true);
        fs::write(&template, strict.to_string()).expect("written");
        // The gate's read answers the service live; the instance is stopped for every read after it.
        let mut live = UnixIncus::new(fake.socket().to_path_buf())
            .get(&read)
            .expect("the instance");
        live["status"] = json!("Running");
        live["status_code"] = json!(103);
        fake.answer_reads(&read, 1, live);
        fake.set_instance_status(PROJECT, "automagik", "Stopped");
    });
    let patches = |rig: &Rig| {
        rig.fake
            .requests()
            .iter()
            .filter(|request| {
                request.method == "PATCH" && request.path.starts_with("/1.0/instances/automagik")
            })
            .count()
    };
    let before = patches(&rig);
    let done = follower.tick();
    assert!(done.is_empty(), "nothing moved: {done:?}");
    let steps = steps(&rig);
    assert!(steps.contains(&"follow withdrawn".to_string()), "{steps:?}");
    assert!(!steps.contains(&"follow end".to_string()), "{steps:?}");
    assert_eq!(patches(&rig), before, "no key PATCH");
    let instance = rig.get(&path).expect("the instance");
    assert!(instance["config"].get("raw.lxc").is_none(), "{instance}");
    assert!(!rig.service_config("automagik").no_new_privileges);
    assert_eq!(instance["status"], "Stopped");
}

/// Round 16 (Astra HIGH #7): as above, but the owner stops the service after the key route's own read found it live,
/// right before the key's write. The follower reads it once more under the write gate before it writes: the move is
/// withdrawn there, with no key PATCH and no restart, and its boot is as before.
#[test]
fn a_follower_key_change_onto_a_service_stopped_before_its_write_is_withdrawn() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    rig.allow_low_level();
    let source = Source::new();
    history(&source);
    source.set(LANE, &record("3.137.0", D_NEW));
    let elsewhere = update_elsewhere(&rig, D_NEW);
    let fake = Arc::clone(&rig.fake);
    let template = rig.dir.join("templates").join("automagik-server.json");
    let path = format!("/1.0/instances/automagik?project={PROJECT}");
    let read = path.clone();
    let states = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&states);
    let follower = follower_racing(&rig, &up, &source, move || {
        elsewhere();
        counted.store(
            fake.state_actions(PROJECT, "automagik").len(),
            Ordering::SeqCst,
        );
        let mut strict: Value =
            serde_json::from_str(&fs::read_to_string(&template).expect("the template"))
                .expect("a template");
        strict["noNewPrivileges"] = json!(true);
        fs::write(&template, strict.to_string()).expect("written");
        // The gate's read, the key route's check of the incarnation under the power lock and its own read answer the
        // service live; it is stopped for every read after.
        let mut live = UnixIncus::new(fake.socket().to_path_buf())
            .get(&read)
            .expect("the instance");
        live["status"] = json!("Running");
        live["status_code"] = json!(103);
        fake.answer_reads(&read, 3, live);
        fake.set_instance_status(PROJECT, "automagik", "Stopped");
    });
    let patches = |rig: &Rig| {
        rig.fake
            .requests()
            .iter()
            .filter(|request| {
                request.method == "PATCH" && request.path.starts_with("/1.0/instances/automagik")
            })
            .count()
    };
    let before = patches(&rig);
    let done = follower.tick();
    assert!(done.is_empty(), "nothing moved: {done:?}");
    let journal: Vec<Value> = fs::read_to_string(rig.dir.join("service-updates.jsonl"))
        .expect("the journal")
        .lines()
        .map(|line| serde_json::from_str(line).expect("a JSON line"))
        .collect();
    assert!(
        journal
            .iter()
            .any(|line| line["step"] == "begin" && line["detail"]["noNewPrivileges"] == true),
        "the key route read it live and began: {journal:?}"
    );
    assert!(
        journal
            .iter()
            .any(|line| line["step"] == "end" && line["detail"]["withdrawn"] == true),
        "{journal:?}"
    );
    let steps = steps(&rig);
    assert!(steps.contains(&"follow withdrawn".to_string()), "{steps:?}");
    assert!(!steps.contains(&"follow end".to_string()), "{steps:?}");
    assert_eq!(patches(&rig), before, "no key PATCH");
    assert!(
        rig.fake.state_actions(PROJECT, "automagik")[states.load(Ordering::SeqCst)..].is_empty(),
        "no restart"
    );
    let instance = rig.get(&path).expect("the instance");
    assert!(instance["config"].get("raw.lxc").is_none(), "{instance}");
    assert!(!rig.service_config("automagik").no_new_privileges);
    assert_eq!(instance["status"], "Stopped");
    assert!(
        !arca::boot_unsettled::unsettled(&rig.cfg, &EntryId("service-automagik".into())),
        "nothing was written, so its boot is as before"
    );
}
