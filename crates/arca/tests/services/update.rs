//! `service_update` against a fake Incus: a running service moves to a new digest, and a failure of the health check
//! or of the rebuild puts the old version back. Every value is synthetic.
use super::*;
use arca::handlers::{UpdateOptions, service_handlers_updating};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

#[path = "update_template.rs"]
mod with_template;

const NEW: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

#[test]
fn container_options_update_and_rollback_preserve_the_recorded_nic_and_root() {
    for healthy in [true, false] {
        let up = Arc::new(AtomicBool::new(healthy));
        let rig = bare_node(&up, None);
        let mut template = app_template();
        template["portIsolation"] = json!(true);
        template["rootSize"] = json!("30GiB");
        rig.template("app", template);
        rig.call(
            "service_create",
            json!({ "name": "app", "template": "app" }),
        )
        .expect("create");
        let before = instance(&rig)["devices"].clone();
        assert_eq!(before["eth0"]["security.port_isolation"], "true");
        assert_eq!(before["root"]["size"], "30GiB");
        // An image-only update keeps the record even if the installed template changes.
        rig.template("app", app_template());
        let result = update(
            &rig,
            json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
        );
        if healthy {
            assert_eq!(result.expect("updated")["updated"], true);
        } else {
            assert_eq!(refusal_words(result).0, "rolled_back");
        }
        assert_eq!(instance(&rig)["devices"], before);
        let record = serde_json::to_value(rig.service_config("app")).unwrap();
        assert_eq!(record["portIsolation"], true);
        assert_eq!(record["rootSize"], "30GiB");
    }
}

fn app_template() -> Value {
    json!({
        "name": "app",
        "kind": "oci",
        "image": "registry.example/app",
        "digest": DIGEST,
        "ports": [8080],
        "data": { "path": "/data", "uid": 1000, "gid": 1000 },
        "lan": { "port": 8080 },
        "env": {},
        "publishable": false
    })
}

/// A rig with the service `app` running, a project that allows snapshots, and a health check that answers as `up` says.
fn rig(up: &Arc<AtomicBool>) -> Rig {
    let rig = bare_rig(up);
    let path = format!("/1.0/projects/{PROJECT}");
    let mut config = rig.get(&path).expect("the project")["config"].clone();
    config["restricted.snapshots"] = json!("allow");
    rig.edit("PATCH", &path, json!({ "config": config }));
    rig
}

/// The same, in a project as Arca makes it: restricted, so Incus refuses a snapshot there.
fn bare_rig(up: &Arc<AtomicBool>) -> Rig {
    let rig = bare_node(up, None);
    rig.template("app", app_template());
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create");
    rig
}

/// A node with no service yet, whose update handler answers its health check as `up` says. `key` is the owner's.
fn bare_node(up: &Arc<AtomicBool>, key: Option<&common::SkKey>) -> Rig {
    node_with(up, key, vec![])
}

/// The same, with `instances` already in Incus.
fn node_with(up: &Arc<AtomicBool>, key: Option<&common::SkKey>, instances: Vec<Value>) -> Rig {
    let mut rig = Rig::with_key(
        FakeState {
            server: json!({}),
            projects: vec![],
            instances,
            networks: vec![],
            pools: vec![("pool1".into(), json!({}))],
        },
        vec![PROJECT.to_string()],
        Some("192.0.2.0/24"),
        key,
    );
    let answers = Arc::clone(up);
    rig.handlers = service_handlers_updating(
        rig.kernel.clone(),
        Arc::new(|| NOW),
        rig.cfg.clone(),
        None,
        UpdateOptions {
            probe: Arc::new(move |_, _, _, _, _| answers.load(Ordering::SeqCst)),
            pace: Duration::from_millis(10),
        },
    )
    .into_iter()
    .collect();
    rig
}

/// The node's handlers again, with `clock` and `probe` of the test's own.
fn handlers_with(
    rig: &mut Rig,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    probe: arca::handlers::UpdateProbe,
) {
    rig.handlers = service_handlers_updating(
        rig.kernel.clone(),
        clock,
        rig.cfg.clone(),
        None,
        UpdateOptions {
            probe,
            pace: Duration::from_millis(10),
        },
    )
    .into_iter()
    .collect();
}

fn update(rig: &Rig, args: Value) -> Result<Value, CallError> {
    rig.call("service_update", args)
}

fn instance(rig: &Rig) -> Value {
    rig.get(&format!("/1.0/instances/app?project={PROJECT}"))
        .expect("instance")
}

fn alias_of_record(rig: &Rig) -> String {
    alias_of(rig, "app")
}

fn alias_of(rig: &Rig, service: &str) -> String {
    let record = rig
        .entries()
        .into_iter()
        .find(|entry| entry.id.0 == format!("service-{service}"))
        .expect("the record");
    record.config["source"]["alias"]
        .as_str()
        .expect("alias")
        .to_string()
}

/// The steps of the journal, in order, with whether each went well.
fn journal(rig: &Rig) -> Vec<(String, bool)> {
    fs::read_to_string(rig.dir.join("service-updates.jsonl"))
        .expect("the journal")
        .lines()
        .map(|line| {
            let row: Value = serde_json::from_str(line).expect("a JSON line");
            (
                row["step"].as_str().expect("step").to_string(),
                row["ok"].as_bool().expect("ok"),
            )
        })
        .collect()
}

const APP_SNAPSHOTS: &str = "/1.0/instances/app/snapshots?project=arcak-svc";

fn assert_snapshots_refuse_update(names: &[&str]) {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    for name in names {
        rig.edit("POST", APP_SNAPSHOTS, json!({ "name": name }));
    }
    let before = rig.fake.requests().len();
    let (_, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    for name in names {
        assert!(message.contains(name), "{message}");
    }
    assert!(message.contains("Nothing was changed"), "{message}");
    assert!(message.contains("separate plan"), "{message}");
    assert!(message.contains("owner's passkey card"), "{message}");
    let requests = rig.fake.requests();
    assert!(requests[before..].iter().all(|r| r.method == "GET"));
    assert!(requests[before..].iter().any(|r| r.path == APP_SNAPSHOTS));
    assert!(!rig.dir.join("service-updates.jsonl").exists());
}

#[test]
fn an_instance_with_one_snapshot_is_refused_before_any_write() {
    assert_snapshots_refuse_update(&["before-change"]);
}

#[test]
fn an_instance_with_two_snapshots_is_refused_before_any_write() {
    assert_snapshots_refuse_update(&["before-change", "other-copy"]);
}

#[test]
fn an_unreadable_snapshot_list_stops_the_update_before_any_write() {
    let rig = bare_rig(&Arc::new(AtomicBool::new(true)));
    rig.fake.fail_reads(APP_SNAPSHOTS, 1, 503);
    let before = rig.fake.requests().len();
    let (_, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert!(message.contains("could not read"), "{message}");
    assert!(message.contains("snapshots"), "{message}");
    assert!(message.contains("Nothing was changed"), "{message}");
    assert!(
        rig.fake.requests()[before..]
            .iter()
            .all(|r| r.method == "GET")
    );
    assert!(!rig.dir.join("service-updates.jsonl").exists());
}

#[test]
fn incus_fails_the_rebuild_operation_when_the_root_has_a_snapshot() {
    let rig = rig(&Arc::new(AtomicBool::new(true)));
    let changer = arca_incus::StateChanger::new(
        rig.fake.socket().to_path_buf(),
        arca_incus::ProjectFamily::new([PROJECT], std::iter::empty::<&str>()).unwrap(),
    );
    let seen = changer.read(PROJECT, "app").unwrap();
    let stopped = changer
        .change(&seen, arca_incus::StateAction::Stop)
        .unwrap();
    changer
        .snapshot_instance(&stopped, "before-change")
        .unwrap();

    let before = rig.fake.requests().len();
    let result = changer.rebuild_from_registry(&stopped, &rig.service_config("app").source, None);
    assert!(matches!(
        result,
        Err(arca_incus::IncusError::Status { message, .. })
            if message == "Cannot remove an instance volume that has snapshots"
    ));
    let requests = rig.fake.requests();
    assert!(
        requests[before..]
            .iter()
            .any(|r| { r.method == "POST" && r.path.contains("/rebuild?") && r.status == 202 })
    );
    assert!(rig.fake.rebuilds(PROJECT, "app").is_empty());
}

#[test]
fn an_update_rebuilds_from_the_new_digest_keeps_the_data_and_records_the_digest() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    rig.call(
        "service_labels_set",
        json!({"name":"app", "labels":{"hold":"true", "empty":""}}),
    )
    .unwrap();
    let before = instance(&rig);
    let identity = rig
        .entries()
        .iter()
        .find(|e| e.id.0 == "service-app")
        .unwrap()
        .config["id"]
        .clone();
    assert!(identity.as_str().is_some_and(|id| id.starts_with("svc_")));

    let done = update(&rig, json!({ "name": "app", "digest": NEW })).expect("update");
    assert_eq!(done["updated"], true);
    assert_eq!(done["digest"], NEW);
    assert_eq!(
        rig.entries()
            .iter()
            .find(|e| e.id.0 == "service-app")
            .unwrap()
            .config["id"],
        identity
    );
    let persisted: Value =
        serde_json::from_slice(&fs::read(rig.dir.join(arca::desired_store::STATE_FILE)).unwrap())
            .unwrap();
    assert_eq!(
        persisted["current"]["document"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == "service-app")
            .unwrap()["config"]["id"],
        identity
    );
    assert_eq!(done["snapshot"], Value::Null);

    // The root was rebuilt once from the registry, and the instance runs again with what the rebuild keeps.
    assert_eq!(rig.fake.rebuilds(PROJECT, "app"), vec!["registry"]);
    assert!(rig.fake.restores(PROJECT, "app").is_empty());
    let after = instance(&rig);
    assert_eq!(
        after["config"]["user.arca.labels"],
        before["config"]["user.arca.labels"]
    );
    assert_eq!(
        rig.call("service_status", json!({"name":"app"})).unwrap()["labels"],
        json!({"hold":"true", "empty":""})
    );
    assert_eq!(after["status"], "Running");
    assert_eq!(after["devices"]["data"], before["devices"]["data"]);
    assert_eq!(after["devices"]["eth0"], before["devices"]["eth0"]);
    assert_eq!(
        after["config"]["volatile.uuid"],
        before["config"]["volatile.uuid"]
    );
    assert_eq!(rig.get(APP_SNAPSHOTS), Some(json!([])));

    // The record names the new digest, so a restart keeps it, and the status says the service runs it.
    assert_eq!(alias_of_record(&rig), format!("app@{NEW}"));
    let status = rig
        .call("service_status", json!({ "name": "app" }))
        .expect("status");
    assert_eq!(
        status["update"]["pin"],
        format!("registry.example/app@{NEW}")
    );
    assert_eq!(status["state"], "running");

    // Every step is in the journal, in order.
    let steps: Vec<String> = journal(&rig).into_iter().map(|(step, _)| step).collect();
    assert_eq!(
        steps,
        [
            "begin",
            "stop",
            "rebuild",
            "empty /run",
            "start",
            "health",
            "record",
            "end"
        ]
    );

    // Asking for the digest it runs now changes nothing.
    let again = update(&rig, json!({ "name": "app", "digest": NEW })).expect("again");
    assert_eq!(again["updated"], false);
    assert_eq!(rig.fake.rebuilds(PROJECT, "app").len(), 1);
}

#[test]
fn a_port_that_never_answers_rolls_the_update_back_to_the_old_digest() {
    let up = Arc::new(AtomicBool::new(false));
    let rig = rig(&up);
    let old = alias_of_record(&rig);

    let refusal = update(
        &rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    )
    .expect_err("the port never answers");
    let CallError::Refused { code, message } = refusal else {
        panic!("a refusal");
    };
    assert_eq!(code, "rolled_back");
    assert!(message.contains("rolled back"), "{message}");
    assert!(message.contains("health check"), "{message}");

    assert_eq!(
        rig.fake.rebuilds(PROJECT, "app"),
        vec!["registry", "registry"]
    );
    assert!(rig.fake.restores(PROJECT, "app").is_empty());
    assert_eq!(instance(&rig)["status"], "Running");
    assert_eq!(
        alias_of_record(&rig),
        old,
        "the record keeps the old digest"
    );
    let steps = journal(&rig);
    assert!(steps.contains(&("health check".to_string(), false)));
    assert!(steps.contains(&("rebuild back".to_string(), true)));
    assert_eq!(steps.last(), Some(&("end".to_string(), false)));
}

/// Round 10 (Astra #1): the forward rebuild's POST was sent and its operation failed, and the old image cannot be
/// fetched for the rollback either. Incus may have put the new root in place before its operation failed, so the old
/// root is never assumed left as it was: the rollback fails, nothing is started as the old version, and the record
/// keeps the old image it named.
#[test]
fn a_rebuild_that_fails_to_fetch_its_image_fails_its_rollback_and_starts_nothing() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let old = alias_of_record(&rig);
    rig.fake.refuse_rebuild(PROJECT, "app");

    let refusal =
        update(&rig, json!({ "name": "app", "digest": NEW })).expect_err("the rebuild fails");
    let CallError::Refused { code, message } = refusal else {
        panic!("a refusal");
    };
    assert_eq!(code, "rollback_failed", "{message}");
    assert!(message.contains("NOT rolled back"), "{message}");
    assert!(message.contains("rebuild back failed"), "{message}");

    assert!(rig.fake.rebuilds(PROJECT, "app").is_empty());
    assert!(rig.fake.restores(PROJECT, "app").is_empty());
    assert!(journal(&rig).contains(&("rebuild back".to_string(), false)));
    assert_eq!(instance(&rig)["status"], "Stopped");
    assert_eq!(alias_of_record(&rig), old);
}

#[test]
fn a_call_that_cannot_run_changes_nothing() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let before = instance(&rig);

    for (args, wanted) in [
        (json!({ "name": "app", "digest": "sha256:short" }), "digest"),
        (
            json!({ "name": "app", "digest": NEW, "timeoutSeconds": 0 }),
            "timeoutSeconds",
        ),
        (
            json!({ "name": "app", "digest": NEW, "force": true }),
            "force",
        ),
    ] {
        let CallError::Invalid(message) = update(&rig, args).expect_err("invalid") else {
            panic!("an invalid call");
        };
        assert!(message.contains(wanted), "{message}");
    }
    let CallError::Refused { code, .. } =
        update(&rig, json!({ "name": "nobody", "digest": NEW })).expect_err("not found")
    else {
        panic!("a refusal");
    };
    assert_eq!(code, "not_found");
    let viewer = rig.handlers["service_update"].call(
        json!({ "name": "app", "digest": NEW }),
        &Caller {
            token_id: "viewer".into(),
            scope: Scope::Viewer,
            tools: None,
            limits: Default::default(),
        },
    );
    assert!(matches!(viewer, Err(CallError::Forbidden { .. })));

    assert!(rig.fake.rebuilds(PROJECT, "app").is_empty());
    assert_eq!(instance(&rig), before);
    assert!(!rig.dir.join("service-updates.jsonl").exists());
}

#[test]
fn a_project_that_forbids_snapshots_is_rolled_back_by_a_rebuild_from_the_old_digest() {
    let up = Arc::new(AtomicBool::new(false));
    let rig = bare_rig(&up);
    let old = alias_of_record(&rig);

    let refusal = update(
        &rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    )
    .expect_err("the port never answers");
    let CallError::Refused { code, message } = refusal else {
        panic!("a refusal");
    };
    assert_eq!(code, "rolled_back");
    assert!(message.contains("rolled back"), "{message}");
    // No snapshot to restore: the root was rebuilt from the new digest and then from the old one.
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "app"),
        vec!["registry", "registry"]
    );
    assert!(rig.fake.restores(PROJECT, "app").is_empty());
    assert_eq!(instance(&rig)["status"], "Running");
    assert_eq!(alias_of_record(&rig), old);

    up.store(true, Ordering::SeqCst);
    let done = update(&rig, json!({ "name": "app", "digest": NEW })).expect("update");
    assert_eq!(done["updated"], true);
    assert_eq!(done["snapshot"], Value::Null);
}

#[test]
fn the_health_check_goes_through_the_host_port_proxy_on_loopback() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut rig = bare_rig(&Arc::new(AtomicBool::new(true)));
    let log = Arc::clone(&seen);
    rig.handlers = service_handlers_updating(
        rig.kernel.clone(),
        Arc::new(|| NOW),
        rig.cfg.clone(),
        None,
        UpdateOptions {
            probe: Arc::new(move |address, port, forwarded, _, _| {
                log.lock()
                    .unwrap()
                    .push((address.to_string(), port, forwarded));
                true
            }),
            pace: Duration::from_millis(10),
        },
    )
    .into_iter()
    .collect();
    let done = update(&rig, json!({ "name": "app", "digest": NEW })).expect("update");
    assert!(
        done["message"]
            .as_str()
            .unwrap()
            .ends_with("port 8080 answered")
    );
    assert_eq!(
        *seen.lock().unwrap(),
        vec![("127.0.0.1".to_string(), 8080, true)],
        "the node's own loopback and the proxy's port, never the service's address"
    );
}

#[test]
fn an_update_without_a_named_or_reachable_port_only_checks_that_the_instance_keeps_running() {
    let mut rig = bare_node(&Arc::new(AtomicBool::new(false)), None);
    let mut template = app_template();
    template.as_object_mut().unwrap().remove("lan");
    rig.template("app", template);
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create");
    handlers_with(
        &mut rig,
        Arc::new(|| NOW),
        Arc::new(|_, _, _, _, _| panic!("there is no port to probe")),
    );

    let done = update(
        &rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    )
    .expect("running is healthy");
    assert_eq!(done["updated"], true);
    assert!(
        done["message"]
            .as_str()
            .unwrap()
            .ends_with("kept running for 1 s")
    );
    let rows = fs::read_to_string(rig.dir.join("service-updates.jsonl")).unwrap();
    let health = rows
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|row| row["step"] == "health")
        .unwrap();
    assert_eq!(health["detail"], json!({ "runningSeconds": 1 }));
}

#[test]
fn a_named_port_is_checked_after_start_and_its_failure_restores_the_image_and_acl() {
    let mut rig = bare_node(&Arc::new(AtomicBool::new(false)), None);
    let mut template = app_template();
    template.as_object_mut().unwrap().remove("lan");
    rig.template("app", template.clone());
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create without a health port");
    let old = alias_of_record(&rig);
    let config = rig.service_config("app");
    let acl_path = format!("/1.0/network-acls/{}?project=default", config.acl());
    let before = rig.get(&acl_path).expect("ACL")["ingress"].clone();

    template["health"] = json!({ "port": 9090 });
    rig.template("app", template);
    let read = arca_incus::UnixIncus::new(rig.cfg.incus.socket.clone());
    let healthy = Arc::new(AtomicBool::new(false));
    let answers = healthy.clone();
    let checks = Arc::new(AtomicU64::new(0));
    let seen = checks.clone();
    let path = acl_path.clone();
    handlers_with(
        &mut rig,
        Arc::new(|| NOW),
        Arc::new(move |address, port, forwarded, http_path, remaining| {
            assert_eq!(
                (address, port, forwarded, http_path),
                (config.ipv4.as_str(), 9090, false, None)
            );
            assert!(remaining <= Duration::from_secs(1));
            let acl = read.get(&path).expect("the service ACL");
            assert_eq!(
                acl["ingress"][0]["source"],
                format!("{}/32", config.gateway)
            );
            assert_eq!(acl["ingress"][0]["destination_port"], "9090");
            let instance = read
                .get(&format!("/1.0/instances/app?project={PROJECT}"))
                .unwrap();
            assert_eq!(instance["status"], "Running");
            seen.fetch_add(1, Ordering::SeqCst);
            answers.load(Ordering::SeqCst)
        }),
    );
    let args = json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 });
    let (code, message) = refusal_words(update(&rig, args.clone()));
    assert_eq!(code, "rolled_back");
    assert!(
        message.contains("port 9090 did not answer within 1 s"),
        "{message}"
    );
    assert!(checks.load(Ordering::SeqCst) > 0);
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "app"),
        vec!["registry", "registry"]
    );
    assert_eq!(alias_of_record(&rig), old);
    assert_eq!(instance(&rig)["status"], "Running");
    assert!(rig.service_config("app").health.is_none());
    assert_eq!(rig.get(&acl_path).unwrap()["ingress"], before);

    healthy.store(true, Ordering::SeqCst);
    let done = update(&rig, args).expect("the same image is accepted when it serves");
    assert!(
        done["message"]
            .as_str()
            .unwrap()
            .ends_with("port 9090 answered")
    );
    assert_eq!(alias_of_record(&rig), format!("app@{NEW}"));
}

#[test]
fn a_service_never_started_is_refused_before_anything_is_changed() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_rig(&up);
    rig.call(
        "service_create",
        json!({ "name": "idle", "template": "app", "start": false }),
    )
    .expect("create stopped");
    let CallError::Refused { message, .. } =
        update(&rig, json!({ "name": "idle", "digest": NEW })).expect_err("never started")
    else {
        panic!("a refusal");
    };
    assert!(message.contains("never been started"), "{message}");
    assert!(rig.fake.rebuilds(PROJECT, "idle").is_empty());
}

/// Round 10 (Astra #1): the forward rebuild's operation fails terminally (Incus's own `Status`) after its POST was
/// sent, and the registry does not give the old image back for the rollback. The old root is never told as left in
/// place, `rootKept` is false, the instance is not started as the old version running again, and the mark stays.
#[test]
fn a_terminally_failed_forward_rebuild_whose_old_image_cannot_be_fetched_is_never_the_old_root() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_rig(&up);
    rig.fake.refuse_rebuild(PROJECT, "app");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let CallError::Refused { code, message } =
        update(&rig, json!({ "name": "app", "digest": NEW })).expect_err("rebuild fails")
    else {
        panic!("a refusal");
    };
    assert_eq!(code, "rollback_failed", "{message}");
    assert!(!message.contains("left as it was"), "{message}");
    assert!(!message.contains("old root was left"), "{message}");
    assert!(!message.contains("running again"), "{message}");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["stop".to_string()],
        "the forward stop only: nothing is started as the old version"
    );
    assert_eq!(instance(&rig)["status"], "Stopped");
    let end = journal_step(&rig, "end");
    assert_eq!(end["detail"]["rootKept"], false, "{end}");
    assert_eq!(end["detail"]["rolledBack"], false, "{end}");
    assert!(unsettled(&rig), "a rollback that failed keeps the mark");
}

/// The three shipped templates that name a data volume, as synthetic data: the same ports, the same data paths.
fn shipped_shapes() -> Vec<Value> {
    let shape = |name: &str, ports: Value, path: &str, extra: Value| {
        let mut template = json!({
            "name": name,
            "kind": "oci",
            "image": format!("registry.example/{name}"),
            "digest": DIGEST,
            "ports": ports,
            "data": { "path": path, "uid": 1000, "gid": 1000, "size": "10GiB" },
            "env": {},
            "publishable": false
        });
        for (key, value) in extra.as_object().into_iter().flatten() {
            template[key] = value.clone();
        }
        template
    };
    vec![
        shape(
            "postgres-autopg",
            json!([5432]),
            "/var/lib/autopg/data",
            json!({}),
        ),
        shape("nats", json!([4222]), "/data", json!({})),
        shape(
            "omni-api",
            json!([8882]),
            "/app/data",
            json!({ "droiddPort": 8882 }),
        ),
    ]
}

fn without_data(template: &Value) -> Value {
    let mut template = template.clone();
    template.as_object_mut().expect("an object").remove("data");
    template
}

fn instance_named(rig: &Rig, service: &str) -> Value {
    rig.get(&format!("/1.0/instances/{service}?project={PROJECT}"))
        .expect("instance")
}

/// A node holding `service`, made from `template` before the template named a data volume: it keeps its data on its
/// root disk. The template installed now declares the volume.
fn old_style_rig(template: &Value, service: &str, key: Option<&common::SkKey>) -> Rig {
    let rig = bare_node(&Arc::new(AtomicBool::new(true)), key);
    let name = template["name"].as_str().expect("a name");
    rig.template(name, without_data(template));
    rig.call(
        "service_create",
        json!({ "name": service, "template": name }),
    )
    .expect("create");
    assert!(
        instance_named(&rig, service)["devices"]
            .get("data")
            .is_none(),
        "an old-style service has no data volume"
    );
    rig.template(name, template.clone());
    rig
}

/// A node holding `service` made from `template` as it stands.
fn rig_with(template: &Value, service: &str, key: Option<&common::SkKey>) -> Rig {
    let rig = bare_node(&Arc::new(AtomicBool::new(true)), key);
    rig.template(template["name"].as_str().expect("a name"), template.clone());
    rig.call(
        "service_create",
        json!({ "name": service, "template": template["name"] }),
    )
    .expect("create");
    rig
}

fn refusal_words(result: Result<Value, CallError>) -> (String, String) {
    match result.expect_err("a refusal") {
        CallError::Refused { code, message } => (code, message),
        other => panic!("a refusal was expected, got {other:?}"),
    }
}

fn plan_handlers(rig: &Rig) -> HashMap<&'static str, Arc<dyn ToolHandler>> {
    arca::handlers::plan_handlers_served(
        rig.kernel.clone(),
        Arc::new(|| NOW),
        None,
        None,
        None,
        None,
        arca::handlers::ActionSlot::default(),
        Some(rig.cfg.clone()),
    )
    .into_iter()
    .collect()
}

/// `action_propose` for a `service_update`.
fn propose_update(rig: &Rig, args: Value) -> Result<Value, CallError> {
    plan_handlers(rig)["action_propose"].call(
        json!({ "action": "service_update", "args": args }),
        &doctor(),
    )
}

/// The owner approves the proposal `id`, and the approved action runs through the node's own handlers.
fn approve_and_run(
    rig: &Rig,
    key: &common::SkKey,
    id: &str,
    digest: &str,
) -> Result<Value, CallError> {
    let statement = arca::handlers::action_statement(
        "node1",
        id,
        "service_update",
        digest,
        NOW,
        &"5".repeat(32),
    )
    .expect("the statement");
    let approval = common::approve_statement(key, &statement);
    let approved = {
        let mut kernel = rig.kernel.lock().expect("kernel");
        arca::handlers::approve_action(
            &mut kernel,
            &json!({ "plan": id, "approval": approval }),
            NOW,
        )
        .expect("the owner's approval verifies")
    };
    arca::handlers::ActionExecutor::new(
        rig.handlers
            .iter()
            .map(|(verb, handler)| (*verb, Arc::clone(handler))),
    )
    .run(&approved.action, &approved.args, &approved.grant)
}

#[test]
fn a_service_that_keeps_its_data_inside_the_container_is_refused_before_any_write() {
    for template in shipped_shapes() {
        let name = template["name"].as_str().expect("a name").to_string();
        let service = format!("old-{name}");
        let rig = old_style_rig(&template, &service, None);
        let before = instance_named(&rig, &service);
        let record = alias_of(&rig, &service);
        let writes = rig.fake.writes().len();

        let (code, message) = refusal_words(update(
            &rig,
            json!({ "name": service, "digest": NEW, "timeoutSeconds": 1 }),
        ));
        assert_eq!(code, "refused", "{name}");
        for wanted in [
            "would erase the service's data",
            "keeps its data inside the container",
            service.as_str(),
            name.as_str(),
            "eraseData",
            "Nothing was changed",
        ] {
            assert!(message.contains(wanted), "{name}: {wanted}: {message}");
        }

        // Nothing was written: not to Incus, not to the journal, not to the record.
        assert_eq!(rig.fake.writes().len(), writes, "{name}");
        assert!(rig.fake.rebuilds(PROJECT, &service).is_empty(), "{name}");
        assert_eq!(instance_named(&rig, &service), before, "{name}");
        assert_eq!(alias_of(&rig, &service), record, "{name}");
        assert!(!rig.dir.join("service-updates.jsonl").exists(), "{name}");
    }
}

#[test]
fn a_proposed_update_of_such_a_service_is_refused_when_it_is_made_and_leaves_no_card() {
    let template = shipped_shapes().remove(0);
    let rig = old_style_rig(&template, "old-db", None);
    let writes = rig.fake.writes().len();

    let (_, message) = refusal_words(propose_update(
        &rig,
        json!({ "name": "old-db", "digest": NEW }),
    ));
    assert!(
        message.contains("would erase the service's data"),
        "{message}"
    );
    assert!(message.contains("postgres-autopg"), "{message}");
    assert_eq!(
        rig.kernel
            .lock()
            .expect("kernel")
            .action_proposals()
            .iter()
            .count(),
        0,
        "no card was recorded"
    );
    assert_eq!(rig.fake.writes().len(), writes);
}

#[test]
fn an_approved_update_of_such_a_service_is_refused_when_it_runs_and_writes_nothing() {
    let key = common::SkKey::from_seed(11);
    let template = shipped_shapes().remove(1);
    let rig = old_style_rig(&template, "old-nats", Some(&key));
    // A card made before the node refused it when proposed.
    let proposal = rig
        .kernel
        .lock()
        .expect("kernel")
        .propose_action(
            arca::action_proposal::ActionKind::ServiceUpdate,
            json!({ "name": "old-nats", "digest": NEW }),
            NOW,
            None,
        )
        .expect("the proposal");
    let writes = rig.fake.writes().len();

    let (_, message) = refusal_words(approve_and_run(
        &rig,
        &key,
        &proposal.id,
        &proposal.args_digest,
    ));
    assert!(
        message.contains("would erase the service's data"),
        "{message}"
    );
    assert_eq!(rig.fake.writes().len(), writes);
    assert!(rig.fake.rebuilds(PROJECT, "old-nats").is_empty());
}

#[test]
fn erase_data_is_refused_without_the_owners_approval_before_any_write() {
    let template = shipped_shapes().remove(2);
    let rig = old_style_rig(&template, "old-omni", None);
    let writes = rig.fake.writes().len();

    let (_, message) = refusal_words(update(
        &rig,
        json!({ "name": "old-omni", "digest": NEW, "eraseData": true }),
    ));
    assert!(message.contains("owner's approval"), "{message}");
    assert!(message.contains("Nothing was changed"), "{message}");
    assert_eq!(rig.fake.writes().len(), writes);
    assert!(rig.fake.rebuilds(PROJECT, "old-omni").is_empty());
    assert!(!rig.dir.join("service-updates.jsonl").exists());

    // A grant that is not one is no approval either.
    let (_, message) = refusal_words(update(
        &rig,
        json!({ "name": "old-omni", "digest": NEW, "eraseData": true, "approval": "forged" }),
    ));
    assert!(message.contains("owner's approval"), "{message}");
    assert_eq!(rig.fake.writes().len(), writes);
}

#[test]
fn an_approved_erase_data_update_runs_and_its_card_says_in_words_that_it_erases_the_data() {
    let key = common::SkKey::from_seed(12);
    for template in shipped_shapes() {
        let name = template["name"].as_str().expect("a name").to_string();
        let service = format!("old-{name}");
        let rig = old_style_rig(&template, &service, Some(&key));
        let args = json!({
            "name": service, "digest": NEW, "timeoutSeconds": 1, "eraseData": true
        });

        let proposed = propose_update(&rig, args.clone()).expect("the proposal is recorded");
        assert!(
            proposed["summary"]
                .as_str()
                .expect("a summary")
                .contains("ERASE ALL OF ITS DATA"),
            "{name}: {proposed}"
        );
        assert!(
            proposed["details"]
                .as_array()
                .expect("details")
                .contains(&json!({
                    "label": "Erase data",
                    "value": arca::action_proposal::ERASE_DATA_WORDS
                })),
            "{name}: {proposed}"
        );
        assert!(
            proposed["undo"]
                .as_str()
                .expect("undo")
                .contains("cannot be undone"),
            "{name}: {proposed}"
        );
        assert!(
            rig.fake.rebuilds(PROJECT, &service).is_empty(),
            "nothing runs until it is approved"
        );

        let id = proposed["id"].as_str().expect("an id");
        let digest = proposed["argsDigest"].as_str().expect("a digest");
        let done = approve_and_run(&rig, &key, id, digest).expect("the approved update runs");
        assert_eq!(done["updated"], true, "{name}: {done}");
        // The journal's first line says the update ran with eraseData.
        let journal_text =
            fs::read_to_string(rig.dir.join("service-updates.jsonl")).expect("the journal");
        let begin: Value = serde_json::from_str(journal_text.lines().next().expect("a line"))
            .expect("a JSON line");
        assert_eq!(begin["step"], "begin");
        assert_eq!(begin["detail"]["eraseData"], true, "{name}");
        assert_eq!(
            rig.fake.rebuilds(PROJECT, &service),
            vec!["registry"],
            "{name}"
        );
        assert_eq!(alias_of(&rig, &service), format!("{name}@{NEW}"));
    }
}

#[test]
fn a_service_that_has_its_data_volume_updates_as_before() {
    for template in shipped_shapes() {
        let name = template["name"].as_str().expect("a name").to_string();
        let service = format!("kept-{name}");
        let rig = rig_with(&template, &service, None);
        let before = instance_named(&rig, &service);
        assert!(before["devices"].get("data").is_some(), "{name}");

        let done = update(
            &rig,
            json!({ "name": service, "digest": NEW, "timeoutSeconds": 1 }),
        )
        .expect("the update runs");
        assert_eq!(done["updated"], true, "{name}: {done}");
        assert_eq!(
            rig.fake.rebuilds(PROJECT, &service),
            vec!["registry"],
            "{name}"
        );
        assert_eq!(
            instance_named(&rig, &service)["devices"]["data"],
            before["devices"]["data"],
            "{name}: the volume is kept"
        );

        // Its proposal is made as before, with no word of erasing.
        let proposed = propose_update(
            &rig,
            json!({ "name": service, "digest": format!("sha256:{}", "3".repeat(64)) }),
        )
        .expect("the proposal is recorded");
        assert!(
            !proposed["summary"]
                .as_str()
                .expect("summary")
                .contains("ERASE")
        );
        assert!(
            !proposed["details"]
                .as_array()
                .expect("details")
                .iter()
                .any(|row| row["label"] == "Erase data")
        );
    }
}

#[test]
fn a_template_that_declares_no_data_volume_updates_as_before() {
    for template in shipped_shapes() {
        // A name this build does not ship: the shipped template of the same name would declare a volume.
        let mut template = without_data(&template);
        let name = format!("{}-plain", template["name"].as_str().expect("a name"));
        template["name"] = json!(name);
        let service = format!("plain-{name}");
        let rig = rig_with(&template, &service, None);

        let done = update(
            &rig,
            json!({ "name": service, "digest": NEW, "timeoutSeconds": 1 }),
        )
        .expect("the update runs");
        assert_eq!(done["updated"], true, "{name}: {done}");
        assert_eq!(
            rig.fake.rebuilds(PROJECT, &service),
            vec!["registry"],
            "{name}"
        );
        propose_update(
            &rig,
            json!({ "name": service, "digest": format!("sha256:{}", "3".repeat(64)) }),
        )
        .expect("the proposal is recorded");
    }
}

/// A node whose installed template is still the old file, without `data`: stale, never brought up to date, or
/// edited. The services made from it keep their data on the root disk, and the template this build ships declares
/// the volume.
#[test]
fn a_stale_installed_template_does_not_hide_a_service_that_keeps_its_data_inside_the_container() {
    for template in shipped_shapes() {
        let name = template["name"].as_str().expect("a name").to_string();
        let service = format!("stale-{name}");
        // The template is installed without `data` and stays so.
        let rig = rig_with(&without_data(&template), &service, None);
        assert!(
            instance_named(&rig, &service)["devices"]
                .get("data")
                .is_none()
        );
        let writes = rig.fake.writes().len();

        let (_, message) = refusal_words(update(
            &rig,
            json!({ "name": service, "digest": NEW, "timeoutSeconds": 1 }),
        ));
        assert!(
            message.contains("would erase the service's data"),
            "{name}: {message}"
        );
        assert!(message.contains(&name), "{name}: {message}");
        assert_eq!(rig.fake.writes().len(), writes, "{name}");
        assert!(rig.fake.rebuilds(PROJECT, &service).is_empty(), "{name}");

        // Its proposal is refused too, and no card is recorded.
        refusal_words(propose_update(
            &rig,
            json!({ "name": service, "digest": NEW }),
        ));
        assert_eq!(
            rig.kernel
                .lock()
                .expect("kernel")
                .action_proposals()
                .iter()
                .count(),
            0,
            "{name}"
        );
    }
}

/// Round 15 (Astra HIGH #7, Neon MEDIUM #2): a service that keeps its data inside its container, whose root holds its
/// record's image and whose boot alone is in doubt. A plain retry at that digest restarts it and never rebuilds or erases
/// its root disk, so its card needs no eraseData and one that states it is refused. Once its root is in doubt, the run
/// rebuilds it, and the card needs eraseData again.
#[test]
fn a_boot_only_retry_card_needs_no_erase_data_and_refuses_it() {
    let template = shipped_shapes().remove(1);
    let old = old_style_rig(&template, "old-nats", None);
    let mark = |file: &str| {
        let path = old.dir.join(file);
        fs::write(
            &path,
            json!({ "version": 1, "entries": { "service-old-nats": true }, "unlisted": false })
                .to_string(),
        )
        .expect("the record");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("private");
    };
    mark(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    let plain = json!({ "name": "old-nats", "digest": DIGEST });
    let proposed = propose_update(&old, plain.clone()).expect("a card without eraseData");
    assert!(proposed["args"].get("eraseData").is_none(), "{proposed}");
    assert!(
        !proposed["summary"]
            .as_str()
            .expect("summary")
            .contains("ERASE"),
        "{proposed}"
    );
    let mut erase = plain.clone();
    erase["eraseData"] = json!(true);
    let refused = propose_update(&old, erase).expect_err("it erases nothing");
    assert!(
        format!("{refused:?}")
            .contains("eraseData: the update at the digest the service runs never rebuilds"),
        "{refused:?}"
    );
    mark(arca::boot_unsettled::IMAGE_UNSETTLED_FILE);
    let refused = propose_update(&old, plain).expect_err("the rebuild erases its data");
    assert!(
        format!("{refused:?}").contains("would erase the service's data"),
        "{refused:?}"
    );
}

/// Round 16 (Astra execution parity): an eraseData card made at the digest the service runs while its root was in doubt,
/// run once that root has settled. No rebuild happens then, so the card no longer says what would be done: it is
/// refused, and nothing is restarted, rebuilt or erased.
#[test]
fn an_erase_data_card_for_a_root_in_doubt_run_after_it_settled_is_refused() {
    let key = common::SkKey::from_seed(142);
    let template = shipped_shapes().remove(1);
    let old = old_style_rig(&template, "old-nats", Some(&key));
    let image = old.dir.join(arca::boot_unsettled::IMAGE_UNSETTLED_FILE);
    fs::write(
        &image,
        json!({ "version": 1, "entries": { "service-old-nats": true }, "unlisted": false })
            .to_string(),
    )
    .expect("the record");
    fs::set_permissions(&image, fs::Permissions::from_mode(0o600)).expect("private");
    let proposed = propose_update(
        &old,
        json!({ "name": "old-nats", "digest": DIGEST, "eraseData": true }),
    )
    .expect("a card that erases the data for the rebuild");
    assert_eq!(proposed["args"]["eraseData"], true, "{proposed}");
    // The root settles before the card runs.
    fs::write(
        &image,
        json!({ "version": 1, "entries": {}, "unlisted": false }).to_string(),
    )
    .expect("the record");
    let before = old.fake.state_actions(PROJECT, "old-nats").len();
    let writes = old.fake.writes().len();
    let id = proposed["id"].as_str().expect("an id");
    let digest = proposed["argsDigest"].as_str().expect("a digest");
    let refused =
        approve_and_run(&old, &key, id, digest).expect_err("no longer what the card says");
    assert!(
        format!("{refused:?}").contains("the card no longer says what would be done"),
        "{refused:?}"
    );
    assert!(
        old.fake.rebuilds(PROJECT, "old-nats").is_empty(),
        "no rebuild"
    );
    assert!(
        old.fake.state_actions(PROJECT, "old-nats")[before..].is_empty(),
        "no restart"
    );
    assert_eq!(old.fake.writes().len(), writes, "nothing written");
}

#[test]
fn a_card_says_the_data_is_erased_only_when_erase_data_is_set_and_the_service_has_no_volume() {
    let template = shipped_shapes().remove(1);
    let args = |service: &str| json!({ "name": service, "digest": NEW, "timeoutSeconds": 1, "eraseData": true });

    // A service that has its volume: the node leaves eraseData out, so the card does not claim an erasure.
    let kept = rig_with(&template, "kept-nats", None);
    let proposed = propose_update(&kept, args("kept-nats")).expect("the proposal is recorded");
    assert!(proposed["args"].get("eraseData").is_none(), "{proposed}");
    assert!(
        !proposed["summary"]
            .as_str()
            .expect("summary")
            .contains("ERASE")
    );
    assert!(
        !proposed["details"]
            .as_array()
            .expect("details")
            .iter()
            .any(|row| row["label"] == "Erase data")
    );
    assert!(!proposed["undo"].as_str().expect("undo").contains("erase"));

    // A service that keeps its data inside the container: the card says so, and that it cannot be undone.
    let old = old_style_rig(&template, "old-nats", None);
    let proposed = propose_update(&old, args("old-nats")).expect("the proposal is recorded");
    assert_eq!(proposed["args"]["eraseData"], true);
    assert!(
        proposed["summary"]
            .as_str()
            .expect("summary")
            .contains("ERASE ALL OF ITS DATA")
    );
    assert!(
        proposed["undo"]
            .as_str()
            .expect("undo")
            .contains("cannot be undone")
    );
    // A plain update of a service that has its volume says nothing of erasing, in its undo words either.
    let plain = propose_update(
        &kept,
        json!({ "name": "kept-nats", "digest": format!("sha256:{}", "3".repeat(64)) }),
    )
    .expect("the proposal is recorded");
    assert!(!plain["undo"].as_str().expect("undo").contains("erase"));
    assert!(
        !plain["undo"]
            .as_str()
            .expect("undo")
            .contains("data is gone")
    );
}

#[test]
fn a_follow_proposal_that_mixes_in_a_digest_or_erase_data_is_refused_when_it_is_made() {
    let template = shipped_shapes().remove(1);
    let rig = rig_with(&template, "kept-nats", None);
    for (args, wanted) in [
        (
            json!({ "name": "kept-nats", "follow": true, "eraseData": true }),
            "eraseData",
        ),
        (
            json!({ "name": "kept-nats", "follow": false, "digest": NEW }),
            "follow: give it alone",
        ),
    ] {
        let CallError::Invalid(message) = propose_update(&rig, args).expect_err("refused") else {
            panic!("an invalid proposal");
        };
        assert!(message.contains(wanted), "{message}");
    }
    assert_eq!(
        rig.kernel
            .lock()
            .expect("kernel")
            .action_proposals()
            .iter()
            .count(),
        0
    );
}

fn strict_app() -> Value {
    let mut strict = app_template();
    strict["noNewPrivileges"] = json!(true);
    strict
}

fn record_flag(rig: &Rig) -> bool {
    rig.service_config("app").no_new_privileges
}

#[test]
fn a_service_gains_and_drops_no_new_privileges_through_an_update_with_a_restart_and_its_data_in_place()
 {
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_rig(&up);
    let before = instance(&rig);
    assert!(before["config"].get("raw.lxc").is_none());
    // Nothing differs: the update to the digest it runs is the no-op it always was.
    let same = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect("same");
    assert_eq!(same["updated"], false);
    // The template now says the key, and the project is as Arca makes it: restricted, low-level config blocked.
    rig.template("app", strict_app());
    let refused = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect_err("refused");
    let message = format!("{refused:?}");
    assert!(
        message.contains("restricted.containers.lowlevel")
            && message.contains("Nothing was changed"),
        "{message}"
    );
    assert!(!record_flag(&rig), "the record was never saved");
    assert!(instance(&rig)["config"].get("raw.lxc").is_none());
    // A digest that also moves is its own update: refused, and nothing changed.
    rig.allow_low_level();
    let mixed = update(&rig, json!({ "name": "app", "digest": NEW })).expect_err("mixed");
    assert!(format!("{mixed:?}").contains("its own update"), "{mixed:?}");
    assert!(!record_flag(&rig));
    assert!(rig.fake.rebuilds(PROJECT, "app").is_empty());
    // Allowed, the same digest gains the key: a config write and a restart, no rebuild, the data where it was.
    let done = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect("gain");
    assert_eq!(done["updated"], true);
    assert_eq!(done["noNewPrivileges"], true);
    assert_eq!(done["restarted"], true);
    let verb = arca_api::verb("service_update").expect("the verb");
    arca_api::conforms(&(verb.result)(), &done).expect("the answer fits its schema");
    let after = instance(&rig);
    assert_eq!(after["config"]["raw.lxc"], "lxc.no_new_privs=1");
    assert!(record_flag(&rig));
    assert_eq!(after["status"], "Running");
    assert!(rig.fake.rebuilds(PROJECT, "app").is_empty(), "no rebuild");
    assert_eq!(after["devices"]["data"], before["devices"]["data"]);
    assert_eq!(
        after["config"]["volatile.uuid"],
        before["config"]["volatile.uuid"]
    );
    // It now matches the template: another update to the same digest is the no-op again.
    let again = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect("again");
    assert_eq!(again["updated"], false);
    // The template drops the key: the next update takes it away the same way.
    rig.template("app", app_template());
    let dropped = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect("drop");
    assert_eq!(dropped["noNewPrivileges"], false);
    assert!(instance(&rig)["config"].get("raw.lxc").is_none());
    assert!(!record_flag(&rig));
    assert_eq!(instance(&rig)["devices"]["data"], before["devices"]["data"]);
    let steps: Vec<String> = journal(&rig).into_iter().map(|(step, _)| step).collect();
    assert!(steps.contains(&"apply".to_string()) && steps.contains(&"restart".to_string()));
}

#[test]
fn a_no_new_privileges_write_the_node_cannot_apply_leaves_the_record_as_it_was() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_rig(&up);
    rig.template("app", strict_app());
    rig.allow_low_level();
    // Incus refuses the instance's config write after the node saved the record.
    rig.fake.set_reject_patch("/1.0/instances/app");
    let refused = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect_err("refused");
    let message = format!("{refused:?}");
    assert!(
        message.contains("not applied") && message.contains("record is as it was"),
        "{message}"
    );
    assert!(
        !record_flag(&rig),
        "the record claims nothing the instance lacks"
    );
    assert!(instance(&rig)["config"].get("raw.lxc").is_none());
    assert_eq!(instance(&rig)["status"], "Running");
}

#[test]
fn a_service_that_does_not_come_back_healthy_with_the_key_gets_the_old_setting_back() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_rig(&up);
    rig.template("app", strict_app());
    rig.allow_low_level();
    // The restart is the node's own; the service then does not answer, as an image that needs a setuid helper would not.
    up.store(false, Ordering::SeqCst);
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "rolled_back");
    assert!(
        message.contains("did not come back healthy with no-new-privileges on")
            && message.contains("The old setting is back"),
        "{message}"
    );
    assert!(!record_flag(&rig), "the record names the old setting");
    assert!(instance(&rig)["config"].get("raw.lxc").is_none());
    assert_eq!(instance(&rig)["status"], "Running");
    let steps: Vec<(String, bool)> = journal(&rig);
    assert!(steps.contains(&("health".to_string(), false)), "{steps:?}");
    // The answer of a key change that went well says the service was restarted and answered.
    up.store(true, Ordering::SeqCst);
    let done = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect("gain");
    assert!(
        done["message"]
            .as_str()
            .expect("message")
            .contains("interrupts it"),
        "{done}"
    );
}

#[test]
fn a_key_change_proposal_has_a_card_of_its_own_and_no_card_is_shown_for_what_the_run_would_refuse()
{
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_rig(&up);
    // The template and the service agree: no key can be proposed.
    let message = format!(
        "{:?}",
        propose_update(
            &rig,
            json!({ "name": "app", "digest": DIGEST, "noNewPrivileges": true })
        )
        .expect_err("refused")
    );
    assert!(
        message.contains("says what the service already has"),
        "{message}"
    );
    rig.template("app", strict_app());
    rig.allow_low_level();
    // A digest move while the key differs is refused when proposed, saying to do the key first.
    let message = format!(
        "{:?}",
        propose_update(&rig, json!({ "name": "app", "digest": NEW })).expect_err("refused")
    );
    assert!(message.contains("its own update"), "{message}");
    // The key's own proposal states no eraseData, and with it is refused: nothing is erased.
    let message = format!(
        "{:?}",
        propose_update(
            &rig,
            json!({ "name": "app", "digest": DIGEST, "eraseData": true })
        )
        .expect_err("refused")
    );
    assert!(message.contains("erases nothing"), "{message}");
    let proposed =
        propose_update(&rig, json!({ "name": "app", "digest": DIGEST })).expect("the proposal");
    let summary = proposed["summary"].as_str().expect("a summary");
    assert_eq!(
        summary,
        "Turn no-new-privileges on for the service app (restarting it if it runs)"
    );
    assert!(!summary.contains("ERASE"), "{proposed}");
    let details = proposed["details"].to_string();
    assert!(
        details.contains("restarted, which interrupts it")
            && details.contains("at its next start")
            && details.contains("puts the old setting back")
            && details.contains("nothing is erased"),
        "{details}"
    );
    assert!(!details.contains("Erase data"), "{details}");
    // On a stock project the proposal is refused, so the owner never approves a card the run refuses.
    let rig = bare_rig(&up);
    rig.template("app", strict_app());
    let message = format!(
        "{:?}",
        propose_update(&rig, json!({ "name": "app", "digest": DIGEST })).expect_err("refused")
    );
    assert!(
        message.contains("restricted.containers.lowlevel"),
        "{message}"
    );
}

#[test]
fn a_service_that_stops_under_the_key_is_started_again_with_the_old_setting() {
    let up = Arc::new(AtomicBool::new(false));
    let rig = bare_rig(&up);
    rig.template("app", strict_app());
    rig.allow_low_level();
    // The container exits as soon as it is restarted: Incus would refuse to restart it, so the rollback starts it.
    rig.fake.exit_after_start(PROJECT, "app", 1, "exited");
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "rolled_back");
    assert!(
        message.contains("The old setting is back") && !message.contains("could not be restarted"),
        "{message}"
    );
    assert!(!record_flag(&rig));
    assert!(instance(&rig)["config"].get("raw.lxc").is_none());
    // No state change was refused: a restart of the stopped instance would have been ("already stopped").
    let refused: Vec<String> = rig
        .fake
        .requests()
        .into_iter()
        .filter(|request| request.path.contains("/state") && request.status >= 400)
        .map(|request| request.path)
        .collect();
    assert!(refused.is_empty(), "{refused:?}");
}

/// Neon round 4 B2: the key's health check fails, the old setting is put back, and the restart onto it fails. The
/// instance may still run the boot it took with the key: the boot stays unsettled. A key change that went well leaves
/// it settled.
#[test]
fn a_key_rollback_that_cannot_restart_leaves_the_boot_unsettled() {
    let up = Arc::new(AtomicBool::new(true));
    let mut rig = bare_rig(&up);
    let unsettled =
        |rig: &Rig| arca::boot_unsettled::unsettled(&rig.cfg, &EntryId("service-app".into()));
    rig.template("app", strict_app());
    rig.allow_low_level();
    update(&rig, json!({ "name": "app", "digest": DIGEST })).expect("gain");
    assert!(record_flag(&rig));
    assert!(!unsettled(&rig), "restarted on the key and healthy");
    // The key goes, the service does not answer, and from then on Incus starts nothing.
    rig.template("app", app_template());
    let fake = Arc::clone(&rig.fake);
    handlers_with(
        &mut rig,
        Arc::new(|| NOW),
        Arc::new(move |_, _, _, _, _| {
            fake.refuse_start(PROJECT, "app");
            false
        }),
    );
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "rolled_back");
    assert!(
        message.contains("The old setting is back") && message.contains("could not be restarted"),
        "{message}"
    );
    assert!(record_flag(&rig), "the record names the old setting again");
    assert!(unsettled(&rig), "put back but not restarted on it");
    let end = fs::read_to_string(rig.dir.join("service-updates.jsonl"))
        .expect("the journal")
        .lines()
        .last()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .expect("an end");
    assert_eq!(end["step"], "end");
    assert_eq!(end["detail"]["restarted"], false, "{end}");
}

/// Astra round 5 #1: a stopped service that an ordinary `instance_start` starts after the key change read it stopped and
/// before the key is written boots the setting from before. The change succeeds, but the boot is not the config: the
/// mark stays. A service still positively stopped after the write leaves it as it was.
#[test]
fn a_stopped_service_started_while_its_key_changes_keeps_its_boot_unsettled() {
    let unsettled =
        |rig: &Rig| arca::boot_unsettled::unsettled(&rig.cfg, &EntryId("service-app".into()));
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let reads = |rig: &Rig| {
        rig.fake
            .requests()
            .iter()
            .filter(|request| request.method == "GET" && request.path.starts_with(&path))
            .count()
    };
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_rig(&up);
    rig.template("app", strict_app());
    rig.allow_low_level();
    // A frozen instance is refused at the key change's power read, so that call's reads end there.
    rig.fake.set_instance_status(PROJECT, "app", "Frozen");
    let before = reads(&rig);
    let refused = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect_err("frozen");
    assert!(
        format!("{refused:?}").contains("neither running nor stopped"),
        "{refused:?}"
    );
    let power_read = u32::try_from(reads(&rig) - before).expect("a count");
    // Stopped at that read; every read after it (the node's write, the read after the write) finds it started.
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    rig.fake.started_after_reads(PROJECT, "app", power_read);
    let done = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect("applied");
    assert_eq!(done["updated"], true, "{done}");
    assert_eq!(done["restarted"], false, "found stopped: {done}");
    assert!(
        done["message"]
            .as_str()
            .expect("a message")
            .contains("started while it was changed"),
        "{done}"
    );
    assert!(record_flag(&rig));
    assert!(
        unsettled(&rig),
        "a start between the power read and the write never settles"
    );

    // On a node of its own, stopped before and after the write: as it was before, settled.
    let rig = bare_rig(&up);
    rig.template("app", strict_app());
    rig.allow_low_level();
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    let done = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect("applied");
    assert_eq!(done["restarted"], false, "{done}");
    assert!(
        !done["message"]
            .as_str()
            .expect("a message")
            .contains("started while it was changed"),
        "{done}"
    );
    assert!(record_flag(&rig));
    assert!(!unsettled(&rig));
}

/// Astra round 6 #1: a key write the node reports refused may still have reached Incus, and a stopped service an
/// ordinary `instance_start` starts meanwhile boots what was there then. The record is put back, but the boot is in
/// doubt: the mark stays. A service still positively stopped after the record was put back is as it was.
#[test]
fn a_refused_key_write_on_a_service_started_meanwhile_keeps_its_boot_unsettled() {
    let unsettled =
        |rig: &Rig| arca::boot_unsettled::unsettled(&rig.cfg, &EntryId("service-app".into()));
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let reads = |rig: &Rig| {
        rig.fake
            .requests()
            .iter()
            .filter(|request| request.method == "GET" && request.path.starts_with(&path))
            .count()
    };
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_rig(&up);
    rig.template("app", strict_app());
    rig.allow_low_level();
    // A frozen instance is refused at the key change's power read, so that call's reads end there.
    rig.fake.set_instance_status(PROJECT, "app", "Frozen");
    let before = reads(&rig);
    update(&rig, json!({ "name": "app", "digest": DIGEST })).expect_err("frozen");
    let power_read = u32::try_from(reads(&rig) - before).expect("a count");
    // Stopped at that read; every read after it finds it started. Incus refuses the instance's config write.
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    rig.fake.set_reject_patch("/1.0/instances/app");
    rig.fake.started_after_reads(PROJECT, "app", power_read);
    let refused = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect_err("refused");
    let message = format!("{refused:?}");
    assert!(
        message.contains("not applied")
            && message.contains("record is as it was")
            && message.contains("stays marked unsettled"),
        "{message}"
    );
    assert!(!record_flag(&rig));
    assert!(
        unsettled(&rig),
        "a start between the power read and the put back never undoes the mark"
    );

    // On a node of its own, positively stopped before the write and after the put back: as it was, settled.
    let rig = bare_rig(&up);
    rig.template("app", strict_app());
    rig.allow_low_level();
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    rig.fake.set_reject_patch("/1.0/instances/app");
    let refused = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect_err("refused");
    let message = format!("{refused:?}");
    assert!(
        message.contains("Nothing was changed") && !message.contains("stays marked"),
        "{message}"
    );
    assert!(!record_flag(&rig));
    assert!(!unsettled(&rig));
}

/// Astra round 6 #4: an update of a `Ready` service whose stop Incus finished, but whose read after the stop failed,
/// holds a cached `Ready` that is no longer true. Its recovery reads the instance again: found stopped, it is started,
/// so the service is not left stopped behind an answer that says nothing changed.
#[test]
fn a_ready_service_whose_stop_was_not_confirmed_is_started_again() {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let state = "/1.0/instances/app/state";
    // The instance reads an update makes from `from` on, up to its first state change: the stop.
    let reads_to_stop = |rig: &Rig, from: usize| {
        rig.fake.requests()[from..]
            .iter()
            .take_while(|request| !(request.method == "PUT" && request.path.starts_with(state)))
            .filter(|request| request.method == "GET" && request.path.starts_with(&path))
            .count()
    };
    let up = Arc::new(AtomicBool::new(true));
    let probe = bare_rig(&up);
    probe.fake.ready_after_start(PROJECT, "app");
    probe.fake.set_instance_status(PROJECT, "app", "Ready");
    let from = probe.fake.requests().len();
    update(&probe, json!({ "name": "app", "digest": NEW })).expect("the update runs");
    let reads = u32::try_from(reads_to_stop(&probe, from)).expect("a count");

    // On a node of its own: the same reads, then the stop, whose read after it fails once.
    let rig = bare_rig(&up);
    rig.fake.ready_after_start(PROJECT, "app");
    rig.fake.set_instance_status(PROJECT, "app", "Ready");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    rig.fake.pass_reads(&path, reads);
    rig.fake.fail_reads(&path, 1, 500);
    let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert_eq!(code, "refused", "{message}");
    assert!(
        message.contains("stop failed")
            && message.contains("Nothing was changed")
            && !message.contains("could not be started again"),
        "{message}"
    );
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["stop".to_string(), "start".to_string()],
        "the stopped service is started again"
    );
    assert_eq!(instance(&rig)["status"], "Ready");
    assert!(rig.fake.rebuilds(PROJECT, "app").is_empty(), "no rebuild");
}

/// Astra round 5 #2 and Neon N2: a guest that says it is ready reads `Ready` after each start. The key's restart is
/// confirmed on it, and the rollback after a failed health check restarts it (Incus refuses to start a live instance),
/// so the old setting is booted and the boot is as it was.
#[test]
fn a_ready_service_is_restarted_for_its_key_and_its_rollback_never_starts_it() {
    let unsettled =
        |rig: &Rig| arca::boot_unsettled::unsettled(&rig.cfg, &EntryId("service-app".into()));
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_rig(&up);
    rig.template("app", strict_app());
    rig.allow_low_level();
    rig.fake.ready_after_start(PROJECT, "app");
    rig.fake.set_instance_status(PROJECT, "app", "Ready");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let done = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect("gain");
    assert_eq!(done["restarted"], true, "{done}");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["restart".to_string()],
        "one restart, no start"
    );
    assert!(record_flag(&rig));
    assert_eq!(instance(&rig)["status"], "Ready");
    assert!(!unsettled(&rig), "restarted on the key and healthy");

    // The key goes and the service does not answer: the rollback finds it `Ready` and restarts it.
    rig.template("app", app_template());
    up.store(false, Ordering::SeqCst);
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "rolled_back");
    assert!(
        message.contains("The old setting is back")
            && message.contains("It was restarted again")
            && !message.contains("could not be restarted"),
        "{message}"
    );
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["restart".to_string(), "restart".to_string()],
        "the key's restart, then the rollback's restart: never a start"
    );
    let refused: Vec<String> = rig
        .fake
        .requests()
        .into_iter()
        .filter(|request| request.path.contains("/state") && request.status >= 400)
        .map(|request| request.path)
        .collect();
    assert!(refused.is_empty(), "{refused:?}");
    assert!(record_flag(&rig), "the record names the old setting again");
    assert!(
        unsettled(&rig),
        "a rollback never undoes the mark, even put back and restarted on it"
    );
}

#[test]
fn no_new_privileges_does_not_go_with_follow() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_rig(&up);
    let message = format!(
        "{:?}",
        update(
            &rig,
            json!({ "name": "app", "follow": false, "noNewPrivileges": true })
        )
        .expect_err("refused")
    );
    assert!(message.contains("not with follow"), "{message}");
    let message = format!(
        "{:?}",
        propose_update(
            &rig,
            json!({ "name": "app", "follow": true, "noNewPrivileges": false })
        )
        .expect_err("refused")
    );
    assert!(message.contains("not with follow"), "{message}");
}

/// The alias of the local image `worker` is made from, and the alias a later template pins it under.
const LOCAL_ALIAS: &str = "worker-image";
const LOCAL_NEXT_ALIAS: &str = "worker-image-next";

/// A container template whose image is a local one pinned by fingerprint, with a data volume and a host port.
fn local_template(alias: &str, fingerprint: &str) -> Value {
    json!({
        "name": "worker",
        "kind": "system",
        "image": format!("local:{alias}"),
        "digest": format!("sha256:{fingerprint}"),
        "ports": [8080],
        "data": { "path": "/data", "uid": 1000, "gid": 1000 },
        "lan": { "port": 8080 },
        "env": {},
        "publishable": false
    })
}

/// A node whose service project is made by an OCI service, holding the local image `LOCAL_ALIAS` in that project's
/// store, and the container service `worker` made from it when it was pinned to the image's fingerprint.
fn local_rig(up: &Arc<AtomicBool>) -> (Rig, String) {
    let rig = bare_node(up, None);
    rig.template("app", app_template());
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("the OCI service makes the service project");
    let fingerprint = rig.fake.add_image(PROJECT, LOCAL_ALIAS);
    rig.template("worker", local_template(LOCAL_ALIAS, &fingerprint));
    rig.call(
        "service_create",
        json!({ "name": "worker", "template": "worker" }),
    )
    .expect("the local pinned create");
    (rig, fingerprint)
}

/// The data volume of the service `service`, as the fake holds it.
fn data_volume(rig: &Rig, service: &str) -> Value {
    rig.get(&format!(
        "/1.0/storage-pools/pool1/volumes/custom/{service}-data?project={PROJECT}"
    ))
    .expect("the service's data volume")
}

/// The source the service's record holds.
fn source_of(rig: &Rig, service: &str) -> Value {
    rig.service_config(service).source
}

#[test]
fn local_pinned_service_updates_to_the_fingerprint_its_template_names_and_keeps_its_data() {
    let up = Arc::new(AtomicBool::new(true));
    let (rig, old) = local_rig(&up);
    let next = rig.fake.add_image(PROJECT, LOCAL_NEXT_ALIAS);
    assert_ne!(next, old, "the two images are different");
    // The installed template moves to the new image, under an alias of its own: the record takes that alias.
    rig.template("worker", local_template(LOCAL_NEXT_ALIAS, &next));
    let before = instance_named(&rig, "worker");
    let volume = data_volume(&rig, "worker");
    // A file inside the data volume, as the running service left it.
    rig.fake
        .put_guest_file(PROJECT, "worker", "/data/keep.txt", "file", "0600", 1000);
    let files = rig.fake.service_files();
    let writes = rig.fake.writes().len();

    let done = update(
        &rig,
        json!({ "name": "worker", "digest": format!("sha256:{next}"), "timeoutSeconds": 1 }),
    )
    .expect("the local update runs");
    assert_eq!(done["updated"], true);
    assert_eq!(done["digest"], format!("sha256:{next}"));
    assert_eq!(done["snapshot"], Value::Null);

    // The root was rebuilt from the project's own copy of the new image, by its fingerprint.
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "worker"),
        vec![format!("store:{next}")]
    );
    assert_eq!(
        source_of(&rig, "worker"),
        json!({ "type": "image", "alias": LOCAL_NEXT_ALIAS, "fingerprint": next }),
        "the record names the new fingerprint and the alias the template pins it under"
    );

    // Everything that is not the root stayed: the volume, a file written in it, the devices and the uuid.
    let after = instance_named(&rig, "worker");
    assert_eq!(after["status"], "Running");
    assert_eq!(after["devices"]["data"], before["devices"]["data"]);
    assert_eq!(after["devices"]["eth0"], before["devices"]["eth0"]);
    assert_eq!(
        after["config"]["volatile.uuid"],
        before["config"]["volatile.uuid"]
    );
    assert_eq!(data_volume(&rig, "worker"), volume);
    assert_eq!(
        rig.fake.service_files(),
        files,
        "the file the service kept in its data volume is untouched"
    );
    let touched: Vec<String> = rig.fake.writes()[writes..]
        .iter()
        .filter(|write| write.path.contains("/volumes/"))
        .map(|write| write.path.clone())
        .collect();
    assert!(
        touched.is_empty(),
        "the data volume was written to: {touched:?}"
    );

    let steps = journal(&rig);
    assert!(steps.contains(&("rebuild".to_string(), true)), "{steps:?}");
    assert!(steps.contains(&("health".to_string(), true)), "{steps:?}");
    assert!(steps.contains(&("record".to_string(), true)), "{steps:?}");
    assert_eq!(steps.last(), Some(&("end".to_string(), true)));
}

#[test]
fn local_update_to_the_fingerprint_the_service_runs_changes_nothing() {
    let up = Arc::new(AtomicBool::new(true));
    let (rig, old) = local_rig(&up);
    let before = instance_named(&rig, "worker");

    let done = update(
        &rig,
        json!({ "name": "worker", "digest": format!("sha256:{old}") }),
    )
    .expect("the same image");
    assert_eq!(done["updated"], false);
    assert!(rig.fake.rebuilds(PROJECT, "worker").is_empty());
    assert_eq!(instance_named(&rig, "worker"), before);
    assert_eq!(source_of(&rig, "worker")["fingerprint"], old);
    assert!(!rig.dir.join("service-updates.jsonl").exists());
}

#[test]
fn local_update_keeps_the_alias_the_record_has_when_the_template_pins_another_fingerprint() {
    let up = Arc::new(AtomicBool::new(true));
    let (rig, old) = local_rig(&up);
    let next = rig.fake.add_image(PROJECT, LOCAL_NEXT_ALIAS);
    // The installed template still names the old alias and pins it to the old image.
    assert_eq!(source_of(&rig, "worker")["fingerprint"], old);

    update(
        &rig,
        json!({ "name": "worker", "digest": format!("sha256:{next}"), "timeoutSeconds": 1 }),
    )
    .expect("the local update runs");
    assert_eq!(
        source_of(&rig, "worker"),
        json!({ "type": "image", "alias": LOCAL_ALIAS, "fingerprint": next }),
        "the old alias stays: the template does not pin the new fingerprint"
    );
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "worker"),
        vec![format!("store:{next}")]
    );
}

#[test]
fn local_update_takes_the_template_alias_only_for_the_fingerprint_it_pins() {
    let up = Arc::new(AtomicBool::new(true));
    let (rig, old) = local_rig(&up);
    let next = rig.fake.add_image(PROJECT, "worker-image-next");
    let later = rig.fake.add_image(PROJECT, "worker-image-later");
    assert_ne!(next, old);
    assert_ne!(later, next);

    // The template names the service's own image under another alias. The fingerprint is the same image, so the
    // update is a no-op and the record keeps its alias: a comparison of whole sources would rebuild and take it.
    rig.template("worker", local_template("worker-image-same", &old));
    let same = update(
        &rig,
        json!({ "name": "worker", "digest": format!("sha256:{old}") }),
    )
    .expect("the same image");
    assert_eq!(same["updated"], false);
    assert!(rig.fake.rebuilds(PROJECT, "worker").is_empty());
    assert_eq!(
        source_of(&rig, "worker"),
        json!({ "type": "image", "alias": LOCAL_ALIAS, "fingerprint": old })
    );

    // The template pins the new fingerprint under an alias of its own: the record takes that alias, and the journal
    // begin line carries the old fingerprint the rollback would need from the store.
    rig.template("worker", local_template("worker-image-template", &next));
    update(
        &rig,
        json!({ "name": "worker", "digest": format!("sha256:{next}"), "timeoutSeconds": 1 }),
    )
    .expect("the update to the pinned image runs");
    assert_eq!(
        source_of(&rig, "worker"),
        json!({ "type": "image", "alias": "worker-image-template", "fingerprint": next })
    );
    let begin: Value = fs::read_to_string(rig.dir.join("service-updates.jsonl"))
        .expect("the journal")
        .lines()
        .next()
        .map(|line| serde_json::from_str(line).expect("a JSON line"))
        .expect("a begin line");
    assert_eq!(begin["step"], "begin");
    assert_eq!(begin["detail"]["from"], LOCAL_ALIAS);
    assert_eq!(begin["detail"]["fromFingerprint"], old);

    // The template now pins another fingerprint under another alias: moving to a third image keeps the record's alias.
    rig.template("worker", local_template("worker-image-other", &next));
    update(
        &rig,
        json!({ "name": "worker", "digest": format!("sha256:{later}"), "timeoutSeconds": 1 }),
    )
    .expect("the update to the third image runs");
    assert_eq!(
        source_of(&rig, "worker"),
        json!({ "type": "image", "alias": "worker-image-template", "fingerprint": later }),
        "the template alias belongs to the fingerprint it pins, not to this update"
    );
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "worker"),
        vec![format!("store:{next}"), format!("store:{later}")]
    );
}

#[test]
fn local_update_to_an_image_the_project_does_not_hold_is_refused_and_changes_nothing() {
    let up = Arc::new(AtomicBool::new(true));
    let (rig, old) = local_rig(&up);
    let missing = "2".repeat(64);
    let before = instance_named(&rig, "worker");
    let volume = data_volume(&rig, "worker");
    let record = source_of(&rig, "worker");
    let writes = rig.fake.writes().len();

    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "worker", "digest": format!("sha256:{missing}") }),
    ));
    assert_eq!(code, "refused");
    assert!(message.contains("Nothing was changed"), "{message}");
    assert!(
        message.contains(&missing),
        "the refusal names the image: {message}"
    );
    assert!(message.contains("image store"), "{message}");
    assert!(message.contains("incus image copy"), "{message}");

    // No rebuild, no write, no record, no journal: the image was checked before anything changed.
    assert!(rig.fake.rebuilds(PROJECT, "worker").is_empty());
    assert_eq!(rig.fake.writes().len(), writes);
    assert_eq!(instance_named(&rig, "worker"), before);
    assert_eq!(data_volume(&rig, "worker"), volume);
    assert_eq!(source_of(&rig, "worker"), record);
    assert!(!rig.dir.join("service-updates.jsonl").exists());
    assert_eq!(source_of(&rig, "worker")["fingerprint"], old);
}

#[test]
fn local_update_whose_health_check_fails_rolls_back_to_the_old_fingerprint_and_keeps_the_data() {
    let up = Arc::new(AtomicBool::new(false));
    let (rig, old) = local_rig(&up);
    let next = rig.fake.add_image(PROJECT, LOCAL_NEXT_ALIAS);
    let before = instance_named(&rig, "worker");
    let volume = data_volume(&rig, "worker");
    rig.fake
        .put_guest_file(PROJECT, "worker", "/data/keep.txt", "file", "0600", 1000);
    let files = rig.fake.service_files();

    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "worker", "digest": format!("sha256:{next}"), "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "rolled_back");
    assert!(message.contains("rolled back"), "{message}");
    assert!(message.contains("health check"), "{message}");

    // The old root was rebuilt from the old fingerprint, locally: the project allows no snapshot to restore.
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "worker"),
        vec![format!("store:{next}"), format!("store:{old}")],
        "the rollback rebuilds the old image from the project's own copy"
    );
    assert!(rig.fake.restores(PROJECT, "worker").is_empty());
    assert_eq!(source_of(&rig, "worker")["fingerprint"], old);
    assert_eq!(instance_named(&rig, "worker")["status"], "Running");
    assert_eq!(
        instance_named(&rig, "worker")["devices"]["data"],
        before["devices"]["data"]
    );
    assert_eq!(data_volume(&rig, "worker"), volume);
    assert_eq!(
        rig.fake.service_files(),
        files,
        "the file the service kept in its data volume is untouched"
    );
}

#[test]
fn local_service_without_a_pin_is_refused_with_both_kinds_it_is_not() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_node(&up, None);
    rig.template("app", app_template());
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("the OCI service makes the service project");
    rig.fake.add_image(PROJECT, "plain-image");
    rig.template(
        "plain",
        json!({
            "name": "plain",
            "kind": "system",
            "image": "local:plain-image",
            "ports": [8080]
        }),
    );
    rig.call(
        "service_create",
        json!({ "name": "plain", "template": "plain" }),
    )
    .expect("an unpinned local image is enough to create");

    let (code, message) = refusal_words(update(&rig, json!({ "name": "plain", "digest": NEW })));
    assert_eq!(code, "refused");
    assert!(
        message.contains("not made from an OCI image by digest on a registry"),
        "{message}"
    );
    assert!(
        message.contains("local image pinned by fingerprint"),
        "the refusal names the other kind it is not: {message}"
    );
    assert!(message.contains("Nothing was changed"), "{message}");
    assert!(rig.fake.rebuilds(PROJECT, "plain").is_empty());
}

#[test]
fn an_update_of_an_edge_writes_the_routes_it_records_onto_the_new_root_before_it_starts() {
    use arca_incus::exec::{EDGE_CONFIG, ExecCommand};
    use arca_incus::fake::ExecScript;
    let up = Arc::new(AtomicBool::new(true));
    let rig = node_with(
        &up,
        None,
        vec![hand_instance(
            "app",
            "other",
            json!({"eth0":{"type":"nic","name":"eth0","network":"br1","ipv4.address":"10.20.30.63"}}),
        )],
    );
    rig.template(
        "edge",
        json!({"name":"edge","kind":"oci","image":"registry.example/edge","digest":DIGEST,
            "ports":[443],"env":{},"lan":{"port":443},"edge":true}),
    );
    rig.call("service_create", json!({"name":"edge","template":"edge"}))
        .expect("the edge");
    rig.fake
        .script_exec(ExecScript::new(ExecCommand::EdgeReload.argv(), 0, ""));
    rig.call(
        "route_add",
        json!({"hostname":"app.example.com","instance":"app","project":"other","port":8080}),
    )
    .expect("a route while the edge runs");
    // The edge stops, and a route is added: its file is on the root, for the next start.
    rig.edit(
        "PUT",
        &format!("/1.0/instances/edge/state?project={PROJECT}"),
        json!({ "action": "stop", "force": true }),
    );
    let stopped = rig
        .call(
            "route_add",
            json!({"hostname":"second.example.com","instance":"app","project":"other","port":8081}),
        )
        .expect("a route while the edge is stopped");
    assert_eq!(stopped["reloaded"], false);
    // The rebuild gives the root the image's own Caddyfile.
    let stock = ":80 {\n\troot * /usr/share/caddy\n\tfile_server\n}\n";
    rig.fake
        .set_service_file(PROJECT, "edge", EDGE_CONFIG, stock.as_bytes());

    let done = update(&rig, json!({ "name": "edge", "digest": NEW })).expect("update");
    assert_eq!(done["updated"], true);
    let record = rig.service_config("edge").edge.expect("an edge record");
    assert_eq!(record.routes.len(), 2);
    let root = rig
        .fake
        .service_files()
        .get(&format!("{PROJECT}/edge:{EDGE_CONFIG}"))
        .map(|bytes| String::from_utf8(bytes.clone()).unwrap())
        .expect("the edge's config");
    assert_eq!(root, arca::route::caddyfile(&record, &[]));
    assert!(root.contains("second.example.com"), "{root}");
    let steps: Vec<(String, bool)> = journal(&rig);
    let at = |name: &str| steps.iter().position(|(step, _)| step == name);
    assert_eq!(
        steps[at("edge config").expect("the step")],
        ("edge config".to_string(), true)
    );
    assert!(at("rebuild") < at("edge config") && at("edge config") < at("start"));
}

#[test]
fn an_edge_update_that_rolls_back_writes_its_routes_onto_the_old_root_too() {
    use arca_incus::exec::{EDGE_CONFIG, ExecCommand};
    use arca_incus::fake::ExecScript;
    // The health check never answers, and the project forbids snapshots: the old root is rebuilt from the old digest.
    let up = Arc::new(AtomicBool::new(false));
    let rig = node_with(
        &up,
        None,
        vec![hand_instance(
            "app",
            "other",
            json!({"eth0":{"type":"nic","name":"eth0","network":"br1","ipv4.address":"10.20.30.63"}}),
        )],
    );
    rig.template(
        "edge",
        json!({"name":"edge","kind":"oci","image":"registry.example/edge","digest":DIGEST,
            "ports":[443],"env":{},"lan":{"port":443},"edge":true}),
    );
    rig.call("service_create", json!({"name":"edge","template":"edge"}))
        .expect("the edge");
    rig.fake
        .script_exec(ExecScript::new(ExecCommand::EdgeReload.argv(), 0, ""));
    rig.call(
        "route_add",
        json!({"hostname":"app.example.com","instance":"app","project":"other","port":8080}),
    )
    .expect("a route");

    let failed = update(
        &rig,
        json!({ "name": "edge", "digest": NEW, "timeoutSeconds": 1 }),
    )
    .expect_err("rolled back");
    assert!(format!("{failed:?}").contains("rolled back"), "{failed:?}");
    let steps: Vec<String> = journal(&rig).into_iter().map(|(step, _)| step).collect();
    let back = steps
        .iter()
        .position(|step| step == "rebuild back")
        .expect("the old root was rebuilt");
    assert_eq!(
        steps.get(back + 1).map(String::as_str),
        Some("edge config"),
        "{steps:?}"
    );
    assert_eq!(
        steps.iter().filter(|step| *step == "edge config").count(),
        2,
        "{steps:?}"
    );
    let record = rig.service_config("edge").edge.expect("an edge record");
    let root = rig
        .fake
        .service_files()
        .get(&format!("{PROJECT}/edge:{EDGE_CONFIG}"))
        .map(|bytes| String::from_utf8(bytes.clone()).unwrap())
        .expect("the edge's config");
    assert_eq!(root, arca::route::caddyfile(&record, &[]));
}

#[test]
fn an_update_empties_the_new_roots_run_so_the_service_keeps_a_memory_run() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    assert!(rig.fake.run_in_memory(PROJECT, "app"));
    // The new image keeps files in /run, as a Debian base does.
    rig.fake.set_image_run(&["/run/lock/", "/run/motd"]);
    let done = update(&rig, json!({ "name": "app", "digest": NEW })).expect("update");
    assert_eq!(done["updated"], true, "{done}");
    assert_eq!(done["run"], "memory", "{done}");
    assert!(rig.fake.run_on_disk(PROJECT, "app").is_empty());
    assert!(rig.fake.run_in_memory(PROJECT, "app"));
    let steps: Vec<(String, bool)> = journal(&rig);
    let at = |step: &str| {
        steps
            .iter()
            .position(|(name, _)| name == step)
            .unwrap_or_else(|| panic!("{step} in {steps:?}"))
    };
    assert!(at("rebuild") < at("empty /run") && at("empty /run") < at("start"));
    assert!(steps[at("empty /run")].1, "{steps:?}");
}

#[test]
fn labels_set_before_and_during_a_failed_update_survive_rollback() {
    let up = Arc::new(AtomicBool::new(false));
    let mut rig = rig(&up);
    rig.call(
        "service_labels_set",
        json!({"name":"app", "labels":{"before":"kept", "change":"old", "remove":"old"}}),
    )
    .unwrap();
    let setter = rig.handlers["service_labels_set"].clone();
    let fired = Arc::new(AtomicBool::new(false));
    let changed = fired.clone();
    let other_writer = arca_incus::UnixIncusWriter::new(
        rig.fake.socket().into(),
        EntryId("service-app".into()),
        Default::default(),
        arca_incus::ProjectFamily::new([PROJECT], std::iter::empty::<&str>()).unwrap(),
    );
    let object = ObjectRef {
        kind: IncusKind::Instance,
        project: PROJECT.into(),
        name: "app".into(),
        parent: None,
        uuid: instance(&rig)["config"]["volatile.uuid"]
            .as_str()
            .map(str::to_string),
    };
    rig.handlers = service_handlers_updating(
        rig.kernel.clone(), Arc::new(|| NOW), rig.cfg.clone(), None,
        UpdateOptions {
            probe: Arc::new(move |_, _, _, _, _| {
                if !changed.swap(true, Ordering::SeqCst) {
                    let answer = setter.call(json!({"name":"app", "labels":{"during":"kept", "change":"new", "remove":null}}), &Caller {token_id:"doctor".into(), scope:Scope::Doctor, tools:None, limits:Default::default()}).unwrap();
                    assert_eq!(answer["code"], "confirmed");
                    let owned = other_writer.read_owned(&object).unwrap();
                    other_writer.patch(&owned, &std::collections::BTreeMap::from([("user.note".into(), Some("temporary".into()))])).unwrap();

                }
                false
            }),
            pace: Duration::from_millis(10),
        },
    ).into_iter().collect();
    let failure = update(
        &rig,
        json!({"name":"app", "digest":NEW, "timeoutSeconds":1}),
    )
    .unwrap_err();
    assert!(matches!(failure, CallError::Refused {code, ..} if code == "rolled_back"));
    assert!(fired.load(Ordering::SeqCst));
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "app"),
        vec!["registry", "registry"]
    );
    assert_eq!(instance(&rig)["config"]["user.note"], "temporary");

    assert_eq!(
        rig.call("service_status", json!({"name":"app"})).unwrap()["labels"],
        json!({"before":"kept", "during":"kept", "change":"new"})
    );
}

/// The project config Incus holds for the node's service project.
fn project_config(rig: &Rig) -> Value {
    rig.get(&format!("/1.0/projects/{PROJECT}"))
        .expect("the project")["config"]
        .clone()
}

#[test]
fn service_update_takes_no_snapshot_even_when_arca_let_the_project_hold_them() {
    for healthy in [true, false] {
        let up = Arc::new(AtomicBool::new(healthy));
        let rig = bare_rig(&up);
        let old = alias_of_record(&rig);
        assert!(project_config(&rig).get("restricted.snapshots").is_none());

        // The owner's entry gains its step, and the project follows it; a second call writes nothing.
        assert_eq!(
            arca::handlers::allow_service_snapshots(&rig.kernel, &rig.cfg, NOW),
            Ok(true)
        );
        let writes = rig.fake.writes().len();
        assert_eq!(
            arca::handlers::allow_service_snapshots(&rig.kernel, &rig.cfg, NOW),
            Ok(false)
        );
        assert_eq!(rig.fake.writes().len(), writes);
        let owner = rig
            .entries()
            .into_iter()
            .find(|entry| entry.id.0 == "net-arcak-svc")
            .expect("the project's owner");
        assert_eq!(owner.config["snapshots"], true);
        assert_eq!(project_config(&rig)["restricted.snapshots"], "allow");
        assert_eq!(project_config(&rig)["restricted"], "true");

        let result = update(
            &rig,
            json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
        );
        let steps = journal(&rig);
        assert!(
            !steps.iter().any(|(name, _)| name == "snapshot"),
            "{steps:?}"
        );
        assert_eq!(rig.get(APP_SNAPSHOTS), Some(json!([])));
        assert!(rig.fake.restores(PROJECT, "app").is_empty());
        if healthy {
            let done = result.expect("updated");
            assert_eq!(done["snapshot"], Value::Null);
            assert_eq!(alias_of_record(&rig), format!("app@{NEW}"));
        } else {
            assert_eq!(refusal_words(result).0, "rolled_back");
            assert!(
                steps.contains(&("rebuild back".to_string(), true)),
                "{steps:?}"
            );
            assert_eq!(
                alias_of_record(&rig),
                old,
                "the record keeps the old digest"
            );
            assert_eq!(instance(&rig)["status"], "Running");
        }
    }
}

#[test]
fn no_existing_verb_asks_for_the_service_project_to_hold_snapshots() {
    for healthy in [true, false] {
        let up = Arc::new(AtomicBool::new(healthy));
        let rig = bare_rig(&up);
        let _ = update(
            &rig,
            json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
        );
        let _ = rig.call("service_status", json!({ "name": "app" }));
        assert!(
            rig.fake.writes().iter().all(|write| !write
                .config_keys
                .iter()
                .any(|key| key == "restricted.snapshots")),
            "no write names the key"
        );
        assert!(project_config(&rig).get("restricted.snapshots").is_none());
        let owner = rig
            .entries()
            .into_iter()
            .find(|entry| entry.id.0 == "net-arcak-svc")
            .expect("the project's owner");
        assert!(owner.config.get("snapshots").is_none());
        assert_eq!(rig.get(APP_SNAPSHOTS), Some(json!([])));
    }
}

/// The instance `app` as a replacement made under its name would read: its config now, another uuid, and `status`.
fn replacement_of_app(rig: &Rig, status: &str) -> Value {
    let mut replacement = instance(rig);
    replacement["config"]["volatile.uuid"] = json!("00000000-0000-4000-8000-0000000beef0");
    replacement["status"] = json!(status);
    replacement
}

/// How many GETs of `app`'s instance record the requests from `from` on made before the first (or, `last`, the last)
/// request `wanted` names.
fn app_reads_before(
    rig: &Rig,
    from: usize,
    last: bool,
    wanted: impl Fn(&str, &str) -> bool,
) -> u32 {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let all = rig.fake.requests();
    let requests = &all[from..];
    let at = if last {
        requests
            .iter()
            .rposition(|request| wanted(&request.method, &request.path))
    } else {
        requests
            .iter()
            .position(|request| wanted(&request.method, &request.path))
    }
    .expect("the request was made");
    let reads = requests[..at]
        .iter()
        .filter(|request| request.method == "GET" && request.path.starts_with(&path))
        .count();
    u32::try_from(reads).expect("a count")
}

/// The detail of the last journal step named `step`.
fn journal_detail(rig: &Rig, step: &str) -> Value {
    fs::read_to_string(rig.dir.join("service-updates.jsonl"))
        .expect("the journal")
        .lines()
        .rev()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .find(|line| line["step"] == step)
        .map(|line| line["detail"].clone())
        .unwrap_or_else(|| panic!("no {step} step"))
}

/// Astra round 7 #2: the forward rebuild fails, and by the rollback's rebuild another instance stands under the name
/// (another uuid). The rollback's rebuild is refused for it, and the replacement is never taken for the service: the
/// rollback fails honestly, no start is sent to the replacement, and the boot mark stays. Round 9: that refusal is
/// the writer's own, not Incus's refusal of the rebuild, so it never counts as the old root left in place, and the
/// power the answer tells is read, never assumed stopped.
#[test]
fn a_rollback_that_finds_a_replacement_under_the_name_fails_and_starts_nothing() {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let is_rebuild = |method: &str, path: &str| {
        method == "POST" && path.starts_with("/1.0/instances/app/rebuild")
    };
    let up = Arc::new(AtomicBool::new(true));
    // A probe of the same update: how many reads it makes before the rollback's rebuild.
    let probe = rig(&up);
    probe.fake.refuse_rebuild(PROJECT, "app");
    let from = probe.fake.requests().len();
    assert_eq!(
        refusal_words(update(&probe, json!({ "name": "app", "digest": NEW }))).0,
        "rollback_failed"
    );
    let reads = app_reads_before(&probe, from, true, is_rebuild);

    let node = rig(&up);
    node.fake.refuse_rebuild(PROJECT, "app");
    let replacement = replacement_of_app(&node, "Stopped");
    let before = node.fake.state_actions(PROJECT, "app").len();
    // The rollback's rebuild reads the replacement (its own read before it), and so does every read after that.
    node.fake.pass_reads(&path, reads - 1);
    node.fake.answer_reads(&path, 6, replacement);
    let (code, message) = refusal_words(update(&node, json!({ "name": "app", "digest": NEW })));
    assert_eq!(code, "rollback_failed", "{message}");
    assert!(message.contains("NOT rolled back"), "{message}");
    assert!(
        message.contains("rebuild back failed: the instance was recreated since it was read"),
        "{message}"
    );
    assert!(!message.contains("old root was left"), "{message}");
    assert!(!message.contains("The service is stopped"), "{message}");
    assert!(message.contains("power state is not known"), "{message}");
    assert_eq!(
        node.fake.state_actions(PROJECT, "app")[before..],
        ["stop".to_string()],
        "the forward stop only: no start reaches the replacement"
    );
    assert!(
        arca::boot_unsettled::unsettled(&node.cfg, &EntryId("service-app".into())),
        "a rollback that failed keeps the mark"
    );
}

/// Astra round 7 #3: the key's restart is refused because the instance was recreated (another uuid under the name).
/// Recovery reads the replacement, tells its state as unknown, and sends it nothing.
#[test]
fn a_key_restart_refused_for_a_recreated_instance_starts_nothing() {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let is_state =
        |method: &str, path: &str| method == "PUT" && path.starts_with("/1.0/instances/app/state");
    let up = Arc::new(AtomicBool::new(true));
    // A probe of the same key change: how many reads it makes before its restart.
    let probe = bare_rig(&up);
    probe.template("app", strict_app());
    probe.allow_low_level();
    let from = probe.fake.requests().len();
    update(&probe, json!({ "name": "app", "digest": DIGEST })).expect("gain");
    let reads = app_reads_before(&probe, from, false, is_state);

    let node = bare_rig(&up);
    node.template("app", strict_app());
    node.allow_low_level();
    let replacement = replacement_of_app(&node, "Stopped");
    let before = node.fake.state_actions(PROJECT, "app").len();
    // The restart's own read finds the replacement, and so does every read after it.
    node.fake.pass_reads(&path, reads - 1);
    node.fake.answer_reads(&path, 10, replacement);
    let (_, message) = refusal_words(update(&node, json!({ "name": "app", "digest": DIGEST })));
    assert!(message.contains("the restart failed"), "{message}");
    assert!(message.contains("could not be told"), "{message}");
    assert!(
        node.fake.state_actions(PROJECT, "app")[before..].is_empty(),
        "no restart and no start reached either instance"
    );
    assert_eq!(journal_detail(&node, "restart")["power"], "unknown");
    assert!(arca::boot_unsettled::unsettled(
        &node.cfg,
        &EntryId("service-app".into())
    ));
}

/// Astra round 7 medium: the key's restart is not confirmed (Incus ran it, and the instance read after it is not
/// running). Round 9: a restart Incus took whose read-back did not confirm it may still be at its start half, so
/// recovery sends no start at all: its state is told as unknown, never stopped.
#[test]
fn a_recovery_start_incus_did_not_confirm_is_told_as_unknown_never_stopped() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_rig(&up);
    rig.template("app", strict_app());
    rig.allow_low_level();
    // Every start exits before the read after it: neither the restart nor the start is confirmed.
    rig.fake.exit_after_start(PROJECT, "app", 0, "exited");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let (_, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": DIGEST })));
    assert!(message.contains("the restart failed"), "{message}");
    assert!(message.contains("could not be told"), "{message}");
    assert!(!message.contains("The service is stopped"), "{message}");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["restart".to_string()],
        "an unconfirmed restart may still be running: no start is sent after it"
    );
    assert_eq!(journal_detail(&rig, "restart")["power"], "unknown");
    assert_eq!(journal_detail(&rig, "restart")["unfinished"], true);
}

/// The last journal line of `step`.
fn journal_step(rig: &Rig, step: &str) -> Value {
    fs::read_to_string(rig.dir.join("service-updates.jsonl"))
        .expect("the journal")
        .lines()
        .rev()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .find(|line| line["step"] == step)
        .unwrap_or_else(|| panic!("a {step} step"))
}

fn unsettled(rig: &Rig) -> bool {
    arca::boot_unsettled::unsettled(&rig.cfg, &EntryId("service-app".into()))
}

/// Round 8 (Neon #1, Neon M2): a stopped service's key write reaches Incus and its outcome is not known, so the node
/// reports it refused. The record put back to what the node last applied writes nothing to the instance, which keeps
/// the key's `raw.lxc`. The managed config is read back: the mark stays and the answer names the key that differs.
#[test]
fn a_refused_key_write_left_on_a_stopped_instance_keeps_its_boot_unsettled() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_rig(&up);
    rig.template("app", strict_app());
    rig.allow_low_level();
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    assert!(instance(&rig)["config"].get("raw.lxc").is_none());
    rig.fake.drop_patch_answer("/1.0/instances/app", true);
    rig.fake.set_operations_unreadable(true);
    let refused = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect_err("refused");
    rig.fake.set_operations_unreadable(false);
    let message = format!("{refused:?}");
    assert!(
        message.contains("not applied")
            && message.contains("record is as it was")
            && message.contains("config was not put back as it was")
            && message.contains("raw.lxc")
            && message.contains("stays marked unsettled")
            && !message.contains("Nothing was changed"),
        "{message}"
    );
    assert!(!record_flag(&rig));
    assert_eq!(
        instance(&rig)["config"]["raw.lxc"],
        "lxc.no_new_privs=1",
        "the instance keeps what the refused write put there"
    );
    assert!(unsettled(&rig), "never undone while the config differs");
    let apply = journal_step(&rig, "apply");
    assert_eq!(apply["detail"]["configAsBefore"], false, "{apply}");
    assert_eq!(apply["detail"]["bootAsBefore"], false, "{apply}");
    assert!(
        apply["detail"]["configDiffers"]
            .as_array()
            .expect("the keys")
            .contains(&json!("raw.lxc")),
        "{apply}"
    );
}

/// Round 8 (Astra #3): a stopped service takes the key, and another instance is made under its name before the final
/// read. That instance's power says nothing of the one the key was written on: the mark stays.
#[test]
fn a_stopped_key_change_whose_final_read_finds_another_instance_keeps_its_boot_unsettled() {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let reads = |rig: &Rig, from: usize| {
        rig.fake.requests()[from..]
            .iter()
            .filter(|request| request.method == "GET" && request.path.starts_with(&path))
            .count()
    };
    let up = Arc::new(AtomicBool::new(true));
    // A probe of the same change: its final power read is its last read.
    let probe = bare_rig(&up);
    probe.template("app", strict_app());
    probe.allow_low_level();
    probe.fake.set_instance_status(PROJECT, "app", "Stopped");
    let from = probe.fake.requests().len();
    update(&probe, json!({ "name": "app", "digest": DIGEST })).expect("applied");
    assert!(!unsettled(&probe), "stopped before and after: settled");
    let all = u32::try_from(reads(&probe, from)).expect("a count");

    let rig = bare_rig(&up);
    rig.template("app", strict_app());
    rig.allow_low_level();
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    let mut replacement = instance(&rig);
    replacement["config"]["volatile.uuid"] = json!("00000000-0000-4000-8000-0000000beef2");
    replacement["config"]["raw.lxc"] = json!("lxc.no_new_privs=1");
    rig.fake.pass_reads(&path, all - 1);
    rig.fake.answer_reads(&path, 1, replacement);
    let done = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect("applied");
    assert_eq!(done["updated"], true, "{done}");
    assert!(
        done["message"]
            .as_str()
            .expect("a message")
            .contains("could not be told"),
        "{done}"
    );
    assert!(unsettled(&rig), "another instance never undoes the mark");
    assert_eq!(journal_step(&rig, "end")["detail"]["stateUnknown"], true);
}

/// Round 8 (Astra #4), Round 13 (Astra HIGH #2): the key change's restart is still running in Incus when Arca's wait
/// on it breaks off, and Incus reports the instance stopped between the restart's halves. Nothing more is sent: no
/// start and no put-back of the record, whose write would reconcile the instance under the restart. The restart is
/// listed as registered, and a retry is refused while Incus still runs it.
#[test]
fn an_unfinished_key_restart_is_sent_no_start() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_rig(&up);
    rig.template("app", strict_app());
    rig.allow_low_level();
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let held = rig.fake.hold_state(PROJECT, "app");
    rig.fake
        .fail_reads(&format!("/1.0/operations/{}", held.as_str()), 1, 500);
    let patches = instance_patches(&rig);
    let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": DIGEST })));
    assert_eq!(code, "update_unsettled", "{message}");
    assert!(message.contains("Nothing was put back"), "{message}");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["restart".to_string()],
        "no start after the restart"
    );
    assert_eq!(rig.fake.joined_starts(PROJECT, "app"), 0);
    assert_eq!(
        instance_patches(&rig),
        patches + 1,
        "the key's own PATCH only: no put-back"
    );
    assert!(record_flag(&rig), "the record keeps the setting");
    let restart = journal_step(&rig, "restart");
    assert_eq!(restart["detail"]["unfinished"], true, "{restart}");
    assert_eq!(restart["detail"]["opPending"], true, "{restart}");
    assert_eq!(pending_of(&rig).expect("listed")["kind"], "registered");
    assert!(unsettled(&rig));
    // While Incus still runs it, neither a digest retry nor a key retry is sent over it.
    let (_, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": DIGEST })));
    assert!(message.contains("still running an operation"), "{message}");
    rig.template("app", app_template());
    let (_, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": DIGEST })));
    assert!(message.contains("still running an operation"), "{message}");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["restart".to_string()],
        "nothing sent over it"
    );
    assert_eq!(instance_patches(&rig), patches + 1);
    rig.fake.release_operation(&held);
}

/// The PATCHes sent to `app`'s instance so far.
fn instance_patches(rig: &Rig) -> usize {
    rig.fake
        .requests()
        .iter()
        .filter(|request| {
            request.method == "PATCH" && request.path.starts_with("/1.0/instances/app")
        })
        .count()
}

/// A node whose service `app` has no port the node reaches (its old version's health is that it keeps running) and
/// whose installed template names a health port, 9090, that `probe` answers for.
fn liveness_rig(probe: arca::handlers::UpdateProbe) -> Rig {
    let mut rig = bare_node(&Arc::new(AtomicBool::new(false)), None);
    let mut template = app_template();
    template.as_object_mut().unwrap().remove("lan");
    rig.template("app", template.clone());
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create");
    template["health"] = json!({ "port": 9090 });
    rig.template("app", template);
    handlers_with(&mut rig, Arc::new(|| NOW), probe);
    rig
}

/// Round 8 (Astra #1): the new version never answers on its port, and the update is rolled back. While the old version
/// is watched to keep running, another instance is under the service's name. It is never taken for the old version:
/// the rollback does not say the old version is back, and the boot mark stays.
#[test]
fn a_replacement_seen_while_a_rollback_watches_the_old_version_run_is_not_the_old_version() {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let state = "/1.0/instances/app/state";
    let args = json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 });
    // A probe of the same rollback: the reads before its watch of the old version are those up to its last state
    // change, the old version's start, and the read that confirms that start.
    let probe = liveness_rig(Arc::new(|_, _, _, _, _| false));
    let from = probe.fake.requests().len();
    let (code, message) = refusal_words(update(&probe, args.clone()));
    assert_eq!(code, "rolled_back", "{message}");
    assert!(
        unsettled(&probe),
        "a rollback never undoes the mark, even with the old version back on the same instance"
    );
    let all = probe.fake.requests();
    let start = all[from..]
        .iter()
        .rposition(|request| request.method == "PUT" && request.path.starts_with(state))
        .expect("the old version's start");
    let before = all[from..from + start]
        .iter()
        .filter(|request| request.method == "GET" && request.path.starts_with(&path))
        .count()
        + 1;

    let rig = liveness_rig(Arc::new(|_, _, _, _, _| false));
    let mut replacement = instance(&rig);
    replacement["config"]["volatile.uuid"] = json!("00000000-0000-4000-8000-0000000beef3");
    replacement["status"] = json!("Running");
    rig.fake
        .pass_reads(&path, u32::try_from(before).expect("a count"));
    rig.fake.answer_reads(&path, 1000, replacement);
    let (code, message) = refusal_words(update(&rig, args));
    assert_eq!(code, "rolled_back", "{message}");
    assert!(
        message.contains("is another one now")
            && !message.contains("the old version is back")
            && !message.contains("running again"),
        "{message}"
    );
    assert!(unsettled(&rig), "a replacement never undoes the mark");
    assert_eq!(
        journal_step(&rig, "old answers")["detail"]["replaced"],
        true
    );
    let end = journal_step(&rig, "end");
    assert_eq!(end["detail"]["sameInstance"], false, "{end}");
    // Round 9 (Astra medium): a replacement tells nothing of the config or the entrypoint: unknown, never true.
    assert_eq!(end["detail"]["configAsBefore"], Value::Null, "{end}");
    assert_eq!(end["detail"]["entrypointAsBefore"], Value::Null, "{end}");
}

/// Round 8 (Astra #1): the new version never answers on its health port, and the update is rolled back. When the old
/// version's port is probed, another instance is under the service's name and answers there. The answer is never
/// taken for the old version: the rollback does not say it runs again, and the boot mark stays.
#[test]
fn a_replacement_answering_on_the_old_port_during_a_rollback_is_not_the_old_version() {
    let up = Arc::new(AtomicBool::new(false));
    let mut rig = bare_rig(&up);
    let mut template = app_template();
    template["health"] = json!({ "port": 9090 });
    rig.template("app", template);
    let fake = Arc::clone(&rig.fake);
    handlers_with(
        &mut rig,
        Arc::new(|| NOW),
        Arc::new(move |_, port, _, _, _| {
            if port == 9090 {
                return false;
            }
            // The old version's port: another instance is made under the name, and answers there.
            fake.set_instance_config(
                PROJECT,
                "app",
                "volatile.uuid",
                "00000000-0000-4000-8000-0000000beef4",
            );
            true
        }),
    );
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "rolled_back", "{message}");
    assert!(
        message.contains("is another one now") && !message.contains("running again"),
        "{message}"
    );
    assert!(unsettled(&rig), "a replacement never undoes the mark");
    assert_eq!(
        journal_step(&rig, "old answers")["detail"]["replaced"],
        true
    );
    assert_eq!(journal_step(&rig, "end")["detail"]["sameInstance"], false);
}

/// Round 9 (Astra #1): a stopped service's key write reaches Incus, which neither answers nor applies it yet, and its
/// operations cannot be read: the intent has no outcome. The record is put back and the instance read after it still
/// shows its config from before, but the write may land after that read. Its outcome is open: the mark stays, and the
/// answer never says nothing was changed.
#[test]
fn a_refused_key_write_whose_outcome_is_still_open_keeps_its_boot_unsettled() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_rig(&up);
    rig.template("app", strict_app());
    rig.allow_low_level();
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    rig.fake.drop_patch_answer("/1.0/instances/app", false);
    rig.fake.set_operations_unreadable(true);
    let refused = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect_err("refused");
    rig.fake.set_operations_unreadable(false);
    let message = format!("{refused:?}");
    assert!(
        message.contains("not applied")
            && message.contains("outcome is still open")
            && message.contains("stays marked unsettled")
            && !message.contains("Nothing was changed"),
        "{message}"
    );
    assert!(!record_flag(&rig));
    assert!(
        instance(&rig)["config"].get("raw.lxc").is_none(),
        "the read after the put-back still shows the config from before"
    );
    assert!(unsettled(&rig), "never undone while the write is open");
    let apply = journal_step(&rig, "apply");
    assert_eq!(apply["detail"]["intentOpen"], true, "{apply}");
    assert_eq!(apply["detail"]["bootAsBefore"], false, "{apply}");
    assert_eq!(apply["detail"]["configAsBefore"], Value::Null, "{apply}");
}

/// Round 9 (Astra #3), Round 13 (Astra HIGH #2): the key change's restart is taken by Incus, which closes the
/// connection before its answer's head: the reply and the operation's id in it are lost, and Incus shows the instance
/// stopped between the restart's halves. The restart may still be running: no start and no put-back are sent, the
/// restart is listed as unacknowledged, and a key or digest retry is refused inside the settle window and while
/// Incus's operations cannot be read.
#[test]
fn a_key_restart_whose_reply_is_lost_is_sent_no_start() {
    let up = Arc::new(AtomicBool::new(true));
    let mut rig = bare_rig(&up);
    rig.template("app", strict_app());
    rig.allow_low_level();
    let before = rig.fake.state_actions(PROJECT, "app").len();
    rig.fake.drop_state_answer(PROJECT, "app", "Stopped");
    let patches = instance_patches(&rig);
    let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": DIGEST })));
    assert_eq!(code, "update_unsettled", "{message}");
    assert!(message.contains("Nothing was put back"), "{message}");
    assert!(
        message.contains("without rebuilding its root disk"),
        "{message}"
    );
    assert!(!message.contains("The service is stopped"), "{message}");
    assert!(
        rig.fake.state_actions(PROJECT, "app")[before..].is_empty(),
        "the lost restart is the only state request: no start"
    );
    assert_eq!(
        instance_patches(&rig),
        patches + 1,
        "the key's own PATCH only: no put-back"
    );
    assert!(record_flag(&rig), "the record keeps the setting");
    let restart = journal_step(&rig, "restart");
    assert_eq!(restart["detail"]["unfinished"], true, "{restart}");
    assert_eq!(restart["detail"]["opPending"], true, "{restart}");
    assert_eq!(journal_step(&rig, "end")["detail"]["unsettled"], true);
    assert_eq!(pending_of(&rig).expect("listed")["kind"], "unacknowledged");
    assert!(unsettled(&rig));
    // The digest retry (the record names the digest, and the boot is in doubt) and a key retry (the template turned
    // the key back off) are both refused inside the settle window, and while the listing cannot be read.
    let (_, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": DIGEST })));
    assert!(message.contains("its answer was lost"), "{message}");
    rig.template("app", app_template());
    let (_, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": DIGEST })));
    assert!(message.contains("its answer was lost"), "{message}");
    rig.fake.set_operations_unreadable(true);
    let (_, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": DIGEST })));
    rig.fake.set_operations_unreadable(false);
    assert!(
        message.contains("operations could not be read"),
        "{message}"
    );
    assert!(rig.fake.state_actions(PROJECT, "app")[before..].is_empty());
    assert_eq!(instance_patches(&rig), patches + 1, "nothing sent over it");

    // Round 14 (Astra HIGH #3): once Incus is idle (the restart done, the settle window passed), the same update asked
    // for again restarts the service and verifies its boot: its root disk is never rebuilt for the image it holds.
    rig.template("app", strict_app());
    rig.fake.set_instance_status(PROJECT, "app", "Running");
    after_settle_window(&mut rig);
    let done = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect("verified");
    assert_eq!(done["restarted"], true, "{done}");
    assert!(
        done["message"]
            .as_str()
            .unwrap_or_default()
            .contains("its boot is settled"),
        "{done}"
    );
    assert!(rig.fake.rebuilds(PROJECT, "app").is_empty(), "no rebuild");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["restart".to_string()]
    );
    assert_eq!(instance_patches(&rig), patches + 1, "nothing written");
    assert!(!unsettled(&rig));
    assert!(!op_pending(&rig));
}

/// Round 14 (Astra HIGH #4): the key's restart succeeds and the service does not come back healthy; the restart that
/// brings it back on the old setting loses its answer. It may still be going on: the update ends unsettled with it
/// listed as pending, never as rolled back, and advises no start.
#[test]
fn a_key_rollback_restart_whose_reply_is_lost_ends_unsettled() {
    let armed = AtomicBool::new(false);
    let rig = keyed_health_rig(move |fake, _| {
        if !armed.swap(true, Ordering::SeqCst) {
            fake.drop_state_answer(PROJECT, "app", "Stopped");
        }
        false
    });
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "update_unsettled", "{message}");
    assert!(message.contains("may still be going on"), "{message}");
    assert!(!message.contains("instance_start"), "{message}");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["restart".to_string()],
        "the key's restart; the lost one is not answered, and nothing follows it"
    );
    let end = journal_step(&rig, "end");
    assert_eq!(end["detail"]["unfinished"], true, "{end}");
    assert_eq!(end["detail"]["opPending"], true, "{end}");
    assert_eq!(pending_of(&rig).expect("listed")["kind"], "unacknowledged");
    assert!(unsettled(&rig));
}

/// Marks `app`'s boot in doubt and nothing else, as a restart whose end was not known leaves it: its root holds its
/// record's image, and nothing is pending.
fn boot_in_doubt(rig: &Rig) {
    let path = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    fs::write(
        &path,
        json!({ "version": 1, "entries": { "service-app": true }, "unlisted": false }).to_string(),
    )
    .expect("the boot record");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("private");
}

/// Round 15 (Astra HIGH #2, Neon note 1): a boot-only retry's own verification restart loses its answer. It may still be
/// running: the retry ends unsettled with it listed as pending, journals it unfinished, and advises no start.
#[test]
fn a_boot_only_retry_whose_restart_reply_is_lost_ends_unsettled() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    boot_in_doubt(&rig);
    rig.fake.drop_state_answer(PROJECT, "app", "Stopped");
    let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": DIGEST })));
    assert_eq!(code, "update_unsettled", "{message}");
    assert!(message.contains("may still be going on"), "{message}");
    assert!(!message.contains("instance_start"), "{message}");
    assert!(rig.fake.rebuilds(PROJECT, "app").is_empty(), "no rebuild");
    let end = journal_step(&rig, "end");
    assert_eq!(end["detail"]["unfinished"], true, "{end}");
    assert_eq!(end["detail"]["opPending"], true, "{end}");
    assert_eq!(journal_step(&rig, "restart")["detail"]["unfinished"], true);
    assert!(op_pending(&rig));
    assert!(unsettled(&rig));
}

/// Round 15 (Astra HIGH #2): a boot-only retry's verification restart fails for sure (Incus fails its start half, so it
/// ends stopped), and the start that brings it back loses its answer. That start may still be running: the retry ends
/// unsettled, journals it unfinished and pending, and advises no second start.
#[test]
fn a_boot_only_retry_whose_recovery_start_reply_is_lost_ends_unsettled() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    boot_in_doubt(&rig);
    let before = rig.fake.state_actions(PROJECT, "app").len();
    rig.fake.refuse_start_once(PROJECT, "app");
    rig.fake
        .drop_state_answer_after(PROJECT, "app", "Stopped", 1);
    let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": DIGEST })));
    assert_eq!(code, "update_unsettled", "{message}");
    assert!(message.contains("may still be going on"), "{message}");
    assert!(!message.contains("instance_start"), "{message}");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["restart".to_string()],
        "the restart Incus failed; the lost start is not answered, and nothing follows it"
    );
    let end = journal_step(&rig, "end");
    assert_eq!(end["detail"]["unfinished"], true, "{end}");
    assert_eq!(end["detail"]["opPending"], true, "{end}");
    assert_eq!(pending_of(&rig).expect("listed")["kind"], "unacknowledged");
    assert!(unsettled(&rig));
}

/// Round 16 (Astra HIGH #4, Neon HIGH #1): the key change's restart fails for sure (Incus fails its start half, so it
/// ends stopped), and the start that brings it back loses its answer. That start may still be running: the update ends
/// unsettled, journals it unfinished and pending on its restart and end, and advises no second start.
#[test]
fn a_key_change_whose_recovery_start_reply_is_lost_ends_unsettled() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_rig(&up);
    rig.template("app", strict_app());
    rig.allow_low_level();
    let before = rig.fake.state_actions(PROJECT, "app").len();
    rig.fake.refuse_start_once(PROJECT, "app");
    rig.fake
        .drop_state_answer_after(PROJECT, "app", "Stopped", 1);
    let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": DIGEST })));
    assert_eq!(code, "update_unsettled", "{message}");
    assert!(message.contains("the restart failed"), "{message}");
    assert!(message.contains("may still be going on"), "{message}");
    assert!(!message.contains("instance_start"), "{message}");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["restart".to_string()],
        "the restart Incus failed; the lost start is not answered, and nothing follows it"
    );
    let restart = journal_step(&rig, "restart");
    assert_eq!(restart["detail"]["unfinished"], true, "{restart}");
    assert_eq!(restart["detail"]["opPending"], true, "{restart}");
    let end = journal_step(&rig, "end");
    assert_eq!(end["detail"]["unsettled"], true, "{end}");
    assert_eq!(end["detail"]["unfinished"], true, "{end}");
    assert_eq!(end["detail"]["opPending"], true, "{end}");
    assert_eq!(pending_of(&rig).expect("listed")["kind"], "unacknowledged");
    assert!(unsettled(&rig));
}

/// A node whose service `app` runs and whose installed template sets no-new-privileges and names a health port, 9090,
/// that `probe` answers for: a key-only update checks 9090, and its rollback checks the old version's port, 8080.
fn keyed_health_rig(probe: impl Fn(&FakeIncus, u16) -> bool + Send + Sync + 'static) -> Rig {
    let mut rig = bare_rig(&Arc::new(AtomicBool::new(false)));
    let mut template = strict_app();
    template["health"] = json!({ "port": 9090 });
    rig.template("app", template);
    rig.allow_low_level();
    let fake = Arc::clone(&rig.fake);
    handlers_with(
        &mut rig,
        Arc::new(|| NOW),
        Arc::new(move |_, port, _, _, _| probe(&fake, port)),
    );
    rig
}

/// Round 9 (Astra #4): the key change's new port answers, and every read of the instance after that fails. A port that
/// answers is an address, not the instance: it counts only once the instance is read as the one the change was made on,
/// live. Nothing confirms it, so the health check does not pass and the mark stays.
#[test]
fn a_port_that_answers_while_the_instance_cannot_be_read_does_not_pass_health() {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let armed = AtomicBool::new(false);
    let rig = keyed_health_rig(move |fake, port| {
        if port == 9090 && !armed.swap(true, Ordering::SeqCst) {
            fake.fail_reads(&path, 100_000, 500);
        }
        true
    });
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "update_unsettled", "{message}");
    assert!(message.contains("did not come back healthy"), "{message}");
    assert!(!journal(&rig).contains(&("health".to_string(), true)));
    assert!(
        unsettled(&rig),
        "a health check that never passed undoes nothing"
    );
}

/// Round 9 (Astra #4): the key change's new port answers while the instance it was made on reads `Stopped`. A stopped
/// instance answers nothing: the health check does not pass, and when its rollback cannot start it again the mark stays.
#[test]
fn a_port_that_answers_while_the_instance_reads_stopped_does_not_pass_health() {
    let armed = AtomicBool::new(false);
    let rig = keyed_health_rig(move |fake, port| {
        if port == 9090 && !armed.swap(true, Ordering::SeqCst) {
            fake.set_instance_status(PROJECT, "app", "Stopped");
            fake.refuse_start(PROJECT, "app");
        }
        port == 9090
    });
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "rolled_back", "{message}");
    assert!(message.contains("did not come back healthy"), "{message}");
    assert!(
        message.contains("could not be restarted again"),
        "{message}"
    );
    assert!(!journal(&rig).contains(&("health".to_string(), true)));
    assert!(
        unsettled(&rig),
        "a health check that never passed undoes nothing"
    );
}

/// Round 9 (Astra #4): the key change's new port never answers, and its rollback puts the old setting back and
/// restarts the instance. While the old version's port is checked, another instance is made under the name and answers
/// there. The old version's health and identity are looked at before the mark is undone: the replacement is never taken
/// for it, so the mark stays and the answer says another instance is there.
#[test]
fn a_replacement_seen_while_a_key_rollback_checks_the_old_version_keeps_the_boot_unsettled() {
    let rig = keyed_health_rig(|fake, port| {
        if port == 9090 {
            return false;
        }
        fake.set_instance_config(
            PROJECT,
            "app",
            "volatile.uuid",
            "00000000-0000-4000-8000-0000000beef5",
        );
        true
    });
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "rolled_back", "{message}");
    assert!(
        message.contains("The old setting is back") && message.contains("is another one now"),
        "{message}"
    );
    assert!(unsettled(&rig), "a replacement never undoes the mark");
    let end = journal_step(&rig, "end");
    assert_eq!(end["detail"]["replaced"], true, "{end}");
    assert_eq!(end["detail"]["sameInstance"], false, "{end}");
    assert_eq!(end["detail"]["bootAsBefore"], false, "{end}");
}

/// Round 9 (Astra #5): Incus takes the forward rebuild, and the wait on its operation answers 500: whether the new root
/// is in place is not known. It is never taken for the old root left in place: nothing is rolled back (no second
/// rebuild while the first may be going on), and the mark stays.
#[test]
fn a_forward_rebuild_whose_wait_answers_500_is_unsettled_and_never_the_old_root() {
    let operations = "/1.0/operations/";
    let is_rebuild = |request: &arca_incus::RecordedRequest| {
        request.method == "POST" && request.path.starts_with("/1.0/instances/app/rebuild")
    };
    let up = Arc::new(AtomicBool::new(true));
    // A probe of the same update: the waits on operations before its rebuild.
    let probe = bare_rig(&up);
    let from = probe.fake.requests().len();
    update(&probe, json!({ "name": "app", "digest": NEW })).expect("updated");
    let all = probe.fake.requests();
    let at = all[from..]
        .iter()
        .position(is_rebuild)
        .expect("the rebuild");
    let waits = all[from..from + at]
        .iter()
        .filter(|request| request.method == "GET" && request.path.starts_with(operations))
        .count();

    let rig = bare_rig(&up);
    if waits > 0 {
        rig.fake
            .pass_reads(operations, u32::try_from(waits).expect("a count"));
    }
    rig.fake.fail_reads(operations, 1, 500);
    let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert_eq!(code, "update_unsettled", "{message}");
    assert!(!message.contains("old root was left"), "{message}");
    assert!(message.contains("may have happened"), "{message}");
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "app"),
        vec!["registry".to_string()],
        "the forward rebuild only: no rollback rebuild while its end is not known"
    );
    assert!(unsettled(&rig), "an unsettled rebuild keeps the mark");
    let end = journal_step(&rig, "end");
    assert_eq!(end["detail"]["rolledBack"], false, "{end}");
    assert_eq!(end["detail"]["unsettled"], true, "{end}");
    assert_ne!(end["detail"]["rootKept"], true, "{end}");
}

/// A node whose service `app` runs, whose health check answers, and whose probe runs `then` with the fake and how many
/// times it was called before.
fn counted_rig(then: impl Fn(&FakeIncus, usize) + Send + Sync + 'static) -> Rig {
    let mut rig = bare_rig(&Arc::new(AtomicBool::new(true)));
    let fake = Arc::clone(&rig.fake);
    let calls = std::sync::atomic::AtomicUsize::new(0);
    handlers_with(
        &mut rig,
        Arc::new(|| NOW),
        Arc::new(move |_, _, _, _, _| {
            then(&fake, calls.fetch_add(1, Ordering::SeqCst));
            true
        }),
    );
    rig
}

/// Round 9 (Astra #6): a digest-only update passes its health check, and the record step fails after the node saved
/// the document that names the new digest (the record's apply is refused a read it needs). The rollback puts the old
/// root back and the old image back in the record, so the boot is as before, and the same update asked for again runs
/// instead of being told the service already runs that digest.
#[test]
fn a_record_step_that_fails_after_the_save_puts_the_old_digest_back_in_the_record() {
    let rig = counted_rig(|fake, call| {
        if call == 0 {
            fake.fail_reads("/1.0/network-acls/", 1, 500);
        }
    });
    let old = alias_of_record(&rig);
    let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert_eq!(code, "rolled_back", "{message}");
    assert!(message.contains("record failed"), "{message}");
    assert!(
        message.contains("its record names the old image again"),
        "{message}"
    );
    assert_eq!(alias_of_record(&rig), old, "the record names the old image");
    assert_eq!(journal_step(&rig, "end")["detail"]["sourceRestored"], true);
    assert!(
        unsettled(&rig),
        "a rollback never undoes the mark, even with the old root and record back"
    );
    let again = update(&rig, json!({ "name": "app", "digest": NEW })).expect("it runs again");
    assert_eq!(again["updated"], true, "{again}");
    assert!(
        alias_of_record(&rig).ends_with(NEW),
        "{}",
        alias_of_record(&rig)
    );
}

/// Round 9 (Astra #6): as above, and the node cannot save the record that puts the old image back (its state directory
/// takes no new file by then). The record still names the new digest: the mark stays, and the answer says so.
#[test]
fn a_record_that_cannot_name_the_old_digest_again_keeps_the_boot_unsettled() {
    let dir: Arc<std::sync::Mutex<Option<std::path::PathBuf>>> = Arc::default();
    let seen = Arc::clone(&dir);
    let rig = counted_rig(move |fake, call| match call {
        0 => fake.fail_reads("/1.0/network-acls/", 1, 500),
        // The old version's health check, after its root was put back: the state directory turns read-only.
        1 => {
            if let Some(dir) = seen.lock().expect("the path").as_ref() {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o500)).expect("read-only");
            }
        }
        _ => {}
    });
    let mode = fs::metadata(&rig.dir)
        .expect("the state directory")
        .permissions();
    *dir.lock().expect("the path") = Some(rig.dir.clone());
    let result = update(&rig, json!({ "name": "app", "digest": NEW }));
    fs::set_permissions(&rig.dir, mode).expect("writable again");
    let (code, message) = refusal_words(result);
    assert_eq!(code, "rolled_back", "{message}");
    assert!(
        message.contains(&format!("its record still names {NEW}"))
            && message.contains("stays marked unsettled")
            && !message.contains("names the old image again"),
        "{message}"
    );
    assert!(alias_of_record(&rig).ends_with(NEW));
    assert!(
        unsettled(&rig),
        "a record that names the new digest keeps the mark"
    );
    assert_eq!(journal_step(&rig, "end")["detail"]["sourceRestored"], false);
}

/// Round 9 (Astra medium), Round 10 (Astra #6): every start exits before the read that would confirm it, so the new
/// version's start is sent and unconfirmed. Its end is not known, so nothing is rolled back (no rollback rebuild under
/// a start that may still be going on), the service is never told as stopped, and the mark stays.
#[test]
fn a_forward_start_that_is_unconfirmed_is_unsettled_and_never_says_the_service_is_stopped() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_rig(&up);
    rig.fake.exit_after_start(PROJECT, "app", 0, "exited");
    let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert_eq!(code, "update_unsettled", "{message}");
    assert!(!message.contains("The service is stopped"), "{message}");
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "app"),
        vec!["registry".to_string()],
        "the forward rebuild only"
    );
    assert_eq!(journal_step(&rig, "end")["detail"]["unsettled"], true);
    assert!(unsettled(&rig));
}

/// The reads of `app` an update to `NEW` on a fresh [`bare_rig`] makes before the first request `wanted` names.
fn reads_before_on_a_fresh_rig(wanted: impl Fn(&str, &str) -> bool) -> u32 {
    let probe = bare_rig(&Arc::new(AtomicBool::new(true)));
    let from = probe.fake.requests().len();
    update(&probe, json!({ "name": "app", "digest": NEW })).expect("updated");
    app_reads_before(&probe, from, false, wanted)
}

/// Round 10 (Astra #2): a digest-only update whose template now names a direct health port. The health check's
/// host-only ACL rule is a synchronous PATCH whose answer is lost and which has not applied yet: the provider keeps its
/// inverse because it may land later. The rollback puts the old health check back in the record, but a write's outcome
/// is still open: the journal says so, the boot stays marked unsettled, and the answer never says the old health
/// check is back.
#[test]
fn a_health_rule_write_whose_outcome_is_open_is_never_told_as_the_old_health_check_back() {
    let mut rig = bare_node(&Arc::new(AtomicBool::new(false)), None);
    let mut template = app_template();
    template.as_object_mut().unwrap().remove("lan");
    rig.template("app", template.clone());
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create without a health port");
    template["health"] = json!({ "port": 9090 });
    rig.template("app", template);
    handlers_with(&mut rig, Arc::new(|| NOW), Arc::new(|_, _, _, _, _| false));
    rig.fake.drop_patch_answer("/1.0/network-acls/", false);
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "rolled_back", "{message}");
    assert!(message.contains("apply health failed"), "{message}");
    assert!(!message.contains("old health check is back"), "{message}");
    assert!(message.contains("outcome is still open"), "{message}");
    assert!(message.contains("stays marked unsettled"), "{message}");
    let end = journal_step(&rig, "end");
    assert_eq!(end["detail"]["intentOpen"], true, "{end}");
    assert_ne!(end["detail"]["configAsBefore"], true, "{end}");
    assert!(unsettled(&rig), "an open write keeps the mark");
}

/// Round 10 (Astra #4): a running guest carries a `raw.lxc` value of the operator's own. Enabling no-new-privileges
/// replaces it, the service does not come back healthy, and putting the old record back takes Arca's value off without
/// bringing the operator's back. The final read compares the whole managed config with the instance as it was before:
/// `raw.lxc` differs, the journal says so, the answer names it instead of saying the old setting is back, and the
/// rollback keeps the mark.
#[test]
fn a_key_rollback_that_loses_an_operators_raw_lxc_names_it_and_keeps_the_boot_unsettled() {
    let up = Arc::new(AtomicBool::new(false));
    let rig = bare_rig(&up);
    rig.fake
        .set_instance_config(PROJECT, "app", "raw.lxc", "lxc.apparmor.allow_nesting=1");
    rig.template("app", strict_app());
    rig.allow_low_level();
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "rolled_back", "{message}");
    assert!(message.contains("did not come back healthy"), "{message}");
    assert_ne!(
        instance(&rig)["config"]["raw.lxc"],
        "lxc.apparmor.allow_nesting=1",
        "the operator's value is not back"
    );
    assert!(
        !message.contains("The old setting is back, in its record and in its instance's config"),
        "{message}"
    );
    assert!(message.contains("raw.lxc"), "{message}");
    let end = journal_step(&rig, "end");
    assert_eq!(end["detail"]["configAsBefore"], false, "{end}");
    assert!(
        end["detail"]["configDiffers"]
            .as_array()
            .expect("the keys")
            .contains(&json!("raw.lxc")),
        "{end}"
    );
    assert_eq!(end["detail"]["bootAsBefore"], false, "{end}");
    assert!(unsettled(&rig), "a rollback never undoes the mark");
}

/// Round 10 (Astra #5): a rollback put the old root back but could not put the old image back in the record, which
/// names the new digest while the boot is marked unsettled. Asked again for that digest once the node can write, the
/// update runs and rebuilds: the record alone never proves the service runs it.
#[test]
fn a_retry_of_a_digest_the_record_names_while_the_boot_is_unsettled_rebuilds() {
    let dir: Arc<std::sync::Mutex<Option<std::path::PathBuf>>> = Arc::default();
    let seen = Arc::clone(&dir);
    let rig = counted_rig(move |fake, call| match call {
        0 => fake.fail_reads("/1.0/network-acls/", 1, 500),
        1 => {
            if let Some(dir) = seen.lock().expect("the path").as_ref() {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o500)).expect("read-only");
            }
        }
        _ => {}
    });
    let mode = fs::metadata(&rig.dir)
        .expect("the state directory")
        .permissions();
    *dir.lock().expect("the path") = Some(rig.dir.clone());
    let result = update(&rig, json!({ "name": "app", "digest": NEW }));
    fs::set_permissions(&rig.dir, mode).expect("writable again");
    assert_eq!(refusal_words(result).0, "rolled_back");
    assert!(alias_of_record(&rig).ends_with(NEW));
    assert!(unsettled(&rig));
    let rebuilt = rig.fake.rebuilds(PROJECT, "app").len();
    let again = update(&rig, json!({ "name": "app", "digest": NEW })).expect("it runs");
    assert_eq!(again["updated"], true, "{again}");
    assert!(
        !again["message"]
            .as_str()
            .unwrap_or_default()
            .contains("already runs this digest"),
        "{again}"
    );
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "app").len(),
        rebuilt + 1,
        "the retry rebuilt the root"
    );
}

/// Round 10 (Astra #5): the record step fails after the node saved the new digest, and the rollback's stop is taken by
/// Incus with its reply lost: the new root may still be running. The record is never put back to the old image then,
/// so it keeps naming the new digest, and a request for the old digest runs the update instead of being told the
/// service already runs it.
#[test]
fn a_rollback_whose_stop_fails_never_puts_the_old_image_back_in_the_record() {
    let rig = counted_rig(|fake, call| {
        if call == 0 {
            fake.fail_reads("/1.0/network-acls/", 1, 500);
            fake.drop_state_answer(PROJECT, "app", "Running");
        }
    });
    let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert_eq!(code, "rollback_failed", "{message}");
    assert!(!message.contains("names the old image again"), "{message}");
    assert!(
        alias_of_record(&rig).ends_with(NEW),
        "{}",
        alias_of_record(&rig)
    );
    let end = journal_step(&rig, "end");
    assert!(end["detail"].get("sourceRestored").is_none(), "{end}");
    assert_eq!(end["detail"]["sourceKept"], true, "{end}");
    assert!(unsettled(&rig));
    // Round 12 (Astra HIGH #6): the lost stop was listed before it was sent: an immediate retry is refused while Incus
    // may not have registered it, even with an empty operations listing, and runs once the window has passed.
    assert_eq!(end["detail"]["opPending"], true, "{end}");
    assert_eq!(pending_of(&rig).expect("listed")["kind"], "unacknowledged");
    let rebuilt = rig.fake.rebuilds(PROJECT, "app").len();
    let (_, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": DIGEST })));
    assert!(message.contains("its answer was lost"), "{message}");
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "app").len(),
        rebuilt,
        "no rebuild sent"
    );
    let mut rig = rig;
    after_settle_window(&mut rig);
    let back = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect("it runs");
    assert_eq!(back["updated"], true, "{back}");
    assert_eq!(rig.fake.rebuilds(PROJECT, "app").len(), rebuilt + 1);
}

/// Round 10 (Astra #6): after the stop, the forward rebuild's own read of the instance is cut short before its POST is
/// sent. Nothing of the root was touched: the update is not unsettled, the original guest is started again, and nothing
/// is rebuilt.
#[test]
fn a_read_cut_before_the_rebuild_is_sent_recovers_the_original_guest() {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let reads = reads_before_on_a_fresh_rig(|method, path| {
        method == "POST" && path.starts_with("/1.0/instances/app/rebuild")
    });
    let rig = bare_rig(&Arc::new(AtomicBool::new(true)));
    let before = rig.fake.state_actions(PROJECT, "app").len();
    rig.fake.pass_reads(&path, reads - 1);
    rig.fake.cut_reads(&path, 1);
    let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert_ne!(code, "update_unsettled", "{message}");
    assert!(message.contains("rebuild failed"), "{message}");
    assert!(message.contains("Nothing was changed"), "{message}");
    assert!(rig.fake.rebuilds(PROJECT, "app").is_empty());
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["stop".to_string(), "start".to_string()],
        "the original guest is started again"
    );
    assert_eq!(instance(&rig)["status"], "Running");
    assert!(!unsettled(&rig), "nothing was changed");
}

/// Round 10 (Astra #6): a stopped service's update rebuilds the root, and the new version's start is taken by Incus,
/// which closes the connection before its answer: the start may still be going on. Nothing is rolled back (no rollback
/// rebuild is sent under it), and the mark stays.
#[test]
fn a_forward_start_whose_reply_is_lost_sends_no_rollback_rebuild() {
    let rig = bare_rig(&Arc::new(AtomicBool::new(true)));
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    rig.fake.drop_state_answer(PROJECT, "app", "Stopped");
    let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert_eq!(code, "update_unsettled", "{message}");
    assert!(message.contains("start"), "{message}");
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "app"),
        vec!["registry".to_string()],
        "the forward rebuild only: no rollback rebuild"
    );
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app"),
        ["start".to_string()],
        "the lost start only"
    );
    assert_eq!(journal_step(&rig, "end")["detail"]["unsettled"], true);
    assert!(unsettled(&rig));
}

/// Round 10 (Astra medium): the new version's port answers within the one-second check, and the read that would
/// confirm it is the instance is answered only after the check's deadline. A confirmation that ends after the deadline
/// confirms nothing: the health check does not pass.
#[test]
fn a_confirming_read_that_ends_after_the_health_deadline_does_not_pass() {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let armed = AtomicBool::new(false);
    let rig = counted_rig(move |fake, _| {
        if !armed.swap(true, Ordering::SeqCst) {
            fake.slow_reads(&path, 1, Duration::from_secs(3));
        }
    });
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "rolled_back", "{message}");
    assert!(message.contains("health check failed"), "{message}");
    assert!(!journal(&rig).contains(&("health".to_string(), true)));
}

/// Whether `app`'s root is marked as maybe not its record's image ([`arca::boot_unsettled::IMAGE_UNSETTLED_FILE`]).
fn image_unsettled(rig: &Rig) -> bool {
    flag_in(rig, arca::boot_unsettled::IMAGE_UNSETTLED_FILE)
}

/// Whether `app` is listed with an operation Incus may still run ([`arca::boot_unsettled::OP_PENDING_FILE`]).
fn op_pending(rig: &Rig) -> bool {
    pending_of(rig).is_some_and(|pending| pending["kind"] != "none")
}

/// `app`'s entry in the pending-operation record, when it has one.
fn pending_of(rig: &Rig) -> Option<Value> {
    let text = fs::read_to_string(rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE)).ok()?;
    let record: Value = serde_json::from_str(&text).expect("the record");
    assert_eq!(record["version"], 2, "{record}");
    record["entries"].get("service-app").cloned()
}

/// The node's handlers again, their clock past the settle window of an operation whose answer was lost at `NOW`, with
/// a health check that answers.
fn after_settle_window(rig: &mut Rig) {
    handlers_with(
        rig,
        Arc::new(|| NOW + arca::boot_unsettled::UNACKED_SETTLE_MS),
        Arc::new(|_, _, _, _, _| true),
    );
}

fn flag_in(rig: &Rig, file: &str) -> bool {
    fs::read_to_string(rig.dir.join(file)).is_ok_and(|text| {
        serde_json::from_str::<Value>(&text).expect("the record")["entries"]["service-app"] == true
    })
}

/// Marks `app`'s root and boot unsettled, as an update whose rollback could not restore the old root leaves them.
fn root_in_doubt(rig: &Rig) {
    for file in [
        arca::boot_unsettled::IMAGE_UNSETTLED_FILE,
        arca::boot_unsettled::BOOT_UNSETTLED_FILE,
    ] {
        let path = rig.dir.join(file);
        fs::write(
            &path,
            json!({ "version": 1, "entries": { "service-app": true }, "unlisted": false })
                .to_string(),
        )
        .expect("the record");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("0600");
    }
}

/// Round 11 (Astra HIGH #3): an earlier rollback left the root in doubt (the record names B, the root may be A). The
/// same digest asked for again is rebuilt, and its health check fails: rebuilding the record's image again would be no
/// rollback to what ran before, so none is made. The rollback fails, saying the image that ran before is not known,
/// and both marks stay.
#[test]
fn an_update_begun_with_its_root_in_doubt_never_rebuilds_the_record_image_as_a_rollback() {
    let rig = bare_rig(&Arc::new(AtomicBool::new(false)));
    root_in_doubt(&rig);
    let rebuilt = rig.fake.rebuilds(PROJECT, "app").len();
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "rollback_failed", "{message}");
    assert!(
        message.contains("ran before this update is not known")
            && message.contains("stays marked unsettled")
            && !message.contains("was rolled back"),
        "{message}"
    );
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "app").len(),
        rebuilt + 1,
        "the forward rebuild only"
    );
    assert!(image_unsettled(&rig));
    assert!(unsettled(&rig));
}

/// Round 11 (Astra HIGH #3): a root in doubt is never told as running the record's image: the same digest asked for
/// again rebuilds instead of answering that the service already runs it, and only that rebuild, healthy, takes the
/// root's mark off.
#[test]
fn a_root_in_doubt_takes_no_already_runs_shortcut_and_a_healthy_rebuild_settles_it() {
    let rig = bare_rig(&Arc::new(AtomicBool::new(true)));
    root_in_doubt(&rig);
    // The root alone in doubt: a boot in doubt keeps the shortcut off on its own.
    fs::remove_file(rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE))
        .expect("the boot record");
    let rebuilt = rig.fake.rebuilds(PROJECT, "app").len();
    let done = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect("it runs");
    assert_eq!(done["updated"], true, "{done}");
    assert!(
        !done["message"]
            .as_str()
            .unwrap_or_default()
            .contains("already runs this digest"),
        "{done}"
    );
    assert_eq!(rig.fake.rebuilds(PROJECT, "app").len(), rebuilt + 1);
    assert!(!image_unsettled(&rig), "a healthy rebuild settles the root");
    // Settled, the same digest is the shortcut again.
    let again = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect("answered");
    assert_eq!(again["updated"], false, "{again}");
}

/// Round 11 (Astra HIGH #4): the record step saved B and failed, and the rollback rebuilds A; while the old version is
/// watched, another instance is under the name. The instance is not confirmed as the one the update was for, so the
/// record is never put back to A (it keeps B, `sourceKept`), and the root and the boot stay marked.
#[test]
fn a_rollback_that_sees_a_replacement_never_puts_the_old_image_back_in_the_record() {
    let swap: Arc<std::sync::Mutex<Option<Value>>> = Arc::default();
    let held = Arc::clone(&swap);
    let rig = counted_rig(move |fake, call| match call {
        0 => fake.fail_reads("/1.0/network-acls/", 1, 500),
        1 => {
            if let Some(replacement) = held.lock().expect("the replacement").take() {
                fake.answer_reads(
                    &format!("/1.0/instances/app?project={PROJECT}"),
                    1000,
                    replacement,
                );
            }
        }
        _ => {}
    });
    *swap.lock().expect("the replacement") = Some(replacement_of_app(&rig, "Running"));
    let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert_eq!(code, "rolled_back", "{message}");
    assert!(message.contains("is another one now"), "{message}");
    assert!(alias_of_record(&rig).ends_with(NEW), "the record keeps B");
    let end = journal_step(&rig, "end");
    assert_eq!(end["detail"]["sourceKept"], true, "{end}");
    assert!(end["detail"].get("sourceRestored").is_none(), "{end}");
    assert_eq!(end["detail"]["sameInstance"], false, "{end}");
    assert!(image_unsettled(&rig));
    assert!(unsettled(&rig));
}

/// Round 11 (Astra HIGH #4): as in the record step's own test, the rollback puts the old image back in the record on
/// the same instance; the final read is made after that put-back, and the root, rebuilt healthy as the record names
/// it, is no longer in doubt.
#[test]
fn a_rollback_on_the_same_instance_reads_its_end_after_the_record_is_put_back() {
    let rig = counted_rig(|fake, call| {
        if call == 0 {
            fake.fail_reads("/1.0/network-acls/", 1, 500);
        }
    });
    let from = rig.fake.requests().len();
    let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert_eq!(code, "rolled_back", "{message}");
    assert_eq!(journal_step(&rig, "end")["detail"]["sourceRestored"], true);
    // The last read of the instance comes after the last write the put-back made through the kernel: the source's
    // amendment, which reconciles the instance after the rollback's rebuild.
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let requests = &rig.fake.requests()[from..];
    let last_read = requests
        .iter()
        .rposition(|request| request.method == "GET" && request.path.starts_with(&path))
        .expect("a read");
    let last_rebuild = requests
        .iter()
        .rposition(|request| {
            request.method == "POST" && request.path.starts_with("/1.0/instances/app/rebuild")
        })
        .expect("the rollback's rebuild");
    assert!(last_read > last_rebuild);
    // Round 12 (Astra nit): the final read is strictly after the source amendment, not only after the rebuild. The
    // amendment writes the record through the kernel and sends Incus nothing it can be told by, so the journal orders
    // them: the rollback's last read ("rolled back") is after "put source back", and it is a second read of the
    // instance after the rebuild, beside the one the old version's check made before the amendment.
    let steps = journal(&rig);
    let amended = steps
        .iter()
        .position(|(step, _)| step == "put source back")
        .expect("the source amendment");
    let final_read = steps
        .iter()
        .rposition(|(step, _)| step == "rolled back")
        .expect("the final read");
    assert!(final_read > amended, "{steps:?}");
    assert_eq!(
        steps[..amended]
            .iter()
            .filter(|(step, _)| step == "rolled back")
            .count()
            + 1,
        steps
            .iter()
            .filter(|(step, _)| step == "rolled back")
            .count(),
        "exactly one final read after the amendment: {steps:?}"
    );
    let reads_after_rebuild = requests[last_rebuild..]
        .iter()
        .filter(|request| request.method == "GET" && request.path.starts_with(&path))
        .count();
    assert!(reads_after_rebuild >= 2, "{reads_after_rebuild}");
    assert!(
        !image_unsettled(&rig),
        "the old root, healthy, is the record's image again"
    );
    assert!(unsettled(&rig), "a rollback never undoes the boot mark");
}

/// Round 11 (Astra HIGH #6): the forward start's end is not known, so the update ends unsettled and lists the start as
/// pending. A direct retry while Incus still runs an operation on the instance, or while its operations cannot be
/// read, is refused with no rebuild sent; once Incus lists none, the retry runs and takes the listing off.
#[test]
fn a_retry_waits_while_a_lost_forward_start_may_still_run() {
    let rig = bare_rig(&Arc::new(AtomicBool::new(true)));
    // Found stopped, so the forward start is the update's first state change: Incus takes it and its answer is lost.
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    rig.fake.drop_state_answer(PROJECT, "app", "Running");
    let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert_eq!(code, "update_unsettled", "{message}");
    assert!(op_pending(&rig));
    assert_eq!(journal_step(&rig, "end")["detail"]["opPending"], true);
    let rebuilt = rig.fake.rebuilds(PROJECT, "app").len();

    let operation = rig.fake.hold_operation(&arca_kernel::ownership::ObjectRef {
        kind: arca_kernel::ownership::IncusKind::Instance,
        project: PROJECT.to_string(),
        parent: None,
        name: "app".to_string(),
        uuid: None,
    });
    let (_, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert!(message.contains("still running an operation"), "{message}");
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "app").len(),
        rebuilt,
        "no rebuild sent"
    );
    rig.fake.release_operation(&operation);

    rig.fake.set_operations_unreadable(true);
    let (_, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    rig.fake.set_operations_unreadable(false);
    assert!(
        message.contains("operations could not be read"),
        "{message}"
    );
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "app").len(),
        rebuilt,
        "no rebuild sent"
    );
    assert!(op_pending(&rig));

    // Round 12 (Astra HIGH #6): the start's answer was lost, so Incus may not have registered it yet: an instant empty
    // listing proves nothing, and the retry is refused until the settle window has passed.
    assert_eq!(pending_of(&rig).expect("listed")["kind"], "unacknowledged");
    let (_, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert!(message.contains("its answer was lost"), "{message}");
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "app").len(),
        rebuilt,
        "no rebuild sent"
    );
    assert!(op_pending(&rig));

    let mut rig = rig;
    after_settle_window(&mut rig);
    let done = update(&rig, json!({ "name": "app", "digest": NEW })).expect("it runs");
    assert_eq!(done["updated"], true, "{done}");
    assert!(!op_pending(&rig));
    assert_eq!(rig.fake.rebuilds(PROJECT, "app").len(), rebuilt + 1);
}

/// Round 11 (Astra HIGH #2): a `noNewPrivileges` change whose restart fails puts the record back, and the put-back's
/// PATCH is taken by Incus, which drops its answer. The put-back is carried open, so a retry never settles over it.
#[test]
fn a_key_restart_failures_put_back_whose_answer_is_lost_is_carried_open() {
    let rig = bare_rig(&Arc::new(AtomicBool::new(true)));
    rig.template("app", strict_app());
    rig.allow_low_level();
    // The restart ends in Incus's own failure: it runs no more, so the record is put back (a restart that may still
    // run gets no put-back at all).
    rig.fake.hold_state_ending(
        PROJECT,
        "app",
        Duration::from_millis(20),
        Some("the restart failed"),
    );
    rig.fake
        .drop_patch_answer_after("/1.0/instances/app", false, 1);
    rig.fake.set_operations_unreadable(true);
    let (_, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    ));
    rig.fake.set_operations_unreadable(false);
    assert!(message.contains("the restart failed"), "{message}");
    assert!(
        !message.contains("its instance's config are as they were"),
        "{message}"
    );
    let restart = journal_step(&rig, "restart");
    assert_eq!(restart["detail"]["intentOpen"], true, "{restart}");
    let open = fs::read_to_string(rig.dir.join(arca::boot_unsettled::WRITE_OPEN_FILE))
        .expect("the open-write record");
    assert!(open.contains("instance/"), "{open}");
    assert!(unsettled(&rig));
}

/// Round 12 (Astra HIGH #6): the pending-operation record cannot be written (a directory where the file goes). Each
/// operation is listed before it is sent, so nothing is: no stop and no rebuild POST for a running service, no rebuild
/// POST for a stopped one, and the answer says nothing was changed. Round 14 (Astra HIGH #5): such a record cannot be
/// read either, so it may hold an operation in flight: the call is refused before anything, naming the record.
#[test]
fn an_operation_whose_pending_listing_cannot_be_saved_is_never_sent() {
    for status in ["Running", "Stopped"] {
        let rig = bare_rig(&Arc::new(AtomicBool::new(true)));
        rig.fake.set_instance_status(PROJECT, "app", status);
        fs::create_dir(rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE)).expect("a directory");
        let from = rig.fake.requests().len();
        let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
        assert_eq!(code, "refused", "{status}: {message}");
        assert!(
            message.contains("service-op-pending.json") && message.contains("Nothing was changed"),
            "{status}: {message}"
        );
        let sent: Vec<_> = rig.fake.requests()[from..]
            .iter()
            .filter(|request| {
                (request.method == "POST" && request.path.starts_with("/1.0/instances/app/rebuild"))
                    || (request.method == "PUT"
                        && request.path.starts_with("/1.0/instances/app/state"))
            })
            .map(|request| format!("{} {}", request.method, request.path))
            .collect();
        assert!(sent.is_empty(), "{status}: nothing sent: {sent:?}");
        assert!(alias_of_record(&rig).ends_with(DIGEST), "{status}");
        assert_eq!(instance(&rig)["status"], status, "{status}");
    }
}

/// Round 12 (Astra HIGH #6 + Neon low note): the forward stop is tracked. Incus takes it and its answer is lost: the
/// update ends unsettled with the stop listed as pending, sends no start or rebuild after it, and an immediate retry is
/// refused even though Incus lists no operation.
#[test]
fn a_lost_forward_stop_is_listed_pending_and_gets_no_start() {
    let mut rig = bare_rig(&Arc::new(AtomicBool::new(true)));
    let puts = |rig: &Rig| {
        rig.fake
            .requests()
            .iter()
            .filter(|request| {
                request.method == "PUT" && request.path.starts_with("/1.0/instances/app/state")
            })
            .count()
    };
    let before = puts(&rig);
    rig.fake.drop_state_answer(PROJECT, "app", "Stopped");
    let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert_eq!(code, "update_unsettled", "{message}");
    assert!(message.contains("the stop"), "{message}");
    assert_eq!(
        puts(&rig),
        before + 1,
        "the stop alone: no start after a stop whose end is not known"
    );
    assert!(rig.fake.rebuilds(PROJECT, "app").is_empty(), "no rebuild");
    assert_eq!(journal_step(&rig, "end")["detail"]["opPending"], true);
    assert_eq!(pending_of(&rig).expect("listed")["kind"], "unacknowledged");
    let (_, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert!(message.contains("its answer was lost"), "{message}");
    assert_eq!(puts(&rig), before + 1, "the retry sent nothing");
    after_settle_window(&mut rig);
    rig.fake.set_instance_status(PROJECT, "app", "Running");
    let done = update(&rig, json!({ "name": "app", "digest": NEW })).expect("it runs");
    assert_eq!(done["updated"], true, "{done}");
    assert!(!op_pending(&rig));
}

/// Round 12 (Astra HIGH #5): a lost forward start is listed pending. The template now changes `noNewPrivileges`, and
/// a direct update for the digest the record names takes the key's own route: it is refused under the claim, before
/// its first write, while Incus runs an operation on the instance and while the lost start may not be registered yet,
/// with no PATCH and no restart sent.
#[test]
fn the_key_route_waits_while_a_lost_start_may_still_run() {
    let rig = bare_rig(&Arc::new(AtomicBool::new(true)));
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    rig.fake.drop_state_answer(PROJECT, "app", "Running");
    let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert_eq!(code, "update_unsettled", "{message}");
    assert!(op_pending(&rig));
    rig.template("app", strict_app());
    rig.allow_low_level();
    let writes = |rig: &Rig| {
        rig.fake
            .requests()
            .iter()
            .filter(|request| {
                request.path.starts_with("/1.0/instances/app")
                    && (request.method == "PATCH"
                        || (request.method == "PUT"
                            && request.path.starts_with("/1.0/instances/app/state")))
            })
            .count()
    };
    let sent = writes(&rig);
    let operation = rig.fake.hold_operation(&arca_kernel::ownership::ObjectRef {
        kind: arca_kernel::ownership::IncusKind::Instance,
        project: PROJECT.to_string(),
        parent: None,
        name: "app".to_string(),
        uuid: None,
    });
    let (_, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": DIGEST })));
    assert!(message.contains("still running an operation"), "{message}");
    rig.fake.release_operation(&operation);
    let (_, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": DIGEST })));
    assert!(message.contains("its answer was lost"), "{message}");
    assert_eq!(writes(&rig), sent, "no PATCH and no restart");
    assert!(!record_flag(&rig), "the record keeps its setting");
}

/// Round 12 (Astra HIGH #2): the digest update's health check adds a host-only ACL rule, whose PATCH Incus drops the
/// answer to, while the open-write record cannot be saved. The run puts nothing back over that write (the health
/// record stays as written, so the kernel keeps the entry open) and journals `openRecordSaved: false`. Once the record
/// can be written again, a later update saves the kernel's open write before it proposes anything, and never settles
/// over the ACL.
#[test]
fn an_open_acl_write_that_could_not_be_saved_is_never_put_back_or_settled_over() {
    let mut rig = bare_node(&Arc::new(AtomicBool::new(false)), None);
    let mut template = app_template();
    template.as_object_mut().unwrap().remove("lan");
    rig.template("app", template.clone());
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create without a health port");
    template["health"] = json!({ "port": 9090 });
    rig.template("app", template);
    handlers_with(&mut rig, Arc::new(|| NOW), Arc::new(|_, _, _, _, _| false));
    let record = rig.dir.join(arca::boot_unsettled::WRITE_OPEN_FILE);
    fs::create_dir(&record).expect("a directory");
    rig.fake.drop_patch_answer("/1.0/network-acls/", false);
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    ));
    assert!(
        matches!(code.as_str(), "rolled_back" | "rollback_failed"),
        "{code}: {message}"
    );
    assert!(message.contains("apply health failed"), "{message}");
    assert!(!message.contains("old health check is back"), "{message}");
    let put_back = journal_step(&rig, "put health back");
    assert_eq!(put_back["detail"]["skipped"], true, "{put_back}");
    assert_eq!(put_back["detail"]["openRecordSaved"], false, "{put_back}");
    assert_eq!(
        journal_step(&rig, "end")["detail"]["openRecordSaved"],
        false
    );
    assert_eq!(
        rig.service_config("app").health.map(|health| health.port),
        Some(9090),
        "the health record was not put back"
    );
    assert!(unsettled(&rig));

    // Writable again: the next update saves the kernel's open write first, and the ACL stays open after it.
    fs::remove_dir(&record).expect("writable again");
    handlers_with(&mut rig, Arc::new(|| NOW), Arc::new(|_, _, _, _, _| true));
    let done = update(&rig, json!({ "name": "app", "digest": NEW }));
    let open: Value =
        serde_json::from_str(&fs::read_to_string(&record).expect("saved")).expect("the record");
    let targets = open["entries"]["service-app"].to_string();
    assert!(
        targets.contains(&format!("acl/default//{PROJECT}-svc-app")) || targets.contains("\"*\""),
        "{targets}"
    );
    if let Ok(done) = &done {
        assert_eq!(
            journal_step(&rig, "end")["detail"]["intentOpen"],
            true,
            "{done}"
        );
    }
    assert!(unsettled(&rig), "never settled over the open ACL write");
}

/// A service `name` beside `app`, made from a template of its own: a proposal for another entry of the same node.
fn another_service(rig: &Rig, name: &str) -> Result<Value, CallError> {
    let mut template = app_template();
    template["name"] = json!(name);
    template.as_object_mut().unwrap().remove("lan");
    rig.template(name, template);
    rig.call("service_create", json!({ "name": name, "template": name }))
}

/// The requests a call sent that write `app`'s ACL.
fn acl_writes(rig: &Rig, from: usize) -> usize {
    let acl = format!("/1.0/network-acls/{PROJECT}-svc-app");
    rig.fake.requests()[from..]
        .iter()
        .filter(|request| request.method != "GET" && request.path.starts_with(&acl))
        .count()
}

/// Round 13 (Astra HIGH #1): the digest update's host-only ACL rule is a PATCH whose answer Incus drops, while the
/// open-write record cannot be saved: the run puts nothing back, and the kernel holds `app` unconverged with that ACL
/// write marked uncertain. A proposal for another service reconciles every entry: while the record is still
/// unwritable it leaves `app` as it is (no write to its ACL, not converged) and the other service is made. Once the
/// record is writable, the next proposal for another service saves `app`'s ACL target first and only then converges
/// `app`, so a later update of `app` never settles its boot over the earlier ACL write. Once an operator took the
/// record away, a later proposal never writes the converged entry's target back.
#[test]
fn another_services_proposal_never_converges_over_an_unsaved_uncertain_acl_write() {
    let mut rig = bare_node(&Arc::new(AtomicBool::new(false)), None);
    let mut template = app_template();
    template.as_object_mut().unwrap().remove("lan");
    rig.template("app", template.clone());
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create without a health port");
    template["health"] = json!({ "port": 9090 });
    rig.template("app", template);
    handlers_with(&mut rig, Arc::new(|| NOW), Arc::new(|_, _, _, _, _| false));
    let record = rig.dir.join(arca::boot_unsettled::WRITE_OPEN_FILE);
    fs::create_dir(&record).expect("a directory");
    rig.fake.drop_patch_answer("/1.0/network-acls/", false);
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    ));
    assert!(
        matches!(code.as_str(), "rolled_back" | "rollback_failed"),
        "{code}: {message}"
    );
    assert_eq!(
        journal_step(&rig, "put health back")["detail"]["skipped"],
        true
    );
    let acl_target = format!("acl/default//{PROJECT}-svc-app");

    // Still unwritable: another service's create runs, and `app` is left as it is.
    let from = rig.fake.requests().len();
    another_service(&rig, "web").expect("the other service is made");
    assert_eq!(acl_writes(&rig, from), 0, "nothing written to app's ACL");
    assert_eq!(
        rig.service_config("app").health.map(|health| health.port),
        Some(9090),
        "app's record is as the run left it"
    );
    assert!(unsettled(&rig));

    // Writable again: the next proposal for another service saves app's ACL target before app is applied again.
    fs::remove_dir(&record).expect("writable again");
    let from = rig.fake.requests().len();
    another_service(&rig, "api").expect("the other service is made");
    assert!(
        acl_writes(&rig, from) > 0,
        "app applied again, and converged"
    );
    let open: Value =
        serde_json::from_str(&fs::read_to_string(&record).expect("saved")).expect("the record");
    assert!(
        open["entries"]["service-app"]
            .as_array()
            .is_some_and(|targets| targets.contains(&json!(acl_target))),
        "{open}"
    );

    // An update of app now: the ACL write may still land, so its boot is never settled over it.
    handlers_with(&mut rig, Arc::new(|| NOW), Arc::new(|_, _, _, _, _| true));
    let done = update(&rig, json!({ "name": "app", "digest": NEW })).expect("it runs");
    assert_eq!(done["updated"], true, "{done}");
    assert_eq!(journal_step(&rig, "end")["detail"]["intentOpen"], true);
    assert!(unsettled(&rig), "never settled over the open ACL write");

    // An operator takes the record away once Incus is known idle: a later proposal never writes the converged app's
    // target back.
    fs::remove_file(&record).expect("cleared");
    another_service(&rig, "worker2").expect("the other service is made");
    let text = fs::read_to_string(&record).unwrap_or_default();
    assert!(!text.contains("service-app"), "{text}");

    // Round 14 (Astra HIGH #2): nor does a change of app itself: an update back to its first digest proposes app's own
    // record, which never lists the ACL write the operator accounted for again. Nothing is open, so the same update
    // asked for again restarts app and settles its boot.
    let done = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect("it runs");
    assert_eq!(done["updated"], true, "{done}");
    let text = fs::read_to_string(&record).unwrap_or_default();
    assert!(!text.contains("service-app"), "{text}");
    assert_eq!(journal_step(&rig, "end")["detail"]["intentOpen"], false);
    let done = update(&rig, json!({ "name": "app", "digest": DIGEST })).expect("verified");
    assert!(
        done["message"]
            .as_str()
            .unwrap_or_default()
            .contains("its boot is settled"),
        "{done}"
    );
    let text = fs::read_to_string(&record).unwrap_or_default();
    assert!(!text.contains("service-app"), "{text}");
    assert!(!unsettled(&rig), "settled: nothing is open");

    // Round 15 (Astra HIGH #4): an edit of app whose desired document is saved, and the node stops before it reconciles
    // it. The start finds app's entry unlike the one it converged on, and still never lists the ACL write the operator
    // accounted for again.
    let snapshot = crate::rebind::copy_saved_state(&rig);
    {
        let mut store = arca::desired_store::DesiredStore::open(
            &snapshot,
            NodeKey::load_or_create(&rig.dir.join("node.key")).expect("the key"),
        )
        .expect("the store");
        let mut entry = store
            .current()
            .expect("a document")
            .document
            .entries
            .iter()
            .find(|entry| entry.id.0 == "service-app")
            .expect("app")
            .clone();
        entry.config["environment"]["MODE"] = json!("edited");
        entry.digest = Digest::of(
            arca_kernel::canon::canonical_json(&entry.config)
                .expect("canonical")
                .as_bytes(),
        );
        store
            .propose(vec![arca::desired_store::EntryChange::Put(entry)], NOW)
            .expect("saved, not reconciled");
    }
    drop(crate::rebind::reopen(&rig, &snapshot).expect("it starts"));
    let text = fs::read_to_string(snapshot.join(arca::boot_unsettled::WRITE_OPEN_FILE))
        .unwrap_or_default();
    assert!(!text.contains("service-app"), "{text}");

    // Round 16 (Astra HIGH #6): such an edit saved on this node whose apply fails before app converges (its instance
    // cannot be read), as a start whose reconciliation failed leaves it: app's entry is unlike the one it converged on.
    // Once reads work again, an update of app saves no write the operator accounted for back to the record.
    let instance_path = format!("/1.0/instances/app?project={PROJECT}");
    let mut edited = rig
        .kernel
        .lock()
        .expect("kernel")
        .entries()
        .iter()
        .find(|entry| entry.id.0 == "service-app")
        .expect("app")
        .clone();
    edited.config["environment"]["MODE"] = json!("edited again");
    edited.digest = Digest::of(
        arca_kernel::canon::canonical_json(&edited.config)
            .expect("canonical")
            .as_bytes(),
    );
    rig.fake.fail_reads(&instance_path, 1, 500);
    let outcomes = rig
        .kernel
        .lock()
        .expect("kernel")
        .propose(vec![arca::desired_store::EntryChange::Put(edited)], NOW)
        .expect("saved");
    assert!(
        format!("{outcomes:?}").contains("Failed"),
        "app did not converge: {outcomes:?}"
    );
    let _ = update(&rig, json!({ "name": "app", "digest": DIGEST }));
    let text = fs::read_to_string(&record).unwrap_or_default();
    assert!(!text.contains("service-app"), "{text}");
}

/// `app` made without a health port, its template now naming one (9090), and its health check failing.
fn app_gaining_a_health_port() -> Rig {
    let mut rig = bare_node(&Arc::new(AtomicBool::new(false)), None);
    let mut template = app_template();
    template.as_object_mut().unwrap().remove("lan");
    rig.template("app", template.clone());
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create without a health port");
    template["health"] = json!({ "port": 9090 });
    rig.template("app", template);
    handlers_with(&mut rig, Arc::new(|| NOW), Arc::new(|_, _, _, _, _| false));
    rig
}

/// Round 14 (Astra HIGH #1, Neon HIGH #1): [`app_gaining_a_health_port`] with the open-write record unwritable (a
/// directory there, whose path is returned). The digest update's host-only ACL rule is a PATCH whose answer Incus
/// drops before it applies, and the read right after it fails: the provider leaves the PATCH's intent open with no
/// outcome (`Unresolved`), the only trace of a write that may still land.
fn unresolved_acl_write() -> (Rig, std::path::PathBuf) {
    let acls = "/1.0/network-acls/";
    let run = |rig: &Rig| {
        rig.fake.drop_patch_answer(acls, false);
        let _ = update(
            rig,
            json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
        );
    };
    // The reads of ACLs the same update makes before its PATCH, on a node of its own.
    let probe = app_gaining_a_health_port();
    fs::create_dir(probe.dir.join(arca::boot_unsettled::WRITE_OPEN_FILE)).expect("a directory");
    let from = probe.fake.requests().len();
    run(&probe);
    let requests = probe.fake.requests()[from..].to_vec();
    let patch = requests
        .iter()
        .position(|request| request.method == "PATCH" && request.path.starts_with(acls))
        .expect("the ACL PATCH");
    let reads = requests[..patch]
        .iter()
        .filter(|request| request.method == "GET" && request.path.starts_with(acls))
        .count();
    let rig = app_gaining_a_health_port();
    let record = rig.dir.join(arca::boot_unsettled::WRITE_OPEN_FILE);
    fs::create_dir(&record).expect("a directory");
    rig.fake
        .pass_reads(acls, u32::try_from(reads).expect("a count"));
    rig.fake.fail_reads(acls, 1, 500);
    run(&rig);
    assert_eq!(open_acl_intents(&rig.dir), 1, "the PATCH's intent is open");
    (rig, record)
}

/// The intents with no outcome in the journal of the state directory `dir` that name `app`'s ACL.
fn open_acl_intents(dir: &std::path::Path) -> usize {
    let (records, _) =
        arca_kernel::journal::read_journal(&dir.join("journal.jsonl")).expect("the journal");
    let mut latest = std::collections::BTreeMap::new();
    for record in records {
        latest.insert(record.id, record);
    }
    latest
        .values()
        .filter(|record| {
            record.state == arca_kernel::journal::EffectState::Intent
                && record.target.kind == IncusKind::Acl
                && record.target.name == format!("{PROJECT}-svc-app")
        })
        .count()
}

/// Round 14 (Astra HIGH #1, Neon HIGH #1): an unresolved ACL PATCH of `app` whose open-write record cannot be saved. A
/// proposal for another service leaves app's intent open and untouched (not even read); once the record is writable,
/// the next one saves app's ACL target before the intent is settled, and a retry of app never settles over it.
#[test]
fn an_unresolved_acl_write_is_carried_before_any_proposal_settles_it() {
    let (mut rig, record) = unresolved_acl_write();
    let acl = format!("/1.0/network-acls/{PROJECT}-svc-app");
    let acl_target = format!("acl/default//{PROJECT}-svc-app");

    // Still unwritable: app's intent is its write's only trace, so it is left as it is.
    let from = rig.fake.requests().len();
    let _ = another_service(&rig, "web");
    assert!(
        rig.fake.requests()[from..]
            .iter()
            .all(|request| !request.path.starts_with(&acl)),
        "app's ACL is neither read nor written"
    );
    assert_eq!(open_acl_intents(&rig.dir), 1, "left open");

    // Writable again: app's ACL target is saved before its intent is settled.
    fs::remove_dir(&record).expect("writable again");
    another_service(&rig, "api").expect("the other service is made");
    let open: Value =
        serde_json::from_str(&fs::read_to_string(&record).expect("saved")).expect("the record");
    assert!(
        open["entries"]["service-app"]
            .as_array()
            .is_some_and(|targets| targets.contains(&json!(acl_target))),
        "{open}"
    );
    assert_eq!(open_acl_intents(&rig.dir), 0, "settled once carried");

    // A retry of app never settles its boot over the ACL write.
    handlers_with(&mut rig, Arc::new(|| NOW), Arc::new(|_, _, _, _, _| true));
    if let Ok(done) = update(&rig, json!({ "name": "app", "digest": NEW })) {
        assert!(
            !done["message"]
                .as_str()
                .unwrap_or_default()
                .contains("its boot is settled"),
            "{done}"
        );
    }
    let open: Value =
        serde_json::from_str(&fs::read_to_string(&record).expect("saved")).expect("the record");
    assert!(
        open["entries"]["service-app"]
            .as_array()
            .is_some_and(|targets| targets.contains(&json!(acl_target))),
        "{open}"
    );
    assert!(unsettled(&rig), "never settled over the open ACL write");
}

/// Round 14 (Astra HIGH #1): a node starts with an unresolved ACL PATCH of `app` in its journal, which Incus shows
/// still holding the old rules. While the open-write record cannot be written, the start leaves the intent open and
/// untouched; once it can, the start saves the ACL target first, and only then settles the intent.
#[test]
fn a_start_carries_an_unresolved_acl_write_before_it_settles_it() {
    let (rig, _) = unresolved_acl_write();
    let snapshot = crate::rebind::copy_saved_state(&rig);
    let record = snapshot.join(arca::boot_unsettled::WRITE_OPEN_FILE);
    fs::create_dir(&record).expect("a directory");
    drop(crate::rebind::reopen(&rig, &snapshot).expect("it starts"));
    assert_eq!(open_acl_intents(&snapshot), 1, "left open and untouched");
    fs::remove_dir(&record).expect("writable again");
    drop(crate::rebind::reopen(&rig, &snapshot).expect("it starts"));
    let open: Value =
        serde_json::from_str(&fs::read_to_string(&record).expect("saved")).expect("the record");
    assert!(
        open["entries"]["service-app"].as_array().is_some_and(
            |targets| targets.contains(&json!(format!("acl/default//{PROJECT}-svc-app")))
        ),
        "{open}"
    );
    assert_eq!(open_acl_intents(&snapshot), 0, "settled once carried");
}

/// Round 15 (Astra HIGH #3): an unresolved ACL PATCH of `app` whose open-write record cannot be saved. A removal of app
/// is refused before it is saved, with nothing sent to its ACL. A node that starts with the removal saved anyway (app
/// omitted from its document, its intent still open) leaves the intent open and app's objects as they are while the
/// record is unwritable, and once it is writable carries the ACL target before it settles the intent.
#[test]
fn a_removal_never_sends_an_inverse_over_an_unsaved_uncertain_acl_write() {
    let (rig, _) = unresolved_acl_write();
    let from = rig.fake.requests().len();
    let refused = rig
        .kernel
        .lock()
        .expect("kernel")
        .propose(
            vec![arca::desired_store::EntryChange::Remove(EntryId(
                "service-app".into(),
            ))],
            NOW,
        )
        .expect_err("refused before it is saved");
    assert!(
        format!("{refused}").contains("its removal is not saved"),
        "{refused}"
    );
    assert_eq!(acl_writes(&rig, from), 0, "no inverse ACL PATCH");
    assert!(
        rig.kernel
            .lock()
            .expect("kernel")
            .entries()
            .iter()
            .any(|entry| entry.id.0 == "service-app"),
        "the removal was not saved"
    );
    assert_eq!(open_acl_intents(&rig.dir), 1, "left open");

    let snapshot = crate::rebind::copy_saved_state(&rig);
    {
        let mut store = arca::desired_store::DesiredStore::open(
            &snapshot,
            NodeKey::load_or_create(&rig.dir.join("node.key")).expect("the key"),
        )
        .expect("the store");
        store
            .propose(
                vec![arca::desired_store::EntryChange::Remove(EntryId(
                    "service-app".into(),
                ))],
                NOW,
            )
            .expect("saved, not reconciled");
    }
    let record = snapshot.join(arca::boot_unsettled::WRITE_OPEN_FILE);
    fs::create_dir(&record).expect("a directory");
    let from = rig.fake.requests().len();
    drop(crate::rebind::reopen(&rig, &snapshot).expect("it starts"));
    assert_eq!(acl_writes(&rig, from), 0, "nothing sent to app's ACL");
    assert!(
        rig.fake.holds("instance", PROJECT, "app"),
        "app is not removed"
    );
    assert_eq!(open_acl_intents(&snapshot), 1, "left open and untouched");
    fs::remove_dir(&record).expect("writable again");
    drop(crate::rebind::reopen(&rig, &snapshot).expect("it starts"));
    let open: Value =
        serde_json::from_str(&fs::read_to_string(&record).expect("saved")).expect("the record");
    assert!(
        open["entries"]["service-app"].as_array().is_some_and(
            |targets| targets.contains(&json!(format!("acl/default//{PROJECT}-svc-app")))
        ),
        "{open}"
    );
    assert_eq!(open_acl_intents(&snapshot), 0, "settled once carried");
}

/// The applied effects in the journal of the state directory `dir` that name `app`'s ACL and that the provider answered
/// may still land: no intent is left to find them by.
fn uncertain_acl_effects(dir: &std::path::Path) -> usize {
    let (records, _) =
        arca_kernel::journal::read_journal(&dir.join("journal.jsonl")).expect("the journal");
    let mut latest = std::collections::BTreeMap::new();
    for record in records {
        latest.insert(record.id, record);
    }
    latest
        .values()
        .filter(|record| {
            record.state == arca_kernel::journal::EffectState::Applied
                && record.uncertain
                && record.target.kind == IncusKind::Acl
                && record.target.name == format!("{PROJECT}-svc-app")
        })
        .count()
}

/// Round 16 (Astra HIGH #5): the digest update's ACL PATCH loses its answer, and the provider records it applied but
/// uncertain (it may still land), with the open-write record unwritable: no intent is left of it. A node that starts
/// with app's removal saved (app omitted from its document) finds app from that effect alone: while the record is
/// unwritable it sends nothing to app's ACL and removes nothing; once it is writable it carries the ACL target first.
#[test]
fn a_removal_never_sends_an_inverse_over_an_applied_uncertain_acl_write() {
    let rig = app_gaining_a_health_port();
    let record = rig.dir.join(arca::boot_unsettled::WRITE_OPEN_FILE);
    fs::create_dir(&record).expect("a directory");
    rig.fake.drop_patch_answer("/1.0/network-acls/", false);
    let _ = update(
        &rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    );
    assert_eq!(open_acl_intents(&rig.dir), 0, "no intent is left of it");
    assert_eq!(
        uncertain_acl_effects(&rig.dir),
        1,
        "applied, and may still land"
    );

    let snapshot = crate::rebind::copy_saved_state(&rig);
    {
        let mut store = arca::desired_store::DesiredStore::open(
            &snapshot,
            NodeKey::load_or_create(&rig.dir.join("node.key")).expect("the key"),
        )
        .expect("the store");
        store
            .propose(
                vec![arca::desired_store::EntryChange::Remove(EntryId(
                    "service-app".into(),
                ))],
                NOW,
            )
            .expect("saved, not reconciled");
    }
    let record = snapshot.join(arca::boot_unsettled::WRITE_OPEN_FILE);
    fs::create_dir(&record).expect("a directory");
    let from = rig.fake.requests().len();
    drop(crate::rebind::reopen(&rig, &snapshot).expect("it starts"));
    assert_eq!(acl_writes(&rig, from), 0, "no inverse ACL PATCH");
    assert!(
        rig.fake.holds("instance", PROJECT, "app"),
        "app is not removed"
    );
    assert_eq!(uncertain_acl_effects(&snapshot), 1, "left as it is");
    fs::remove_dir(&record).expect("writable again");
    drop(crate::rebind::reopen(&rig, &snapshot).expect("it starts"));
    let open: Value =
        serde_json::from_str(&fs::read_to_string(&record).expect("saved")).expect("the record");
    assert!(
        open["entries"]["service-app"].as_array().is_some_and(
            |targets| targets.contains(&json!(format!("acl/default//{PROJECT}-svc-app")))
        ),
        "{open}"
    );
}

/// Whether a state change of `app` reached the fake after its first `from` requests: the send has happened.
fn state_put_since(fake: &FakeIncus, from: usize) -> bool {
    fake.requests()[from..].iter().any(|request| {
        request.method == "PUT" && request.path.starts_with("/1.0/instances/app/state")
    })
}

/// Round 13 (Astra HIGH #3): the forward start is listed as in flight before it is sent. Its answer is lost while the
/// clock moves on during the send: the unacknowledged listing that replaces it once the answer is in is timed from
/// then, the post-send clock, so its settle window is measured from after the lost answer.
#[test]
fn a_lost_answer_is_timed_from_after_the_send() {
    let mut rig = bare_rig(&Arc::new(AtomicBool::new(true)));
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    rig.fake.drop_state_answer(PROJECT, "app", "Running");
    let fake = Arc::clone(&rig.fake);
    let baseline = fake.requests().len();
    handlers_with(
        &mut rig,
        Arc::new(move || {
            if state_put_since(&fake, baseline) {
                NOW + 25_000
            } else {
                NOW
            }
        }),
        Arc::new(|_, _, _, _, _| true),
    );
    let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert_eq!(code, "update_unsettled", "{message}");
    assert_eq!(
        pending_of(&rig).expect("listed"),
        json!({ "kind": "unacknowledged", "sinceMs": NOW + 25_000 })
    );
}

/// Round 13 (Astra HIGH #3): the forward start is listed as in flight before it is sent, its answer is lost, and the
/// listing cannot be changed once the answer is in (the state directory turned read-only meanwhile). The in-flight
/// listing stays: no empty operations listing ends it, however much later, so a retry long after the settle window is
/// still refused with nothing sent.
#[test]
fn an_in_flight_listing_that_could_not_be_replaced_never_expires() {
    use std::os::unix::fs::MetadataExt;
    if fs::metadata("/proc/self").is_ok_and(|me| me.uid() == 0) {
        // Root writes in a read-only directory: the failed save cannot be made here.
        return;
    }
    let mut rig = bare_rig(&Arc::new(AtomicBool::new(true)));
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    rig.fake.drop_state_answer(PROJECT, "app", "Running");
    let fake = Arc::clone(&rig.fake);
    let baseline = fake.requests().len();
    let dir = rig.dir.clone();
    let mode = fs::metadata(&dir)
        .expect("the state directory")
        .permissions();
    let locked = Arc::new(AtomicBool::new(false));
    let lock = Arc::clone(&locked);
    handlers_with(
        &mut rig,
        Arc::new(move || {
            if !state_put_since(&fake, baseline) {
                return NOW;
            }
            // The first clock read once the start was sent: the listing's save after the answer fails.
            if !lock.swap(true, Ordering::SeqCst) {
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).expect("read-only");
            }
            NOW + 25_000
        }),
        Arc::new(|_, _, _, _, _| true),
    );
    let outcome = update(&rig, json!({ "name": "app", "digest": NEW }));
    fs::set_permissions(&rig.dir, mode).expect("writable again");
    assert!(
        locked.load(Ordering::SeqCst),
        "the save after the send failed"
    );
    let (code, message) = refusal_words(outcome);
    assert_eq!(code, "update_unsettled", "{message}");
    assert_eq!(
        pending_of(&rig).expect("listed"),
        json!({ "kind": "inFlight" })
    );
    let rebuilt = rig.fake.rebuilds(PROJECT, "app").len();
    let sent = rig.fake.state_actions(PROJECT, "app").len();
    handlers_with(
        &mut rig,
        Arc::new(|| NOW + 10 * arca::boot_unsettled::UNACKED_SETTLE_MS),
        Arc::new(|_, _, _, _, _| true),
    );
    let (_, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert!(
        message.contains("no answer to it was recorded"),
        "{message}"
    );
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "app").len(),
        rebuilt,
        "no rebuild"
    );
    assert_eq!(rig.fake.state_actions(PROJECT, "app").len(), sent);
    assert!(op_pending(&rig));
}

/// Round 13 (Astra MEDIUM): a stopped service's rebuild is answered with its operation, and the wait on that
/// operation breaks off (the connection closes). Incus registered it: the update ends unsettled with the rebuild
/// listed as registered, never as a lost answer, so a retry is not held for the settle window once Incus lists no
/// operation on the instance.
#[test]
fn a_rebuild_whose_wait_breaks_off_is_listed_registered() {
    let rig = bare_rig(&Arc::new(AtomicBool::new(true)));
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    rig.fake.drop_reads("/1.0/operations/", 1);
    let (code, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert_eq!(code, "update_unsettled", "{message}");
    assert!(message.contains("rebuild"), "{message}");
    assert_eq!(rig.fake.rebuilds(PROJECT, "app").len(), 1);
    assert_eq!(pending_of(&rig).expect("listed")["kind"], "registered");
    let done = update(&rig, json!({ "name": "app", "digest": NEW })).expect("it runs");
    assert_eq!(done["updated"], true, "{done}");
    assert!(!op_pending(&rig));
}

/// Round 14 (Astra HIGH #5): the forward start was listed in flight before it was sent, and the record cannot be read
/// now (it is not a private file to this reader, as a read that fails): it may hold that operation, so the update is
/// held even with Incus listing nothing, and the listing is kept. A registered operation an empty listing ends, whose
/// entry cannot be taken off (the state directory takes no write), refuses the call too.
#[test]
fn a_pending_listing_that_cannot_be_read_or_cleared_holds_admission() {
    use std::os::unix::fs::MetadataExt;
    let rig = bare_rig(&Arc::new(AtomicBool::new(true)));
    let path = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);
    let listed = |kind: &str| {
        fs::write(
            &path,
            json!({ "version": 2, "entries": { "service-app": { "kind": kind } }, "unlisted": false })
                .to_string(),
        )
        .expect("listed");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("private");
    };
    listed("inFlight");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("unreadable to Arca");
    let (_, message) = refusal_words(update(&rig, json!({ "name": "app", "digest": NEW })));
    assert!(
        message.contains("no answer to it was recorded"),
        "{message}"
    );
    assert!(rig.fake.rebuilds(PROJECT, "app").is_empty(), "no rebuild");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("private");
    assert_eq!(
        pending_of(&rig),
        Some(json!({ "kind": "inFlight" })),
        "kept"
    );
    if fs::metadata("/proc/self").is_ok_and(|me| me.uid() == 0) {
        // Root writes in a read-only directory: the failed clear cannot be made here.
        return;
    }
    listed("registered");
    let mode = fs::metadata(&rig.dir)
        .expect("the state directory")
        .permissions();
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o500)).expect("read-only");
    let outcome = update(&rig, json!({ "name": "app", "digest": NEW }));
    fs::set_permissions(&rig.dir, mode).expect("writable again");
    let (_, message) = refusal_words(outcome);
    assert!(message.contains("could not take it off"), "{message}");
    assert!(rig.fake.rebuilds(PROJECT, "app").is_empty(), "no rebuild");
}

/// Round 17 (Astra HIGH #7): as [`an_erase_data_card_for_a_root_in_doubt_run_after_it_settled_is_refused`], but the
/// installed template's `noNewPrivileges` also drifted after the card was made (low-level config allowed), so a key
/// change would be due. The card is refused before any route is taken, the key's among them: no PATCH, no restart, no
/// rebuild, and the record is as it was.
#[test]
fn an_erase_data_card_run_after_its_root_settled_is_refused_before_a_drifted_key_route() {
    let key = common::SkKey::from_seed(173);
    let template = shipped_shapes().remove(1);
    let name = template["name"].as_str().expect("a name").to_string();
    let old = old_style_rig(&template, "old-nats", Some(&key));
    old.allow_low_level();
    let image = old.dir.join(arca::boot_unsettled::IMAGE_UNSETTLED_FILE);
    fs::write(
        &image,
        json!({ "version": 1, "entries": { "service-old-nats": true }, "unlisted": false })
            .to_string(),
    )
    .expect("the record");
    fs::set_permissions(&image, fs::Permissions::from_mode(0o600)).expect("private");
    let proposed = propose_update(
        &old,
        json!({ "name": "old-nats", "digest": DIGEST, "eraseData": true }),
    )
    .expect("a card that erases the data for the rebuild");
    assert_eq!(proposed["args"]["eraseData"], true, "{proposed}");
    // The root settles, and the template now asks for no-new-privileges, before the card runs.
    fs::write(
        &image,
        json!({ "version": 1, "entries": {}, "unlisted": false }).to_string(),
    )
    .expect("the record");
    let mut strict = template.clone();
    strict["noNewPrivileges"] = json!(true);
    old.template(&name, strict);
    assert!(!old.service_config("old-nats").no_new_privileges);
    let before = old.fake.state_actions(PROJECT, "old-nats").len();
    let writes = old.fake.writes().len();
    let id = proposed["id"].as_str().expect("an id");
    let digest = proposed["argsDigest"].as_str().expect("a digest");
    let refused =
        approve_and_run(&old, &key, id, digest).expect_err("no longer what the card says");
    assert!(
        format!("{refused:?}").contains("the card no longer says what would be done"),
        "{refused:?}"
    );
    assert!(old.fake.rebuilds(PROJECT, "old-nats").is_empty());
    assert!(
        old.fake.state_actions(PROJECT, "old-nats")[before..].is_empty(),
        "no restart"
    );
    assert_eq!(old.fake.writes().len(), writes, "no PATCH, nothing written");
    assert!(
        !old.service_config("old-nats").no_new_privileges,
        "the record is as it was"
    );
}

/// Round 17 (Astra HIGH #4): the key change restarted the service, and its owner stops it while its health is checked.
/// The health check fails, and the rollback puts the old setting back in the record, but honours the owner's stop: it
/// leaves the service stopped and sends no start.
#[test]
fn an_owners_stop_during_a_key_changes_health_check_is_never_reversed_by_its_rollback() {
    let mut rig = bare_rig(&Arc::new(AtomicBool::new(true)));
    rig.template("app", strict_app());
    rig.allow_low_level();
    let owner = rig.owner();
    let asked: Arc<Mutex<Option<Result<Value, CallError>>>> = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&asked);
    handlers_with(
        &mut rig,
        Arc::new(|| NOW),
        Arc::new(move |_, _, _, _, _| {
            let mut slot = slot.lock().expect("the slot");
            if slot.is_none() {
                *slot = Some(owner.run(
                    arca_incus::StateAction::Stop,
                    PROJECT,
                    "app",
                    "doctor",
                    None,
                    NOW,
                ));
            }
            false
        }),
    );
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "rolled_back", "{message}");
    assert!(message.contains("Its owner stopped it"), "{message}");
    let stopped = asked
        .lock()
        .expect("the slot")
        .take()
        .expect("the owner asked")
        .expect("the owner's stop");
    assert_eq!(stopped["changed"], true, "{stopped}");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["restart".to_string(), "stop".to_string()],
        "the key's restart and the owner's stop; no start after it"
    );
    assert_eq!(instance(&rig)["status"], "Stopped");
    assert!(!record_flag(&rig), "the old setting is back in the record");
    let end = journal_step(&rig, "end");
    assert_eq!(end["detail"]["ownerStopped"], true, "{end}");
}

/// Round 17 (Astra HIGH #4): while the key change's health is checked, the service is removed and made again under its
/// name (here: its record replaced by another incarnation, with another id and creation time). The rollback finds the
/// record is not the one the update was made on before it writes anything: the replacement's record is left as it is.
#[test]
fn a_key_changes_rollback_never_writes_a_service_made_again_under_its_name() {
    let mut rig = bare_rig(&Arc::new(AtomicBool::new(true)));
    rig.template("app", strict_app());
    rig.allow_low_level();
    let kernel = Arc::clone(&rig.kernel);
    let replaced = Arc::new(AtomicBool::new(false));
    let once = Arc::clone(&replaced);
    handlers_with(
        &mut rig,
        Arc::new(|| NOW),
        Arc::new(move |_, _, _, _, _| {
            if !once.swap(true, Ordering::SeqCst) {
                let mut kernel = kernel.lock().expect("the kernel");
                let mut entry = kernel
                    .entries()
                    .iter()
                    .find(|entry| entry.id.0 == "service-app")
                    .cloned()
                    .expect("app");
                let id = entry.config["id"].as_str().expect("an id");
                entry.config["id"] = json!(id.chars().rev().collect::<String>());
                entry.config["created"] = json!(NOW + 1);
                entry.digest = Digest::of(
                    arca_kernel::canon::canonical_json(&entry.config)
                        .expect("canonical")
                        .as_bytes(),
                );
                kernel
                    .propose(vec![arca::desired_store::EntryChange::Put(entry)], NOW + 1)
                    .expect("the replacement is saved");
            }
            false
        }),
    );
    let original = rig.service_config("app");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "rolled_back", "{message}");
    assert!(replaced.load(Ordering::SeqCst));
    assert!(message.contains("could not be put back"), "{message}");
    // Round 18 (Astra HIGH #6): the incarnation check refused, so nothing is started, stopped or restarted after it,
    // though the instance under the name is still the one the update was verified on.
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["restart".to_string()],
        "the key's restart only: no recovery restart"
    );
    assert_eq!(journal_step(&rig, "end")["detail"]["madeAgain"], true);
    let now = rig.service_config("app");
    assert_ne!(now.id, original.id, "the replacement's record");
    assert_eq!(now.created, NOW + 1);
    assert!(
        now.no_new_privileges,
        "the replacement keeps its own setting: the rollback wrote nothing to it"
    );
}

/// A copy of the node's saved desired state and journal in `name` under its state directory, as a node that stopped now
/// would find them.
fn saved_copy(rig: &Rig, name: &str) -> std::path::PathBuf {
    let copy = rig.dir.join(name);
    fs::create_dir(&copy).expect("a directory");
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o700)).expect("0700");
    for file in ["desired.json", "journal.jsonl"] {
        fs::copy(rig.dir.join(file), copy.join(file)).expect("copied");
        fs::set_permissions(copy.join(file), fs::Permissions::from_mode(0o600)).expect("0600");
    }
    copy
}

fn store_at(rig: &Rig, dir: &std::path::Path) -> arca::desired_store::DesiredStore {
    arca::desired_store::DesiredStore::open(
        dir,
        NodeKey::load_or_create(&rig.dir.join("node.key")).expect("the key"),
    )
    .expect("the store")
}

/// The id of app's newest applied ACL effect that may still land.
fn uncertain_acl_effect(dir: &std::path::Path) -> u64 {
    let (records, _) =
        arca_kernel::journal::read_journal(&dir.join("journal.jsonl")).expect("the journal");
    records
        .iter()
        .filter(|record| {
            record.state == arca_kernel::journal::EffectState::Applied
                && record.uncertain
                && record.target.kind == IncusKind::Acl
                && record.target.name == format!("{PROJECT}-svc-app")
        })
        .map(|record| record.id)
        .max()
        .expect("an uncertain ACL effect")
}

/// Round 17 (Astra HIGH #5): app converged on record A; the update's ACL PATCH loses its answer and the provider records
/// it applied but uncertain, with the open-write record unwritable. A proposal then puts A back: it matches the old
/// convergence, so the reconciler skips it. The end-of-pass save never moves app's watermark over that effect, a removal
/// right after is refused with nothing sent to the ACL, and a node that starts from that state (A desired, A converged)
/// still carries the effect to the open-write record.
#[test]
fn a_record_put_back_to_its_old_convergence_never_accounts_for_a_newer_uncertain_write() {
    let rig = app_gaining_a_health_port();
    let record = rig.dir.join(arca::boot_unsettled::WRITE_OPEN_FILE);
    fs::create_dir(&record).expect("a directory");
    rig.fake.drop_patch_answer("/1.0/network-acls/", false);
    let _ = update(
        &rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    );
    let effect = uncertain_acl_effect(&rig.dir);
    let app = EntryId("service-app".into());
    let converged = store_at(&rig, &saved_copy(&rig, "before"))
        .converged()
        .iter()
        .find(|entry| entry.id == app)
        .cloned()
        .expect("app converged before the update");

    rig.kernel
        .lock()
        .expect("the kernel")
        .propose(
            vec![arca::desired_store::EntryChange::Put(converged.clone())],
            NOW,
        )
        .expect("saved; app is left as it is");
    let saved = saved_copy(&rig, "after");
    let store = store_at(&rig, &saved);
    assert!(store.converged().contains(&converged), "A converged before");
    assert!(
        store.accounted().get(&app).copied().unwrap_or(0) < effect,
        "the save did not account for effect {effect}: {:?}",
        store.accounted()
    );
    drop(store);

    // A removal right after would send the ACL's inverse over that write: refused, nothing sent.
    let from = rig.fake.requests().len();
    assert!(
        rig.kernel
            .lock()
            .expect("the kernel")
            .propose(
                vec![arca::desired_store::EntryChange::Remove(app.clone())],
                NOW
            )
            .is_err()
    );
    assert_eq!(acl_writes(&rig, from), 0, "no inverse ACL PATCH");

    // Round 18 (Astra HIGH #7): the running node reports that write as open too, before any further proposal or a
    // restart. Once the open-write record takes writes, a retry at the record's digest carries it first and never
    // settles the boot over it.
    fs::remove_dir(&record).expect("the obstruction goes");
    let retried = update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    );
    let words = format!("{retried:?}");
    assert!(
        !words.contains("already runs this digest") && !words.contains("its boot is settled"),
        "{words}"
    );
    let carried: Value =
        serde_json::from_str(&fs::read_to_string(&record).expect("saved")).expect("the record");
    assert!(
        carried["entries"]["service-app"].as_array().is_some_and(
            |targets| targets.contains(&json!(format!("acl/default//{PROJECT}-svc-app")))
        ),
        "{carried}"
    );

    // A node that starts from the saved state, its open-write record writable, carries the effect first.
    drop(crate::rebind::reopen(&rig, &saved).expect("it starts"));
    let open: Value = serde_json::from_str(
        &fs::read_to_string(saved.join(arca::boot_unsettled::WRITE_OPEN_FILE)).expect("saved"),
    )
    .expect("the record");
    assert!(
        open["entries"]["service-app"].as_array().is_some_and(
            |targets| targets.contains(&json!(format!("acl/default//{PROJECT}-svc-app")))
        ),
        "{open}"
    );
}

/// Round 18 (Astra HIGH #5, Neon HIGH-1): while a digest update's health is checked, the owner stops the service and
/// then starts it again. The health check fails, and the rollback honours the owner's latest word, the start: the old
/// version is rebuilt and started again, never left stopped by the earlier stop.
#[test]
fn a_rollback_honours_the_owners_latest_word_a_start_after_a_stop() {
    let mut rig = rig(&Arc::new(AtomicBool::new(false)));
    let owner = rig.owner();
    type Words = Option<(Result<Value, CallError>, Result<Value, CallError>)>;
    let asked: Arc<Mutex<Words>> = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&asked);
    handlers_with(
        &mut rig,
        Arc::new(|| NOW),
        Arc::new(move |_, _, _, _, _| {
            let mut slot = slot.lock().expect("the slot");
            if slot.is_none() {
                let run = |action| owner.run(action, PROJECT, "app", "doctor", None, NOW);
                let stop = run(arca_incus::StateAction::Stop);
                let start = run(arca_incus::StateAction::Start);
                *slot = Some((stop, start));
            }
            false
        }),
    );
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "rolled_back", "{message}");
    let (stop, start) = asked
        .lock()
        .expect("the slot")
        .take()
        .expect("the owner asked");
    assert_eq!(stop.expect("the owner's stop")["changed"], true);
    assert_eq!(start.expect("the owner's start")["changed"], true);
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["stop", "start", "stop", "start", "stop", "start"].map(String::from),
        "the update's stop and start, the owner's stop and start, and the rollback's stop and start"
    );
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "app"),
        vec!["registry", "registry"]
    );
    assert_eq!(instance(&rig)["status"], "Running");
}

/// Round 18 (Astra HIGH #5): a digest update read the service stopped, and its owner stops it (an acknowledged stop of
/// a stopped service) once the update began. That word is honoured whatever the service was when it was read: nothing
/// is stopped, rebuilt or started.
#[test]
fn an_owners_stop_after_a_stopped_services_update_began_keeps_it_stopped() {
    let rig = rig(&Arc::new(AtomicBool::new(true)));
    let owner = rig.owner();
    let stop = || {
        owner.run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
    };
    stop().expect("stopped before the update");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let rebuilt = rig.fake.rebuilds(PROJECT, "app").len();
    // The update's read of the instance under its claim is slow; the owner's stop lands while it is under way.
    rig.fake.slow_reads(
        "/1.0/instances/app",
        1,
        std::time::Duration::from_millis(1500),
    );
    let (result, stopped) = std::thread::scope(|scope| {
        let updating = scope.spawn(|| {
            update(
                &rig,
                json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
            )
        });
        std::thread::sleep(std::time::Duration::from_millis(500));
        let stopped = stop().expect("the owner's stop");
        (updating.join().expect("the update's thread"), stopped)
    });
    let (code, message) = refusal_words(result);
    assert_eq!(code, "refused", "{message}");
    assert!(
        message.contains("its owner stopped it after the update began")
            && message.contains("Arca sent it no start, as its owner asked"),
        "{message}"
    );
    assert_eq!(stopped["changed"], false, "{stopped}");
    assert!(
        rig.fake.state_actions(PROJECT, "app")[before..].is_empty(),
        "nothing started"
    );
    assert_eq!(rig.fake.rebuilds(PROJECT, "app").len(), rebuilt);
    assert_eq!(instance(&rig)["status"], "Stopped");
}

/// Round 18 (Astra HIGH #5): the owner starts the service while a rollback empties the old root's `/run`. The rollback
/// holds the service's power lock from its stop through its rebuild, its emptying and its start, so the owner's start
/// lands after them: the old version starts once, from an emptied `/run`, and Incus mounts a memory `/run` for it.
#[test]
fn an_owners_start_during_a_rollbacks_run_emptying_lands_after_it() {
    let mut rig = rig(&Arc::new(AtomicBool::new(false)));
    rig.fake
        .set_image_run(&["/run/lock/", "/run/lock/.keep", "/run/motd"]);
    let owner = rig.owner();
    let fake = Arc::clone(&rig.fake);
    type Owner = std::thread::JoinHandle<Result<Value, CallError>>;
    let started: Arc<Mutex<Option<Owner>>> = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&started);
    handlers_with(
        &mut rig,
        Arc::new(|| NOW),
        Arc::new(move |_, _, _, _, _| {
            let mut slot = slot.lock().expect("the slot");
            if slot.is_none() {
                // The rollback's look at `/run` (after this second of failed health) is slow; the owner starts the
                // service while it is under way.
                fake.slow_reads(
                    "/1.0/instances/app/files",
                    1,
                    std::time::Duration::from_millis(2000),
                );
                let owner = Arc::clone(&owner);
                *slot = Some(std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(1800));
                    owner.run(
                        arca_incus::StateAction::Start,
                        PROJECT,
                        "app",
                        "doctor",
                        None,
                        NOW,
                    )
                }));
            }
            false
        }),
    );
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "rolled_back", "{message}");
    let start = started
        .lock()
        .expect("the slot")
        .take()
        .expect("the owner asked")
        .join()
        .expect("the owner's thread")
        .expect("the owner's start");
    assert_eq!(start["changed"], false, "found running: {start}");
    assert_eq!(instance(&rig)["status"], "Running");
    assert!(rig.fake.run_on_disk(PROJECT, "app").is_empty());
    assert!(
        rig.fake.run_in_memory(PROJECT, "app"),
        "started only once /run was emptied"
    );
}

/// Round 18 (Astra HIGH #6, Neon HIGH-1): while a digest update that also gives the service its template's health check
/// is checked, the service is removed and made again under its name (here: its record replaced by another
/// incarnation). The rollback finds the record is not the one the update was made on before it writes anything: no
/// health check or template setting is put back on the replacement, and nothing is stopped, rebuilt or started.
#[test]
fn a_digest_rollback_never_writes_or_powers_a_service_made_again_under_its_name() {
    let mut rig = app_gaining_a_health_port();
    let kernel = Arc::clone(&rig.kernel);
    let replacement: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&replacement);
    handlers_with(
        &mut rig,
        Arc::new(|| NOW),
        Arc::new(move |_, _, _, _, _| {
            let mut slot = slot.lock().expect("the slot");
            if slot.is_none() {
                made_again(&kernel, "app", |_| {});
                let config = kernel
                    .lock()
                    .expect("the kernel")
                    .entries()
                    .iter()
                    .find(|entry| entry.id.0 == "service-app")
                    .expect("app")
                    .config
                    .clone();
                *slot = Some(config);
            }
            false
        }),
    );
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let rebuilt = rig.fake.rebuilds(PROJECT, "app").len();
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "rollback_failed", "{message}");
    assert!(message.contains("recreated meanwhile"), "{message}");
    let replaced = replacement
        .lock()
        .expect("the slot")
        .take()
        .expect("replaced");
    let now = rig
        .entries()
        .into_iter()
        .find(|entry| entry.id.0 == "service-app")
        .expect("app")
        .config;
    assert_eq!(now, replaced, "the replacement's record is as it was made");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["stop", "start"].map(String::from),
        "the forward stop and start only"
    );
    assert_eq!(rig.fake.rebuilds(PROJECT, "app").len(), rebuilt + 1);
}

/// Round 18 (Astra HIGH #6, Neon HIGH-1): the service is removed and made again under its name, from the same old
/// image, after the new version answered its health check and before the update records the new digest. The record of
/// the replacement never names the new image: its root was never rebuilt.
#[test]
fn a_digest_is_never_recorded_on_a_service_made_again_after_its_health_check() {
    let mut rig = rig(&Arc::new(AtomicBool::new(true)));
    let old = alias_of_record(&rig);
    let kernel = Arc::clone(&rig.kernel);
    let replaced = Arc::new(AtomicBool::new(false));
    let once = Arc::clone(&replaced);
    handlers_with(
        &mut rig,
        Arc::new(|| NOW),
        Arc::new(move |_, _, _, _, _| {
            if !once.swap(true, Ordering::SeqCst) {
                made_again(&kernel, "app", |_| {});
            }
            true
        }),
    );
    let original = rig.service_config("app");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    ));
    assert!(replaced.load(Ordering::SeqCst));
    assert_eq!(code, "rollback_failed", "{message}");
    let now = rig.service_config("app");
    assert_ne!(now.id, original.id, "the replacement's record");
    assert_eq!(
        alias_of_record(&rig),
        old,
        "the new digest was not recorded on it"
    );
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["stop", "start"].map(String::from),
        "nothing powered after the replacement"
    );
}

/// Round 18 (Astra HIGH #8, Neon HIGH-2): an eraseData card made at the digest the service runs while its root was in
/// doubt, run while that root is still in doubt, after the template began to ask for no-new-privileges. The key's route
/// rebuilds nothing and erases nothing, so the card does not say what it would do: it is refused, and nothing is
/// written, restarted or rebuilt.
#[test]
fn an_erase_data_card_never_runs_a_drifted_key_change_while_its_root_is_in_doubt() {
    let key = common::SkKey::from_seed(181);
    let template = shipped_shapes().remove(1);
    let name = template["name"].as_str().expect("a name").to_string();
    let old = old_style_rig(&template, "old-nats", Some(&key));
    old.allow_low_level();
    let image = old.dir.join(arca::boot_unsettled::IMAGE_UNSETTLED_FILE);
    fs::write(
        &image,
        json!({ "version": 1, "entries": { "service-old-nats": true }, "unlisted": false })
            .to_string(),
    )
    .expect("the record");
    fs::set_permissions(&image, fs::Permissions::from_mode(0o600)).expect("private");
    let proposed = propose_update(
        &old,
        json!({ "name": "old-nats", "digest": DIGEST, "eraseData": true }),
    )
    .expect("a card that erases the data for the rebuild");
    assert_eq!(proposed["args"]["eraseData"], true, "{proposed}");
    // The root stays in doubt; the template now asks for no-new-privileges.
    let mut strict = template.clone();
    strict["noNewPrivileges"] = json!(true);
    old.template(&name, strict);
    let before = old.fake.state_actions(PROJECT, "old-nats").len();
    let writes = old.fake.writes().len();
    let id = proposed["id"].as_str().expect("an id");
    let digest = proposed["argsDigest"].as_str().expect("a digest");
    let refused =
        approve_and_run(&old, &key, id, digest).expect_err("no longer what the card says");
    assert!(
        format!("{refused:?}").contains("the card no longer says what would be done"),
        "{refused:?}"
    );
    assert!(old.fake.rebuilds(PROJECT, "old-nats").is_empty());
    assert!(
        old.fake.state_actions(PROJECT, "old-nats")[before..].is_empty(),
        "no restart"
    );
    assert_eq!(old.fake.writes().len(), writes, "nothing written");
    assert!(!old.service_config("old-nats").no_new_privileges);
    assert_eq!(
        serde_json::from_str::<Value>(&fs::read_to_string(&image).expect("the record"))
            .expect("JSON")["entries"]["service-old-nats"],
        true,
        "the root stays in doubt"
    );
}

/// Round 18 (Neon HIGH-2): an approved boot-only retry card names no no-new-privileges (the template said what the
/// service has when it was made). The template then asks for the key: the card never turns into the key's change and
/// restart. It is refused with nothing written or restarted.
#[test]
fn an_approved_card_that_named_no_key_never_turns_into_a_key_change() {
    let key = common::SkKey::from_seed(182);
    let rig = rig_with(&app_template(), "app", Some(&key));
    rig.allow_low_level();
    let boot = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    fs::write(
        &boot,
        json!({ "version": 1, "entries": { "service-app": true }, "unlisted": false }).to_string(),
    )
    .expect("the boot record");
    fs::set_permissions(&boot, fs::Permissions::from_mode(0o600)).expect("private");
    let proposed = propose_update(&rig, json!({ "name": "app", "digest": DIGEST }))
        .expect("a boot-only retry card");
    assert!(
        proposed["args"].get("noNewPrivileges").is_none(),
        "{proposed}"
    );
    rig.template("app", strict_app());
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let writes = rig.fake.writes().len();
    let id = proposed["id"].as_str().expect("an id");
    let digest = proposed["argsDigest"].as_str().expect("a digest");
    let refused = approve_and_run(&rig, &key, id, digest).expect_err("not what the card says");
    assert!(
        format!("{refused:?}").contains("the card no longer says what would be done"),
        "{refused:?}"
    );
    assert!(rig.fake.state_actions(PROJECT, "app")[before..].is_empty());
    assert_eq!(rig.fake.writes().len(), writes, "nothing written");
    assert!(!record_flag(&rig));
}

/// Round 18 (Astra HIGH #7): an uncertain ACL write left above app's watermark at its old convergence is carried once
/// the open-write record takes writes, by the next proposal: from then on that record holds it, the watermark moves over
/// it, and an operator who clears the record once Incus is idle never sees it written back by a later proposal.
#[test]
fn an_uncertain_write_carried_once_is_never_written_back_after_an_operator_clears_it() {
    let rig = app_gaining_a_health_port();
    let record = rig.dir.join(arca::boot_unsettled::WRITE_OPEN_FILE);
    fs::create_dir(&record).expect("a directory");
    rig.fake.drop_patch_answer("/1.0/network-acls/", false);
    let _ = update(
        &rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    );
    let effect = uncertain_acl_effect(&rig.dir);
    let app = EntryId("service-app".into());
    let converged = store_at(&rig, &saved_copy(&rig, "before"))
        .converged()
        .iter()
        .find(|entry| entry.id == app)
        .cloned()
        .expect("app converged before the update");
    let put_back = || {
        rig.kernel
            .lock()
            .expect("the kernel")
            .propose(
                vec![arca::desired_store::EntryChange::Put(converged.clone())],
                NOW,
            )
            .expect("saved; app is left as it is")
    };
    put_back();
    let acl = json!(format!("acl/default//{PROJECT}-svc-app"));
    let held = || -> bool {
        fs::read_to_string(&record).is_ok_and(|text| {
            serde_json::from_str::<Value>(&text).expect("the record")["entries"]["service-app"]
                .as_array()
                .is_some_and(|targets| targets.contains(&acl))
        })
    };
    // The obstruction goes: the next proposal carries the write durably, and the watermark moves over it.
    fs::remove_dir(&record).expect("the directory");
    put_back();
    assert!(held(), "carried");
    let store = store_at(&rig, &saved_copy(&rig, "carried"));
    assert!(
        store.accounted().get(&app).copied().unwrap_or(0) >= effect,
        "the record holds effect {effect} now: {:?}",
        store.accounted()
    );
    drop(store);
    // The operator takes it off once Incus is idle; a later proposal never writes it back.
    fs::write(
        &record,
        json!({ "version": 2, "entries": {}, "unlisted": false }).to_string(),
    )
    .expect("cleared");
    fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).expect("0600");
    put_back();
    assert!(!held(), "not written back");
}

/// Round 19 (Astra HIGH #1): a service is removed and made again under its name between a digest update's selection
/// (binding its record and kernel UUID) and its pre-lock UUID reads, so Incus and the kernel both agree on the
/// replacement's UUID. Because the bound UUID from selection does not match, the update refuses before any mark,
/// desired-state write, stop, rebuild or start touches the replacement.
#[test]
fn a_digest_update_rejects_a_replacement_whose_uuids_agree_before_power_lock() {
    let key = common::SkKey::from_seed(191);
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_node(&up, Some(&key));
    rig.template("app", app_template());
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("created");
    let old_uuid = instance(&rig)["config"]["volatile.uuid"]
        .as_str()
        .expect("old uuid")
        .to_string();
    let rig = Arc::new(rig);
    let path = format!("/1.0/instances/app?project={PROJECT}");
    // Slow the digest update's first read of the instance (after Claim + bound_uuid snapshot, before UUID checks).
    rig.fake.slow_reads(&path, 1, Duration::from_millis(1800));
    let updating = {
        let rig = Arc::clone(&rig);
        std::thread::spawn(move || {
            update(
                &rig,
                json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
            )
        })
    };
    // Let the digest update take its claim, bind (config, old_uuid), and block on its first instance read.
    std::thread::sleep(Duration::from_millis(300));
    // Complete a real service_remove + same-name service_create while the update is paused before its UUID reads.
    rig.call(
        "service_remove",
        json!({ "name": "app", "approval": owner_approval(&key, "app") }),
    )
    .expect("removed");
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("recreated");
    let new_uuid = instance(&rig)["config"]["volatile.uuid"]
        .as_str()
        .expect("new uuid")
        .to_string();
    assert_ne!(new_uuid, old_uuid, "a fresh replacement container");
    let rebuilds_before = rig.fake.rebuilds(PROJECT, "app").len();
    let actions_before = rig.fake.state_actions(PROJECT, "app").len();
    let refused = updating
        .join()
        .expect("update thread")
        .expect_err("replacement must be refused");
    assert!(
        matches!(refused, CallError::Refused { .. }),
        "expected refusal: {refused:?}"
    );
    assert!(!unsettled(&rig), "no boot mark written for the replacement");
    assert!(
        !image_unsettled(&rig),
        "no image mark written for the replacement"
    );
    assert_eq!(
        rig.fake.rebuilds(PROJECT, "app").len(),
        rebuilds_before,
        "replacement root untouched"
    );
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app").len(),
        actions_before,
        "replacement power untouched"
    );
    assert!(
        alias_of_record(&rig).ends_with(DIGEST),
        "replacement keeps its own digest: {}",
        alias_of_record(&rig)
    );
    assert_eq!(instance(&rig)["config"]["volatile.uuid"], new_uuid);
}

/// Round 19 (Astra HIGH #1): a service is removed and made again under its name AFTER the digest update's pre-lock
/// UUID check (during the snapshot check, right before acquiring `power_lock`). Under `power_lock`, `bound_now`
/// re-validates both the logical incarnation and bound UUID before any mark, write, stop, rebuild or start.
#[test]
fn a_digest_update_validates_bound_incarnation_under_power_lock_before_first_mark_or_write() {
    let key = common::SkKey::from_seed(192);
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_node(&up, Some(&key));
    rig.template("app", app_template());
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("created");
    let old_uuid = instance(&rig)["config"]["volatile.uuid"]
        .as_str()
        .expect("old uuid")
        .to_string();
    let rig = Arc::new(rig);
    // Slow the snapshot listing (which happens after the pre-lock UUID read and right before taking power_lock).
    rig.fake.slow_reads(
        "/1.0/instances/app/snapshots",
        1,
        Duration::from_millis(1800),
    );
    let updating = {
        let rig = Arc::clone(&rig);
        std::thread::spawn(move || {
            update(
                &rig,
                json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
            )
        })
    };
    std::thread::sleep(Duration::from_millis(400));
    rig.call(
        "service_remove",
        json!({ "name": "app", "approval": owner_approval(&key, "app") }),
    )
    .expect("removed");
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("recreated");
    let new_uuid = instance(&rig)["config"]["volatile.uuid"]
        .as_str()
        .expect("new uuid")
        .to_string();
    assert_ne!(new_uuid, old_uuid);
    let rebuilds_before = rig.fake.rebuilds(PROJECT, "app").len();
    let actions_before = rig.fake.state_actions(PROJECT, "app").len();
    let (_, message) = refusal_words(updating.join().expect("update thread"));
    assert!(
        message.contains("removed or made again under its name"),
        "{message}"
    );
    assert!(!unsettled(&rig));
    assert!(!image_unsettled(&rig));
    assert_eq!(rig.fake.rebuilds(PROJECT, "app").len(), rebuilds_before);
    assert_eq!(rig.fake.state_actions(PROJECT, "app").len(), actions_before);
    assert!(alias_of_record(&rig).ends_with(DIGEST));
}

/// Round 19 (Astra HIGH #1): a service is replaced between a key (`noNewPrivileges`) update's selection and its
/// `power_lock` acquisition. Under `power_lock`, `bound_now` rejects the replacement before any mark, desired-state
/// amendment or restart touches it.
#[test]
fn a_key_update_never_touches_a_service_replaced_before_power_lock() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_rig(&up);
    rig.allow_low_level();
    rig.template("app", strict_app());
    let rig = Arc::new(rig);
    let owner = rig.owner();
    // Hold power_lock via an owner's slow Stop read so the key update selects `app` and parks at power_lock.
    rig.fake
        .slow_reads("/1.0/instances/app", 1, Duration::from_millis(2000));
    let stopping = std::thread::spawn(move || {
        owner.run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
    });
    std::thread::sleep(Duration::from_millis(300));
    let updating = {
        let rig = Arc::clone(&rig);
        std::thread::spawn(move || {
            update(
                &rig,
                json!({ "name": "app", "digest": DIGEST, "noNewPrivileges": true }),
            )
        })
    };
    // The key update has bound the original incarnation + UUID and is waiting for power_lock.
    std::thread::sleep(Duration::from_millis(500));
    made_again(&rig.kernel, "app", |_| {});
    let _ = stopping.join().expect("stop thread");
    let actions_before = rig.fake.state_actions(PROJECT, "app").len();
    let (_, message) = refusal_words(updating.join().expect("key update thread"));
    assert!(
        message.contains("removed or made again under its name"),
        "{message}"
    );
    assert!(!unsettled(&rig), "no boot mark on the replacement");
    assert!(!record_flag(&rig), "replacement record was not amended");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app").len(),
        actions_before,
        "no restart sent to replacement"
    );
}

/// Strips `id` from `service-app`'s persisted record on disk and reopens the kernel over the same directory and fake
/// Incus (mirroring legacy services created before persisted logical IDs, as in `tests/tenants/status_fields.rs`).
fn strip_legacy_service_id(mut rig: Rig, healthy: bool) -> Rig {
    let dir = rig.dir.clone();
    let fake = Arc::clone(&rig.fake);
    let cfg = Arc::clone(&rig.cfg);
    let fail_observe = Arc::clone(&rig.fail_observe);
    let unknown_create = Arc::clone(&rig.unknown_create);
    let mut entry = rig
        .kernel
        .lock()
        .expect("kernel")
        .entries()
        .iter()
        .find(|entry| entry.id.0 == "service-app")
        .cloned()
        .expect("service-app");
    entry.config.as_object_mut().expect("object").remove("id");
    entry.digest = Digest::of(
        arca_kernel::canon::canonical_json(&entry.config)
            .expect("canonical")
            .as_bytes(),
    );
    // Prevent the old Rig's Drop from removing `dir`, and release the old kernel's directory lock first.
    rig.dir = dir.join("not-a-directory-skip-drop");
    rig.handlers.clear();
    drop(rig);

    let key = NodeKey::load_or_create(&dir.join("node.key")).expect("node key");
    let mut store = arca::desired_store::DesiredStore::open(&dir, key).expect("store");
    store
        .propose(vec![arca::desired_store::EntryChange::Put(entry)], NOW)
        .expect("legacy record written");
    drop(store);

    let mut plugins = PluginSet::new();
    plugins.add::<arca_netproject::NetProject>().expect("net");
    plugins.add::<Service>().expect("service");
    let verifier = ApprovalVerifier::new(
        "node1".into(),
        OwnerKeys::new(
            SshSigVerifier::new(vec![]),
            PasskeyVerifier::refusing(arca_approval::ApprovalRefusal::NoVerifier),
        ),
        FileNonces::open(&dir.join("nonces")).expect("nonces"),
    );
    let socket = fake.socket().to_path_buf();
    let secrets = dir.join("secrets");
    let provider_fail_observe = Arc::clone(&fail_observe);
    let provider_unknown_create = Arc::clone(&unknown_create);
    let kernel = Arc::new(Mutex::new(
        Kernel::open(
            &dir,
            NodeKey::load_or_create(&dir.join("node.key")).expect("node key"),
            plugins,
            verifier,
            "node1".into(),
            None,
            move |retained| {
                Ok(Box::new(PausedProvider {
                    inner: IncusProvider::new(
                        socket,
                        Family {
                            projects: vec![PROJECT.into()],
                            scratch: false,
                            droidd_projects: vec!["other".into()],
                            reserved_cidrs: vec![],
                        },
                        secrets,
                        retained,
                    )
                    .expect("provider"),
                    pause: None,
                    fail_observe: provider_fail_observe,
                    unknown_create: provider_unknown_create,
                }))
            },
            NOW,
        )
        .expect("reopened kernel"),
    ));
    let mut reopened = Rig {
        dir,
        fake,
        kernel,
        handlers: HashMap::new(),
        fail_observe,
        unknown_create,
        cfg,
    };
    handlers_with(
        &mut reopened,
        Arc::new(|| NOW),
        Arc::new(move |_, _, _, _, _| healthy),
    );
    assert!(
        reopened
            .kernel
            .lock()
            .expect("kernel")
            .entries()
            .iter()
            .find(|entry| entry.id.0 == "service-app")
            .expect("app")
            .config
            .get("id")
            .is_none(),
        "legacy record starts with id: None"
    );
    reopened
}

/// Round 19 (Astra HIGH #3): a legacy service whose persisted record has `id: None` undergoes a digest + template
/// health update, which migrates `id: None -> Some(derived)` on the first write (`apply_health`). Comparing canonical
/// IDs (`Kernel::service_id`) ensures both `Run::record` (success) and `Run::roll_back` (failed health) recognize the
/// same incarnation instead of falsely rejecting it as recreated.
#[test]
fn a_legacy_service_without_a_stored_id_completes_and_rolls_back_a_digest_and_health_update() {
    // Path A: healthy update migrates id: None -> Some(derived) during apply_health, and Run::record succeeds.
    let ok_rig = strip_legacy_service_id(app_gaining_a_health_port(), true);
    let done = update(
        &ok_rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    )
    .expect("legacy update should succeed");
    assert_eq!(done["updated"], true, "{done}");
    assert!(
        alias_of_record(&ok_rig).ends_with(NEW),
        "new digest recorded: {}",
        alias_of_record(&ok_rig)
    );
    assert!(
        ok_rig.service_config("app").id.is_some(),
        "kernel migrated id to Some(derived)"
    );
    assert!(
        !image_unsettled(&ok_rig),
        "image settled on confirmed update"
    );

    // Path B: failed health after apply_health migrated id: None -> Some(derived) rolls back cleanly as same service.
    let fail_rig = strip_legacy_service_id(app_gaining_a_health_port(), false);
    let (code, message) = refusal_words(update(
        &fail_rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "rolled_back", "{message}");
    assert!(
        !message.contains("recreated") && !message.contains("removed or made again"),
        "must not falsely reject migrated legacy id as recreated: {message}"
    );
    assert!(
        alias_of_record(&fail_rig).ends_with(DIGEST),
        "old digest kept/restored: {}",
        alias_of_record(&fail_rig)
    );
    assert!(
        fail_rig.service_config("app").health.is_none(),
        "old health restored"
    );
    assert!(
        fail_rig.service_config("app").id.is_some(),
        "id migrated during update"
    );
    assert!(
        !image_unsettled(&fail_rig),
        "image mark settled on rollback"
    );
}

/// Round 19 (Astra HIGH #7): when `Run::record` persists the new digest before failing on reconcile and the owner stops
/// the service during the update, rollback rebuilds the old root, honours the owner's stop on the confirmed-stopped
/// guest, AND still executes `put_source_back` so desired-state source matches the restored old root.
#[test]
fn a_rollback_that_honours_an_owners_stop_still_puts_the_old_source_back_in_the_record() {
    let mut rig = bare_rig(&Arc::new(AtomicBool::new(true)));
    let fake = Arc::clone(&rig.fake);
    let calls = std::sync::atomic::AtomicUsize::new(0);
    handlers_with(
        &mut rig,
        Arc::new(|| NOW),
        Arc::new(move |_, _, _, _, _| {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                // Fail Run::record() AFTER DesiredStore saves NEW digest, and pause rollback's pre-lock same_now read
                // so the owner's Stop lands cleanly before root_back acquires power_lock.
                fake.fail_reads("/1.0/network-acls/", 1, 500);
                fake.pass_reads(&format!("/1.0/instances/app?project={PROJECT}"), 1);
                fake.slow_reads(
                    &format!("/1.0/instances/app?project={PROJECT}"),
                    1,
                    Duration::from_millis(1800),
                );
            }
            true
        }),
    );
    let rig = Arc::new(rig);
    let owner = rig.owner();
    let health_ok = |line: &Value| line["step"] == "health" && line["ok"] == true;
    let health_before = rig.journal_count(health_ok);
    let updating = {
        let rig = Arc::clone(&rig);
        std::thread::spawn(move || {
            update(
                &rig,
                json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
            )
        })
    };
    // Wait until forward health passes and `record()` enters its pre-lock `same_now` read (paused by `slow_reads`
    // while `power_lock` is NOT held), then run owner `Stop` cleanly before `record()` fails and `roll_back()` takes
    // `power_lock`.
    rig.until_journal(health_before, health_ok);
    std::thread::sleep(Duration::from_millis(150));
    let stopped = owner
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
        .expect("owner stop");
    assert_eq!(stopped["changed"], true, "{stopped}");
    let (code, message) = refusal_words(updating.join().expect("update thread"));
    assert_eq!(code, "rolled_back", "{message}");
    assert!(
        message.contains("Arca did not start it again, as its owner stopped it"),
        "{message}"
    );
    assert_eq!(instance(&rig)["status"], "Stopped");
    assert!(
        alias_of_record(&rig).ends_with(DIGEST),
        "put_source_back must reconcile desired-state source back to old digest: {}",
        alias_of_record(&rig)
    );
    let end = journal_step(&rig, "end");
    assert_eq!(end["detail"]["ownerStopped"], true, "{end}");
    assert_eq!(end["detail"]["sourceRestored"], true, "{end}");
    assert!(!image_unsettled(&rig), "root matches restored old digest");
}

/// Round 19 (Astra HIGH #8): a boot-only retry that durably carries an above-watermark uncertain ACL target into
/// `service-write-open.json` (with ZERO proposal made) advances & persists the accounted watermark — keeping it
/// unchanged if persistence fails — so once an operator clears the target, neither a subsequent boot-only retry nor a
/// subsequent proposal resurrects it.
#[test]
fn a_boot_only_retry_advances_the_watermark_when_it_carries_an_uncertain_write() {
    let rig = app_gaining_a_health_port();
    let record = rig.dir.join(arca::boot_unsettled::WRITE_OPEN_FILE);
    fs::create_dir(&record).expect("a directory blocking writes");
    rig.fake.drop_patch_answer("/1.0/network-acls/", false);
    let _ = update(
        &rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    );
    let effect = uncertain_acl_effect(&rig.dir);
    let app = EntryId("service-app".into());
    let converged = store_at(&rig, &saved_copy(&rig, "before-retry"))
        .converged()
        .iter()
        .find(|entry| entry.id == app)
        .cloned()
        .expect("app converged before the update");
    let put_back = || {
        rig.kernel
            .lock()
            .expect("the kernel")
            .propose(
                vec![arca::desired_store::EntryChange::Put(converged.clone())],
                NOW,
            )
            .expect("saved; app is left as it is")
    };
    put_back();
    // Ensure the boot mark is on and the image mark is off so same-digest update takes the boot-only retry path.
    let boot = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    fs::write(
        &boot,
        json!({ "version": 1, "entries": { "service-app": true }, "unlisted": false }).to_string(),
    )
    .expect("boot mark");
    fs::set_permissions(&boot, fs::Permissions::from_mode(0o600)).expect("0600");
    let image = rig.dir.join(arca::boot_unsettled::IMAGE_UNSETTLED_FILE);
    let _ = fs::remove_file(&image);

    // 1. While `service-write-open.json` cannot be saved, a boot-only retry fails and does NOT advance the watermark.
    let blocked = update(&rig, json!({ "name": "app", "digest": DIGEST }))
        .expect_err("cannot save open write while blocked");
    assert!(format!("{blocked:?}").contains("open write"), "{blocked:?}");
    let before_store = store_at(&rig, &saved_copy(&rig, "blocked-retry"));
    assert!(
        before_store.accounted().get(&app).copied().unwrap_or(0) < effect,
        "watermark must stay below {effect} when save_open fails: {:?}",
        before_store.accounted()
    );
    drop(before_store);

    let acl = json!(format!("acl/default//{PROJECT}-svc-app"));
    let held = || -> bool {
        fs::read_to_string(&record).is_ok_and(|text| {
            serde_json::from_str::<Value>(&text).expect("the record")["entries"]["service-app"]
                .as_array()
                .is_some_and(|targets| targets.contains(&acl))
        })
    };

    // 2. Remove the obstruction and run a boot-only retry (ZERO proposal): it carries the ACL target AND persists watermark.
    fs::remove_dir(&record).expect("remove blocking dir");
    let _ = update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    );
    assert!(held(), "boot-only retry carried the uncertain ACL target");
    let carried_store = store_at(&rig, &saved_copy(&rig, "after-boot-retry"));
    assert!(
        carried_store.accounted().get(&app).copied().unwrap_or(0) >= effect,
        "boot-only retry must advance & persist watermark over effect {effect}: {:?}",
        carried_store.accounted()
    );
    drop(carried_store);

    // 3. Operator clears the target once Incus is idle.
    fs::write(
        &record,
        json!({ "version": 2, "entries": {}, "unlisted": false }).to_string(),
    )
    .expect("cleared");
    fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).expect("0600");

    // 4. Neither a subsequent boot-only retry nor a subsequent proposal resurrects the cleared target!
    let _ = update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    );
    assert!(
        !held(),
        "second boot-only retry must not resurrect cleared target"
    );
    put_back();
    assert!(
        !held(),
        "subsequent proposal must not resurrect cleared target"
    );
}

/// Round 20 (Astra #8): obstructing `desired.json` (via `desired.json.tmp`) while `service-write-open.json` IS
/// writable surfaces the incomplete carry from `save_open_before_proposal` AND atomically records `carriedThrough`
/// inside `service-write-open.json`; once the operator clears the ACL target and `desired.json` recovers, neither a
/// live retry/proposal NOR a restart resurrects the cleared target!
#[test]
fn a_failed_desired_json_watermark_save_surfaces_and_never_resurrects_a_cleared_open_write() {
    let rig = app_gaining_a_health_port();
    let record = rig.dir.join(arca::boot_unsettled::WRITE_OPEN_FILE);
    fs::create_dir(&record).expect("a directory blocking writes during initial failure");
    rig.fake.drop_patch_answer("/1.0/network-acls/", false);
    let _ = update(
        &rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    );
    let effect = uncertain_acl_effect(&rig.dir);
    let app = EntryId("service-app".into());
    let converged = store_at(&rig, &saved_copy(&rig, "r20-before-retry"))
        .converged()
        .iter()
        .find(|entry| entry.id == app)
        .cloned()
        .expect("app converged before the update");
    let put_back = || {
        rig.kernel
            .lock()
            .expect("the kernel")
            .propose(
                vec![arca::desired_store::EntryChange::Put(converged.clone())],
                NOW,
            )
            .expect("saved; app is left as it is")
    };
    put_back();
    // Ensure boot mark is on, image mark is off, and service-write-open.json is WRITABLE.
    fs::remove_dir(&record).expect("make service-write-open.json writable");
    let boot = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    fs::write(
        &boot,
        json!({ "version": 1, "entries": { "service-app": true }, "unlisted": false }).to_string(),
    )
    .expect("boot mark");
    fs::set_permissions(&boot, fs::Permissions::from_mode(0o600)).expect("0600");
    let _ = fs::remove_file(rig.dir.join(arca::boot_unsettled::IMAGE_UNSETTLED_FILE));

    // 1. Obstruct ONLY `desired.json` (by blocking `desired.json.tmp` with a directory), NOT `service-write-open.json`!
    let desired_tmp = rig.dir.join("desired.json.tmp");
    fs::create_dir(&desired_tmp).expect("block desired.json saves");
    let err = update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    )
    .expect_err("failed desired.json watermark save MUST be surfaced, not swallowed");
    assert!(
        format!("{err:?}").contains("watermark") || format!("{err:?}").contains("open write"),
        "{err:?}"
    );
    // Verify service-write-open.json durably recorded BOTH the ACL target AND carriedThrough[service-app] >= effect!
    let acl = json!(format!("acl/default//{PROJECT}-svc-app"));
    let open_doc: Value =
        serde_json::from_str(&fs::read_to_string(&record).expect("open record")).expect("json");
    assert!(
        open_doc["entries"]["service-app"]
            .as_array()
            .is_some_and(|targets| targets.contains(&acl)),
        "ACL target carried durably: {open_doc}"
    );
    assert!(
        open_doc["carriedThrough"]["service-app"]
            .as_u64()
            .is_some_and(|mark| mark >= effect),
        "carriedThrough watermark must be durably stored alongside open target: {open_doc}"
    );

    // 2. Operator clears ONLY the ACL target from `entries` (preserving `carriedThrough`), and storage recovers.
    let mut cleared = open_doc.clone();
    cleared["entries"] = json!({});
    fs::write(&record, cleared.to_string()).expect("operator cleared ACL target");
    fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).expect("0600");
    fs::remove_dir(&desired_tmp).expect("storage recovered");

    // 3. Snapshot BEFORE live retry (including `service-write-open.json` as a real restart finds on disk!) to prove
    //    restart (`Kernel::open`) ALSO preserves the clear and reconciles `carriedThrough` into `desired.json`!
    let restart_dir = saved_copy(&rig, "r20-restart-check");
    fs::copy(
        &record,
        restart_dir.join(arca::boot_unsettled::WRITE_OPEN_FILE),
    )
    .expect("copy service-write-open.json into restart snapshot");
    fs::set_permissions(
        restart_dir.join(arca::boot_unsettled::WRITE_OPEN_FILE),
        fs::Permissions::from_mode(0o600),
    )
    .expect("0600");
    {
        let _reopened = super::rebind::reopen(&rig, &restart_dir).expect("reopened kernel");
    }
    let after_restart_open: Value = serde_json::from_str(
        &fs::read_to_string(restart_dir.join(arca::boot_unsettled::WRITE_OPEN_FILE))
            .expect("open file after restart"),
    )
    .expect("json");
    assert!(
        !after_restart_open["entries"]["service-app"]
            .as_array()
            .is_some_and(|targets| targets.contains(&acl)),
        "restart must NOT resurrect operator-cleared ACL target: {after_restart_open}"
    );
    let restarted_store = store_at(&rig, &restart_dir);
    assert!(
        restarted_store.accounted().get(&app).copied().unwrap_or(0) >= effect,
        "restart must reconcile carriedThrough watermark into desired.json: {:?}",
        restarted_store.accounted()
    );
    drop(restarted_store);

    // 4. Live boot-only retry AND subsequent proposal must NOT resurrect the cleared ACL target, AND must reconcile
    //    `desired.json`'s watermark!
    let held = || -> bool {
        fs::read_to_string(&record).is_ok_and(|text| {
            serde_json::from_str::<Value>(&text).expect("the record")["entries"]["service-app"]
                .as_array()
                .is_some_and(|targets| targets.contains(&acl))
        })
    };
    let _ = update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    );
    assert!(
        !held(),
        "live boot-only retry must NOT resurrect operator-cleared ACL target"
    );
    let after_live = store_at(&rig, &saved_copy(&rig, "r20-after-live"));
    assert!(
        after_live.accounted().get(&app).copied().unwrap_or(0) >= effect,
        "live retry must reconcile watermark into desired.json: {:?}",
        after_live.accounted()
    );
    drop(after_live);
    put_back();
    assert!(
        !held(),
        "subsequent proposal must NOT resurrect operator-cleared ACL target"
    );
}

/// Round 20 (Astra #5b): while a digest update (Part A) or a key update (Part B) has released `power_lock` during its
/// health check, an owner `Restart` loses its reply and leaves an `Unacknowledged` pending marker in
/// `service-op-pending.json`. When health fails, rollback reacquires `power_lock`, runs the pending gate, and aborts
/// fail-closed WITHOUT overwriting/clearing the pending marker and with ZERO compensating writes or power sends!
#[test]
fn digest_and_key_rollbacks_gate_on_pending_ops_before_compensating_writes_or_sends() {
    // Part A: Digest rollback (with health port added so template/health compensating write would occur without gate).
    {
        let mut rig = bare_node(&Arc::new(AtomicBool::new(false)), None);
        let mut tmpl = app_template();
        tmpl.as_object_mut().unwrap().remove("lan");
        rig.template("app", tmpl.clone());
        rig.call(
            "service_create",
            json!({ "name": "app", "template": "app" }),
        )
        .expect("create");
        tmpl["health"] = json!({ "port": 9090 });
        rig.template("app", tmpl);
        let owner = rig.owner();
        let fake = Arc::clone(&rig.fake);
        let injected = Arc::new(AtomicBool::new(false));
        let injected_clone = Arc::clone(&injected);
        let actions_after_inject = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let actions_clone = Arc::clone(&actions_after_inject);
        handlers_with(
            &mut rig,
            Arc::new(|| NOW),
            Arc::new(move |_, _, _, _, _| {
                if !injected_clone.swap(true, Ordering::SeqCst) {
                    // During the health check (power_lock released!), owner Restart loses its reply -> pending!
                    fake.drop_state_answer(PROJECT, "app", "Running");
                    let _ = owner.run(
                        arca_incus::StateAction::Restart,
                        PROJECT,
                        "app",
                        "doctor",
                        None,
                        NOW,
                    );
                    actions_clone.store(fake.state_actions(PROJECT, "app").len(), Ordering::SeqCst);
                }
                false
            }),
        );
        let before_rebuilds = rig.fake.rebuilds(PROJECT, "app").len();
        let (code, message) = refusal_words(update(
            &rig,
            json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
        ));
        assert_eq!(code, "rollback_failed", "{message}");
        assert!(injected.load(Ordering::SeqCst), "health probe ran");
        // ZERO rollback power actions and ZERO rollback rebuilds after owner Restart became pending!
        assert_eq!(
            rig.fake.state_actions(PROJECT, "app").len(),
            actions_after_inject.load(Ordering::SeqCst),
            "digest rollback must send ZERO power actions while owner op is pending"
        );
        assert_eq!(
            rig.fake.rebuilds(PROJECT, "app").len(),
            before_rebuilds + 1,
            "only the forward rebuild may have run; ZERO rollback rebuilds"
        );
        // Compensating health write must NOT have run: persisted record still holds the forward health port!
        assert_eq!(
            rig.service_config("app").health.as_ref().map(|h| h.port),
            Some(9090),
            "digest rollback must NOT perform compensating writes while owner op is pending"
        );
        // Pending marker MUST still be intact (never overwritten or cleared by rollback)!
        let pending_path = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);
        let pending_json: Value =
            serde_json::from_str(&fs::read_to_string(&pending_path).expect("pending file"))
                .expect("json");
        assert_eq!(
            pending_json["entries"]["service-app"]["kind"], "unacknowledged",
            "digest rollback must preserve owner's pending marker: {pending_json}"
        );
    }

    // Part B: Key rollback (`change_no_new_privileges`).
    {
        let mut rig = bare_node(&Arc::new(AtomicBool::new(false)), None);
        rig.template("app", app_template());
        rig.call(
            "service_create",
            json!({ "name": "app", "template": "app" }),
        )
        .expect("create");
        rig.template("app", strict_app());
        rig.allow_low_level();
        let owner = rig.owner();
        let fake = Arc::clone(&rig.fake);
        let injected = Arc::new(AtomicBool::new(false));
        let injected_clone = Arc::clone(&injected);
        let actions_after_inject = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let actions_clone = Arc::clone(&actions_after_inject);
        handlers_with(
            &mut rig,
            Arc::new(|| NOW),
            Arc::new(move |_, _, _, _, _| {
                if !injected_clone.swap(true, Ordering::SeqCst) {
                    fake.drop_state_answer(PROJECT, "app", "Running");
                    let _ = owner.run(
                        arca_incus::StateAction::Restart,
                        PROJECT,
                        "app",
                        "doctor",
                        None,
                        NOW,
                    );
                    actions_clone.store(fake.state_actions(PROJECT, "app").len(), Ordering::SeqCst);
                }
                false
            }),
        );
        let (code, message) = refusal_words(update(
            &rig,
            json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
        ));
        assert_eq!(code, "update_unsettled", "{message}");
        assert!(injected.load(Ordering::SeqCst), "health probe ran");
        // ZERO rollback power actions after owner Restart became pending!
        assert_eq!(
            rig.fake.state_actions(PROJECT, "app").len(),
            actions_after_inject.load(Ordering::SeqCst),
            "key rollback must send ZERO power actions while owner op is pending"
        );
        // Compensating key write must NOT have run: record still holds no_new_privileges = true!
        assert!(
            rig.service_config("app").no_new_privileges,
            "key rollback must NOT revert record while owner op is pending"
        );
        // Pending marker MUST still be intact!
        let pending_path = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);
        let pending_json: Value =
            serde_json::from_str(&fs::read_to_string(&pending_path).expect("pending file"))
                .expect("json");
        assert_eq!(
            pending_json["entries"]["service-app"]["kind"], "unacknowledged",
            "key rollback must preserve owner's pending marker: {pending_json}"
        );
    }
}

/// Round 21 (Astra #5b, Fix 3a): during key rollback, if `bound_check` hits a transient HTTP 503 identity read error,
/// rollback MUST abort immediately (`update_unsettled`) — NEVER skipping the pending gate, NEVER reverting
/// `no_new_privileges`, NEVER sending a rollback Restart, and NEVER clearing the owner's pending marker!
#[test]
fn key_rollback_aborts_immediately_on_transient_identity_read_error_without_skipping_pending_gate()
{
    let mut rig = bare_node(&Arc::new(AtomicBool::new(false)), None);
    rig.template("app", app_template());
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create");
    rig.template("app", strict_app());
    rig.allow_low_level();
    let owner = rig.owner();
    let fake = Arc::clone(&rig.fake);
    let injected = Arc::new(AtomicBool::new(false));
    let injected_clone = Arc::clone(&injected);
    let actions_after_inject = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let actions_clone = Arc::clone(&actions_after_inject);
    handlers_with(
        &mut rig,
        Arc::new(|| NOW),
        Arc::new(move |_, _, _, _, _| {
            if !injected_clone.swap(true, Ordering::SeqCst) {
                // During health check: owner Restart loses its reply -> Unacknowledged marker on disk.
                fake.drop_state_answer(PROJECT, "app", "Running");
                let _ = owner.run(
                    arca_incus::StateAction::Restart,
                    PROJECT,
                    "app",
                    "doctor",
                    None,
                    NOW,
                );
                actions_clone.store(fake.state_actions(PROJECT, "app").len(), Ordering::SeqCst);
                // Arm ONE transient 503 so `bound_check` fails to read the instance on rollback entry!
                fake.fail_reads("/1.0/instances/app", 1, 503);
            }
            false
        }),
    );
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "update_unsettled", "{message}");
    assert!(injected.load(Ordering::SeqCst), "health probe ran");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app").len(),
        actions_after_inject.load(Ordering::SeqCst),
        "key rollback must send ZERO power actions after transient identity read error"
    );
    assert!(
        rig.service_config("app").no_new_privileges,
        "key rollback must NOT revert no_new_privileges after transient identity read error"
    );
    let pending_path = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);
    let pending_json: Value =
        serde_json::from_str(&fs::read_to_string(&pending_path).expect("pending file"))
            .expect("json");
    assert_eq!(
        pending_json["entries"]["service-app"]["kind"], "unacknowledged",
        "key rollback must preserve owner's pending marker on transient identity read error: {pending_json}"
    );
}

/// Round 21 (Astra #5b, Fix 3b): during digest rollback, after the old image's health check runs with `power_lock`
/// released, rollback MUST reacquire `power_lock` and recheck BOTH incarnation identity AND pending state BEFORE
/// post-health `put_source_back` and `image_settled`! If an owner `Restart` lost its reply during the old image's
/// health check, rollback MUST refuse (`rollback_failed`, `rolledBack=false`, `sourceRestored` absent), keep the
/// new digest in the record (and image unsettled), and preserve the owner's `unacknowledged` marker untouched!
#[test]
fn digest_rollback_rechecks_identity_and_pending_under_power_before_post_health_source_restore() {
    let mut rig = bare_node(&Arc::new(AtomicBool::new(false)), None);
    let mut tmpl = app_template();
    tmpl.as_object_mut().unwrap().remove("lan");
    tmpl["health"] = json!({ "port": 8080 });
    rig.template("app", tmpl);
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create");
    let owner = rig.owner();
    let fake = Arc::clone(&rig.fake);
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    handlers_with(
        &mut rig,
        Arc::new(|| NOW),
        Arc::new(move |_, _, _, _, _| {
            let call = calls_clone.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                // Forward health succeeds, then `record()` writes NEW to the desired record and hits ACL read 500
                // so rollback runs with the record already naming NEW (so `put_source_back` would restore it!).
                fake.fail_reads("/1.0/network-acls/", 1, 500);
            } else if call == 1 {
                // During the OLD image's health check (power_lock released!), owner Restart loses its reply!
                fake.drop_state_answer(PROJECT, "app", "Running");
                let _ = owner.run(
                    arca_incus::StateAction::Restart,
                    PROJECT,
                    "app",
                    "doctor",
                    None,
                    NOW,
                );
            }
            true
        }),
    );
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": NEW, "timeoutSeconds": 1 }),
    ));
    assert!(
        calls.load(Ordering::SeqCst) >= 2,
        "both forward and old image health probes ran"
    );
    assert_eq!(code, "rollback_failed", "{message}");
    let end = journal_step(&rig, "end");
    assert_eq!(end["detail"]["rolledBack"], false, "{end}");
    assert_ne!(end["detail"]["sourceRestored"], json!(true), "{end}");
    assert_eq!(end["detail"]["sourceKept"], true, "{end}");
    assert_eq!(
        rig.service_config("app").source["alias"],
        json!(format!("app@{NEW}")),
        "put_source_back must NOT amend desired source over a pending owner op"
    );
    assert!(
        image_unsettled(&rig),
        "outstanding image-unsettled reconciliation obligation must be preserved"
    );
    let pending_path = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);
    let pending_json: Value =
        serde_json::from_str(&fs::read_to_string(&pending_path).expect("pending file"))
            .expect("json");
    assert_eq!(
        pending_json["entries"]["service-app"]["kind"], "unacknowledged",
        "digest rollback must preserve owner's pending marker: {pending_json}"
    );
}

/// Round 22 (Astra HIGH #5b, Fix 3): during key rollback with NO pending owner marker, an unreadable instance identity
/// (HTTP 503) leaves `no_new_privileges` in place and MUST return `update_unsettled` (NEVER `rolled_back`), recording
/// `opPending: false`, `rolledBack: false`, `restarted: false`, and retaining the unsettled reconciliation obligation!
#[test]
fn key_rollback_returns_update_unsettled_on_identity_read_503_without_pending_marker() {
    let mut rig = bare_node(&Arc::new(AtomicBool::new(false)), None);
    rig.template("app", app_template());
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create");
    rig.template("app", strict_app());
    rig.allow_low_level();
    let fake = Arc::clone(&rig.fake);
    let injected = Arc::new(AtomicBool::new(false));
    let injected_clone = Arc::clone(&injected);
    let actions_after_inject = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let actions_clone = Arc::clone(&actions_after_inject);
    handlers_with(
        &mut rig,
        Arc::new(|| NOW),
        Arc::new(move |_, _, _, _, _| {
            if !injected_clone.swap(true, Ordering::SeqCst) {
                // NO pending owner operation at all — only ONE transient 503 on rollback identity read!
                actions_clone.store(fake.state_actions(PROJECT, "app").len(), Ordering::SeqCst);
                fake.fail_reads("/1.0/instances/app", 1, 503);
            }
            false
        }),
    );
    let (code, message) = refusal_words(update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    ));
    assert_eq!(code, "update_unsettled", "{message}");
    assert!(injected.load(Ordering::SeqCst), "health probe ran");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app").len(),
        actions_after_inject.load(Ordering::SeqCst),
        "key rollback must send ZERO power actions on unreadable identity"
    );
    assert!(
        rig.service_config("app").no_new_privileges,
        "new no_new_privileges setting stays in place when rollback cannot verify identity"
    );
    let end = journal_step(&rig, "end");
    assert_eq!(end["detail"]["opPending"], false, "{end}");
    assert_eq!(end["detail"]["rolledBack"], false, "{end}");
    assert_eq!(end["detail"]["restarted"], false, "{end}");
    assert_eq!(end["detail"]["unsettled"], true, "{end}");
    assert!(
        arca::boot_unsettled::unsettled(
            &rig.cfg,
            &arca_kernel::desired::EntryId("service-app".into()),
        ),
        "reconciliation obligation (boot unsettled mark) must be retained"
    );
}

/// Round 24 (Astra HIGH #1): with `root_in_doubt` active, an owner Stop whose reply was dropped leaves the container
/// `Stopped` and `op_pending` `unacknowledged`. Once the settle window expires, a same-digest `service_update` MUST
/// honor the owner's stopped intent (no owed `resume` start): it may rebuild the uncertain root while stopped, MUST
/// send zero `start` actions, and MUST leave the container `Stopped`. Conversely, if a stopped container with
/// `root_in_doubt` DOES owe a start (`resume` holds its UUID), same-digest recovery MUST still start it.
#[test]
fn same_digest_retry_with_root_in_doubt_honors_stopped_container_after_lost_stop_reply() {
    let mut rig = bare_rig(&Arc::new(AtomicBool::new(true)));
    root_in_doubt(&rig);
    rig.fake.drop_state_answer(PROJECT, "app", "Stopped");
    let req = rig.fake.requests().len();
    let stop = rig.owner().run(
        arca_incus::StateAction::Stop,
        PROJECT,
        "app",
        "doctor",
        None,
        NOW,
    );
    assert!(stop.is_err());
    assert!(
        rig.fake.requests()[req..]
            .iter()
            .any(|r| r.method == "PUT" && r.path.contains("/state"))
    );
    assert_eq!(instance(&rig)["status"], "Stopped");
    assert_eq!(pending_of(&rig).unwrap()["kind"], "unacknowledged");
    let sent = rig.fake.state_actions(PROJECT, "app").len();
    let rebuilt = rig.fake.rebuilds(PROJECT, "app").len();
    handlers_with(
        &mut rig,
        Arc::new(|| NOW + 2 * arca::boot_unsettled::UNACKED_SETTLE_MS),
        Arc::new(|_, _, _, _, _| true),
    );
    let retry = update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    )
    .expect(
        "same-digest root recovery on owner-stopped container succeeds while keeping it stopped",
    );
    let actions = rig.fake.state_actions(PROJECT, "app")[sent..].to_vec();
    let power = instance(&rig)["status"].clone();
    let rebuilds = rig.fake.rebuilds(PROJECT, "app").len() - rebuilt;
    assert!(
        !actions.iter().any(|act| act == "start") && power == "Stopped",
        "same-digest after lost Stop and expired grace must keep container stopped: rebuilds={rebuilds}, actions={actions:?}, final={power}, retry={retry:?}"
    );
    assert_eq!(rebuilds, 1, "root rebuild still ran while stopped");
    assert_eq!(retry["restarted"], false, "{retry}");
    assert_eq!(retry["running"], false, "{retry}");
    assert!(
        !image_unsettled(&rig),
        "root mark settled after confirmed rebuild"
    );
    assert!(
        !unsettled(&rig),
        "boot mark settled when config matches and stopped"
    );

    // Control: when `root_in_doubt` is active on a stopped container that DOES owe a start (`resume`
    // holds its UUID), same-digest recovery MUST still start it.
    let uuid = instance(&rig)["config"]["volatile.uuid"]
        .as_str()
        .expect("uuid")
        .to_string();
    root_in_doubt(&rig);
    let boot_path = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    fs::write(
        &boot_path,
        json!({
            "version": 1,
            "entries": { "service-app": true },
            "unlisted": false,
            "resume": { "service-app": uuid },
        })
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(&boot_path, fs::Permissions::from_mode(0o600)).unwrap();
    let sent2 = rig.fake.state_actions(PROJECT, "app").len();
    let resumed = update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    )
    .expect("owed start with root in doubt must rebuild and start");
    assert_eq!(resumed["updated"], true, "{resumed}");
    assert!(
        rig.fake.state_actions(PROJECT, "app")[sent2..]
            .iter()
            .any(|act| act == "start"),
        "owed start must start the stopped container"
    );
    assert_eq!(instance(&rig)["status"], "Running");
}
