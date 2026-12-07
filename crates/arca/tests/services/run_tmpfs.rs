//! A container service's `/run` is memory: the image's `/run` is emptied on the root disk before the first start, so
//! Incus mounts a tmpfs there, in a project as Arca makes it (restricted, low-level config refused). The fake models
//! Incus's rule: a container gets a memory `/run` at a start only when its root holds nothing under `/run`. Every value is
//! synthetic.
use super::*;

/// What a Debian-based image keeps under `/run`: a directory with a file in it, and a file.
const IMAGE_RUN: [&str; 3] = ["/run/lock/", "/run/lock/.keep", "/run/motd"];

fn template(name: &str) -> Value {
    json!({
        "name": name,
        "kind": "oci",
        "image": "registry.example/app",
        "digest": DIGEST,
        "ports": [8080],
        "env": { "MODE": "one" },
        "publishable": false
    })
}

fn instance(rig: &Rig, name: &str) -> Value {
    rig.get(&format!("/1.0/instances/{name}?project={PROJECT}"))
        .expect("instance")
}

/// The create of `name`'s instance as it was sent to Incus, and every state change sent to it, in order.
fn create_and_states(rig: &Rig, name: &str) -> (Value, Vec<Value>) {
    let requests = rig.fake.service_requests();
    let create = requests
        .iter()
        .filter(|request| request.method == "POST" && request.path.starts_with("/1.0/instances?"))
        .filter_map(|request| serde_json::from_slice::<Value>(&request.body).ok())
        .find(|body| body["name"] == name)
        .expect("the create");
    let states = requests
        .iter()
        .filter(|request| {
            request.method == "PUT"
                && request
                    .path
                    .starts_with(&format!("/1.0/instances/{name}/state?"))
        })
        .filter_map(|request| serde_json::from_slice::<Value>(&request.body).ok())
        .collect();
    (create, states)
}

#[test]
fn a_new_service_gets_a_memory_run_even_when_its_image_keeps_files_there() {
    let rig = Rig::new();
    rig.fake.set_image_run(&IMAGE_RUN);
    rig.template("app", template("app"));
    let made = rig
        .call(
            "service_create",
            json!({ "name": "app", "template": "app" }),
        )
        .expect("create");
    assert_eq!(made["run"], "memory", "{made}");
    assert!(made.get("runNote").is_none(), "{made}");

    // The generated config carries the mark, and the record says it.
    let config = instance(&rig, "app")["config"].clone();
    assert_eq!(config[service::RUN_TMPFS_KEY], "true", "{config}");
    assert!(
        config.get("raw.lxc").is_none(),
        "no low-level config is needed for it"
    );
    assert!(rig.service_config("app").run_tmpfs);

    // Created stopped, the image's /run emptied, then started as the create asked: Incus mounted a memory /run.
    let (create, states) = create_and_states(&rig, "app");
    assert_eq!(create["start"], false, "{create}");
    assert_eq!(create["config"][service::RUN_TMPFS_KEY], "true");
    assert_eq!(states, vec![json!({ "action": "start" })]);
    assert!(rig.fake.run_on_disk(PROJECT, "app").is_empty());
    assert!(rig.fake.run_in_memory(PROJECT, "app"));
    assert_eq!(instance(&rig, "app")["status"], "Running");

    // A reconcile of the same record writes nothing and keeps the mark.
    let writes = rig.fake.writes().len();
    rig.apply(&rig.service_config("app")).expect("reconcile");
    assert_eq!(rig.fake.writes().len(), writes, "nothing to write");
    assert_eq!(
        instance(&rig, "app")["config"][service::RUN_TMPFS_KEY],
        "true"
    );
}

#[test]
fn a_service_created_stopped_has_an_empty_run_on_its_disk_for_its_first_start() {
    let rig = Rig::new();
    rig.fake.set_image_run(&IMAGE_RUN);
    rig.template("app", template("app"));
    let made = rig
        .call(
            "service_create",
            json!({ "name": "app", "template": "app", "start": false }),
        )
        .expect("create");
    assert_eq!(made["run"], "memory", "{made}");
    let (create, states) = create_and_states(&rig, "app");
    assert_eq!(create["start"], false);
    assert!(states.is_empty(), "nothing started it: {states:?}");
    assert!(rig.fake.run_on_disk(PROJECT, "app").is_empty());
    rig.edit(
        "PUT",
        &format!("/1.0/instances/app/state?project={PROJECT}"),
        json!({ "action": "start" }),
    );
    assert!(rig.fake.run_in_memory(PROJECT, "app"));
}

#[test]
fn a_template_that_opts_out_keeps_the_files_its_image_ships_in_run() {
    let rig = Rig::new();
    rig.fake.set_image_run(&IMAGE_RUN);
    let mut own = template("own");
    own["runTmpfs"] = json!(false);
    rig.template("own", own);
    let made = rig
        .call(
            "service_create",
            json!({ "name": "own", "template": "own" }),
        )
        .expect("create");
    assert!(made.get("run").is_none(), "{made}");
    let config = instance(&rig, "own")["config"].clone();
    assert!(config.get(service::RUN_TMPFS_KEY).is_none(), "{config}");
    assert!(!rig.service_config("own").run_tmpfs);
    let (create, states) = create_and_states(&rig, "own");
    assert_eq!(create["start"], true, "created as it always was");
    assert!(states.is_empty());
    assert_eq!(rig.fake.run_on_disk(PROJECT, "own"), IMAGE_RUN.to_vec());
    assert!(!rig.fake.run_in_memory(PROJECT, "own"));
}

#[test]
fn a_run_that_cannot_be_emptied_leaves_the_service_created_as_before_and_says_so() {
    let rig = Rig::new();
    // More entries than one emptying removes.
    let many: Vec<String> = (0..300).map(|n| format!("/run/f{n:03}")).collect();
    rig.fake
        .set_image_run(&many.iter().map(String::as_str).collect::<Vec<_>>());
    rig.template("app", template("app"));
    let made = rig
        .call(
            "service_create",
            json!({ "name": "app", "template": "app" }),
        )
        .expect("the create goes on");
    assert_eq!(made["run"], "disk", "{made}");
    assert!(
        made["runNote"]
            .as_str()
            .is_some_and(|note| note.starts_with("/run stays on the container's disk")),
        "{made}"
    );
    assert_eq!(instance(&rig, "app")["status"], "Running");
    assert!(!rig.fake.run_in_memory(PROJECT, "app"));
}

#[test]
fn a_templates_own_raw_lxc_lines_are_kept_beside_the_memory_run() {
    let rig = Rig::new();
    rig.template("app", template("app"));
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("the first service makes the project");
    rig.allow_low_level();
    rig.fake.set_image_run(&IMAGE_RUN);
    let mut strict = template("strict");
    strict["noNewPrivileges"] = json!(true);
    strict["rawLxc"] = json!(["lxc.sched.core=0"]);
    rig.template("strict", strict);
    let made = rig
        .call(
            "service_create",
            json!({ "name": "strict", "template": "strict" }),
        )
        .expect("create");
    assert_eq!(made["run"], "memory", "{made}");
    let config = instance(&rig, "strict")["config"].clone();
    assert_eq!(config["raw.lxc"], "lxc.no_new_privs=1\nlxc.sched.core=0");
    assert_eq!(
        config[service::RAW_LXC_KEY],
        "lxc.no_new_privs=1\nlxc.sched.core=0"
    );
    assert_eq!(config[service::RUN_TMPFS_KEY], "true");
    let record = rig.service_config("strict");
    assert_eq!(record.raw_lxc, vec!["lxc.sched.core=0".to_string()]);
    assert!(record.no_new_privileges && record.run_tmpfs);
    assert!(rig.fake.run_in_memory(PROJECT, "strict"));
    rig.apply(&rig.service_config("strict")).expect("reconcile");
    let config = instance(&rig, "strict")["config"].clone();
    assert_eq!(config["raw.lxc"], "lxc.no_new_privs=1\nlxc.sched.core=0");
    assert_eq!(config[service::RUN_TMPFS_KEY], "true");
}

/// What a non-root image keeps under `/run`: a root directory with a file in it, and its user's own directory, as the
/// Postgres image keeps `/run/autopg` for its user (uid 1000).
const NON_ROOT_RUN: [&str; 3] = ["/run/lock/", "/run/lock/.keep", "/run/autopg/"];

#[test]
fn a_run_with_an_entry_that_is_not_roots_is_left_on_the_disk_as_the_image_has_it() {
    for owned in ["/run/autopg/", "/run/lock/.keep"] {
        let rig = Rig::new();
        rig.fake.set_image_run(&NON_ROOT_RUN);
        rig.fake.set_image_run_owner(owned, 1000);
        rig.template("app", template("app"));
        let from = rig.fake.service_requests().len();
        let made = rig
            .call(
                "service_create",
                json!({ "name": "app", "template": "app" }),
            )
            .expect("the create goes on");
        assert_eq!(made["run"], "disk", "{owned}: {made}");
        assert!(
            made["runNote"]
                .as_str()
                .is_some_and(|note| note.contains("not root's")),
            "{made}"
        );
        // Read whole before anything is removed: nothing is, not even root's own entries.
        let deletes = rig.fake.service_requests()[from..]
            .iter()
            .filter(|request| request.method == "DELETE" && request.path.contains("/files?"))
            .count();
        assert_eq!(deletes, 0, "{owned}");
        assert_eq!(rig.fake.run_on_disk(PROJECT, "app"), {
            let mut kept = NON_ROOT_RUN.to_vec();
            kept.sort_unstable();
            kept
        });
        assert_eq!(instance(&rig, "app")["status"], "Running");
        assert!(!rig.fake.run_in_memory(PROJECT, "app"));
    }
}

#[test]
fn the_shipped_database_template_keeps_its_images_run() {
    // A pool for its data volume.
    let rig = Rig::with(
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
    arca::cmd_templates::install_into(&rig.dir.join("templates"), false).expect("install");
    let template = service::load_template(&rig.dir.join("templates"), service::DATABASE_TEMPLATE)
        .expect("it loads");
    assert!(!template.run_tmpfs && !template.memory_run());
    // Even an image /run of root's alone is kept: the template opts out.
    rig.fake.set_image_run(&IMAGE_RUN);
    let made = rig
        .call(
            "service_create",
            json!({ "name": "db", "template": service::DATABASE_TEMPLATE }),
        )
        .expect("create");
    assert!(made.get("run").is_none(), "{made}");
    let config = instance(&rig, "db")["config"].clone();
    assert!(config.get(service::RUN_TMPFS_KEY).is_none(), "{config}");
    assert!(!rig.service_config("db").run_tmpfs);
    let (create, states) = create_and_states(&rig, "db");
    assert_eq!(create["start"], true, "created as it always was");
    assert!(states.is_empty());
    let mut kept = IMAGE_RUN.to_vec();
    kept.sort_unstable();
    assert_eq!(rig.fake.run_on_disk(PROJECT, "db"), kept);
}

/// Round 15 (Neon HIGH #1): a service whose record keeps `/run` in memory and whose `/run` could not be emptied, with its
/// boot in doubt. A plain retry at its digest stops it, tries to empty `/run` and starts it, in place of a restart; the
/// emptying fails again, so its boot is not known to be its record's and stays marked.
#[test]
fn a_boot_only_retry_whose_run_cannot_be_emptied_keeps_the_boot_marked() {
    let rig = Rig::new();
    let many: Vec<String> = (0..300).map(|n| format!("/run/f{n:03}")).collect();
    rig.fake
        .set_image_run(&many.iter().map(String::as_str).collect::<Vec<_>>());
    rig.template("app", template("app"));
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("the create goes on");
    let entry = EntryId("service-app".into());
    let path = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    fs::write(
        &path,
        json!({ "version": 1, "entries": { "service-app": true }, "unlisted": false }).to_string(),
    )
    .expect("the boot record");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("private");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let done = rig
        .call("service_update", json!({ "name": "app", "digest": DIGEST }))
        .expect("stopped and started to verify its boot");
    let message = done["message"].as_str().unwrap_or_default();
    assert_eq!(done["restarted"], true, "{done}");
    assert!(
        message.contains("its /run could not be emptied"),
        "{message}"
    );
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["stop".to_string(), "start".to_string()]
    );
    assert!(rig.fake.rebuilds(PROJECT, "app").is_empty(), "no rebuild");
    assert!(arca::boot_unsettled::unsettled(&rig.cfg, &entry));
    assert_eq!(instance(&rig, "app")["status"], "Running");
}

/// The digest the root is rebuilt for in [`a_rebuilt_root_never_reads_the_run_emptied_for_the_root_before_it`].
const REBUILT: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

/// `app` made with a memory `/run` (its image's `/run` emptied at its create), then moved to [`REBUILT`]. Answers the
/// node, and how many reads of the instance the update makes up to the one its emptying of the rebuilt root starts
/// with.
fn emptied_then_rebuilt(fail_the_emptying_read: Option<u32>) -> (Rig, u32) {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let rig = Rig::new();
    rig.fake.set_image_run(&IMAGE_RUN);
    rig.template("app", template("app"));
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("created");
    assert!(rig.fake.run_in_memory(PROJECT, "app"));
    // The new image keeps more in `/run` than Arca removes, so no emptying of the rebuilt root can succeed.
    let many: Vec<String> = (0..300).map(|n| format!("/run/f{n:03}")).collect();
    rig.fake
        .set_image_run(&many.iter().map(String::as_str).collect::<Vec<_>>());
    if let Some(reads) = fail_the_emptying_read {
        rig.fake.pass_reads(&path, reads - 1);
        rig.fake.fail_reads(&path, 1, 500);
    }
    let from = rig.fake.requests().len();
    rig.call(
        "service_update",
        json!({ "name": "app", "digest": REBUILT }),
    )
    .expect("rebuilt and started");
    let requests = rig.fake.requests()[from..].to_vec();
    let rebuilt = requests
        .iter()
        .position(|request| request.method == "POST" && request.path.contains("/rebuild?"))
        .expect("a rebuild");
    let files = rebuilt
        + requests[rebuilt..]
            .iter()
            .position(|request| request.path.contains("/files?"))
            .unwrap_or(requests.len() - rebuilt);
    let reads = requests[..files]
        .iter()
        .filter(|request| request.method == "GET" && request.path.starts_with(&path))
        .count();
    (rig, u32::try_from(reads).expect("a count"))
}

/// Round 16 (Astra HIGH #2): the rebuild keeps the instance's uuid. Its `/run` was emptied at its create; the rebuilt
/// root holds more of its image's files in `/run` than Arca removes, and the emptying of it stops at its first read. What the emptying of the
/// root before found is not the new root's: a boot-only retry does not take `/run` as memory from it, tries to empty
/// it, and keeps the boot marked when that fails.
#[test]
fn a_rebuilt_root_never_reads_the_run_emptied_for_the_root_before_it() {
    let (_, reads) = emptied_then_rebuilt(None);
    let (rig, _) = emptied_then_rebuilt(Some(reads));
    let emptying = fs::read_to_string(rig.dir.join("service-updates.jsonl"))
        .expect("the journal")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .rfind(|line| line["step"] == "empty /run")
        .expect("the rebuild's emptying");
    assert_eq!(emptying["ok"], false, "{emptying}");
    assert!(
        !rig.fake.run_on_disk(PROJECT, "app").is_empty(),
        "the rebuilt root keeps its image's /run"
    );
    let entry = EntryId("service-app".into());
    assert!(
        fs::read_to_string(rig.dir.join(arca::boot_unsettled::IMAGE_UNSETTLED_FILE))
            .map_or(true, |text| !text.contains("service-app")),
        "the rebuilt root is settled"
    );
    let path = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    fs::write(
        &path,
        json!({ "version": 1, "entries": { "service-app": true }, "unlisted": false }).to_string(),
    )
    .expect("the boot record");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("private");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let done = rig
        .call(
            "service_update",
            json!({ "name": "app", "digest": REBUILT }),
        )
        .expect("stopped and started to verify its boot");
    let message = done["message"].as_str().unwrap_or_default();
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["stop".to_string(), "start".to_string()],
        "stopped and emptied, never a plain restart on a cached outcome"
    );
    assert!(
        message.contains("its /run could not be emptied"),
        "{message}"
    );
    assert!(arca::boot_unsettled::unsettled(&rig.cfg, &entry));
    let end = fs::read_to_string(rig.dir.join("service-updates.jsonl"))
        .expect("the journal")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .rfind(|line| line["step"] == "end")
        .expect("an end");
    assert_eq!(end["detail"]["runEmptied"], false, "{end}");
    assert_eq!(end["detail"]["run"], "notEmptied", "{end}");
    assert_eq!(end["detail"]["settled"], false, "{end}");
}

/// Round 16 (Astra HIGH #3): a running service whose memory `/run` is not proven (this node has not emptied it since it
/// began) and whose boot is in doubt. A plain retry stops it, empties `/run`, and the start after loses its answer with
/// the service left stopped, as when Arca stops between the stop and the start. The start it owes is recorded before
/// the stop, so the next retry, once Incus is idle, finds it stopped, starts it and checks it before it settles,
/// never settling a service that ran as stopped.
#[test]
fn a_boot_only_retry_interrupted_after_its_stop_starts_the_service_again() {
    let rig = Rig::new();
    rig.fake.set_image_run(&IMAGE_RUN);
    rig.template("app", template("app"));
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("created");
    // As a node that began since: what this process saw of its `/run` is not known (an emptying refused for a running
    // instance forgets it).
    let family = arca_incus::ProjectFamily::new([PROJECT], ["other"]).expect("the family");
    let changer = arca_incus::StateChanger::new(rig.fake.socket().to_path_buf(), family);
    let running = changer.read(PROJECT, "app").expect("the instance");
    assert!(changer.empty_run(&running).is_err(), "never while it runs");
    assert!(changer.run_in_memory(&running).is_err(), "not known");
    let entry = EntryId("service-app".into());
    let boot = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    fs::write(
        &boot,
        json!({ "version": 1, "entries": { "service-app": true }, "unlisted": false }).to_string(),
    )
    .expect("the boot record");
    fs::set_permissions(&boot, fs::Permissions::from_mode(0o600)).expect("private");
    // The stop is answered; the start after the emptying loses its answer and leaves the instance stopped.
    rig.fake
        .drop_state_answer_after(PROJECT, "app", "Stopped", 1);
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let failed = rig
        .call("service_update", json!({ "name": "app", "digest": DIGEST }))
        .expect_err("the start's end is not known");
    assert!(
        format!("{failed:?}").contains("update_unsettled"),
        "{failed:?}"
    );
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["stop".to_string()],
        "the stop; the lost start is not answered"
    );
    assert_eq!(instance(&rig, "app")["status"], "Stopped");
    assert!(arca::boot_unsettled::unsettled(&rig.cfg, &entry));
    let record: Value =
        serde_json::from_str(&fs::read_to_string(&boot).expect("the boot record")).expect("JSON");
    assert_eq!(record["resume"], json!(["service-app"]), "{record}");

    // Incus is confirmed idle, and the operator takes the pending entry off as docs/OPERATING.md says.
    let pending = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);
    fs::write(
        &pending,
        json!({ "version": 2, "entries": {}, "unlisted": false }).to_string(),
    )
    .expect("the pending record");
    fs::set_permissions(&pending, fs::Permissions::from_mode(0o600)).expect("private");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let done = rig
        .call("service_update", json!({ "name": "app", "digest": DIGEST }))
        .expect("started to verify its boot");
    let message = done["message"].as_str().unwrap_or_default();
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["start".to_string()],
        "started again, never left stopped"
    );
    assert_eq!(instance(&rig, "app")["status"], "Running");
    assert!(
        message.contains("so it was started to verify its boot"),
        "{message}"
    );
    assert!(message.contains("its boot is settled"), "{message}");
    assert!(!arca::boot_unsettled::unsettled(&rig.cfg, &entry));
    let record: Value =
        serde_json::from_str(&fs::read_to_string(&boot).expect("the boot record")).expect("JSON");
    assert!(record.get("resume").is_none(), "{record}");
    let health = fs::read_to_string(rig.dir.join("service-updates.jsonl"))
        .expect("the journal")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .rfind(|line| line["step"] == "health")
        .expect("a health check");
    assert_eq!(health["ok"], true, "{health}");
}
