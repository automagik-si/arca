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
    let uuid = instance(&rig, "app")["config"]["volatile.uuid"].clone();
    assert_eq!(record["resume"], json!({ "service-app": uuid }), "{record}");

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

/// [`a_boot_only_retry_interrupted_after_its_stop_starts_the_service_again`]'s first half: `app` runs a memory `/run`
/// this node has not seen emptied, its boot is in doubt, and a retry stopped it, emptied `/run` and lost its start's
/// answer, leaving it stopped and owing a start bound to its instance. Incus is then confirmed idle. Returns the rig and
/// the instance's uuid.
fn owing_a_start() -> (Rig, String) {
    let (rig, uuid) = owing_a_start_still_pending();
    idle(&rig);
    (rig, uuid)
}

/// [`owing_a_start`] before Incus is confirmed idle: the start whose answer was lost is listed as pending.
fn owing_a_start_still_pending() -> (Rig, String) {
    let rig = Rig::new();
    rig.fake.set_image_run(&IMAGE_RUN);
    rig.template("app", template("app"));
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("created");
    let family = arca_incus::ProjectFamily::new([PROJECT], ["other"]).expect("the family");
    let changer = arca_incus::StateChanger::new(rig.fake.socket().to_path_buf(), family);
    let running = changer.read(PROJECT, "app").expect("the instance");
    assert!(changer.empty_run(&running).is_err(), "never while it runs");
    boot_unsettled_marked(&rig);
    rig.fake
        .drop_state_answer_after(PROJECT, "app", "Stopped", 1);
    rig.call("service_update", json!({ "name": "app", "digest": DIGEST }))
        .expect_err("the start's end is not known");
    assert_eq!(instance(&rig, "app")["status"], "Stopped");
    let uuid = instance(&rig, "app")["config"]["volatile.uuid"]
        .as_str()
        .expect("a uuid")
        .to_string();
    assert_eq!(boot_record(&rig)["resume"], json!({ "service-app": uuid }));
    (rig, uuid)
}

fn boot_unsettled_marked(rig: &Rig) {
    let boot = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    fs::write(
        &boot,
        json!({ "version": 1, "entries": { "service-app": true }, "unlisted": false }).to_string(),
    )
    .expect("the boot record");
    fs::set_permissions(&boot, fs::Permissions::from_mode(0o600)).expect("private");
}

fn boot_record(rig: &Rig) -> Value {
    serde_json::from_str(
        &fs::read_to_string(rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE))
            .expect("the boot record"),
    )
    .expect("JSON")
}

/// Incus is confirmed idle, and the operator takes the pending entry off as docs/OPERATING.md says.
fn idle(rig: &Rig) {
    let pending = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);
    fs::write(
        &pending,
        json!({ "version": 2, "entries": {}, "unlisted": false }).to_string(),
    )
    .expect("the pending record");
    fs::set_permissions(&pending, fs::Permissions::from_mode(0o600)).expect("private");
}

fn last_end(rig: &Rig) -> Value {
    fs::read_to_string(rig.dir.join("service-updates.jsonl"))
        .expect("the journal")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .rfind(|line| line["step"] == "end")
        .expect("an end")
}

/// Round 17 (Astra HIGH #2): the start a retry owes comes up, and the service exits during its health check. The
/// obligation is kept through the health check (only a settlement takes it off), so the next retry finds the same
/// instance stopped, starts it again and checks it, never settling it stopped. Both `end` rows say what is known of
/// `/run`.
#[test]
fn a_resumed_service_that_exits_during_its_health_check_is_started_again_by_the_next_retry() {
    let (rig, uuid) = owing_a_start();
    rig.fake.exit_after_next_start(PROJECT, "app", 2, "");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let failed = rig
        .call("service_update", json!({ "name": "app", "digest": DIGEST }))
        .expect_err("it did not stay up");
    assert!(
        format!("{failed:?}").contains("did not come back healthy"),
        "{failed:?}"
    );
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["start".to_string()]
    );
    assert_eq!(instance(&rig, "app")["status"], "Stopped");
    assert!(arca::boot_unsettled::unsettled(
        &rig.cfg,
        &EntryId("service-app".into())
    ));
    assert_eq!(
        boot_record(&rig)["resume"],
        json!({ "service-app": uuid }),
        "still owed: it did not pass its health check"
    );
    let end = last_end(&rig);
    assert!(end["detail"]["run"].is_string(), "{end}");
    assert!(end["detail"]["runEmptied"].is_boolean(), "{end}");

    let before = rig.fake.state_actions(PROJECT, "app").len();
    let done = rig
        .call("service_update", json!({ "name": "app", "digest": DIGEST }))
        .expect("started and verified");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["start".to_string()],
        "started again, never settled stopped"
    );
    assert_eq!(instance(&rig, "app")["status"], "Running");
    let message = done["message"].as_str().unwrap_or_default();
    assert!(message.contains("its boot is settled"), "{message}");
    assert!(boot_record(&rig).get("resume").is_none());
}

/// Round 17 (Astra HIGH #3): a start owed is bound to the instance that was stopped. A record naming another instance
/// (the service was removed and made again under its name) owes this one nothing: the retry finds it stopped and
/// starts nothing.
#[test]
fn a_start_owed_to_another_instance_under_the_name_starts_nothing() {
    let (rig, _) = owing_a_start();
    let boot = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    fs::write(
        &boot,
        json!({
            "version": 1,
            "entries": { "service-app": true },
            "unlisted": false,
            "resume": { "service-app": "00000000-0000-4000-8000-0000000000ff" }
        })
        .to_string(),
    )
    .expect("the boot record");
    fs::set_permissions(&boot, fs::Permissions::from_mode(0o600)).expect("private");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    rig.call("service_update", json!({ "name": "app", "digest": DIGEST }))
        .expect("verified stopped");
    assert!(
        rig.fake.state_actions(PROJECT, "app")[before..].is_empty(),
        "nothing started"
    );
    assert_eq!(instance(&rig, "app")["status"], "Stopped");
}

/// Round 17 (Astra HIGH #3): the boot record cannot be trusted (another mode than the writer's), and may hold a start
/// a retry owes. An owner's stop never takes an obligation it cannot read for one that is not there: it is refused with
/// nothing sent, and once the record reads again the stop takes the obligation off.
#[test]
fn an_owners_stop_is_refused_while_the_boot_record_cannot_be_read() {
    let rig = Rig::new();
    rig.template("app", template("app"));
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("created");
    let uuid = instance(&rig, "app")["config"]["volatile.uuid"].clone();
    let boot = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    fs::write(
        &boot,
        json!({
            "version": 1,
            "entries": { "service-app": true },
            "unlisted": false,
            "resume": { "service-app": uuid }
        })
        .to_string(),
    )
    .expect("the boot record");
    fs::set_permissions(&boot, fs::Permissions::from_mode(0o644)).expect("not private");
    let owner = rig.owner();
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let refused = owner
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
        .expect_err("refused");
    assert!(
        format!("{refused:?}").contains("InstanceStateUnavailable"),
        "{refused:?}"
    );
    assert!(rig.fake.state_actions(PROJECT, "app")[before..].is_empty());
    assert_eq!(instance(&rig, "app")["status"], "Running");
    fs::set_permissions(&boot, fs::Permissions::from_mode(0o600)).expect("private");
    assert_eq!(boot_record(&rig)["resume"], json!({ "service-app": uuid }));
    let stopped = owner
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
        .expect("stopped");
    assert_eq!(stopped["changed"], true, "{stopped}");
    assert!(boot_record(&rig).get("resume").is_none());
}

/// Round 17 (Astra HIGH #1): the owner stops the service while a retry that read the start it owes is still before
/// that start (its look at `/run` is slow). The retry reads the obligation, empties `/run` and starts under the
/// service's power lock, so the owner's stop lands after the start, stops the service, and is never answered as
/// already stopped while a start is still to come.
#[test]
fn an_owners_stop_after_a_retry_read_its_owed_start_lands_after_that_start() {
    let (rig, _) = owing_a_start();
    let rig = Arc::new(rig);
    let owner = rig.owner();
    let recovery = |line: &Value| line["step"] == "begin" && line["detail"]["recovery"] == true;
    let begun = rig.journal_count(recovery);
    rig.fake.slow_reads(
        "/1.0/instances/app/files",
        1,
        std::time::Duration::from_millis(1500),
    );
    let retry = {
        let rig = Arc::clone(&rig);
        std::thread::spawn(move || {
            let _ = rig.call("service_update", json!({ "name": "app", "digest": DIGEST }));
        })
    };
    // The retry has read the instance and the start it owes, and holds the power lock while it looks at `/run`.
    rig.until_journal(begun, recovery);
    let stopped = owner
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
        .expect("the owner's stop");
    retry.join().expect("the retry");
    assert_eq!(
        stopped["changed"], true,
        "it stopped what the retry started: {stopped}"
    );
    assert_eq!(instance(&rig, "app")["status"], "Stopped");
    assert!(boot_record(&rig).get("resume").is_none());
}

/// Round 18 (Astra HIGH #2): a retry sent the start its service owes and lost the answer, so that start may still land;
/// Incus reads the service stopped for now. The owner's stop is refused with nothing sent and nothing taken off,
/// never answered as already stopped. The start then lands; once Incus's empty listing proves it ended, the stop goes
/// on, stops the service, and takes the obligation off.
#[test]
fn an_owners_stop_is_refused_while_a_recovery_start_may_still_land() {
    let (rig, uuid) = owing_a_start_still_pending();
    let owner = rig.owner();
    let stop = |now| {
        owner.run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            now,
        )
    };
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let refused = stop(NOW).expect_err("a start may still land");
    let words = format!("{refused:?}");
    assert!(
        words.contains("InstanceStateUnavailable")
            && words.contains("may still be running in Incus"),
        "{words}"
    );
    assert!(!words.contains("already stopped"), "{words}");
    assert!(rig.fake.state_actions(PROJECT, "app")[before..].is_empty());
    assert_eq!(
        boot_record(&rig)["resume"],
        json!({ "service-app": uuid }),
        "nothing taken off"
    );
    // The start sent before lands.
    rig.edit(
        "PUT",
        &format!("/1.0/instances/app/state?project={PROJECT}"),
        json!({ "action": "start" }),
    );
    assert_eq!(instance(&rig, "app")["status"], "Running");
    let stopped = stop(NOW + arca::boot_unsettled::UNACKED_SETTLE_MS).expect("stopped");
    assert_eq!(stopped["changed"], true, "{stopped}");
    assert_eq!(instance(&rig, "app")["status"], "Stopped");
    assert!(boot_record(&rig).get("resume").is_none());
}

/// Round 18 (Astra HIGH #4): the owner starts a service that owes a start, while its boot record cannot be read. The
/// start is made, but the obligation cannot be taken off: the answer says so, with the power it left, and never as a
/// clean start. Once the record reads again, the obligation is still there.
#[test]
fn an_owners_start_that_cannot_take_off_an_owed_start_says_so() {
    let (rig, uuid) = owing_a_start();
    let boot = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    fs::set_permissions(&boot, fs::Permissions::from_mode(0o644)).expect("not private");
    let refused = rig
        .owner()
        .run(
            arca_incus::StateAction::Start,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
        .expect_err("not a clean cancellation");
    let words = format!("{refused:?}");
    assert!(
        words.contains("InstanceStateUnavailable")
            && words.contains("It is running now")
            && words.contains("was not cancelled"),
        "{words}"
    );
    assert_eq!(instance(&rig, "app")["status"], "Running");
    fs::set_permissions(&boot, fs::Permissions::from_mode(0o600)).expect("private");
    assert_eq!(boot_record(&rig)["resume"], json!({ "service-app": uuid }));
}

/// Round 18 (Astra HIGH #1): a retry chose its route from the record it read under its claim (a memory `/run`), and
/// waits for the service's power lock (the owner's stop holds it). Meanwhile the service is removed and made again
/// under its name (here: its record replaced by another incarnation that opts out of a memory `/run`), stopped with
/// its image's files in `/run`. The retry reads the record again under the lock and does nothing: the replacement's
/// files stay, and nothing is sent.
#[test]
fn a_retry_never_empties_the_run_of_a_service_made_again_before_it_took_the_power_lock() {
    let rig = Rig::new();
    rig.fake.set_image_run(&IMAGE_RUN);
    let mut own = template("app");
    own["runTmpfs"] = json!(false);
    rig.template("app", own);
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app", "start": false }),
    )
    .expect("created");
    assert!(!rig.fake.run_on_disk(PROJECT, "app").is_empty());
    // The record the retry reads: a memory `/run`, not yet proven.
    {
        let mut kernel = rig.kernel.lock().expect("the kernel");
        let mut entry = kernel
            .entries()
            .iter()
            .find(|entry| entry.id.0 == "service-app")
            .cloned()
            .expect("app");
        entry.config["runTmpfs"] = json!(true);
        entry.digest = Digest::of(
            arca_kernel::canon::canonical_json(&entry.config)
                .expect("canonical")
                .as_bytes(),
        );
        kernel
            .propose(vec![arca::desired_store::EntryChange::Put(entry)], NOW)
            .expect("saved");
    }
    assert!(rig.service_config("app").run_tmpfs);
    boot_unsettled_marked(&rig);
    let files = rig.fake.run_on_disk(PROJECT, "app");
    let rig = Arc::new(rig);
    let owner = rig.owner();
    // The owner's stop holds the power lock while its read of the instance is slow.
    rig.fake.slow_reads(
        "/1.0/instances/app",
        1,
        std::time::Duration::from_millis(2500),
    );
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
    std::thread::sleep(std::time::Duration::from_millis(500));
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let retry = {
        let rig = Arc::clone(&rig);
        std::thread::spawn(move || {
            rig.call("service_update", json!({ "name": "app", "digest": DIGEST }))
        })
    };
    // The retry has read the record and chosen its route: the service is made again under its name.
    std::thread::sleep(std::time::Duration::from_millis(700));
    made_again(&rig.kernel, "app", |config| {
        config
            .as_object_mut()
            .expect("an object")
            .remove("runTmpfs");
    });
    let stopped = stopping
        .join()
        .expect("the owner's thread")
        .expect("the owner's stop");
    assert_eq!(stopped["changed"], false, "{stopped}");
    let refused = retry
        .join()
        .expect("the retry's thread")
        .expect_err("not the service it was asked for");
    assert!(
        format!("{refused:?}").contains("removed or made again under its name"),
        "{refused:?}"
    );
    assert_eq!(
        rig.fake.run_on_disk(PROJECT, "app"),
        files,
        "the replacement's /run is untouched"
    );
    assert!(rig.fake.state_actions(PROJECT, "app")[before..].is_empty());
}

/// Round 19 (Astra HIGH #2): a boot-only recovery retry computes its health probe from the record re-read under
/// `power_lock` (and its installed template for an update retry), never from a stale pre-lock caller snapshot.
#[test]
fn a_boot_recovery_uses_the_health_probe_from_the_locked_reread_config() {
    let mut rig = Rig::new();
    let probed = Arc::new(Mutex::new(Vec::<(u16, Option<String>)>::new()));
    let v2_healthy = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen_probes = Arc::clone(&probed);
    let v2_flag = Arc::clone(&v2_healthy);
    rig.handlers = arca::handlers::service_handlers_updating(
        rig.kernel.clone(),
        Arc::new(|| NOW),
        rig.cfg.clone(),
        None,
        arca::handlers::UpdateOptions {
            probe: Arc::new(move |_, port, _, path, _| {
                seen_probes
                    .lock()
                    .expect("probed")
                    .push((port, path.map(str::to_string)));
                // /v1-stale (installed template) ALWAYS answers 200; /v2-reread answers only when enabled.
                match path {
                    Some("/v1-stale") => true,
                    Some("/v2-reread") => v2_flag.load(Ordering::SeqCst),
                    _ => false,
                }
            }),
            pace: std::time::Duration::from_millis(10),
        },
    )
    .into_iter()
    .collect();
    let mut tmpl = template("app");
    tmpl["health"] = json!({ "port": 8080, "httpPath": "/v1-stale" });
    rig.template("app", tmpl);
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("created");
    boot_unsettled_marked(&rig);
    let rig = Arc::new(rig);
    let owner = rig.owner();
    // Hold power_lock via an owner's slow Start on the live service so the boot-only retry selects `app` (with
    // /v1-stale) and waits on power_lock.
    rig.fake.slow_reads(
        "/1.0/instances/app",
        1,
        std::time::Duration::from_millis(2000),
    );
    let starting = std::thread::spawn(move || {
        owner.run(
            arca_incus::StateAction::Start,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
    });
    std::thread::sleep(std::time::Duration::from_millis(300));
    let retry = {
        let rig = Arc::clone(&rig);
        std::thread::spawn(move || {
            rig.call(
                "service_update",
                json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
            )
        })
    };
    std::thread::sleep(std::time::Duration::from_millis(500));
    // While the retry waits on power_lock, update ONLY the persisted service record to /v2-reread; keep the
    // installed template STILL on /v1-stale!
    {
        let mut kernel = rig.kernel.lock().expect("kernel");
        let mut entry = kernel
            .entries()
            .iter()
            .find(|entry| entry.id.0 == "service-app")
            .cloned()
            .expect("app");
        entry.config["health"] = json!({ "port": 8080, "httpPath": "/v2-reread" });
        entry.digest = Digest::of(
            arca_kernel::canon::canonical_json(&entry.config)
                .expect("canonical")
                .as_bytes(),
        );
        kernel
            .propose(vec![arca::desired_store::EntryChange::Put(entry)], NOW)
            .expect("saved");
    }
    let _ = starting
        .join()
        .expect("start thread")
        .expect("already running");
    // Part 1: /v1-stale (template) returns 200 while /v2-reread (persisted record) fails -> recovery MUST NOT settle!
    let failed = retry.join().expect("retry thread").expect_err(
        "must not settle while persisted /v2-reread fails even if template /v1-stale is 200",
    );
    assert!(
        format!("{failed:?}").contains("did not come back healthy"),
        "{failed:?}"
    );
    assert!(
        arca::boot_unsettled::unsettled(&rig.cfg, &EntryId("service-app".into())),
        "boot mark must stay unsettled when /v2-reread fails"
    );
    let probes = probed.lock().expect("probed").clone();
    assert!(
        probes.contains(&(8080, Some("/v2-reread".to_string()))),
        "must probe persisted /v2-reread health config, got: {probes:?}"
    );
    assert!(
        !probes.contains(&(8080, Some("/v1-stale".to_string()))),
        "must NOT probe stale installed template /v1-stale, got: {probes:?}"
    );

    // Part 2: once /v2-reread answers 200 (with installed template STILL on /v1-stale), recovery settles cleanly.
    probed.lock().expect("probed").clear();
    v2_healthy.store(true, Ordering::SeqCst);
    let done = rig
        .call(
            "service_update",
            json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
        )
        .expect("retry settles once /v2-reread answers");
    assert_eq!(done["restarted"], true, "{done}");
    assert!(
        !arca::boot_unsettled::unsettled(&rig.cfg, &EntryId("service-app".into())),
        "boot mark settles once /v2-reread is healthy"
    );
    let probes = probed.lock().expect("probed").clone();
    assert!(
        probes.contains(&(8080, Some("/v2-reread".to_string()))),
        "must probe /v2-reread, got: {probes:?}"
    );
    assert!(
        !probes.contains(&(8080, Some("/v1-stale".to_string()))),
        "must never probe /v1-stale, got: {probes:?}"
    );
}

/// Round 19 (Astra HIGH #5): an unfinished lifecycle `Restart` (reply lost, Incus transiently reading `Stopped`) is
/// tracked in the pending gate so a subsequent owner `Stop` is REFUSED (never returns `already_stopped`) until settled;
/// and an active Incus operation on the instance also refuses owner `Stop` even when `service-op-pending.json` is empty.
#[test]
fn an_owners_stop_is_refused_after_an_unfinished_lifecycle_restart_even_when_stopped() {
    let rig = Rig::new();
    rig.template("app", template("app"));
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("created");
    let owner = rig.owner();

    // Part A: lifecycle Restart whose reply is lost while Incus transiently reads Stopped.
    rig.fake.drop_state_answer(PROJECT, "app", "Stopped");
    let restart_err = owner
        .run(
            arca_incus::StateAction::Restart,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
        .expect_err("unfinished restart");
    assert!(
        matches!(&restart_err, CallError::Refused { code, .. } if code == "InstanceRestartUnknown"),
        "{restart_err:?}"
    );
    assert_eq!(instance(&rig, "app")["status"], "Stopped");

    // Immediate owner Stop must be REFUSED (must NOT acknowledge already_stopped!).
    let stop_refused = owner
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
        .expect_err("stop must be refused while restart may still land");
    assert!(
        matches!(&stop_refused, CallError::Refused { code, message }
            if code == "InstanceStateUnavailable" && message.contains("answer was lost")),
        "{stop_refused:?}"
    );

    // Once the unacknowledged settle window has passed with Incus idle, Stop succeeds and clears pending state.
    let settled = owner
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW + arca::boot_unsettled::UNACKED_SETTLE_MS + 1_000,
        )
        .expect("stop succeeds once settled");
    assert_eq!(settled["changed"], false, "{settled}");

    // Part B: with nothing listed in service-op-pending.json, an active Incus operation on the instance STILL refuses Stop.
    let op = rig.fake.hold_operation(&ObjectRef {
        kind: IncusKind::Instance,
        project: PROJECT.to_string(),
        name: "app".to_string(),
        parent: None,
        uuid: None,
    });
    let live_op_refused = owner
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW + arca::boot_unsettled::UNACKED_SETTLE_MS + 2_000,
        )
        .expect_err("stop must be refused while Incus lists an operation");
    assert!(
        matches!(&live_op_refused, CallError::Refused { code, message }
            if code == "InstanceStateUnavailable" && message.contains("Incus lists an operation")),
        "{live_op_refused:?}"
    );
    rig.fake.release_operation(&op);
    let after_op = owner
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW + arca::boot_unsettled::UNACKED_SETTLE_MS + 3_000,
        )
        .expect("stop succeeds once Incus operation ends");
    assert_eq!(after_op["changed"], false, "{after_op}");
}

/// Round 19 (Astra HIGH #5): when service A leaves an `InFlight` pending record and is cleanly removed via
/// `service_remove`, `retire_pending` binds it to the removal (`Unacknowledged` from removal time) so an idle
/// replacement B under the same name is NOT permanently wedged and needs no manual file repair.
#[test]
fn removing_a_service_with_an_in_flight_op_does_not_permanently_wedge_its_replacement() {
    let key = common::SkKey::from_seed(196);
    let rig = Rig::with_key(
        FakeState {
            server: json!({}),
            projects: vec![],
            instances: vec![],
            networks: vec![],
            pools: vec![("pool1".into(), json!({}))],
        },
        vec![PROJECT.to_string()],
        Some("192.0.2.0/24"),
        Some(&key),
    );
    rig.template("app", template("app"));
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("created A");

    // Service A leaves an InFlight entry in service-op-pending.json.
    let pending_path = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);
    fs::write(
        &pending_path,
        json!({
            "version": 2,
            "entries": { "service-app": { "kind": "inFlight" } },
            "unlisted": false
        })
        .to_string(),
    )
    .expect("inFlight record");
    fs::set_permissions(&pending_path, fs::Permissions::from_mode(0o600)).expect("0600");

    // Cleanly remove A at NOW.
    rig.call(
        "service_remove",
        json!({ "name": "app", "approval": owner_approval(&key, "app") }),
    )
    .expect("removed A");

    // Create idle replacement B under the same name.
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app", "start": false }),
    )
    .expect("created B");

    // Verify InFlight was retired to Unacknowledged (preserving uncertainty for sends that could still land).
    let pending_json: Value =
        serde_json::from_str(&fs::read_to_string(&pending_path).expect("read pending"))
            .expect("json");
    assert_eq!(
        pending_json["entries"]["service-app"]["kind"], "unacknowledged",
        "{pending_json}"
    );
    let owner = rig.owner();
    let during_window = owner
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
        .expect_err("still within uncertainty window right after removal");
    assert!(
        matches!(&during_window, CallError::Refused { code, .. } if code == "InstanceStateUnavailable"),
        "{during_window:?}"
    );

    // Once the uncertainty window passes with Incus idle, Stop on replacement B succeeds without manual repair!
    let stopped_b = owner
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW + arca::boot_unsettled::UNACKED_SETTLE_MS + 1_000,
        )
        .expect("replacement B must not be permanently wedged by A's InFlight entry");
    assert_eq!(stopped_b["changed"], false, "{stopped_b}");
}

/// Round 19 (Astra HIGH #6): when an owner's `Stop` fails its fallible begin-journal write, neither the owed `resume`
/// start in `boot-unsettled.json` nor `OwnerPower` is mutated, so the error truthfully reports nothing changed.
#[test]
fn an_owners_stop_whose_begin_journal_fails_leaves_resume_and_owner_power_untouched() {
    let (rig, uuid) = owing_a_start();
    assert_eq!(
        boot_record(&rig)["resume"],
        json!({ "service-app": uuid }),
        "resume owed before Stop"
    );
    // Block the lifecycle journal so the begin-journal write fails.
    let journal_path = rig.dir.join("instance-actions.jsonl");
    let _ = fs::remove_file(&journal_path);
    fs::create_dir(&journal_path).expect("directory blocking journal");

    let owner = rig.owner();
    let refused = owner
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
        .expect_err("begin-journal failure must refuse Stop");
    assert!(
        matches!(&refused, CallError::Refused { code, message }
            if code == "InstanceJournalUnavailable" && message.contains("nothing was changed")),
        "{refused:?}"
    );
    // Resume obligation MUST still be intact!
    assert_eq!(
        boot_record(&rig)["resume"],
        json!({ "service-app": uuid }),
        "failed Stop must NOT clear owed resume"
    );

    // Removing the journal obstruction: a boot-only retry still starts the service (proving resume & OwnerPower untouched).
    fs::remove_dir(&journal_path).expect("remove dir");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let _ = rig.call("service_update", json!({ "name": "app", "digest": DIGEST }));
    assert!(
        rig.fake.state_actions(PROJECT, "app")[before..]
            .iter()
            .any(|action| action == "start"),
        "boot-only retry must still honour the intact owed start: {:?}",
        &rig.fake.state_actions(PROJECT, "app")[before..]
    );
}

/// Round 20 (Astra #6): when a stopped service owes a UUID-bound `resume` start and owner `Stop` hits HTTP 503 on its
/// Incus target read (`InstanceUnknown`), BOTH the UUID in `resume` AND `owner_power_seq` remain completely untouched.
#[test]
fn an_owners_stop_refused_by_target_read_503_leaves_resume_and_owner_power_untouched() {
    let (rig, uuid) = owing_a_start();
    assert_eq!(
        boot_record(&rig)["resume"],
        json!({ "service-app": uuid }),
        "resume owed before refused Stop"
    );
    // Inject HTTP 503 on target read so Stop fails with InstanceUnknown before sending any state change.
    rig.fake.fail_reads("/1.0/instances/app", 1, 503);
    let owner = rig.owner();
    let refused = owner
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
        .expect_err("503 target read must refuse Stop");
    assert!(
        matches!(&refused, CallError::Refused { code, .. } if code == "InstanceUnknown"),
        "{refused:?}"
    );
    // Resume UUID MUST remain intact!
    assert_eq!(
        boot_record(&rig)["resume"],
        json!({ "service-app": uuid }),
        "refused Stop (503) must NOT clear owed resume"
    );
    // Unsupported state (Frozen) must ALSO leave resume & owner_power untouched!
    rig.fake.set_instance_status(PROJECT, "app", "Frozen");
    let unsupported = owner
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
        .expect_err("Frozen state must refuse Stop");
    assert!(
        matches!(&unsupported, CallError::Refused { code, .. } if code == "InstanceStateUnsupported"),
        "{unsupported:?}"
    );
    assert_eq!(
        boot_record(&rig)["resume"],
        json!({ "service-app": uuid }),
        "refused Stop (unsupported state) must NOT clear owed resume"
    );
    // Restore Stopped and verify a boot-only retry still honours the intact owed start (and owner_power was untouched).
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let _ = rig.call("service_update", json!({ "name": "app", "digest": DIGEST }));
    assert!(
        rig.fake.state_actions(PROJECT, "app")[before..]
            .iter()
            .any(|action| action == "start"),
        "boot-only retry must still start the service after refused Stops: {:?}",
        &rig.fake.state_actions(PROJECT, "app")[before..]
    );
}

/// Round 20 (Astra #5a): lifecycle `Start` and `Restart` persist incarnation-bound `InFlight` BEFORE sending to Incus;
/// if pre-send persistence fails, ZERO power requests are sent; if the reply is lost AND the post-send pending-file
/// write fails, the pre-send `InFlight` remains on disk so a subsequent `Stop` on a transiently-stopped read is REFUSED
/// (never returns `already_stopped`).
#[test]
fn lifecycle_start_and_restart_persist_in_flight_before_send_and_refuse_stop_when_post_send_write_fails()
 {
    let rig = Rig::new();
    rig.template("app", template("app"));
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("created");
    let owner = rig.owner();
    let pending_path = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);

    // Part A: if service-op-pending.json is untrusted BEFORE send, Restart refuses with ZERO sends!
    fs::write(&pending_path, "{").expect("corrupt pending file");
    fs::set_permissions(&pending_path, fs::Permissions::from_mode(0o600)).expect("0600");
    let before_actions = rig.fake.state_actions(PROJECT, "app").len();
    let refused = owner
        .run(
            arca_incus::StateAction::Restart,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
        .expect_err("untrusted pending file must refuse Restart before send");
    assert!(
        matches!(&refused, CallError::Refused { code, .. } if code == "InstanceStateUnavailable"),
        "{refused:?}"
    );
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app").len(),
        before_actions,
        "ZERO power requests may be sent when pre-send InFlight persistence fails"
    );
    fs::remove_file(&pending_path).expect("clean pending file");

    // Part B: Restart persists InFlight BEFORE send, then post-send pending write fails while the reply is lost and
    // Incus transiently reads Stopped -> pre-send InFlight stays durable on disk, refusing Stop!
    let rig = Arc::new(rig);
    rig.fake.drop_state_answer(PROJECT, "app", "Stopped");
    // Pass target() GET (1st), then slow the post-drop GET (2nd) so we deterministically observe pre-send InFlight
    // on disk and make state_dir read-only before post-send pending update runs.
    rig.fake.pass_reads("/1.0/instances/app", 1);
    rig.fake.slow_reads(
        "/1.0/instances/app",
        1,
        std::time::Duration::from_millis(800),
    );
    let restart_thread = {
        let rig = Arc::clone(&rig);
        std::thread::spawn(move || {
            rig.owner().run(
                arca_incus::StateAction::Restart,
                PROJECT,
                "app",
                "doctor",
                None,
                NOW,
            )
        })
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut saw_in_flight = false;
    while std::time::Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(&pending_path)
            && let Ok(val) = serde_json::from_str::<Value>(&text)
            && val["entries"]["service-app"]["kind"] == "inFlight"
        {
            saw_in_flight = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(15));
    }
    assert!(
        saw_in_flight,
        "pre-send InFlight must be persisted on disk while Restart is in progress"
    );
    // Block post-send pending file writes while keeping the existing InFlight file intact.
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o500)).expect("ro dir");
    let restart_err = restart_thread
        .join()
        .expect("restart thread")
        .expect_err("lost-reply restart fails");
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o700)).expect("rw dir");
    assert!(
        matches!(&restart_err, CallError::Refused { code, .. } if code == "InstanceRestartUnknown"),
        "{restart_err:?}"
    );
    let pending_json: Value =
        serde_json::from_str(&fs::read_to_string(&pending_path).expect("read pending"))
            .expect("json");
    assert_eq!(
        pending_json["entries"]["service-app"]["kind"], "inFlight",
        "pre-send InFlight must remain on disk when post-send update fails: {pending_json}"
    );
    assert_eq!(instance(&rig, "app")["status"], "Stopped");
    // Even past UNACKED_SETTLE_MS, Stop on the transiently-stopped instance MUST be REFUSED (never already_stopped)!
    let stop_refused = rig
        .owner()
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW + arca::boot_unsettled::UNACKED_SETTLE_MS + 5_000,
        )
        .expect_err("Stop must be refused while pre-send InFlight remains");
    assert!(
        matches!(&stop_refused, CallError::Refused { code, .. } if code == "InstanceStateUnavailable"),
        "{stop_refused:?}"
    );
}

/// Round 20 (Astra #5c): `service_remove` samples the retirement timestamp AT verified removal completion (after
/// waiting for `power_lock` / pre-removal work, NOT at the start of the call), and incarnation-bound `InFlight`
/// pending entries do not permanently wedge a replacement with a different UUID while still protecting the original.
#[test]
fn service_remove_uses_completion_timestamp_for_retire_pending_and_incarnation_bound_pending_does_not_wedge_replacement()
 {
    let key = common::SkKey::from_seed(207);
    let clock_ms = Arc::new(AtomicU64::new(NOW));
    let mut rig = Rig::with_key(
        FakeState {
            server: json!({}),
            projects: vec![],
            instances: vec![],
            networks: vec![],
            pools: vec![("pool1".into(), json!({}))],
        },
        vec![PROJECT.to_string()],
        Some("192.0.2.0/24"),
        Some(&key),
    );
    let clock_clone = Arc::clone(&clock_ms);
    rig.handlers = arca::handlers::service_handlers_updating(
        rig.kernel.clone(),
        Arc::new(move || clock_clone.load(Ordering::SeqCst)),
        rig.cfg.clone(),
        None,
        arca::handlers::UpdateOptions::default(),
    )
    .into_iter()
    .collect();
    rig.template("app", template("app"));
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("created A");
    let uuid_a = instance(&rig, "app")["config"]["volatile.uuid"]
        .as_str()
        .expect("uuid A")
        .to_string();

    // Write an unbound InFlight entry to verify the 30s post-removal window is measured from completion time.
    let pending_path = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);
    fs::write(
        &pending_path,
        json!({
            "version": 2,
            "entries": { "service-app": { "kind": "inFlight" } },
            "unlisted": false
        })
        .to_string(),
    )
    .expect("inFlight record");
    fs::set_permissions(&pending_path, fs::Permissions::from_mode(0o600)).expect("0600");

    // Hold power_lock via a slow owner Start so service_remove samples start-of-call `now = NOW`, blocks on
    // power_lock, and meanwhile the clock advances by 60s (> UNACKED_SETTLE_MS = 30s) before removal completes!
    let rig = Arc::new(rig);
    rig.fake.slow_reads(
        "/1.0/instances/app",
        1,
        std::time::Duration::from_millis(800),
    );
    let holder = {
        let rig = Arc::clone(&rig);
        std::thread::spawn(move || {
            rig.owner().run(
                arca_incus::StateAction::Start,
                PROJECT,
                "app",
                "doctor",
                None,
                NOW,
            )
        })
    };
    std::thread::sleep(std::time::Duration::from_millis(150));
    let approval = owner_approval(&key, "app");
    let remover = {
        let rig = Arc::clone(&rig);
        std::thread::spawn(move || {
            rig.call(
                "service_remove",
                json!({ "name": "app", "approval": approval }),
            )
        })
    };
    std::thread::sleep(std::time::Duration::from_millis(200));
    let completion_ms = NOW + 60_000;
    clock_ms.store(completion_ms, Ordering::SeqCst);
    holder.join().expect("holder").expect("already running");
    remover.join().expect("remover").expect("removed A");

    // Verify retire_pending stamped the COMPLETION timestamp (NOW + 60_000), NOT the stale start timestamp (NOW)!
    let pending_json: Value =
        serde_json::from_str(&fs::read_to_string(&pending_path).expect("read pending"))
            .expect("json");
    assert_eq!(
        pending_json["entries"]["service-app"],
        json!({ "kind": "unacknowledged", "sinceMs": completion_ms }),
        "retire_pending must use verified completion timestamp, not pre-lock start timestamp: {pending_json}"
    );

    // Create idle replacement B (uuid_b != uuid_a) and verify completion-based 30s window + incarnation binding.
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app", "start": false }),
    )
    .expect("created B");
    let uuid_b = instance(&rig, "app")["config"]["volatile.uuid"]
        .as_str()
        .expect("uuid B")
        .to_string();
    assert_ne!(uuid_a, uuid_b);
    let owner = rig.owner();
    assert!(
        owner
            .run(
                arca_incus::StateAction::Stop,
                PROJECT,
                "app",
                "doctor",
                None,
                completion_ms + 10_000,
            )
            .is_err(),
        "30s window from completion_ms must still be active at +10s"
    );
    owner
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            completion_ms + arca::boot_unsettled::UNACKED_SETTLE_MS + 1_000,
        )
        .expect("Stop succeeds once completion window elapses");

    // Incarnation-bound InFlight: old uuid_a does NOT wedge replacement uuid_b; matching uuid_b STILL refuses Stop!
    fs::write(
        &pending_path,
        json!({
            "version": 2,
            "entries": { "service-app": { "kind": "inFlight" } },
            "unlisted": false,
            "opUuids": { "service-app": uuid_a }
        })
        .to_string(),
    )
    .expect("old incarnation inFlight");
    fs::set_permissions(&pending_path, fs::Permissions::from_mode(0o600)).expect("0600");
    owner
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            completion_ms + 100_000,
        )
        .expect("InFlight bound to removed uuid_a must NOT wedge replacement uuid_b");

    fs::write(
        &pending_path,
        json!({
            "version": 2,
            "entries": { "service-app": { "kind": "inFlight" } },
            "unlisted": false,
            "opUuids": { "service-app": uuid_b }
        })
        .to_string(),
    )
    .expect("current incarnation inFlight");
    fs::set_permissions(&pending_path, fs::Permissions::from_mode(0o600)).expect("0600");
    assert!(
        owner
            .run(
                arca_incus::StateAction::Stop,
                PROJECT,
                "app",
                "doctor",
                None,
                completion_ms + 200_000,
            )
            .is_err(),
        "InFlight bound to matching uuid_b must STILL refuse Stop fail-closed"
    );
}

/// Round 21 (Astra #6, Fix 1a): when a live service owes a UUID-bound `resume` start and the initial target read
/// succeeds, if the writer's final identity re-read inside `StateChanger::change_tracked` returns HTTP 503 with ZERO
/// Stop sends, `Stop` returns `InstanceStopFailed` AND preserves BOTH `resume` AND `owner_seq` untouched!
#[test]
fn stop_preserves_resume_and_owner_seq_on_writer_final_reread_503() {
    let (rig, uuid) = owing_a_start();
    // Service is running while still carrying the UUID-bound owed `resume` start.
    rig.fake.set_instance_status(PROJECT, "app", "Running");
    assert_eq!(
        boot_record(&rig)["resume"],
        json!({ "service-app": uuid }),
        "resume owed before Stop"
    );
    // Let initial target() GET succeed, then fail the writer's final identity re-read with HTTP 503!
    rig.fake.pass_reads("/1.0/instances/app", 1);
    rig.fake.fail_reads("/1.0/instances/app", 1, 503);
    let before_actions = rig.fake.state_actions(PROJECT, "app").len();
    let owner = rig.owner();
    let err = owner
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
        .expect_err("writer final identity re-read 503 must fail Stop");
    assert!(
        matches!(&err, CallError::Refused { code, .. } if code == "InstanceStopFailed"),
        "{err:?}"
    );
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app").len(),
        before_actions,
        "zero Stop sends may be issued when the writer's final identity re-read fails"
    );
    assert_eq!(
        boot_record(&rig)["resume"],
        json!({ "service-app": uuid }),
        "confirmed-unsent Stop (writer final re-read 503) MUST preserve resume"
    );
    // Verify `owner_seq` was also NOT bumped to Stop: a digest update whose health check fails while a 503-unsent
    // Stop runs still starts the old version on rollback (never treats the unsent 503 Stop as `ownerStopped`).
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    let before_retry = rig.fake.state_actions(PROJECT, "app").len();
    let _ = rig.call("service_update", json!({ "name": "app", "digest": DIGEST }));
    assert!(
        rig.fake.state_actions(PROJECT, "app")[before_retry..]
            .iter()
            .any(|action| action == "start"),
        "boot-only retry must still honour the preserved resume start: {:?}",
        &rig.fake.state_actions(PROJECT, "app")[before_retry..]
    );
}

/// Round 21 (Astra #6, Fix 1b): when a same-name stopped instance in Incus has a UUID differing from the kernel's
/// recorded incarnation UUID, `Stop` MUST refuse (never return `already_stopped`) AND preserve the original UUID's
/// `resume` obligation untouched!
#[test]
fn stop_refuses_and_keeps_resume_when_live_uuid_differs_from_recorded_incarnation() {
    let (rig, uuid) = owing_a_start();
    assert_eq!(instance(&rig, "app")["status"], "Stopped");
    assert_eq!(boot_record(&rig)["resume"], json!({ "service-app": uuid }));
    // Replace the live Incus instance's UUID so it differs from the kernel's recorded incarnation UUID.
    rig.fake.set_instance_config(
        PROJECT,
        "app",
        "volatile.uuid",
        "00000000-0000-4000-8000-000000000099",
    );
    let owner = rig.owner();
    let err = owner
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
        .expect_err(
            "Stop on a different incarnation UUID must refuse, never report already_stopped",
        );
    assert!(
        matches!(&err, CallError::Refused { code, .. } if code == "InstanceChanged"),
        "{err:?}"
    );
    assert_eq!(
        boot_record(&rig)["resume"],
        json!({ "service-app": uuid }),
        "refused Stop on mismatched UUID MUST preserve the original incarnation's resume obligation"
    );
}

/// Round 21 (Astra #5a, Fix 2): when a recovery `Start` loses its reply and leaves `Unacknowledged` on disk, a
/// subsequent owner `Start` must NOT erase the earlier operation's uncertainty — a `Stop` 1 ms later inside the 30 s
/// settlement window MUST still be refused!
#[test]
fn completed_start_preserves_previous_lost_operations_uncertainty() {
    let (rig, _uuid) = owing_a_start_still_pending();
    let pending_path = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);
    let before: Value =
        serde_json::from_str(&fs::read_to_string(&pending_path).expect("pending before"))
            .expect("json");
    assert_eq!(
        before["entries"]["service-app"]["kind"], "unacknowledged",
        "earlier lost recovery start left unacknowledged: {before}"
    );

    let owner = rig.owner();
    // A second owner Start inside the settlement window must either refuse OR leave the earlier marker intact.
    let start_res = owner.run(
        arca_incus::StateAction::Start,
        PROJECT,
        "app",
        "doctor",
        None,
        NOW + 1,
    );
    assert!(
        matches!(&start_res, Err(CallError::Refused { code, .. }) if code == "InstanceStateUnavailable"),
        "Start over an unsettled operation must refuse rather than clearing it: {start_res:?}"
    );
    let after_start: Value =
        serde_json::from_str(&fs::read_to_string(&pending_path).expect("pending after start"))
            .expect("json");
    assert_eq!(
        after_start["entries"]["service-app"]["kind"], "unacknowledged",
        "earlier unacknowledged marker must remain on disk: {after_start}"
    );

    // Subsequent Stop 1 ms later inside the 30-second settlement window MUST STILL be refused!
    let stop_err = owner
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW + 2,
        )
        .expect_err("Stop 1 ms later inside 30 s settlement window must still be refused");
    assert!(
        matches!(&stop_err, CallError::Refused { code, .. } if code == "InstanceStateUnavailable"),
        "{stop_err:?}"
    );
}

/// Round 21 (Astra #2b, Fix 5b): on the raw signed-approval `service_remove` path, expiry MUST be verified against
/// current time sampled AFTER waiting for `power_lock` + `writes`, NOT a stale pre-wait timestamp!
#[test]
fn signed_approval_expiry_uses_post_wait_clock() {
    let key = common::SkKey::from_seed(215);
    let clock_ms = Arc::new(AtomicU64::new(NOW));
    let mut rig = Rig::with_key(
        FakeState {
            server: json!({}),
            projects: vec![],
            instances: vec![],
            networks: vec![],
            pools: vec![("pool1".into(), json!({}))],
        },
        vec![PROJECT.to_string()],
        Some("192.0.2.0/24"),
        Some(&key),
    );
    let clock_clone = Arc::clone(&clock_ms);
    rig.handlers = arca::handlers::service_handlers_updating(
        rig.kernel.clone(),
        Arc::new(move || clock_clone.load(Ordering::SeqCst)),
        rig.cfg.clone(),
        None,
        arca::handlers::UpdateOptions::default(),
    )
    .into_iter()
    .collect();
    rig.template("app", template("app"));
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("created");
    let uuid = instance(&rig, "app")["config"]["volatile.uuid"]
        .as_str()
        .expect("uuid")
        .to_string();

    // Hold power_lock via a slow owner Start on running `app`.
    let rig = Arc::new(rig);
    rig.fake.slow_reads(
        "/1.0/instances/app",
        1,
        std::time::Duration::from_millis(800),
    );
    let holder = {
        let rig = Arc::clone(&rig);
        std::thread::spawn(move || {
            rig.owner().run(
                arca_incus::StateAction::Start,
                PROJECT,
                "app",
                "doctor",
                None,
                NOW,
            )
        })
    };
    std::thread::sleep(std::time::Duration::from_millis(150));

    // Signed approval is valid at NOW (TTL = 5 min = 300_000 ms), so pre-wait clock would accept it!
    let approval = owner_approval(&key, "app");
    let remover = {
        let rig = Arc::clone(&rig);
        std::thread::spawn(move || {
            rig.call(
                "service_remove",
                json!({ "name": "app", "approval": approval }),
            )
        })
    };
    std::thread::sleep(std::time::Duration::from_millis(200));
    // Advance the node clock past expiresAt (+301 s) while `service_remove` is waiting on `power_lock`!
    clock_ms.store(NOW + 301_000, Ordering::SeqCst);

    holder.join().expect("holder").expect("already running");
    let err = remover
        .join()
        .expect("remover")
        .expect_err("signed approval that expired while waiting on power_lock MUST be rejected");
    assert!(
        matches!(&err, CallError::Refused { code, message }
            if code == "owner_approval" && message.to_lowercase().contains("expir")),
        "expected expired owner_approval refusal, got: {err:?}"
    );
    // Service MUST remain completely intact in Incus!
    assert_eq!(
        instance(&rig, "app")["config"]["volatile.uuid"].as_str(),
        Some(uuid.as_str()),
        "expired signed approval must leave service untouched"
    );
}

/// Round 22 (Astra HIGH #6, Fix 1a): with a readable boot record holding an owed start, a writable existing instance
/// action journal, and a temporarily read-only state directory (`0500`), Stop MUST refuse with
/// `InstanceStateUnavailable` BEFORE sending `stop` (preserving `resume`, `owner_seq`, and live status). Once storage
/// recovers (`0700`) and Stop succeeds, a subsequent same-digest update MUST NEVER restart the owner-stopped service.
#[test]
fn stop_refuses_before_send_when_state_dir_is_readonly_and_recovery_never_restarts_after_stop() {
    let (rig, uuid) = owing_a_start();
    rig.fake.set_instance_status(PROJECT, "app", "Running");
    let journal_path = rig.dir.join(arca::lifecycle::INSTANCE_ACTIONS_FILE);
    fs::write(&journal_path, "").expect("existing writable journal");
    fs::set_permissions(&journal_path, fs::Permissions::from_mode(0o600)).expect("0600 journal");
    assert_eq!(boot_record(&rig)["resume"], json!({ "service-app": uuid }));

    let before_actions = rig.fake.state_actions(PROJECT, "app").len();
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o500)).expect("readonly state dir");
    let owner = rig.owner();
    let refused = owner.run(
        arca_incus::StateAction::Stop,
        PROJECT,
        "app",
        "doctor",
        None,
        NOW,
    );
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o700)).expect("restore state dir");

    let err = refused.expect_err("Stop must refuse when boot record cannot be replaced");
    assert!(
        matches!(&err, CallError::Refused { code, .. } if code == "InstanceStateUnavailable"),
        "{err:?}"
    );
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app").len(),
        before_actions,
        "zero stop requests may be sent when pre-send resume cancellation fails"
    );
    assert_eq!(instance(&rig, "app")["status"], "Running");
    assert_eq!(
        boot_record(&rig)["resume"],
        json!({ "service-app": uuid }),
        "refused unsent Stop must preserve the owed start"
    );

    // Once storage is writable again, Stop succeeds and durably cancels the owed start so recovery never restarts it.
    owner
        .run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW + 1,
        )
        .expect("Stop succeeds once state dir is writable");
    assert_eq!(instance(&rig, "app")["status"], "Stopped");
    assert!(
        boot_record(&rig).get("resume").is_none(),
        "resume must be cleared on disk: {}",
        boot_record(&rig)
    );

    let before_retry = rig.fake.state_actions(PROJECT, "app").len();
    let _ = rig.call("service_update", json!({ "name": "app", "digest": DIGEST }));
    assert_eq!(
        &rig.fake.state_actions(PROJECT, "app")[before_retry..],
        &[] as &[String],
        "same-digest update must NEVER restart an owner-stopped service"
    );
    assert_eq!(instance(&rig, "app")["status"], "Stopped");
}

/// Round 22 (Astra HIGH #6, Fix 1b): once Stop is accepted/sent by Incus, the owed start is ALREADY durably cleared on
/// disk — so even if the state dir becomes read-only mid-flight (post-send save failure) or the process crashes before
/// reply handling, recovery / a same-digest update NEVER restarts the owner-stopped service!
#[test]
fn stop_accepted_clears_resume_durably_across_midflight_readonly_state_dir_and_crash() {
    let (rig, uuid) = owing_a_start();
    rig.fake.set_instance_status(PROJECT, "app", "Running");
    let journal_path = rig.dir.join(arca::lifecycle::INSTANCE_ACTIONS_FILE);
    fs::write(&journal_path, "").expect("existing writable journal");
    fs::set_permissions(&journal_path, fs::Permissions::from_mode(0o600)).expect("0600 journal");
    assert_eq!(boot_record(&rig)["resume"], json!({ "service-app": uuid }));

    let op = rig.fake.hold_state(PROJECT, "app");
    let before_actions = rig.fake.state_actions(PROJECT, "app").len();
    let owner = rig.owner();
    let stop_thread = std::thread::spawn(move || {
        owner.run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
    });

    // Wait until Incus has accepted the `stop` request and is holding the operation mid-flight.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while rig.fake.state_actions(PROJECT, "app").len() == before_actions {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for Stop send"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before_actions..],
        vec!["stop".to_string()]
    );

    // Mid-flight (simulating crash right after Incus accepted `stop`): `resume` is ALREADY durably cleared on disk!
    assert!(
        boot_record(&rig).get("resume").is_none(),
        "resume must already be durably cleared before Stop reply arrives (crash-safe): {}",
        boot_record(&rig)
    );

    // Now make state_dir read-only BEFORE releasing the Stop reply so post-reply pending-record cleanup fails!
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o500)).expect("readonly mid-flight");
    rig.fake.release_operation(&op);
    let stop_res = stop_thread.join().expect("stop thread");
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o700)).expect("restore state dir");

    // Stop cleared `resume` before sending and stopped the instance, and surfaces `InstanceStateUnavailable`
    // (instead of silent `Ok`) because `service-op-pending.json` could not be cleared while state_dir was read-only.
    assert!(
        matches!(&stop_res, Err(CallError::Refused { code, message })
            if code == "InstanceStateUnavailable" && message.contains("service-op-pending.json")),
        "mid-flight read-only state_dir must surface pending-record cleanup failure instead of silent Ok: {stop_res:?}"
    );
    assert_eq!(instance(&rig, "app")["status"], "Stopped");
    assert!(
        boot_record(&rig).get("resume").is_none(),
        "resume stays cleared after storage recovers"
    );
    let pending_json: Value = serde_json::from_str(
        &fs::read_to_string(rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE))
            .expect("read pending"),
    )
    .expect("json");
    assert_eq!(
        pending_json["entries"]["service-app"]["kind"], "inFlight",
        "InFlight stays fail-closed on disk when post-stop clear fails: {pending_json}"
    );

    let before_retry = rig.fake.state_actions(PROJECT, "app").len();
    let _ = rig.call("service_update", json!({ "name": "app", "digest": DIGEST }));
    assert_eq!(
        &rig.fake.state_actions(PROJECT, "app")[before_retry..],
        &[] as &[String],
        "same-digest update after storage recovery must NEVER restart the owner-stopped service"
    );
    assert_eq!(instance(&rig, "app")["status"], "Stopped");
}

/// Round 22 (Astra Fix 6a): calling `Start` on an already-running same-name instance whose live UUID differs from the
/// recorded service incarnation MUST refuse with `InstanceChanged` BEFORE advancing `owner_seq` or clearing `resume`!
#[test]
fn start_on_already_running_mismatched_uuid_refuses_without_clearing_resume_or_bumping_owner_seq() {
    let (rig, uuid) = owing_a_start();
    // Simulate a running replacement instance under the same name with a DIFFERENT UUID.
    rig.fake.set_instance_status(PROJECT, "app", "Running");
    rig.fake.set_instance_config(
        PROJECT,
        "app",
        "volatile.uuid",
        "00000000-0000-4000-8000-000000000077",
    );
    assert_eq!(boot_record(&rig)["resume"], json!({ "service-app": uuid }));

    let owner = rig.owner();
    let err = owner
        .run(
            arca_incus::StateAction::Start,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
        .expect_err("Start on already-running mismatched UUID must refuse");
    assert!(
        matches!(&err, CallError::Refused { code, .. } if code == "InstanceChanged"),
        "{err:?}"
    );
    assert_eq!(
        boot_record(&rig)["resume"],
        json!({ "service-app": uuid }),
        "mismatched-UUID Start must NOT clear the original incarnation's resume obligation"
    );
    // Restore the original instance UUID & stopped status and confirm the owed start is still honoured!
    rig.fake
        .set_instance_config(PROJECT, "app", "volatile.uuid", &uuid);
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    let before_retry = rig.fake.state_actions(PROJECT, "app").len();
    let _ = rig.call("service_update", json!({ "name": "app", "digest": DIGEST }));
    assert!(
        rig.fake.state_actions(PROJECT, "app")[before_retry..]
            .iter()
            .any(|action| action == "start"),
        "original incarnation's preserved resume start must still run: {:?}",
        &rig.fake.state_actions(PROJECT, "app")[before_retry..]
    );
}

/// Round 23 (Astra HIGH #6, Item 1a): when an accepted owner Stop loses its reply, Stop MUST
/// record a durable incarnation-bound `unacknowledged` entry in `service-op-pending.json` (and
/// clear `resume`), so a same-digest retry that reads `Running` while the backend finishes stopping
/// never fires a restart + compensating start and leaves the container `Stopped`.
#[test]
fn stop_lost_reply_persists_pending_op_and_same_digest_retry_honors_stopped_container() {
    use std::time::{Duration, Instant};

    let (rig, uuid) = owing_a_start();
    rig.fake.set_instance_status(PROJECT, "app", "Running");
    let before_stop = rig.fake.state_actions(PROJECT, "app").len();
    let before_requests = rig.fake.requests().len();
    rig.fake.drop_state_answer(PROJECT, "app", "Running");
    let stop = rig.owner().run(
        arca_incus::StateAction::Stop,
        PROJECT,
        "app",
        "doctor",
        None,
        NOW,
    );
    assert!(stop.is_err(), "{stop:?}");
    assert!(
        boot_record(&rig).get("resume").is_none(),
        "accepted stop must clear resume durably before sending"
    );
    let pending_path = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);
    let pending: Value = serde_json::from_str(
        &fs::read_to_string(&pending_path).expect("pending op file written on lost Stop reply"),
    )
    .expect("json");
    assert_eq!(
        pending["entries"]["service-app"]["kind"], "unacknowledged",
        "lost Stop reply must persist unacknowledged pending op: {pending}"
    );
    assert_eq!(
        pending["opUuids"]["service-app"], uuid,
        "pending Stop op must be bound to the incarnation UUID: {pending}"
    );
    let requests = rig.fake.requests();
    assert!(
        requests[before_requests..]
            .iter()
            .any(|r| r.method == "PUT" && r.path.starts_with("/1.0/instances/app/state?")),
        "Stop did not reach fake Incus: {:?}",
        &requests[before_requests..]
    );
    let after_stop = requests.len();
    // The backend completes the accepted Stop after the retry reads Running and before its idle check returns.
    rig.fake
        .slow_reads("/1.0/operations", 1, Duration::from_millis(650));
    let fake = Arc::clone(&rig.fake);
    let backend = std::thread::spawn(move || {
        let limit = Instant::now() + Duration::from_secs(4);
        while fake.requests()[after_stop..]
            .iter()
            .filter(|r| r.method == "GET" && r.path.starts_with("/1.0/instances/app?"))
            .count()
            < 2
        {
            assert!(
                Instant::now() < limit,
                "did not observe the two instance reads"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        fake.set_instance_status(PROJECT, "app", "Stopped");
    });
    let retry = rig.call(
        "service_update",
        json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
    );
    backend.join().unwrap();
    let actions = rig.fake.state_actions(PROJECT, "app");
    assert!(
        retry.is_err(),
        "same-digest retry inside the unacknowledged Stop window must refuse: {retry:?}"
    );
    assert_eq!(
        &actions[before_stop..],
        &[] as &[String],
        "retry must not restart or compensating-start after lost Stop reply (retry={retry:?})"
    );
    assert_eq!(
        instance(&rig, "app")["status"],
        "Stopped",
        "a same-digest retry must honor the accepted owner Stop"
    );
}

/// Round 23 (Astra HIGH #6, Item 1b): even after a pending owner Stop settles on an empty
/// `/1.0/operations` listing (e.g. `Registered`), `restart_to_settle` MUST re-read the bound
/// instance's power state AFTER establishing that Incus is idle — never using a stale pre-idle
/// `Running` reading to fire a `restart` and compensating `start`.
#[test]
fn same_digest_retry_rereads_power_after_pending_stop_settles_and_never_restarts() {
    use std::time::{Duration, Instant};

    let (rig, uuid) = owing_a_start();
    rig.fake.set_instance_status(PROJECT, "app", "Running");
    // Simulate a prior owner Stop that cleared `resume` and left a `Registered` pending op on disk.
    boot_unsettled_marked(&rig);
    let pending_path = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);
    fs::write(
        &pending_path,
        json!({
            "version": 2,
            "entries": { "service-app": { "kind": "registered" } },
            "unlisted": false,
            "opUuids": { "service-app": uuid }
        })
        .to_string(),
    )
    .expect("seed registered pending op");
    fs::set_permissions(&pending_path, fs::Permissions::from_mode(0o600)).expect("0600");

    let before_actions = rig.fake.state_actions(PROJECT, "app").len();
    let after_seed = rig.fake.requests().len();
    // Backend completes the Stop between the pre-idle Running reads and `/1.0/operations` returning empty.
    rig.fake
        .slow_reads("/1.0/operations", 1, Duration::from_millis(450));
    let fake = Arc::clone(&rig.fake);
    let backend = std::thread::spawn(move || {
        let limit = Instant::now() + Duration::from_secs(4);
        while fake.requests()[after_seed..]
            .iter()
            .filter(|r| r.method == "GET" && r.path.starts_with("/1.0/instances/app?"))
            .count()
            < 2
        {
            assert!(
                Instant::now() < limit,
                "did not observe pre-idle instance reads"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        fake.set_instance_status(PROJECT, "app", "Stopped");
    });

    let retry = rig
        .call(
            "service_update",
            json!({ "name": "app", "digest": DIGEST, "timeoutSeconds": 1 }),
        )
        .expect("same-digest retry settles cleanly against the stopped container");
    backend.join().unwrap();
    assert_eq!(retry["restarted"], false, "{retry}");
    assert_eq!(
        &rig.fake.state_actions(PROJECT, "app")[before_actions..],
        &[] as &[String],
        "post-idle re-read must see Stopped and issue zero restart/start actions"
    );
    assert_eq!(instance(&rig, "app")["status"], "Stopped");
}

/// Round 23 (Astra HIGH #6, Item 2): if the writer's final Incus identity GET times out while
/// `state_dir` becomes read-only (`0500`) mid-flight, zero Stop requests are sent, the owed
/// `resume` UUID stays intact on disk, and after storage recovers a same-digest retry still sends
/// the owed start and leaves the container `Running`.
#[test]
fn stop_preserves_owed_start_when_state_dir_becomes_readonly_during_final_identity_get() {
    use std::time::{Duration, Instant};

    let (rig, uuid) = owing_a_start();
    rig.fake.set_instance_status(PROJECT, "app", "Running");
    let before_reqs = rig.fake.requests().len();
    rig.fake.pass_reads("/1.0/instances/app", 1);
    rig.fake.unanswered_reads("/1.0/instances/app", 1);
    let owner = rig.owner();
    let count = rig.fake.state_actions(PROJECT, "app").len();
    let action = std::thread::spawn(move || {
        owner.run(
            arca_incus::StateAction::Stop,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
    });
    // Wait until the final identity GET (2nd GET on `/1.0/instances/app`) is in flight, then make state_dir 0500.
    let limit = Instant::now() + Duration::from_secs(5);
    while rig.fake.requests()[before_reqs..]
        .iter()
        .filter(|r| r.method == "GET" && r.path.starts_with("/1.0/instances/app?"))
        .count()
        < 2
    {
        assert!(
            Instant::now() < limit,
            "final identity GET was not observed"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o500)).unwrap();
    let res = action.join().unwrap();
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(res.is_err(), "{res:?}");
    assert_eq!(count, rig.fake.state_actions(PROJECT, "app").len());
    assert_eq!(
        boot_record(&rig)["resume"]["service-app"],
        uuid,
        "owed start must remain intact on disk across mid-GET read-only state_dir"
    );
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    let _retry = rig.call("service_update", json!({ "name": "app", "digest": DIGEST }));
    assert_eq!(
        instance(&rig, "app")["status"],
        "Running",
        "the owed start must survive a confirmed-unsent Stop"
    );
}

/// Round 23 (Astra HIGH #6, Item 3): on a mode-`0300` (writable+searchable, unreadable) `state_dir`,
/// atomic boot-record replacement MUST open the parent directory fd BEFORE renaming, so Stop
/// refuses with `InstanceStateUnavailable`, sends zero requests, and NEVER replaces the visible
/// boot record or drops the owed UUID.
#[test]
fn stop_refuses_on_unreadable_0300_state_dir_without_replacing_boot_record() {
    use std::os::unix::fs::MetadataExt;

    let (rig, uuid) = owing_a_start();
    let boot_path = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    let ino_before = fs::metadata(&boot_path).unwrap().ino();
    rig.fake.set_instance_status(PROJECT, "app", "Running");
    let count = rig.fake.state_actions(PROJECT, "app").len();
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o300)).unwrap();
    let result = rig.owner().run(
        arca_incus::StateAction::Stop,
        PROJECT,
        "app",
        "doctor",
        None,
        NOW,
    );
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        matches!(result, Err(CallError::Refused { ref code, .. }) if code == "InstanceStateUnavailable"),
        "{result:?}"
    );
    assert_eq!(count, rig.fake.state_actions(PROJECT, "app").len());
    assert_eq!(
        fs::metadata(&boot_path).unwrap().ino(),
        ino_before,
        "rename must not replace the visible boot record before opening parent dir for sync"
    );
    assert_eq!(
        boot_record(&rig)["resume"]["service-app"],
        uuid,
        "visible boot record must not lose the owed UUID on unreadable dir"
    );

    // Also verify the direct `take_resume_live` path (already-stopped Stop) never replaces the
    // visible file or drops the owed UUID when `state_dir` is mode `0300`.
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o300)).unwrap();
    let stopped_res = rig.owner().run(
        arca_incus::StateAction::Stop,
        PROJECT,
        "app",
        "doctor",
        None,
        NOW + 1,
    );
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        matches!(stopped_res, Err(CallError::Refused { ref code, .. }) if code == "InstanceStateUnavailable"),
        "{stopped_res:?}"
    );
    assert_eq!(
        boot_record(&rig)["resume"]["service-app"],
        uuid,
        "already-stopped Stop must not drop the owed UUID before opening parent dir for sync"
    );
}

/// Round 23 (Astra HIGH #6, Item 4): with a read-only `state_dir` (`0500`) and a writable `0600`
/// journal, Stop MUST unconditionally refuse with `InstanceStateUnavailable` and zero sends BOTH
/// when `resume` is empty in a trusted boot record AND when the boot record is completely absent
/// (for both running and already-stopped instances).
#[test]
fn stop_refuses_on_readonly_state_dir_even_when_resume_is_empty_or_boot_record_absent() {
    // Case A: trusted boot record with NO owed start (`resume` empty) on a Running instance.
    let (rig, _) = owing_a_start();
    rig.fake.set_instance_status(PROJECT, "app", "Running");
    boot_unsettled_marked(&rig);
    let journal = rig.dir.join(arca::lifecycle::INSTANCE_ACTIONS_FILE);
    fs::write(&journal, "").unwrap();
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o500)).unwrap();
    let count = rig.fake.state_actions(PROJECT, "app").len();
    let result_empty = rig.owner().run(
        arca_incus::StateAction::Stop,
        PROJECT,
        "app",
        "doctor",
        None,
        NOW,
    );
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        matches!(result_empty, Err(CallError::Refused { ref code, .. }) if code == "InstanceStateUnavailable"),
        "read-only preflight with empty resume must refuse with InstanceStateUnavailable: {result_empty:?}"
    );
    assert_eq!(
        &rig.fake.state_actions(PROJECT, "app")[count..],
        &[] as &[String],
        "zero sends on read-only state_dir with empty resume"
    );

    // Case B: boot record completely absent on a Running instance.
    fs::remove_file(rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE)).unwrap();
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o500)).unwrap();
    let count_absent = rig.fake.state_actions(PROJECT, "app").len();
    let result_absent = rig.owner().run(
        arca_incus::StateAction::Stop,
        PROJECT,
        "app",
        "doctor",
        None,
        NOW + 1,
    );
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        matches!(result_absent, Err(CallError::Refused { ref code, .. }) if code == "InstanceStateUnavailable"),
        "read-only preflight with absent boot record must refuse with InstanceStateUnavailable: {result_absent:?}"
    );
    assert_eq!(
        &rig.fake.state_actions(PROJECT, "app")[count_absent..],
        &[] as &[String],
        "zero sends on read-only state_dir with absent boot record"
    );

    // Case C: boot record absent on an already-stopped instance.
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o500)).unwrap();
    let result_stopped_absent = rig.owner().run(
        arca_incus::StateAction::Stop,
        PROJECT,
        "app",
        "doctor",
        None,
        NOW + 2,
    );
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        matches!(result_stopped_absent, Err(CallError::Refused { ref code, .. }) if code == "InstanceStateUnavailable"),
        "read-only preflight on stopped instance with absent boot record must refuse: {result_stopped_absent:?}"
    );
}
