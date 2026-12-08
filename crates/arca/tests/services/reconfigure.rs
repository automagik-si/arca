//! `service_reconfigure` against a fake Incus: a service is made what its template says now, behind one owner card
//! whose rows are exactly what is applied, and a template's `rawLxc` lines survive every reconcile. Every value is
//! synthetic.
use super::*;

/// The template the service is made from first: a plain value, one to drop later, a generated secret, and its address.
fn first_template() -> Value {
    json!({
        "name": "app",
        "kind": "oci",
        "image": "registry.example/app",
        "digest": DIGEST,
        "ports": [8080],
        "env": {
            "MODE": "one",
            "OLD_FLAG": "1",
            "API_KEY": "{{secret:API_KEY}}",
            "URL": "http://{{host}}:{{port}}"
        },
        "secrets": ["API_KEY"],
        "generate": { "API_KEY": "ak_" },
        "publishable": false
    })
}

/// The same template as it says later: one value changed, one dropped, one added, a new secret whose value is set
/// separately, a second port and an extra LXC line.
fn second_template() -> Value {
    let mut template = first_template();
    template["env"] = json!({
        "MODE": "two",
        "HOSTS": "a.example,b.example",
        "API_KEY": "{{secret:API_KEY}}",
        "NEW_TOKEN": "{{secret:NEW_TOKEN}}",
        "URL": "http://{{host}}:{{port}}"
    });
    template["secrets"] = json!(["API_KEY", "NEW_TOKEN"]);
    template["ports"] = json!([8080, 9090]);
    template["rawLxc"] = json!(["lxc.sched.core=0"]);
    template
}

/// A node whose owner holds `key`, with low-level container config allowed, and `app` made from the first template.
fn node(key: &common::SkKey) -> Rig {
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
        Some(key),
    );
    rig.template("app", first_template());
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create");
    rig.allow_low_level();
    rig
}

fn instance(rig: &Rig, name: &str) -> Value {
    rig.get(&format!("/1.0/instances/{name}?project={PROJECT}"))
        .expect("instance")
}

fn propose(rig: &Rig, args: Value) -> Result<Value, CallError> {
    propose_action(rig, "service_reconfigure", args)
}

fn propose_action(rig: &Rig, action: &str, args: Value) -> Result<Value, CallError> {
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
    .collect::<HashMap<_, _>>()["action_propose"]
        .call(json!({ "action": action, "args": args }), &doctor())
}

/// Each approval in these tests is signed with a nonce of its own.
static NONCE: AtomicU64 = AtomicU64::new(0x6000);

/// The owner approves the proposal and the approved action runs through the node's own handlers.
fn approve_and_run(rig: &Rig, key: &common::SkKey, proposed: &Value) -> Result<Value, CallError> {
    let id = proposed["id"].as_str().expect("an id");
    let statement = arca::handlers::action_statement(
        "node1",
        id,
        "service_reconfigure",
        proposed["argsDigest"].as_str().expect("a digest"),
        NOW,
        &format!("{:032x}", NONCE.fetch_add(1, Ordering::SeqCst)),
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

/// The generated secret the service holds, read from its file.
fn api_key(rig: &Rig) -> String {
    fs::read_to_string(rig.dir.join("secrets/service-app/api-key")).expect("the generated secret")
}

fn row<'a>(details: &'a Value, label: &str) -> Option<&'a str> {
    details
        .as_array()
        .expect("details")
        .iter()
        .find(|row| row["label"] == label)
        .and_then(|row| row["value"].as_str())
}

#[test]
fn the_card_shows_exactly_the_difference_that_is_applied_and_never_a_secret() {
    let key = common::SkKey::from_seed(41);
    let rig = node(&key);
    let secret = api_key(&rig);
    let before = instance(&rig, "app");
    assert_eq!(before["config"]["environment.OLD_FLAG"], "1");
    assert!(
        before["config"]["environment.API_KEY"].as_str() == Some(secret.as_str()),
        "the instance holds the generated secret"
    );
    rig.template("app", second_template());

    let proposed = propose(&rig, json!({ "name": "app" })).expect("the proposal is recorded");
    let changes = proposed["args"]["changes"].clone();
    assert_eq!(
        changes,
        json!({
            "environment": [
                { "key": "OLD_FLAG", "change": "removed" },
                { "key": "MODE", "change": "changed", "value": "two", "was": "one" },
                { "key": "HOSTS", "change": "added", "value": "a.example,b.example" }
            ],
            "secrets": [{ "name": "NEW_TOKEN", "change": "declared" }],
            "ports": { "from": [8080], "to": [8080, 9090] },
            "rawLxc": { "from": [], "to": ["lxc.sched.core=0"] }
        }),
        "{proposed}"
    );
    let details = &proposed["details"];
    assert_eq!(row(details, "Env OLD_FLAG"), Some("removed"));
    assert_eq!(row(details, "Env MODE"), Some("changed: two (was: one)"));
    assert_eq!(
        row(details, "Env HOSTS"),
        Some("added: a.example,b.example")
    );
    assert_eq!(
        row(details, "Secret NEW_TOKEN"),
        Some("added: secret, value set separately")
    );
    assert_eq!(row(details, "Ports"), Some("8080, 9090 (was: 8080)"));
    assert_eq!(
        row(details, "Low-level container settings (raw.lxc)"),
        Some("lxc.sched.core=0 (was: none)")
    );
    assert_eq!(
        row(details, "Changes"),
        Some(
            "environment values 1 added, 1 changed, 1 removed; 1 secret; its ports; its low-level container settings"
        )
    );
    assert!(
        row(details, "Env API_KEY").is_none(),
        "a value that does not change has no row"
    );
    assert_eq!(
        instance(&rig, "app")["config"]["environment.MODE"],
        "one",
        "nothing runs until it is approved"
    );

    let done = approve_and_run(&rig, &key, &proposed).expect("the approved reconfigure runs");
    assert_eq!(done["reconfigured"], true, "{done}");
    assert_eq!(done["changes"], changes, "what ran is what the card showed");
    assert_eq!(done["restarted"], true);
    assert_eq!(done["readBack"], json!({ "matches": true, "differs": [] }));

    let after = instance(&rig, "app")["config"].clone();
    assert_eq!(after["environment.MODE"], "two");
    assert_eq!(after["environment.HOSTS"], "a.example,b.example");
    assert!(
        after.get("environment.OLD_FLAG").is_none(),
        "the key the template dropped is gone"
    );
    assert!(
        after.get("environment.NEW_TOKEN").is_none(),
        "a secret whose value is set separately gives no value yet"
    );
    assert!(
        after["environment.API_KEY"].as_str() == Some(secret.as_str()),
        "the secret it held is kept"
    );
    assert_eq!(after["raw.lxc"], "lxc.sched.core=0");
    assert_eq!(after[service::RAW_LXC_KEY], "lxc.sched.core=0");
    assert_eq!(after["user.arca.ports"], "8080,9090");
    let record = rig.service_config("app");
    assert_eq!(record.ports, vec![8080, 9090]);
    assert_eq!(record.raw_lxc, vec!["lxc.sched.core=0".to_string()]);

    // No secret's value reaches the card, the answer or the journal.
    let journal = fs::read_to_string(rig.dir.join("service-updates.jsonl")).expect("the journal");
    for (what, text) in [
        ("the proposal", proposed.to_string()),
        ("the answer", done.to_string()),
        ("the journal", journal.clone()),
    ] {
        assert!(!text.contains(&secret), "{what} holds a secret's value");
    }
    assert!(
        journal.contains("removed OLD_FLAG"),
        "the journal names keys"
    );

    // Asked again, nothing is left to change but the secret whose value is set separately.
    let again = propose(&rig, json!({ "name": "app" })).expect("a second proposal");
    assert_eq!(
        again["args"]["changes"],
        json!({ "secrets": [{ "name": "NEW_TOKEN", "change": "declared" }] })
    );
}

#[test]
fn a_template_that_drops_an_environment_key_removes_it_from_the_running_service() {
    let key = common::SkKey::from_seed(42);
    let rig = node(&key);
    let mut dropped = first_template();
    dropped["env"]
        .as_object_mut()
        .expect("env")
        .remove("OLD_FLAG");
    rig.template("app", dropped);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    assert_eq!(
        proposed["args"]["changes"],
        json!({ "environment": [{ "key": "OLD_FLAG", "change": "removed" }] })
    );
    approve_and_run(&rig, &key, &proposed).expect("runs");
    let config = instance(&rig, "app")["config"].clone();
    assert!(config.get("environment.OLD_FLAG").is_none(), "{config}");
    assert!(
        !config["user.arca.envkeys"]
            .as_str()
            .expect("envkeys")
            .split(',')
            .any(|key| key == "OLD_FLAG")
    );
    assert!(
        !rig.service_config("app")
            .environment
            .contains_key("OLD_FLAG")
    );
}

#[test]
fn a_card_made_before_the_template_changed_again_applies_nothing() {
    let key = common::SkKey::from_seed(43);
    let rig = node(&key);
    rig.template("app", second_template());
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    let mut third = second_template();
    third["env"]["MODE"] = json!("three");
    rig.template("app", third);
    let writes = rig.fake.writes().len();
    let Err(CallError::Refused { message, .. }) = approve_and_run(&rig, &key, &proposed) else {
        panic!("a stale card is refused");
    };
    assert!(
        message.contains("changed since the owner's card"),
        "{message}"
    );
    assert_eq!(rig.fake.writes().len(), writes, "nothing was written");
    assert_eq!(instance(&rig, "app")["config"]["environment.MODE"], "one");
}

#[test]
fn a_call_without_the_owners_approval_changes_nothing() {
    let key = common::SkKey::from_seed(44);
    let rig = node(&key);
    rig.template("app", second_template());
    let writes = rig.fake.writes().len();
    let Err(CallError::Refused { message, .. }) = rig.call(
        "service_reconfigure",
        json!({ "name": "app", "approval": "forged" }),
    ) else {
        panic!("refused");
    };
    assert!(message.contains("action_propose"), "{message}");
    assert_eq!(rig.fake.writes().len(), writes);
}

#[test]
fn a_templates_raw_lxc_lines_survive_every_reconcile_beside_no_new_privileges() {
    let rig = Rig::new();
    // The project exists once the first service is made; the owner then allows low-level container config.
    rig.template("nats", nats_template());
    rig.call(
        "service_create",
        json!({ "name": "nats", "template": "nats" }),
    )
    .expect("create");
    rig.allow_low_level();
    let mut strict = nats_template();
    strict["name"] = json!("strict");
    strict["noNewPrivileges"] = json!(true);
    strict["rawLxc"] = json!(["lxc.sched.core=0"]);
    rig.template("strict", strict);
    rig.call(
        "service_create",
        json!({ "name": "strict", "template": "strict" }),
    )
    .expect("create");
    let wanted = "lxc.no_new_privs=1\nlxc.sched.core=0";
    let path = format!("/1.0/instances/strict?project={PROJECT}");
    let raw = |rig: &Rig| rig.get(&path).expect("instance")["config"]["raw.lxc"].clone();
    assert_eq!(raw(&rig), wanted);
    let record = rig.service_config("strict");
    assert_eq!(record.raw_lxc, vec!["lxc.sched.core=0".to_string()]);

    // A reconcile of the same record writes nothing and keeps the line.
    let writes = rig.fake.writes().len();
    rig.apply(&record).expect("reconcile");
    assert_eq!(rig.fake.writes().len(), writes, "nothing to write");
    assert_eq!(raw(&rig), wanted);

    // A line nobody declared is not kept: Arca's raw.lxc is what the record says, as before.
    let mut config = rig.get(&path).expect("instance")["config"].clone();
    config["raw.lxc"] = json!("lxc.no_new_privs=1\nlxc.foreign=1");
    rig.edit("PATCH", &path, json!({ "config": config }));
    rig.apply(&record).expect("reconcile");
    assert_eq!(raw(&rig), wanted);

    // A record that declares nothing any more takes away exactly what Arca wrote, and its mark.
    let mut plain = record.clone();
    plain.no_new_privileges = false;
    plain.raw_lxc.clear();
    rig.apply(&plain).expect("reconcile");
    let config = rig.get(&path).expect("instance")["config"].clone();
    assert!(config.get("raw.lxc").is_none(), "{config}");
    assert!(config.get(service::RAW_LXC_KEY).is_none(), "{config}");

    // A service whose record names neither keeps a raw.lxc somebody else put there, as before.
    let nats = format!("/1.0/instances/nats?project={PROJECT}");
    let mut config = rig.get(&nats).expect("instance")["config"].clone();
    config["raw.lxc"] = json!("lxc.foreign=1");
    rig.edit("PATCH", &nats, json!({ "config": config }));
    rig.apply(&rig.service_config("nats")).expect("reconcile");
    assert_eq!(
        rig.get(&nats).expect("instance")["config"]["raw.lxc"],
        "lxc.foreign=1"
    );
}

#[test]
fn a_raw_lxc_line_is_one_lxc_key_and_value_and_only_a_containers() {
    let rig = Rig::new();
    for (bad, why) in [
        (json!(["sched.core=0"]), "not an lxc. key"),
        (json!(["lxc.sched.core=0\nlxc.other=1"]), "two lines in one"),
        (json!(["lxc.sched.core"]), "no value"),
        (json!(["lxc.Bad=1"]), "an upper-case key"),
    ] {
        let mut template = nats_template();
        template["name"] = json!("bad");
        template["rawLxc"] = bad;
        rig.template("bad", template);
        let refused = rig.call(
            "service_create",
            json!({ "name": "bad", "template": "bad" }),
        );
        assert!(refused.is_err(), "{why}: {refused:?}");
    }
    assert!(service::raw_lxc_line_ok("lxc.sched.core=0"));
    assert!(service::raw_lxc_line_ok("lxc.cgroup2.cpuset.cpus = 0-3"));
}

#[test]
fn a_reconfigure_adds_sched_core_beside_no_new_privileges_and_the_card_shows_raw_lxc_whole() {
    let key = common::SkKey::from_seed(45);
    let rig = node(&key);
    let mut strict = first_template();
    strict["noNewPrivileges"] = json!(true);
    rig.template("app", strict.clone());
    let first = propose(&rig, json!({ "name": "app" })).expect("proposed");
    approve_and_run(&rig, &key, &first).expect("no-new-privileges applied");
    assert_eq!(
        instance(&rig, "app")["config"]["raw.lxc"],
        "lxc.no_new_privs=1"
    );

    strict["rawLxc"] = json!(["lxc.sched.core=0"]);
    rig.template("app", strict);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    assert_eq!(
        proposed["args"]["changes"],
        json!({ "rawLxc": {
            "from": ["lxc.no_new_privs=1"],
            "to": ["lxc.no_new_privs=1", "lxc.sched.core=0"]
        } })
    );
    assert_eq!(
        row(
            &proposed["details"],
            "Low-level container settings (raw.lxc)"
        ),
        Some("lxc.no_new_privs=1, lxc.sched.core=0 (was: lxc.no_new_privs=1)")
    );
    let done = approve_and_run(&rig, &key, &proposed).expect("runs");
    assert_eq!(done["readBack"]["matches"], true, "{done}");
    assert_eq!(
        instance(&rig, "app")["config"]["raw.lxc"],
        "lxc.no_new_privs=1\nlxc.sched.core=0"
    );
    // A value that is one secret and nothing else names that secret's own file, as the create wrote it, and never a
    // copy: two files with one content read back as either reference, by the order a directory lists them in, and a
    // reconcile then wrote the value again (an 11th write on ext4).
    assert_eq!(
        rig.service_config("app").environment["API_KEY"],
        "arca-secret:service-app/api-key"
    );
    // The next reconcile keeps both lines.
    let writes = rig.fake.writes().len();
    rig.apply(&rig.service_config("app")).expect("reconcile");
    assert_eq!(rig.fake.writes().len(), writes);
}

#[test]
fn a_template_that_adds_a_generated_secret_is_reconfigured_on_the_first_approval() {
    let key = common::SkKey::from_seed(46);
    let rig = node(&key);
    let mut template = first_template();
    template["secrets"] = json!(["API_KEY", "SESSION_KEY"]);
    template["generate"] = json!({ "API_KEY": "ak_", "SESSION_KEY": "sk_" });
    template["env"]["SESSION"] = json!("{{secret:SESSION_KEY}}");
    rig.template("app", template);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    assert_eq!(
        proposed["args"]["changes"],
        json!({
            "environment": [{ "key": "SESSION", "change": "added", "secrets": ["SESSION_KEY"] }],
            "secrets": [{ "name": "SESSION_KEY", "change": "generated" }]
        })
    );
    assert_eq!(
        row(&proposed["details"], "Secret SESSION_KEY"),
        Some("added: secret, Arca makes its value now (never shown)")
    );
    let done = approve_and_run(&rig, &key, &proposed).expect("the first approval applies it");
    assert_eq!(done["reconfigured"], true, "{done}");
    assert_eq!(done["readBack"]["matches"], true, "{done}");
    let made = fs::read_to_string(rig.dir.join("secrets/service-app/session-key"))
        .expect("the secret was made");
    assert!(made.starts_with("sk_"));
    assert!(
        instance(&rig, "app")["config"]["environment.SESSION"].as_str() == Some(made.as_str()),
        "the instance holds the secret it was given"
    );
    let journal = fs::read_to_string(rig.dir.join("service-updates.jsonl")).expect("journal");
    for text in [proposed.to_string(), done.to_string(), journal] {
        assert!(!text.contains(&made), "a secret's value was shown");
    }
    // The secret made in this run is named by its own file, never a copy, and the one held before keeps its
    // reference: no two files hold one content, so the next reconcile writes nothing.
    let record = rig.service_config("app");
    assert_eq!(
        record.environment["SESSION"],
        "arca-secret:service-app/session-key"
    );
    assert_eq!(
        record.environment["API_KEY"],
        "arca-secret:service-app/api-key"
    );
    let writes = rig.fake.writes().len();
    rig.apply(&record).expect("reconcile");
    assert_eq!(rig.fake.writes().len(), writes, "nothing to write");
}

/// Review 1 of PR 200 (M1): a reconfigure before that change left a service naming a content-named copy of its
/// generated secret, beside the secret's own file. Nothing removes that copy, so a later reconfigure that moved the
/// record to the secret's own file would only move the extra write to the other order a directory lists the two in. A
/// value whose record already names a reference holding it keeps that reference: the service reads back, and its
/// reconcile writes, exactly as before the reconfigure.
#[test]
fn a_record_that_names_an_equal_copy_of_its_secret_keeps_it_through_a_reconfigure() {
    let key = common::SkKey::from_seed(49);
    let rig = node(&key);
    let secret = api_key(&rig);
    let copy = format!("v-{}", Digest::of(secret.as_bytes()).to_hex());
    service::write_secret(&rig.dir.join("secrets/service-app").join(&copy), &secret)
        .expect("the copy an earlier reconfigure left");
    let reference = format!("arca-secret:service-app/{copy}");
    let mut stale = serde_json::to_value(rig.service_config("app")).expect("the record");
    stale["environment"]["API_KEY"] = json!(reference);
    rig.kernel
        .lock()
        .expect("kernel")
        .propose(
            vec![arca::desired_store::EntryChange::Put(
                arca::handlers::service_entry("service-app", "arca.service", stale),
            )],
            NOW,
        )
        .expect("the record an earlier reconfigure left");
    assert_eq!(rig.service_config("app").environment["API_KEY"], reference);
    // What a reconcile writes now: once on every reconcile when the directory lists the secret's own file first, and
    // nothing otherwise. The order is the same for the rest of the run.
    let reconcile = || {
        let writes = rig.fake.writes().len();
        rig.apply(&rig.service_config("app")).expect("reconcile");
        rig.fake.writes().len() - writes
    };
    let before = reconcile();

    let mut strict = first_template();
    strict["noNewPrivileges"] = json!(true);
    rig.template("app", strict);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    let done = approve_and_run(&rig, &key, &proposed).expect("runs");
    assert_eq!(done["readBack"]["matches"], true, "{done}");
    assert_eq!(
        instance(&rig, "app")["config"]["raw.lxc"],
        "lxc.no_new_privs=1"
    );
    assert_eq!(rig.service_config("app").environment["API_KEY"], reference);
    assert_eq!(reconcile(), before, "the reconcile writes as it did before");
}

#[test]
fn a_raw_lxc_line_that_may_loosen_isolation_is_said_in_words_on_both_cards() {
    let key = common::SkKey::from_seed(47);
    let rig = node(&key);
    let mut template = first_template();
    template["rawLxc"] = json!(["lxc.sched.core=0", "lxc.mount.entry=/srv srv none bind 0 0"]);
    rig.template("app", template.clone());
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    let isolation = |details: &Value| -> Vec<String> {
        details
            .as_array()
            .expect("details")
            .iter()
            .filter(|row| row["label"] == "Isolation")
            .map(|row| row["value"].as_str().expect("words").to_string())
            .collect()
    };
    assert_eq!(
        isolation(&proposed["details"]),
        ["This line may loosen the container's isolation: lxc.mount.entry=/srv srv none bind 0 0"]
    );

    // A create from such a template shows raw.lxc whole, with the same words; one with sched.core alone says nothing
    // more.
    let mut strict = template;
    strict["name"] = json!("strict");
    strict["noNewPrivileges"] = json!(true);
    rig.template("strict", strict.clone());
    let create = propose_action(
        &rig,
        "service_create",
        json!({ "name": "strict", "template": "strict" }),
    )
    .expect("a create card");
    assert_eq!(
        row(&create["details"], "Low-level container settings (raw.lxc)"),
        Some("lxc.no_new_privs=1, lxc.sched.core=0, lxc.mount.entry=/srv srv none bind 0 0")
    );
    assert_eq!(
        isolation(&create["details"]),
        ["This line may loosen the container's isolation: lxc.mount.entry=/srv srv none bind 0 0"]
    );
    strict["name"] = json!("calm");
    strict["rawLxc"] = json!(["lxc.sched.core=0"]);
    rig.template("calm", strict);
    let calm = propose_action(
        &rig,
        "service_create",
        json!({ "name": "calm", "template": "calm" }),
    )
    .expect("a create card");
    assert_eq!(
        row(&calm["details"], "Low-level container settings (raw.lxc)"),
        Some("lxc.no_new_privs=1, lxc.sched.core=0")
    );
    assert!(isolation(&calm["details"]).is_empty());
    // Every line may loosen it but the few Arca knows are harmless: a namespace kept from the host, the host's
    // network, another AppArmor profile, a host mount or a hook all get the row.
    for line in [
        "lxc.namespace.keep=net pid",
        "lxc.net.0.type=none",
        "lxc.apparmor.profile=unchanged",
        "lxc.apparmor.profile=unconfined",
        "lxc.rootfs.path=dir:/",
        "lxc.cgroup2.memory.max=max",
        "lxc.no_new_privs=0",
        "lxc.hook.mount=/bin/true",
    ] {
        assert!(service::raw_lxc_may_loosen(line), "{line}");
    }
    assert!(!service::raw_lxc_may_loosen("lxc.sched.core=0"));
    assert!(!service::raw_lxc_may_loosen("lxc.no_new_privs=1"));
}

#[test]
fn a_reconfigure_moves_an_edge_to_the_entrypoint_its_template_says_now_and_shows_it_on_the_card() {
    let key = common::SkKey::from_seed(47);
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
    // The edge as it was first shipped: Caddy run straight on the root's Caddyfile.
    let old = [
        "/usr/bin/caddy",
        "run",
        "--config",
        "/etc/caddy/Caddyfile",
        "--adapter",
        "caddyfile",
    ];
    let mut edge = json!({"name":"edge","kind":"oci","image":"registry.example/edge","digest":DIGEST,
        "ports":[443],"env":{},"lan":{"port":443},"edge":true,"data":{"path":"/data"},
        "entrypoint": old});
    rig.template("edge", edge.clone());
    rig.call("service_create", json!({"name":"edge","template":"edge"}))
        .expect("the edge");
    let before = instance(&rig, "edge")["config"]["oci.entrypoint"]
        .as_str()
        .expect("an entrypoint")
        .to_string();
    assert_eq!(before, old.join(" "));

    // The template now runs the shipped script, which puts the kept config back before Caddy starts.
    let script = fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates/arca-edge.sh"),
    )
    .expect("the shipped script");
    fs::write(rig.dir.join("templates/arca-edge.sh"), &script).expect("the script");
    edge["entrypoint"] = json!(["/bin/sh", "-ec", { "file": "arca-edge.sh" }, "arca-edge"]);
    rig.template("edge", edge);
    let proposed = propose(&rig, json!({ "name": "edge" })).expect("proposed");
    let change = &proposed["args"]["changes"]["entrypoint"];
    assert_eq!(change["from"], before, "{proposed}");
    assert_eq!(change["scripts"], json!(["arca-edge.sh"]));
    let to = change["to"].as_str().expect("the new entrypoint");
    assert!(to.contains(" bytes, sha256 "), "{to}");
    assert_eq!(
        proposed["args"]["changes"].as_object().map(|c| c.len()),
        Some(1),
        "{proposed}"
    );
    let shown = row(&proposed["details"], "Entrypoint").expect("an entrypoint row");
    assert!(
        shown.contains("with the template's script arca-edge.sh")
            && shown.ends_with(&format!("(was: {before})")),
        "{shown}"
    );
    assert_eq!(row(&proposed["details"], "Changes"), Some("its entrypoint"));

    let done = approve_and_run(&rig, &key, &proposed).expect("runs");
    assert_eq!(done["reconfigured"], true, "{done}");
    assert_eq!(done["readBack"]["matches"], true, "{done}");
    let now = instance(&rig, "edge")["config"]["oci.entrypoint"]
        .as_str()
        .expect("an entrypoint")
        .to_string();
    assert!(now.starts_with("/bin/sh -ec "), "{now}");
    assert!(now.ends_with(" arca-edge"), "{now}");
    assert_eq!(
        rig.service_config("edge").entrypoint.as_deref(),
        Some(now.as_str())
    );
    // Nothing is left to do, and the next reconcile writes nothing.
    let again = propose(&rig, json!({ "name": "edge" })).expect("proposed");
    assert_eq!(again["args"]["changes"], json!({}));
    let writes = rig.fake.writes().len();
    rig.apply(&rig.service_config("edge")).expect("reconcile");
    assert_eq!(rig.fake.writes().len(), writes);
}

#[test]
fn a_template_that_drops_its_entrypoint_shows_no_entrypoint_row_and_the_service_keeps_its_own() {
    let key = common::SkKey::from_seed(48);
    let rig = node(&key);
    let mut template = first_template();
    template["name"] = json!("plain");
    template["entrypoint"] = json!(["/usr/bin/app", "serve"]);
    rig.template("plain", template.clone());
    rig.call(
        "service_create",
        json!({ "name": "plain", "template": "plain" }),
    )
    .expect("create");
    assert_eq!(
        instance(&rig, "plain")["config"]["oci.entrypoint"],
        "/usr/bin/app serve"
    );
    // Arca never takes an entrypoint off an instance, so a template that names none changes nothing about it.
    template.as_object_mut().unwrap().remove("entrypoint");
    rig.template("plain", template);
    let proposed = propose(&rig, json!({ "name": "plain" })).expect("proposed");
    assert!(
        proposed["args"]["changes"].get("entrypoint").is_none(),
        "{proposed}"
    );
    assert_eq!(row(&proposed["details"], "Entrypoint"), None);
    assert_eq!(
        rig.service_config("plain").entrypoint.as_deref(),
        Some("/usr/bin/app serve")
    );
}

/// A node whose owner holds `key`, where `app` was made from a template that kept the image's `/run` (as every service
/// made before Arca kept `/run` in memory): its image ships files there, so its `/run` is on its disk. The template then
/// says nothing of `runTmpfs`, which keeps `/run` in memory.
fn node_with_run_on_disk(key: &common::SkKey, start: bool) -> Rig {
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
        Some(key),
    );
    rig.fake
        .set_image_run(&["/run/lock/", "/run/lock/.keep", "/run/motd"]);
    let mut before = first_template();
    before["runTmpfs"] = json!(false);
    rig.template("app", before);
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app", "start": start }),
    )
    .expect("create");
    assert!(!rig.fake.run_in_memory(PROJECT, "app"));
    assert!(!rig.service_config("app").run_tmpfs);
    rig.template("app", first_template());
    rig
}

/// The state changes sent to `app` from the `from`th request the fake recorded on.
fn states_since(rig: &Rig, from: usize) -> Vec<Value> {
    rig.fake.service_requests()[from..]
        .iter()
        .filter(|request| {
            request.method == "PUT" && request.path.starts_with("/1.0/instances/app/state?")
        })
        .filter_map(|request| serde_json::from_slice::<Value>(&request.body).ok())
        .map(|body| body["action"].clone())
        .collect()
}

#[test]
fn a_service_made_before_gets_a_memory_run_from_its_reconfigure_card() {
    let key = common::SkKey::from_seed(51);
    let rig = node_with_run_on_disk(&key, true);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    assert_eq!(
        proposed["args"]["changes"],
        json!({ "runTmpfs": { "from": false, "to": true } }),
        "{proposed}"
    );
    let details = &proposed["details"];
    assert_eq!(
        row(details, arca::action_proposal::RUN_TMPFS_LABEL),
        Some(arca::action_proposal::RUN_TO_MEMORY)
    );
    assert!(arca::action_proposal::RUN_TO_MEMORY.starts_with("/run becomes memory, restart once"));
    assert_eq!(row(details, "Changes"), Some("its /run"));

    let from = rig.fake.service_requests().len();
    let done = approve_and_run(&rig, &key, &proposed).expect("the approved reconfigure runs");
    assert_eq!(done["reconfigured"], true, "{done}");
    assert_eq!(done["restarted"], true);
    assert_eq!(done["run"], "memory", "{done}");
    assert_eq!(done["readBack"], json!({ "matches": true, "differs": [] }));
    // Stopped, emptied, started: in place of the restart, so the start finds nothing under /run.
    assert_eq!(
        states_since(&rig, from),
        vec![json!("stop"), json!("start")]
    );
    assert!(rig.fake.run_on_disk(PROJECT, "app").is_empty());
    assert!(rig.fake.run_in_memory(PROJECT, "app"));
    assert_eq!(
        instance(&rig, "app")["config"][service::RUN_TMPFS_KEY],
        "true"
    );
    assert!(rig.service_config("app").run_tmpfs);
    let journal = fs::read_to_string(rig.dir.join("service-updates.jsonl")).expect("the journal");
    assert!(journal.contains("empty /run"), "{journal}");

    // Nothing is left to change.
    let again = propose(&rig, json!({ "name": "app" })).expect("a second proposal");
    assert_eq!(again["args"]["changes"], json!({}));

    // A template that opts out takes the mark off with one plain restart; nothing is emptied again.
    let mut own = first_template();
    own["runTmpfs"] = json!(false);
    rig.template("app", own);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    assert_eq!(
        proposed["args"]["changes"],
        json!({ "runTmpfs": { "from": true, "to": false } })
    );
    assert_eq!(
        row(&proposed["details"], arca::action_proposal::RUN_TMPFS_LABEL),
        Some(arca::action_proposal::RUN_TO_DISK)
    );
    let from = rig.fake.service_requests().len();
    let done = approve_and_run(&rig, &key, &proposed).expect("runs");
    assert!(done.get("run").is_none(), "{done}");
    assert_eq!(states_since(&rig, from), vec![json!("restart")]);
    assert!(
        instance(&rig, "app")["config"]
            .get(service::RUN_TMPFS_KEY)
            .is_none()
    );
    assert!(!rig.service_config("app").run_tmpfs);
}

#[test]
fn a_stopped_service_has_its_run_emptied_by_the_reconfigure_and_memory_from_its_next_start() {
    let key = common::SkKey::from_seed(52);
    let rig = node_with_run_on_disk(&key, false);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    assert_eq!(
        proposed["args"]["changes"],
        json!({ "runTmpfs": { "from": false, "to": true } })
    );
    let from = rig.fake.service_requests().len();
    let done = approve_and_run(&rig, &key, &proposed).expect("runs");
    assert_eq!(done["restarted"], false, "{done}");
    assert_eq!(done["run"], "memory", "{done}");
    assert!(states_since(&rig, from).is_empty(), "nothing was started");
    assert!(rig.fake.run_on_disk(PROJECT, "app").is_empty());
    rig.edit(
        "PUT",
        &format!("/1.0/instances/app/state?project={PROJECT}"),
        json!({ "action": "start" }),
    );
    assert!(rig.fake.run_in_memory(PROJECT, "app"));
}

#[test]
fn a_reconfigure_to_a_memory_run_keeps_the_templates_raw_lxc_lines() {
    let key = common::SkKey::from_seed(53);
    let rig = node_with_run_on_disk(&key, true);
    rig.allow_low_level();
    let mut lines = first_template();
    lines["runTmpfs"] = json!(false);
    lines["rawLxc"] = json!(["lxc.sched.core=0"]);
    rig.template("app", lines.clone());
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    approve_and_run(&rig, &key, &proposed).expect("the line is applied first");
    lines.as_object_mut().expect("template").remove("runTmpfs");
    rig.template("app", lines);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    assert_eq!(
        proposed["args"]["changes"],
        json!({ "runTmpfs": { "from": false, "to": true } })
    );
    let done = approve_and_run(&rig, &key, &proposed).expect("runs");
    assert_eq!(done["run"], "memory", "{done}");
    let config = instance(&rig, "app")["config"].clone();
    assert_eq!(config["raw.lxc"], "lxc.sched.core=0");
    assert_eq!(config[service::RUN_TMPFS_KEY], "true");
    assert_eq!(
        rig.service_config("app").raw_lxc,
        vec!["lxc.sched.core=0".to_string()]
    );
}

#[test]
fn a_database_service_never_gets_the_run_row() {
    let key = common::SkKey::from_seed(54);
    let rig = node(&key);
    // Its image keeps its user's socket directory in /run: a memory /run, root's, would stop it.
    rig.fake.set_image_run(&["/run/lock/", "/run/autopg/"]);
    rig.fake.set_image_run_owner("/run/autopg/", 1000);
    arca::cmd_templates::install_into(&rig.dir.join("templates"), false).expect("install");
    let made = rig
        .call(
            "service_create",
            json!({ "name": "db", "template": service::DATABASE_TEMPLATE }),
        )
        .expect("create");
    assert!(made.get("run").is_none(), "{made}");
    assert!(!rig.service_config("db").run_tmpfs);
    let proposed = propose(&rig, json!({ "name": "db" })).expect("proposed");
    assert!(
        proposed["args"]["changes"].get("runTmpfs").is_none(),
        "{proposed}"
    );
    assert_eq!(
        row(&proposed["details"], arca::action_proposal::RUN_TMPFS_LABEL),
        None
    );
    let mut kept = rig.fake.run_on_disk(PROJECT, "db");
    kept.sort_unstable();
    assert_eq!(kept, vec!["/run/autopg/", "/run/lock/"]);
}

#[test]
fn labels_survive_reconfigure_and_hold_changes_no_boot_policy() {
    let key = common::SkKey::from_seed(1);
    let rig = node(&key);
    let before = instance(&rig, "app");
    rig.call(
        "service_labels_set",
        json!({"name":"app", "labels":{"hold":"true"}}),
    )
    .unwrap();
    assert_eq!(
        instance(&rig, "app")["config"]["boot.autostart"],
        before["config"]["boot.autostart"]
    );
    let mut template = first_template();
    template["env"]["MODE"] = json!("two");
    rig.template("app", template);
    let proposal = propose(&rig, json!({"name":"app"})).unwrap();
    approve_and_run(&rig, &key, &proposal).unwrap();
    assert_eq!(
        rig.call("service_status", json!({"name":"app"})).unwrap()["labels"],
        json!({"hold":"true"})
    );
    assert_eq!(instance(&rig, "app")["status"], "Running");
}

/// Issue #307: a reconfigure restarts the running service, so the hung mark the service verbs obey goes.
#[test]
fn a_reconfigure_that_restarts_the_service_clears_its_hung_mark() {
    bounded(|| {
        let key = common::SkKey::from_seed(47);
        let mut rig = node(&key);
        let (exec, target) = hung(&mut rig);
        let mut template = first_template();
        template["env"]["MODE"] = json!("two");
        rig.template("app", template);
        let proposed = propose(&rig, json!({ "name": "app" })).expect("the proposal");
        approve_and_run(&rig, &key, &proposed).expect("the approved reconfigure runs");
        assert_eq!(instance(&rig, "app")["config"]["environment.MODE"], "two");
        assert!(!exec.hung(&target), "the reconfigure restarted it");
    });
}

/// Review 2's N3: a reconfigure that gives the service a memory `/run` stops it, empties `/run` and starts it, in place
/// of the restart, and that stop clears the mark too.
#[test]
fn a_reconfigure_that_moves_run_to_memory_clears_its_hung_mark() {
    bounded(|| {
        let key = common::SkKey::from_seed(52);
        let mut rig = node_with_run_on_disk(&key, true);
        let (exec, target) = hung(&mut rig);
        let proposed = propose(&rig, json!({ "name": "app" })).expect("the proposal");
        assert_eq!(
            proposed["args"]["changes"],
            json!({ "runTmpfs": { "from": false, "to": true } }),
            "{proposed}"
        );
        let from = rig.fake.service_requests().len();
        let done = approve_and_run(&rig, &key, &proposed).expect("the approved reconfigure runs");
        assert_eq!(done["run"], "memory", "{done}");
        assert_eq!(
            states_since(&rig, from),
            vec![json!("stop"), json!("start")]
        );
        assert!(!exec.hung(&target), "the reconfigure stopped it");
    });
}

/// Puts the node's own service handlers on `rig` and marks `app` hung on their exec handle: a declared command Incus
/// never answers (Rule 82).
fn hung(
    rig: &mut Rig,
) -> (
    Arc<arca::service_exec::ServiceExec>,
    arca::service_exec::ExecTarget,
) {
    use arca::service_exec::{DeclaredCommand, ExecTarget};
    use arca_incus::fake::ExecScript;
    use std::time::{Duration, Instant};
    let served =
        arca::handlers::service_handlers(rig.kernel.clone(), Arc::new(|| NOW), rig.cfg.clone());
    let exec = arca::handlers::service_exec(&served);
    rig.handlers = served.into_iter().collect();
    let service = rig.service_config("app");
    let target = {
        let kernel = rig.kernel.lock().unwrap();
        let entry = EntryId("service-app".into());
        ExecTarget {
            uuid: kernel.service_uuid(&entry, "app"),
            entry,
            service,
            retained: kernel.retained_entries().unwrap(),
        }
    };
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
    (exec, target)
}

/// The approved call's arguments, as the MCP door checks them against `service_reconfigure`'s published schema.
fn conforms_to_the_door(action: &str, proposed: &Value) {
    let mut args = proposed["args"].clone();
    args["approval"] = json!("a one-shot grant");
    let verb = arca_api::verb(action).expect("a published verb");
    arca_api::conforms(&(verb.params)(), &args)
        .unwrap_or_else(|why| panic!("{action} args do not conform: {why}: {args}"));
}

#[test]
fn a_templates_inference_marker_is_a_card_row_and_is_recorded_both_ways() {
    let key = common::SkKey::from_seed(61);
    let rig = node(&key);
    assert_eq!(rig.service_config("app").inference, Some(false));
    for (from, to) in [(false, true), (true, false)] {
        let mut template = first_template();
        template["inference"] = json!(to);
        rig.template("app", template);
        let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
        assert_eq!(
            proposed["args"]["changes"],
            json!({ "inference": { "from": from, "to": to } }),
            "{proposed}"
        );
        conforms_to_the_door("service_reconfigure", &proposed);
        let details = &proposed["details"];
        assert_eq!(
            row(details, "Changes"),
            Some("whether it is an inference engine")
        );
        let words = row(details, "Inference engine").expect("an inference row");
        assert!(
            words.starts_with(if to { "yes:" } else { "no:" }),
            "{words}"
        );
        assert!(words.contains("KV-cache"), "{words}");
        let summary = proposed["summary"].as_str().expect("a summary");
        assert!(!summary.contains("no change"), "{summary}");
        let done = approve_and_run(&rig, &key, &proposed).expect("the approved reconfigure runs");
        assert_eq!(done["reconfigured"], true, "{done}");
        assert_eq!(
            done["changes"]["inference"],
            json!({ "from": from, "to": to })
        );
        assert_eq!(rig.service_config("app").inference, Some(to));
    }
    let journal = fs::read_to_string(rig.dir.join("service-updates.jsonl")).expect("the journal");
    assert!(journal.contains("\"inference\":true"), "{journal}");
    // Each line names the service's entry, and each run that began is closed by its own clean end: the durable journal
    // replica_signals reads after an Arca restart shows nothing left half-done.
    let lines: Vec<Value> = journal
        .lines()
        .map(|line| serde_json::from_str(line).expect("a JSON line"))
        .collect();
    assert!(
        lines.iter().all(|line| line["entry"] == "service-app"),
        "{journal}"
    );
    // Every run is opened by `begin` and closed by a clean `end` before the next one begins.
    let steps: Vec<(&str, bool)> = lines
        .iter()
        .map(|line| {
            (
                line["step"].as_str().expect("a step"),
                line["ok"].as_bool().expect("ok"),
            )
        })
        .collect();
    let begins = steps.iter().filter(|(step, _)| *step == "begin").count();
    let ends: Vec<bool> = steps
        .iter()
        .filter(|(step, _)| *step == "end")
        .map(|(_, ok)| *ok)
        .collect();
    assert_eq!(begins, 2, "{journal}");
    assert_eq!(ends, vec![true, true], "{journal}");
    let mut open = false;
    for (step, _) in &steps {
        match *step {
            "begin" => {
                assert!(!open, "a run began before the last one ended: {journal}");
                open = true;
            }
            "end" => {
                assert!(open, "{journal}");
                open = false;
            }
            _ => assert!(open, "a step outside a run: {journal}"),
        }
    }
    assert!(!open, "{journal}");
}

#[test]
fn an_older_record_is_reconfigured_to_record_its_marker_alone_and_never_off_the_card() {
    let key = common::SkKey::from_seed(62);
    let rig = node(&key);
    rig.forget_inference("app");
    // Nothing else differs: the card records the marker alone, `from` null.
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    assert_eq!(
        proposed["args"]["changes"],
        json!({ "inference": { "from": null, "to": false } }),
        "{proposed}"
    );
    conforms_to_the_door("service_reconfigure", &proposed);
    let words = row(&proposed["details"], "Inference engine").expect("an inference row");
    assert!(words.contains("not recorded"), "{words}");
    let done = approve_and_run(&rig, &key, &proposed).expect("the approved reconfigure runs");
    assert_eq!(done["reconfigured"], true, "{done}");
    assert_eq!(rig.service_config("app").inference, Some(false));
    let again = propose(&rig, json!({ "name": "app" })).expect("a second proposal");
    assert_eq!(again["args"]["changes"], json!({}));

    // With other changes too, the marker an older record takes is on the card beside them, never written silently.
    rig.forget_inference("app");
    let mut template = second_template();
    template["inference"] = json!(true);
    rig.template("app", template);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    assert_eq!(
        proposed["args"]["changes"]["inference"],
        json!({ "from": null, "to": true }),
        "{proposed}"
    );
    conforms_to_the_door("service_reconfigure", &proposed);
    approve_and_run(&rig, &key, &proposed).expect("the approved reconfigure runs");
    assert_eq!(rig.service_config("app").inference, Some(true));
}

fn data_template(size: Option<&str>, mode: &str) -> Value {
    let mut template = first_template();
    template["env"]["MODE"] = json!(mode);
    let mut data = json!({ "path": "/data", "uid": 1000, "gid": 1000 });
    if let Some(size) = size {
        data["size"] = json!(size);
    }
    template["data"] = data;
    template
}

fn node_with_data(key: &common::SkKey, size: Option<&str>) -> Rig {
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
        Some(key),
    );
    rig.template("app", data_template(size, "one"));
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create");
    rig.allow_low_level();
    rig
}

fn data_volume_path(rig: &Rig, name: &str) -> String {
    let locator = rig.service_config(name).data_locator();
    format!(
        "/1.0/storage-pools/{}/volumes/custom/{}?project={}",
        locator.pool, locator.name, locator.project
    )
}

fn data_volume(rig: &Rig, name: &str) -> Value {
    rig.get(&data_volume_path(rig, name)).expect("data volume")
}

/// Simulates an out-of-band Incus volume resize (e.g. `incus storage volume set ... size=<size>`).
fn resize_volume_out_of_band(rig: &Rig, name: &str, size: &str) {
    let locator = rig.service_config(name).data_locator();
    let family = arca_incus::ProjectFamily::new([locator.project.as_str()], []).expect("family");
    let writer = arca_incus::UnixIncusWriter::new(
        rig.fake.socket().to_path_buf(),
        EntryId(format!("service-{name}")),
        std::collections::BTreeMap::new(),
        family,
    );
    let owned = writer
        .read_owned(&locator.object())
        .expect("owned data volume");
    writer
        .patch(
            &owned,
            &std::collections::BTreeMap::from([("size".to_string(), Some(size.to_string()))]),
        )
        .expect("out-of-band resize");
}

#[test]
fn hot_only_data_volume_grow_skips_restart_and_verifies_readback() {
    let key = common::SkKey::from_seed(71);
    let rig = node_with_data(&key, Some("10GiB"));
    assert_eq!(instance(&rig, "app")["status"], "Running");
    let vol_before = data_volume(&rig, "app");
    assert_eq!(vol_before["config"]["size"], "10GiB");
    assert_eq!(vol_before["config"][KERNEL_ENTRY_KEY], "service-app");

    rig.template("app", data_template(Some("50GiB"), "one"));
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    assert_eq!(
        proposed["args"]["changes"],
        json!({ "dataSize": { "from": "10GiB", "to": "50GiB" } }),
        "{proposed}"
    );
    conforms_to_the_door("service_reconfigure", &proposed);

    let summary = proposed["summary"].as_str().expect("summary");
    assert!(summary.contains("Data volume: 10GiB -> 50GiB"), "{summary}");
    assert!(
        summary.contains("online without restarting it"),
        "{summary}"
    );
    assert!(!summary.contains("restarting it once"), "{summary}");

    let details = &proposed["details"];
    assert_eq!(row(details, "Data volume"), Some("10GiB -> 50GiB"));
    assert_eq!(row(details, "Changes"), Some("Data volume: 10GiB -> 50GiB"));
    let effect = row(details, "Effect").expect("Effect row");
    assert!(effect.contains("online without restarting"), "{effect}");

    let writes_before = rig.fake.writes().len();
    let reqs_before = rig.fake.requests().len();
    let state_before = rig.fake.state_actions(PROJECT, "app").len();

    let done = approve_and_run(&rig, &key, &proposed).expect("hot grow succeeds");
    assert_eq!(done["reconfigured"], true, "{done}");
    assert_eq!(done["restarted"], false, "{done}");
    assert_eq!(done["running"], true, "{done}");
    assert_eq!(done["readBack"], json!({ "matches": true, "differs": [] }));
    assert!(
        done["message"]
            .as_str()
            .is_some_and(|m| m.contains("online") && m.contains("no restart")),
        "{done}"
    );

    let vol_path = data_volume_path(&rig, "app");
    let all_writes = rig.fake.writes();
    let new_writes = &all_writes[writes_before..];
    let volume_patches: Vec<_> = new_writes
        .iter()
        .filter(|w| w.method == "PATCH" && w.path == vol_path)
        .collect();
    assert_eq!(volume_patches.len(), 1, "{new_writes:?}");
    assert_eq!(volume_patches[0].config_keys, vec!["size"]);

    // Zero /state restart/stop/start calls on hot-only volume growth.
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app").len(),
        state_before,
        "hot-only data volume grow must never touch container power state"
    );
    let all_reqs = rig.fake.requests();
    let state_puts: Vec<_> = all_reqs[reqs_before..]
        .iter()
        .filter(|req| req.method == "PUT" && req.path.contains("/state"))
        .collect();
    assert!(state_puts.is_empty(), "{state_puts:?}");

    let vol_after = data_volume(&rig, "app");
    assert_eq!(vol_after["config"]["size"], "50GiB");
    assert_eq!(vol_after["config"][KERNEL_ENTRY_KEY], "service-app");
    assert_eq!(
        rig.service_config("app")
            .data
            .as_ref()
            .and_then(|d| d.size.as_deref()),
        Some("50GiB")
    );

    let journal = fs::read_to_string(rig.dir.join("service-updates.jsonl")).expect("journal");
    assert!(journal.contains("\"dataSize\":true"), "{journal}");
    assert!(journal.contains("\"restarted\":false"), "{journal}");

    // Upward sync: when the live volume was already grown out-of-band to 80GiB, a template at 80GiB
    // syncs the desired record upward without restarting or issuing a redundant volume PATCH, and
    // both the card and answer truthfully describe it as a record sync (not a disk grow).
    resize_volume_out_of_band(&rig, "app", "80GiB");
    rig.template("app", data_template(Some("80GiB"), "one"));
    let sync_proposed = propose(&rig, json!({ "name": "app" })).expect("sync proposed");
    assert_eq!(
        sync_proposed["args"]["changes"],
        json!({ "dataSize": { "from": "50GiB", "to": "80GiB", "sync": true } }),
        "{sync_proposed}"
    );
    conforms_to_the_door("service_reconfigure", &sync_proposed);
    let sync_summary = sync_proposed["summary"].as_str().expect("sync summary");
    assert!(
        sync_summary.contains("Data volume (record sync): 50GiB -> 80GiB"),
        "{sync_summary}"
    );
    assert!(
        sync_summary.contains("updating the record without restarting it"),
        "{sync_summary}"
    );
    assert!(!sync_summary.contains("grows"), "{sync_summary}");
    assert_eq!(
        row(&sync_proposed["details"], "Data volume"),
        Some("50GiB -> 80GiB (record sync to live size)")
    );
    let sync_effect = row(&sync_proposed["details"], "Effect").expect("sync Effect");
    assert!(
        sync_effect.contains("syncs the service's desired record")
            && sync_effect.contains("without changing the disk"),
        "{sync_effect}"
    );
    assert!(
        !sync_effect.contains("grows the service's data volume"),
        "{sync_effect}"
    );
    let writes_before_sync = rig.fake.writes().len();
    let state_before_sync = rig.fake.state_actions(PROJECT, "app").len();
    let synced = approve_and_run(&rig, &key, &sync_proposed).expect("upward sync succeeds");
    assert_eq!(synced["reconfigured"], true, "{synced}");
    assert_eq!(synced["restarted"], false, "{synced}");
    assert_eq!(
        synced["readBack"],
        json!({ "matches": true, "differs": [] })
    );
    assert!(
        synced["message"].as_str().is_some_and(|m| {
            m.contains("synced to the live data volume size")
                && m.contains("no restart")
                && !m.contains("grown online")
        }),
        "{synced}"
    );
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app").len(),
        state_before_sync
    );
    assert!(
        rig.fake.writes()[writes_before_sync..]
            .iter()
            .all(|w| w.path != vol_path),
        "live volume already at 80GiB needs no PATCH"
    );
    assert_eq!(
        rig.service_config("app")
            .data
            .as_ref()
            .and_then(|d| d.size.as_deref()),
        Some("80GiB")
    );
}

#[test]
fn hot_data_volume_grow_keeps_the_operator_volume_description() {
    // Incus 7.6.0 stores an omitted description as empty on a custom volume's PATCH, and the fake answers the same way, so a
    // size-only grow must send the description back or it erases what the operator wrote on the volume.
    let key = common::SkKey::from_seed(99);
    let rig = node_with_data(&key, Some("10GiB"));
    let vol_path = data_volume_path(&rig, "app");
    let note = "orders archive: ask the operator before moving it";
    rig.edit(
        "PATCH",
        &vol_path,
        json!({ "config": {}, "description": note }),
    );
    let before = data_volume(&rig, "app");
    assert_eq!(before["description"], note);
    assert_eq!(before["config"]["size"], "10GiB");
    assert_eq!(before["config"][KERNEL_ENTRY_KEY], "service-app");

    rig.template("app", data_template(Some("50GiB"), "one"));
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    assert_eq!(
        proposed["args"]["changes"],
        json!({ "dataSize": { "from": "10GiB", "to": "50GiB" } }),
        "{proposed}"
    );
    let writes_before = rig.fake.writes().len();
    let done = approve_and_run(&rig, &key, &proposed).expect("hot grow succeeds");
    assert_eq!(done["restarted"], false, "{done}");
    assert_eq!(done["readBack"], json!({ "matches": true, "differs": [] }));
    let volume_patches = rig.fake.writes()[writes_before..]
        .iter()
        .filter(|w| w.method == "PATCH" && w.path == vol_path)
        .count();
    assert_eq!(volume_patches, 1);

    let after = data_volume(&rig, "app");
    assert_eq!(after["config"]["size"], "50GiB");
    assert_eq!(
        after["description"], note,
        "the grow keeps the operator's description: {after}"
    );
    // Every Arca mark on the volume is as it was.
    let marks = |volume: &Value| -> Vec<(String, Value)> {
        volume["config"]
            .as_object()
            .expect("config")
            .iter()
            .filter(|(key, _)| key.starts_with("user.arca"))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect()
    };
    assert!(!marks(&before).is_empty(), "{before}");
    assert_eq!(marks(&after), marks(&before));
}

#[test]
fn combined_data_volume_grow_and_env_change_restarts_once_and_reads_both_back() {
    let key = common::SkKey::from_seed(72);
    let rig = node_with_data(&key, Some("10GiB"));
    assert_eq!(instance(&rig, "app")["status"], "Running");

    rig.template("app", data_template(Some("50GiB"), "two"));
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    assert_eq!(
        proposed["args"]["changes"]["dataSize"],
        json!({ "from": "10GiB", "to": "50GiB" }),
        "{proposed}"
    );
    assert_eq!(
        proposed["args"]["changes"]["environment"],
        json!([{ "key": "MODE", "change": "changed", "value": "two", "was": "one" }]),
        "{proposed}"
    );
    conforms_to_the_door("service_reconfigure", &proposed);

    let summary = proposed["summary"].as_str().expect("summary");
    assert!(summary.contains("Data volume: 10GiB -> 50GiB"), "{summary}");
    assert!(
        summary.contains("restarting it once if it runs"),
        "{summary}"
    );

    let state_before = rig.fake.state_actions(PROJECT, "app").len();
    let done = approve_and_run(&rig, &key, &proposed).expect("combined reconfigure succeeds");
    assert_eq!(done["reconfigured"], true, "{done}");
    assert_eq!(done["restarted"], true, "{done}");
    assert_eq!(done["running"], true, "{done}");
    assert_eq!(done["readBack"], json!({ "matches": true, "differs": [] }));
    assert_eq!(
        &rig.fake.state_actions(PROJECT, "app")[state_before..],
        &["restart".to_string()]
    );

    assert_eq!(data_volume(&rig, "app")["config"]["size"], "50GiB");
    assert_eq!(instance(&rig, "app")["config"]["environment.MODE"], "two");
    let record = rig.service_config("app");
    assert_eq!(
        record.data.as_ref().and_then(|d| d.size.as_deref()),
        Some("50GiB")
    );
    assert_eq!(
        record.environment.get("MODE").map(String::as_str),
        Some("two")
    );
}

#[test]
fn combined_data_volume_grow_with_failed_restart_restores_env_without_shrinking_volume() {
    let key = common::SkKey::from_seed(73);
    let rig = node_with_data(&key, Some("10GiB"));
    assert_eq!(instance(&rig, "app")["status"], "Running");

    rig.template("app", data_template(Some("50GiB"), "two"));
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    let vol_path = data_volume_path(&rig, "app");
    let writes_before = rig.fake.writes().len();

    // Fail the restart after the volume has already grown and container config was written.
    rig.fake.refuse_start_once(PROJECT, "app");
    let err = approve_and_run(&rig, &key, &proposed).expect_err("failed restart must refuse");
    let msg = format!("{err:?}");
    assert!(msg.contains("restart failed"), "{msg}");
    assert!(msg.contains("cannot be shrunk"), "{msg}");

    // Old env is restored on both the live instance and desired record.
    assert_eq!(instance(&rig, "app")["config"]["environment.MODE"], "one");
    let record = rig.service_config("app");
    assert_eq!(
        record.environment.get("MODE").map(String::as_str),
        Some("one")
    );

    // Desired record keeps the grown 50GiB size (truthful to disk reality) and live volume stays 50GiB.
    assert_eq!(
        record.data.as_ref().and_then(|d| d.size.as_deref()),
        Some("50GiB")
    );
    assert_eq!(data_volume(&rig, "app")["config"]["size"], "50GiB");

    // Only 1 PATCH to the custom volume occurred (the grow to 50GiB) — zero shrink PATCH during rollback.
    let all_writes = rig.fake.writes();
    let vol_patches: Vec<_> = all_writes[writes_before..]
        .iter()
        .filter(|w| w.method == "PATCH" && w.path == vol_path)
        .collect();
    assert_eq!(
        vol_patches.len(),
        1,
        "rollback must never send a shrink PATCH to the volume: {vol_patches:?}"
    );
}

#[test]
fn data_volume_reconfigure_refuses_shrink_clear_invalid_and_live_larger_than_template() {
    let key = common::SkKey::from_seed(74);
    let rig = node_with_data(&key, Some("50GiB"));
    let writes_before = rig.fake.writes().len();

    // 1. Shrink (50GiB -> 10GiB) refused.
    rig.template("app", data_template(Some("10GiB"), "one"));
    let err = propose(&rig, json!({ "name": "app" })).expect_err("shrink refused");
    assert!(
        format!("{err:?}").contains("can only grow, never shrink"),
        "{err:?}"
    );

    // 2. Clearing data.size (Some -> None) refused.
    rig.template("app", data_template(None, "one"));
    let err = propose(&rig, json!({ "name": "app" })).expect_err("clear size refused");
    assert!(
        format!("{err:?}").contains("cannot clear data volume size"),
        "{err:?}"
    );

    // 3. Invalid or zero size refused, and so is one above what Incus holds in signed 64-bit bytes.
    for bad in ["0GiB", "0", "not-a-size", "50", "8EiB"] {
        rig.template("app", data_template(Some(bad), "one"));
        let err = propose(&rig, json!({ "name": "app" })).expect_err("invalid size refused");
        let msg = format!("{err:?}");
        assert!(msg.contains("invalid data"), "{bad}: {msg}");
    }

    assert_eq!(
        rig.fake.writes().len(),
        writes_before,
        "refusals write nothing"
    );

    // 4. Live volume already larger than template (record 10GiB, live 50GiB, template 30GiB) refused.
    let rig2 = node_with_data(&key, Some("10GiB"));
    resize_volume_out_of_band(&rig2, "app", "50GiB");
    let writes2 = rig2.fake.writes().len();
    rig2.template("app", data_template(Some("30GiB"), "one"));
    let err = propose(&rig2, json!({ "name": "app" })).expect_err("live > template refused");
    let msg = format!("{err:?}");
    assert!(msg.contains("can only grow, never shrink"), "{msg}");
    assert!(msg.contains("50GiB") && msg.contains("30GiB"), "{msg}");
    assert_eq!(rig2.fake.writes().len(), writes2);
}

#[test]
fn reconcile_reapply_after_out_of_band_volume_grow_is_no_op_without_shrink_patch() {
    let key = common::SkKey::from_seed(91);
    let rig = node_with_data(&key, Some("10GiB"));
    resize_volume_out_of_band(&rig, "app", "50GiB");

    let vol_path = data_volume_path(&rig, "app");
    let writes_before = rig.fake.writes().len();
    let mut record = rig.service_config("app");
    record.environment.insert("PROBE".into(), "1".into());

    let result = rig.apply(&record);
    assert!(result.is_ok(), "reconcile must succeed: {result:?}");

    let all_writes = rig.fake.writes();
    let vol_patches: Vec<_> = all_writes[writes_before..]
        .iter()
        .filter(|w| w.method == "PATCH" && w.path == vol_path)
        .collect();
    assert!(
        vol_patches.is_empty(),
        "reconcile must never emit a shrink PATCH when wanted <= existing: {vol_patches:?}"
    );
    assert_eq!(data_volume(&rig, "app")["config"]["size"], "50GiB");
    assert_eq!(instance(&rig, "app")["config"]["environment.PROBE"], "1");

    // A live size written out of band in plain bytes (which Incus accepts, but Arca does not parse)
    // is not an error either: reconcile cannot prove it smaller, so it sends no volume PATCH.
    resize_volume_out_of_band(&rig, "app", "53687091200");
    let writes_before = rig.fake.writes().len();
    let mut record = rig.service_config("app");
    record.environment.insert("PROBE".into(), "2".into());
    let result = rig.apply(&record);
    assert!(
        result.is_ok(),
        "reconcile must succeed on a plain-bytes live size: {result:?}"
    );
    assert!(
        rig.fake.writes()[writes_before..]
            .iter()
            .all(|w| !(w.method == "PATCH" && w.path == vol_path)),
        "reconcile must not PATCH a volume whose live size it cannot read"
    );
    assert_eq!(data_volume(&rig, "app")["config"]["size"], "53687091200");
    assert_eq!(instance(&rig, "app")["config"]["environment.PROBE"], "2");

    // Uncapped existing volume safety: an existing volume with no explicit `config.size` must not
    // be blindly patched during reconcile (an implicit pool default could exceed `wanted`).
    let uncapped = node_with_data(&key, None);
    let uncapped_vol = data_volume_path(&uncapped, "app");
    assert!(
        data_volume(&uncapped, "app")["config"]
            .get("size")
            .is_none()
    );
    let writes_before = uncapped.fake.writes().len();
    let mut uncapped_record = uncapped.service_config("app");
    uncapped_record.data.as_mut().expect("data").size = Some("10GiB".into());
    uncapped_record
        .environment
        .insert("PROBE".into(), "1".into());
    uncapped
        .apply(&uncapped_record)
        .expect("reconcile on uncapped existing volume succeeds");
    let uncapped_writes = uncapped.fake.writes();
    let uncapped_patches: Vec<_> = uncapped_writes[writes_before..]
        .iter()
        .filter(|w| w.method == "PATCH" && w.path == uncapped_vol)
        .collect();
    assert!(
        uncapped_patches.is_empty(),
        "reconcile must not blindly cap an uncapped existing volume: {uncapped_patches:?}"
    );
    assert!(
        data_volume(&uncapped, "app")["config"]
            .get("size")
            .is_none()
    );
}

#[test]
fn legacy_service_env_change_succeeds_when_template_gained_data() {
    let key = common::SkKey::from_seed(92);
    let rig = node(&key);
    assert!(rig.service_config("app").data.is_none());

    rig.template("app", data_template(Some("20GiB"), "two"));
    let proposed = propose(&rig, json!({ "name": "app" })).expect("propose succeeds");
    assert_eq!(
        proposed["args"]["changes"],
        json!({
            "environment": [{ "key": "MODE", "change": "changed", "value": "two", "was": "one" }]
        }),
        "{proposed}"
    );
    conforms_to_the_door("service_reconfigure", &proposed);

    let writes_before = rig.fake.writes().len();
    let done = approve_and_run(&rig, &key, &proposed).expect("reconfigure succeeds");
    assert_eq!(done["reconfigured"], true, "{done}");
    assert_eq!(instance(&rig, "app")["config"]["environment.MODE"], "two");
    assert!(rig.service_config("app").data.is_none());

    let all_writes = rig.fake.writes();
    let volume_writes: Vec<_> = all_writes[writes_before..]
        .iter()
        .filter(|w| w.path.contains("/storage-pools/") && w.path.contains("/volumes/"))
        .collect();
    assert!(
        volume_writes.is_empty(),
        "legacy service reconfigure must not create or patch a data volume: {volume_writes:?}"
    );
}

#[test]
fn env_only_reconfigure_succeeds_after_out_of_band_volume_grow() {
    let key = common::SkKey::from_seed(93);
    let rig = node_with_data(&key, Some("10GiB"));
    resize_volume_out_of_band(&rig, "app", "50GiB");
    let vol_path = data_volume_path(&rig, "app");

    rig.template("app", data_template(Some("10GiB"), "two"));
    let reqs_before = rig.fake.requests().len();
    let proposed = propose(&rig, json!({ "name": "app" })).expect("propose succeeds");
    assert_eq!(
        proposed["args"]["changes"],
        json!({
            "environment": [{ "key": "MODE", "change": "changed", "value": "two", "was": "one" }]
        }),
        "{proposed}"
    );
    conforms_to_the_door("service_reconfigure", &proposed);
    let all_reqs = rig.fake.requests();
    let volume_gets: Vec<_> = all_reqs[reqs_before..]
        .iter()
        .filter(|r| r.method == "GET" && r.path == vol_path)
        .collect();
    assert!(
        volume_gets.is_empty(),
        "unchanged data.size must not read the live volume during plan(): {volume_gets:?}"
    );

    let writes_before = rig.fake.writes().len();
    let done = approve_and_run(&rig, &key, &proposed).expect("reconfigure succeeds");
    assert_eq!(done["reconfigured"], true, "{done}");
    assert_eq!(instance(&rig, "app")["config"]["environment.MODE"], "two");
    assert_eq!(data_volume(&rig, "app")["config"]["size"], "50GiB");
    assert_eq!(
        rig.service_config("app")
            .data
            .as_ref()
            .and_then(|d| d.size.as_deref()),
        Some("10GiB")
    );
    let all_writes = rig.fake.writes();
    let vol_patches: Vec<_> = all_writes[writes_before..]
        .iter()
        .filter(|w| w.method == "PATCH" && w.path == vol_path)
        .collect();
    assert!(
        vol_patches.is_empty(),
        "env-only reconfigure must never PATCH the volume: {vol_patches:?}"
    );
}

#[test]
fn structural_data_mismatch_and_uncapped_record_leave_data_untouched() {
    let key = common::SkKey::from_seed(94);
    let rig = node_with_data(&key, Some("50GiB"));
    let vol_path = data_volume_path(&rig, "app");

    // Differing path/uid/gid or template omitting `data`: no-op when nothing else changed, and
    // never blocks an env reconfigure.
    let mut diff_path = data_template(Some("50GiB"), "one");
    diff_path["data"]["path"] = json!("/var/lib/other");
    let mut diff_uid = data_template(Some("50GiB"), "one");
    diff_uid["data"]["uid"] = json!(2000);
    let mut diff_gid = data_template(Some("50GiB"), "one");
    diff_gid["data"]["gid"] = json!(2000);
    let no_data = first_template();

    for tpl in [diff_path, diff_uid, diff_gid, no_data] {
        rig.template("app", tpl);
        let reqs_before = rig.fake.requests().len();
        let proposed = propose(&rig, json!({ "name": "app" })).expect("no-op propose succeeds");
        assert_eq!(proposed["args"]["changes"], json!({}), "{proposed}");
        assert!(
            rig.fake.requests()[reqs_before..]
                .iter()
                .all(|r| !(r.method == "GET" && r.path == vol_path)),
            "structural mismatch must not GET live volume"
        );
    }

    // With an env change alongside a structural mismatch, env updates and `data` stays intact.
    let mut env_and_diff = data_template(Some("80GiB"), "two");
    env_and_diff["data"]["path"] = json!("/var/lib/other");
    rig.template("app", env_and_diff);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("env change succeeds");
    assert_eq!(
        proposed["args"]["changes"],
        json!({
            "environment": [{ "key": "MODE", "change": "changed", "value": "two", "was": "one" }]
        })
    );
    let writes_before = rig.fake.writes().len();
    approve_and_run(&rig, &key, &proposed).expect("approve succeeds");
    assert_eq!(instance(&rig, "app")["config"]["environment.MODE"], "two");
    let record_data = rig.service_config("app").data.expect("data kept");
    assert_eq!(record_data.path, "/data");
    assert_eq!(record_data.size.as_deref(), Some("50GiB"));
    assert!(
        rig.fake.writes()[writes_before..]
            .iter()
            .all(|w| w.path != vol_path)
    );

    // Uncapped record (`data.size == None`): template adding a size does not blindly cap it, and
    // does not block an env reconfigure.
    let uncapped = node_with_data(&key, None);
    let uncapped_vol = data_volume_path(&uncapped, "app");
    uncapped.template("app", data_template(Some("20GiB"), "two"));
    let writes_before = uncapped.fake.writes().len();
    let proposed = propose(&uncapped, json!({ "name": "app" })).expect("uncapped propose succeeds");
    assert_eq!(
        proposed["args"]["changes"],
        json!({
            "environment": [{ "key": "MODE", "change": "changed", "value": "two", "was": "one" }]
        })
    );
    approve_and_run(&uncapped, &key, &proposed).expect("uncapped approve succeeds");
    assert_eq!(
        uncapped.service_config("app").data.expect("data").size,
        None
    );
    assert!(
        uncapped.fake.writes()[writes_before..]
            .iter()
            .all(|w| w.path != uncapped_vol)
    );
}

#[test]
fn equal_byte_data_size_spelling_is_noop() {
    let key = common::SkKey::from_seed(95);
    let rig = node_with_data(&key, Some("1GiB"));
    let vol_path = data_volume_path(&rig, "app");

    rig.template("app", data_template(Some("1024MiB"), "one"));
    let reqs_before = rig.fake.requests().len();
    let writes_before = rig.fake.writes().len();
    let state_before = rig.fake.state_actions(PROJECT, "app").len();
    let proposed = propose(&rig, json!({ "name": "app" })).expect("propose succeeds");
    assert_eq!(proposed["args"]["changes"], json!({}), "{proposed}");
    assert!(
        rig.fake.requests()[reqs_before..]
            .iter()
            .all(|r| !(r.method == "GET" && r.path == vol_path)),
        "equal-byte spelling must not GET live volume"
    );
    assert_eq!(rig.fake.writes().len(), writes_before);
    assert_eq!(rig.fake.state_actions(PROJECT, "app").len(), state_before);
}

#[test]
fn changing_template_data_size_between_propose_and_approve_is_refused() {
    let key = common::SkKey::from_seed(75);
    let rig = node_with_data(&key, Some("10GiB"));

    rig.template("app", data_template(Some("30GiB"), "one"));
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed 30GiB");
    assert_eq!(
        proposed["args"]["changes"],
        json!({ "dataSize": { "from": "10GiB", "to": "30GiB" } })
    );

    // Template changes again before approval runs.
    rig.template("app", data_template(Some("50GiB"), "one"));
    let writes_before = rig.fake.writes().len();
    let err = approve_and_run(&rig, &key, &proposed).expect_err("stale proposal refused");
    assert!(
        format!("{err:?}").contains("changed since the owner's card was made"),
        "{err:?}"
    );
    assert_eq!(rig.fake.writes().len(), writes_before);
    assert_eq!(data_volume(&rig, "app")["config"]["size"], "10GiB");
    assert_eq!(
        rig.service_config("app")
            .data
            .as_ref()
            .and_then(|d| d.size.as_deref()),
        Some("10GiB")
    );
}

#[test]
fn declared_secret_without_value_and_disk_grow_skips_restart() {
    // A secret the template only declares (no value yet, none generated) has no container effect, so a disk grow beside it
    // stays online: the card says so, and the approved run grows the volume without restarting the service.
    let key = common::SkKey::from_seed(96);
    let rig = node_with_data(&key, Some("10GiB"));
    assert_eq!(instance(&rig, "app")["status"], "Running");
    let mut template = data_template(Some("50GiB"), "one");
    template["secrets"] = json!(["API_KEY", "NEW_TOKEN"]);
    template["env"]["NEW_TOKEN"] = json!("{{secret:NEW_TOKEN}}");
    rig.template("app", template);

    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    assert_eq!(
        proposed["args"]["changes"],
        json!({
            "dataSize": { "from": "10GiB", "to": "50GiB" },
            "secrets": [{ "name": "NEW_TOKEN", "change": "declared" }]
        }),
        "{proposed}"
    );
    conforms_to_the_door("service_reconfigure", &proposed);
    let summary = proposed["summary"].as_str().expect("summary");
    assert!(
        summary.contains("online without restarting it"),
        "{summary}"
    );
    assert!(!summary.contains("restarting it once"), "{summary}");
    let effect = row(&proposed["details"], "Effect").expect("Effect row");
    assert!(effect.contains("online without restarting"), "{effect}");

    let vol_path = data_volume_path(&rig, "app");
    let writes_before = rig.fake.writes().len();
    let reqs_before = rig.fake.requests().len();
    let state_before = rig.fake.state_actions(PROJECT, "app").len();
    let done = approve_and_run(&rig, &key, &proposed).expect("the grow succeeds");
    assert_eq!(done["reconfigured"], true, "{done}");
    assert_eq!(done["restarted"], false, "{done}");
    assert_eq!(done["running"], true, "{done}");
    assert_eq!(done["readBack"], json!({ "matches": true, "differs": [] }));

    assert_eq!(
        rig.fake.state_actions(PROJECT, "app").len(),
        state_before,
        "a declared secret beside a disk grow never restarts the service"
    );
    assert!(
        rig.fake.requests()[reqs_before..]
            .iter()
            .all(|req| !(req.method == "PUT" && req.path.contains("/state"))),
        "zero /state actions"
    );
    let volume_patches: Vec<_> = rig.fake.writes()[writes_before..]
        .iter()
        .filter(|w| w.method == "PATCH" && w.path == vol_path)
        .map(|w| w.config_keys.clone())
        .collect();
    assert_eq!(volume_patches, vec![vec!["size".to_string()]]);
    assert_eq!(data_volume(&rig, "app")["config"]["size"], "50GiB");
    assert_eq!(
        rig.service_config("app")
            .data
            .as_ref()
            .and_then(|d| d.size.as_deref()),
        Some("50GiB")
    );
    assert!(
        instance(&rig, "app")["config"]
            .get("environment.NEW_TOKEN")
            .is_none(),
        "a declared secret with no value reaches no container"
    );
}

/// How a test arms a node to fail.
type Arm = dyn Fn(&Rig);
/// Whether a recorded request, by method and path, is the failure a test armed.
type Failed = dyn Fn(&str, &str) -> bool;

/// The GETs of the data volume an approved grow-and-env reconfigure sends before its rollback reads the volume back. A twin
/// node, armed by `arm` to fail the same way, runs the same change; its rollback's read is the first volume GET after the
/// request `failed` names. The real node passes that many reads, so the read a test then fails is the rollback's.
fn volume_reads_before_rollback(
    key: &common::SkKey,
    arm: impl Fn(&Rig),
    failed: impl Fn(&str, &str) -> bool,
) -> u32 {
    let twin = node_with_data(key, Some("10GiB"));
    twin.template("app", data_template(Some("50GiB"), "two"));
    let proposed = propose(&twin, json!({ "name": "app" })).expect("proposed");
    let vol_path = data_volume_path(&twin, "app");
    arm(&twin);
    let from = twin.fake.requests().len();
    approve_and_run(&twin, key, &proposed).expect_err("the twin fails as armed");
    let requests = &twin.fake.requests()[from..];
    let is_volume_read = |method: &str, path: &str| method == "GET" && path.starts_with(&vol_path);
    let failure = requests
        .iter()
        .position(|r| failed(&r.method, &r.path))
        .expect("the twin met the armed failure");
    let rollback = failure
        + requests[failure..]
            .iter()
            .position(|r| is_volume_read(&r.method, &r.path))
            .expect("the twin's rollback reads the volume back");
    let before = requests[..rollback]
        .iter()
        .filter(|r| is_volume_read(&r.method, &r.path))
        .count();
    u32::try_from(before).expect("a small count")
}

#[test]
fn rollback_with_an_unreadable_volume_read_back_never_claims_the_service_was_not_changed() {
    // The volume grows, then the container write is refused (or the restart fails), and the rollback cannot read the
    // volume back. Whether the disk grew is then unknown: the record keeps its old size, the container settings are put
    // back, and the answer says the volume size could not be verified, never that the service was not changed.
    let key = common::SkKey::from_seed(97);
    let reject_instance = |rig: &Rig| rig.fake.set_reject_patch("/1.0/instances/app");
    let refused_instance_patch =
        |method: &str, path: &str| method == "PATCH" && path.starts_with("/1.0/instances/app?");
    let refuse_start = |rig: &Rig| rig.fake.refuse_start_once(PROJECT, "app");
    let restart =
        |method: &str, path: &str| method == "PUT" && path.starts_with("/1.0/instances/app/state");
    let cases: [(&str, &Arm, &Failed); 2] = [
        (
            "the change was not applied",
            &reject_instance,
            &refused_instance_patch,
        ),
        ("the restart failed", &refuse_start, &restart),
    ];
    for (said, arm, failed) in cases {
        let before = volume_reads_before_rollback(&key, arm, failed);
        let rig = node_with_data(&key, Some("10GiB"));
        rig.template("app", data_template(Some("50GiB"), "two"));
        let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
        let vol_path = data_volume_path(&rig, "app");
        arm(&rig);
        rig.fake.pass_reads(&vol_path, before);
        rig.fake.fail_reads(&vol_path, 1, 500);

        let err = approve_and_run(&rig, &key, &proposed).expect_err("the reconfigure fails");
        let msg = format!("{err:?}");
        assert!(msg.contains(said), "{msg}");
        assert!(
            msg.contains("container settings are as they were")
                && msg.contains("live size could not be read back")
                && msg.contains("could not verify whether the volume grew"),
            "{msg}"
        );
        assert!(!msg.contains("was not changed"), "{msg}");
        assert!(!msg.contains("keeps its new size"), "{msg}");
        // The armed fault met the rollback's read and no other.
        assert_eq!(
            rig.fake
                .requests()
                .iter()
                .filter(|r| r.method == "GET" && r.path.starts_with(&vol_path) && r.status == 500)
                .count(),
            1,
            "{said}"
        );

        // The record is never put ahead of a disk nobody verified. The disk did grow, and reconcile never shrinks it.
        let record = rig.service_config("app");
        assert_eq!(
            record.data.as_ref().and_then(|d| d.size.as_deref()),
            Some("10GiB"),
            "{said}"
        );
        assert_eq!(
            data_volume(&rig, "app")["config"]["size"],
            "50GiB",
            "{said}"
        );
        assert_eq!(
            record.environment.get("MODE").map(String::as_str),
            Some("one"),
            "{said}"
        );
        assert_eq!(
            instance(&rig, "app")["config"]["environment.MODE"],
            "one",
            "{said}"
        );
    }
}

#[test]
fn rollback_whose_record_restore_also_fails_discloses_both_the_record_and_the_unverified_volume_size()
 {
    // The volume grows, the restart fails, the rollback cannot read the volume back, and putting the record back fails too.
    // The answer says both, each on its own: the record could not be put back, and the live data volume size could not be
    // verified. It never claims which record was saved, that the record keeps its old size, or that nothing changed.
    let key = common::SkKey::from_seed(100);
    let refuse_start = |rig: &Rig| rig.fake.refuse_start_once(PROJECT, "app");
    let restart =
        |method: &str, path: &str| method == "PUT" && path.starts_with("/1.0/instances/app/state");
    let before = volume_reads_before_rollback(&key, refuse_start, restart);
    let rig = node_with_data(&key, Some("10GiB"));
    rig.template("app", data_template(Some("50GiB"), "two"));
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    let vol_path = data_volume_path(&rig, "app");
    refuse_start(&rig);
    rig.fake.pass_reads(&vol_path, before);
    // The rollback's read of the volume, then the read the record's restore makes of it.
    rig.fake.fail_reads(&vol_path, 2, 500);

    let err = approve_and_run(&rig, &key, &proposed).expect_err("the reconfigure fails");
    let msg = format!("{err:?}");
    assert!(msg.contains("the restart failed"), "{msg}");
    assert!(
        msg.contains("record could not be put back")
            && msg.contains("service_status shows what it says"),
        "{msg}"
    );
    assert!(
        msg.contains("live size could not be read back")
            && msg.contains("could not verify whether the volume grew"),
        "{msg}"
    );
    for claim in [
        "was not changed",
        "keeps its new size",
        "the record keeps its old size",
        "are as they were",
    ] {
        assert!(!msg.contains(claim), "{claim}: {msg}");
    }
    assert_eq!(
        rig.fake
            .requests()
            .iter()
            .filter(|r| r.method == "GET" && r.path.starts_with(&vol_path) && r.status == 500)
            .count(),
        2,
        "both armed faults were met"
    );
    // The disk did grow, and nothing shrank it.
    assert_eq!(data_volume(&rig, "app")["config"]["size"], "50GiB");
}

/// Applies `config` through the service plugin as [`Rig::apply`] does, and returns the data volume effects its reconcile
/// journalled: what reconcile itself chose to change, before the provider judged it. `journal_list` shows each of them.
fn volume_effects_of_apply(
    rig: &Rig,
    config: &service::ServiceConfig,
) -> Vec<arca_kernel::journal::EffectRecord> {
    use arca_kernel::journal::{Journal, MemJournal};
    use arca_kernel::plugin::{Ctx, Plugin};
    let mut provider = IncusProvider::new(
        rig.fake.socket().into(),
        Family {
            projects: vec![PROJECT.into()],
            scratch: false,
            droidd_projects: vec!["other".into()],
            reserved_cidrs: vec![],
        },
        rig.dir.join("secrets"),
        arca_providers::incus::RetainedSet::empty(),
    )
    .expect("the provider");
    let mut journal = Journal::open(MemJournal::default()).expect("the journal");
    let entry = EntryId(format!("service-{}", config.name));
    Service::apply(
        &mut Ctx::new(
            entry.clone(),
            &Service::manifest(),
            &mut provider,
            &mut journal,
            NOW,
        ),
        config,
    )
    .expect("reconcile succeeds");
    journal
        .live(&entry)
        .into_iter()
        .filter(|record| record.target.kind == IncusKind::Volume)
        .collect()
}

#[test]
fn reconcile_proposes_a_volume_effect_only_when_the_live_volume_is_strictly_smaller() {
    // The provider guards the write itself, so no shrink reaches Incus whatever reconcile asks. Reconcile still decides
    // first: a live volume as large or larger, one whose size it cannot read, or one with no size gets no effect at all, so
    // no needless effect is journalled. Only a live volume strictly smaller than the record gets one, and it grows.
    let key = common::SkKey::from_seed(98);
    let cases: [(Option<&str>, Option<&str>, &str, usize); 5] = [
        (Some("10GiB"), Some("50GiB"), "10GiB", 0),
        (Some("10GiB"), None, "10GiB", 0),
        (Some("10GiB"), Some("53687091200"), "10GiB", 0),
        (None, None, "10GiB", 0),
        (Some("10GiB"), None, "50GiB", 1),
    ];
    for (made, out_of_band, wanted, effects) in cases {
        let case = format!("made {made:?}, out of band {out_of_band:?}, wanted {wanted}");
        let rig = node_with_data(&key, made);
        if let Some(size) = out_of_band {
            resize_volume_out_of_band(&rig, "app", size);
        }
        let live_before = data_volume(&rig, "app")["config"]["size"].clone();
        let mut record = rig.service_config("app");
        record.data.as_mut().expect("data").size = Some(wanted.to_string());

        let proposed = volume_effects_of_apply(&rig, &record);
        assert_eq!(proposed.len(), effects, "{case}: {proposed:?}");
        let live_after = data_volume(&rig, "app")["config"]["size"].clone();
        if effects == 0 {
            assert_eq!(live_after, live_before, "{case}");
        } else {
            assert_eq!(live_after, json!(wanted), "{case}");
        }
    }
}
