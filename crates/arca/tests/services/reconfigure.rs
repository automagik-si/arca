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

pub(super) fn propose(rig: &Rig, args: Value) -> Result<Value, CallError> {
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
pub(super) fn approve_and_run(
    rig: &Rig,
    key: &common::SkKey,
    proposed: &Value,
) -> Result<Value, CallError> {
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

/// Whether the durable boot record says `app`'s running boot may not be its config, as `replica_signals` reads it: while
/// it does, its `kv_cache_usage_pct` is `missing` with `no_trusted_source`.
fn boot_unsettled(rig: &Rig) -> bool {
    arca::boot_unsettled::unsettled(&rig.cfg, &EntryId("service-app".into()))
}

/// An approved reconfigure of `app` to `template`: proposed, approved and run.
fn reconfigure_to(rig: &Rig, key: &common::SkKey, template: Value) -> Result<Value, CallError> {
    rig.template("app", template);
    let proposed = propose(rig, json!({ "name": "app" })).expect("proposed");
    approve_and_run(rig, key, &proposed)
}

/// The GETs of `app`'s instance record Incus answered so far.
pub(super) fn instance_reads(rig: &Rig) -> usize {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    rig.fake
        .requests()
        .iter()
        .filter(|request| request.method == "GET" && request.path.starts_with(&path))
        .count()
}

/// How many reads of `app`'s instance a call made before its read back: `reads` in all, the read back the last of them
/// but for the two that say where `/run` is (`answer["run"]`: the instance, then the same instance fresh), when the
/// answer says it.
pub(super) fn reads_before_read_back(reads: usize, answer: &Value) -> u32 {
    let after = 2 * usize::from(answer.get("run").is_some());
    u32::try_from(reads - 1 - after).expect("a count")
}

/// Astra round 4 #1: a `Ready` container runs. A reconfigure that changes its entrypoint and takes its inference marker
/// from true to false restarts it, and only that restart, read back, settles its boot; one whose restart fails leaves
/// it unsettled.
#[test]
fn a_ready_instance_is_restarted_by_its_reconfigure_and_its_boot_settles_only_then() {
    let key = common::SkKey::from_seed(63);
    let rig = node(&key);
    let mut engine = first_template();
    engine["inference"] = json!(true);
    reconfigure_to(&rig, &key, engine.clone()).expect("to inference");
    assert_eq!(rig.service_config("app").inference, Some(true));
    assert!(!boot_unsettled(&rig), "restarted and read back");

    // Ready, and its restart fails: the new entrypoint and marker are not the boot's.
    rig.fake.set_instance_status(PROJECT, "app", "Ready");
    rig.fake.refuse_start_once(PROJECT, "app");
    let mut plain = engine.clone();
    plain["inference"] = json!(false);
    plain["entrypoint"] = json!(["/usr/bin/app", "serve"]);
    let failed = reconfigure_to(&rig, &key, plain.clone()).expect_err("the restart fails");
    assert!(
        format!("{failed:?}").contains("the restart failed"),
        "{failed:?}"
    );
    assert_eq!(
        rig.fake
            .state_actions(PROJECT, "app")
            .last()
            .map(String::as_str),
        Some("start"),
        "restarted, then started again after the failure"
    );
    assert!(boot_unsettled(&rig), "a failed restart never settles");

    // Ready again, and the restart goes through: restarted, read back, settled.
    rig.fake.set_instance_status(PROJECT, "app", "Ready");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let done = reconfigure_to(&rig, &key, plain).expect("the reconfigure runs");
    assert_eq!(done["restarted"], true, "{done}");
    assert_eq!(done["readBack"]["matches"], true, "{done}");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["restart".to_string()]
    );
    assert_eq!(rig.service_config("app").inference, Some(false));
    assert_eq!(
        instance(&rig, "app")["config"]["oci.entrypoint"],
        "/usr/bin/app serve"
    );
    assert!(!boot_unsettled(&rig));
}

/// An instance that is neither stopped nor live (frozen, starting, stopping, in error) is not reconfigured: nothing is
/// written, and its boot is not marked.
#[test]
fn an_instance_neither_running_nor_stopped_is_not_reconfigured() {
    let key = common::SkKey::from_seed(64);
    let rig = node(&key);
    let mut template = first_template();
    template["env"]["MODE"] = json!("two");
    for status in ["Frozen", "Starting", "Stopping", "Error"] {
        rig.fake.set_instance_status(PROJECT, "app", status);
        let writes = rig.fake.writes().len();
        let refused = reconfigure_to(&rig, &key, template.clone()).expect_err("refused");
        let message = format!("{refused:?}");
        assert!(
            message.contains("neither running nor stopped")
                && message.contains("Nothing was changed"),
            "{message}"
        );
        assert_eq!(rig.fake.writes().len(), writes, "{status}");
        assert_eq!(instance(&rig, "app")["config"]["environment.MODE"], "one");
        assert!(!boot_unsettled(&rig), "{status}");
    }
}

/// Astra round 4 #2: Incus restarts the instance on the new config and the read after it fails. The record and config
/// are put back, but the boot that ran on the new config is not shown to be gone: it stays unsettled until a later
/// verified reconfigure.
#[test]
fn a_restart_incus_finished_before_its_read_failed_leaves_the_boot_unsettled() {
    let key = common::SkKey::from_seed(65);
    let rig = node(&key);
    let mut engine = first_template();
    engine["inference"] = json!(true);
    // The restart ends at Incus, and the instance has exited when it is read after: the restart is not confirmed.
    rig.fake.exit_after_next_start(PROJECT, "app", 0, "exited");
    let failed = reconfigure_to(&rig, &key, engine.clone()).expect_err("unconfirmed");
    assert!(
        format!("{failed:?}").contains("the restart failed"),
        "{failed:?}"
    );
    assert_eq!(rig.service_config("app").inference, Some(false), "put back");
    assert!(boot_unsettled(&rig));
    // A later reconfigure restarted and read back settles it.
    let done = reconfigure_to(&rig, &key, engine).expect("runs");
    assert_eq!(done["readBack"]["matches"], true, "{done}");
    assert!(!boot_unsettled(&rig));
}

/// Astra round 4 #3 and Neon B1: a reconfigure whose final read back fails (or differs) does not settle the boot.
#[test]
fn a_reconfigure_whose_read_back_fails_leaves_the_boot_unsettled() {
    let key = common::SkKey::from_seed(66);
    let rig = node(&key);
    // A reconfigure as it runs: how many times it reads the instance before its read back.
    let mut template = first_template();
    template["env"]["MODE"] = json!("two");
    rig.template("app", template.clone());
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    let before = instance_reads(&rig);
    let done = approve_and_run(&rig, &key, &proposed).expect("runs");
    let reads = reads_before_read_back(instance_reads(&rig) - before, &done);
    assert_eq!(done["readBack"]["matches"], true, "{done}");
    assert!(!boot_unsettled(&rig));
    // The same reconfigure again, with its read back failing.
    template["env"]["MODE"] = json!("three");
    rig.template("app", template);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    let path = format!("/1.0/instances/app?project={PROJECT}");
    rig.fake.pass_reads(&path, reads);
    rig.fake.fail_reads(&path, 1, 500);
    let done = approve_and_run(&rig, &key, &proposed).expect("applied");
    assert_eq!(
        done["readBack"],
        json!({ "matches": false, "differs": ["(the instance could not be read)"] }),
        "{done}"
    );
    assert_eq!(done["restarted"], true, "{done}");
    assert!(
        boot_unsettled(&rig),
        "an unverified read back never settles"
    );
    // Astra round 7 medium: a service that was live, whose final read failed, has a power state not known, whatever
    // it was before: the journal says so.
    let read_back = fs::read_to_string(rig.dir.join("service-updates.jsonl"))
        .expect("the journal")
        .lines()
        .rev()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .find(|line| line["step"] == "read back")
        .expect("a read back");
    assert_eq!(read_back["detail"]["stateUnknown"], true, "{read_back}");
    assert_eq!(
        read_back["detail"]["startedMeanwhile"], false,
        "{read_back}"
    );
    assert_eq!(read_back["detail"]["settled"], false, "{read_back}");
}

/// How many reads of `app`'s instance an approved reconfigure of it makes up to and including its first power read: a
/// frozen instance is refused at that read, so the refused call's reads end there. The instance is left `Frozen`.
fn reads_to_power_read(rig: &Rig, key: &common::SkKey) -> u32 {
    rig.fake.set_instance_status(PROJECT, "app", "Frozen");
    let proposed = propose(rig, json!({ "name": "app" })).expect("proposed");
    let before = instance_reads(rig);
    let refused = approve_and_run(rig, key, &proposed).expect_err("a frozen instance is refused");
    assert!(
        format!("{refused:?}").contains("neither running nor stopped"),
        "{refused:?}"
    );
    u32::try_from(instance_reads(rig) - before).expect("a count")
}

/// Astra round 5 #1: a stopped instance that an ordinary `instance_start` starts after the reconfigure read it stopped
/// and before its write boots the config from before. The write and its read back succeed, but the boot is not the
/// config: the mark stays. One still positively stopped after the write settles.
#[test]
fn a_stopped_instance_started_while_it_is_reconfigured_keeps_its_boot_unsettled() {
    let key = common::SkKey::from_seed(72);
    let rig = node(&key);
    let mut template = first_template();
    template["env"]["MODE"] = json!("two");
    rig.template("app", template.clone());
    let power_read = reads_to_power_read(&rig, &key);
    // Stopped at that read; every read after it (the node's write, the read back) finds it started.
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    rig.fake.started_after_reads(PROJECT, "app", power_read);
    let done = approve_and_run(&rig, &key, &proposed).expect("applied");
    assert_eq!(done["restarted"], false, "found stopped: {done}");
    assert_eq!(done["readBack"]["matches"], true, "{done}");
    assert_eq!(done["running"], true, "{done}");
    assert!(
        done["message"]
            .as_str()
            .expect("a message")
            .contains("started while it was changed"),
        "{done}"
    );
    assert_eq!(instance(&rig, "app")["config"]["environment.MODE"], "two");
    assert!(
        boot_unsettled(&rig),
        "a start between the power read and the write never settles"
    );
    let end = fs::read_to_string(rig.dir.join("service-updates.jsonl"))
        .expect("the journal")
        .lines()
        .rev()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .find(|line| line["step"] == "read back")
        .expect("a read back");
    assert_eq!(end["detail"]["settled"], false, "{end}");

    // Positively stopped before and after the write: the boot is the config from its next start, settled.
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    template["env"]["MODE"] = json!("three");
    let done = reconfigure_to(&rig, &key, template).expect("applied");
    assert_eq!(done["restarted"], false, "{done}");
    assert_eq!(done["running"], false, "{done}");
    assert!(!boot_unsettled(&rig));
}

/// Astra round 6 #1: a write the node reports refused may still have reached Incus, and a stopped instance an ordinary
/// `instance_start` starts meanwhile boots what was there then. The record is put back, but the boot is in doubt: the
/// mark stays. One still positively stopped after the record was put back is as it was before.
#[test]
fn a_refused_reconfigure_of_an_instance_started_meanwhile_keeps_its_boot_unsettled() {
    let key = common::SkKey::from_seed(75);
    let rig = node(&key);
    let mut template = first_template();
    template["env"]["MODE"] = json!("two");
    rig.template("app", template.clone());
    let power_read = reads_to_power_read(&rig, &key);
    // Stopped at that read; every read after it (the node's write, the put back, the read after it) finds it started.
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    rig.fake.set_reject_patch("/1.0/instances/app");
    rig.fake.started_after_reads(PROJECT, "app", power_read);
    let refused = approve_and_run(&rig, &key, &proposed).expect_err("the write is refused");
    let message = format!("{refused:?}");
    assert!(
        message.contains("the change was not applied")
            && message.contains("record is as it was")
            && message.contains("stays marked unsettled"),
        "{message}"
    );
    assert_eq!(
        instance(&rig, "app")["config"]["environment.MODE"],
        "one",
        "the record and the config are as they were"
    );
    assert!(
        boot_unsettled(&rig),
        "a start between the power read and the put back never undoes the mark"
    );

    // On a node of its own, positively stopped before the write and after the record was put back: as it was.
    let key = common::SkKey::from_seed(76);
    let rig = node(&key);
    rig.template("app", template);
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    rig.fake.set_reject_patch("/1.0/instances/app");
    let refused = approve_and_run(&rig, &key, &proposed).expect_err("the write is refused");
    let message = format!("{refused:?}");
    assert!(
        message.contains("the service was not changed") && !message.contains("stays marked"),
        "{message}"
    );
    assert!(!boot_unsettled(&rig));
}

/// Astra round 5 #2: a guest that says it is ready reads `Ready` right after its restart. That restart is confirmed:
/// no rollback, no second start, and the boot settles.
#[test]
fn a_restart_that_reads_back_ready_settles_the_reconfigure_with_no_rollback() {
    let key = common::SkKey::from_seed(73);
    let rig = node(&key);
    rig.fake.ready_after_start(PROJECT, "app");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let mut template = first_template();
    template["env"]["MODE"] = json!("two");
    let done = reconfigure_to(&rig, &key, template).expect("the reconfigure runs");
    assert_eq!(done["reconfigured"], true, "{done}");
    assert_eq!(done["restarted"], true, "{done}");
    assert_eq!(done["running"], true, "{done}");
    assert_eq!(done["readBack"]["matches"], true, "{done}");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["restart".to_string()],
        "one restart, never a rollback's start"
    );
    assert_eq!(instance(&rig, "app")["status"], "Ready");
    assert_eq!(instance(&rig, "app")["config"]["environment.MODE"], "two");
    assert!(!boot_unsettled(&rig));
}

/// Astra round 5 #5: the boot mark is taken before the plan makes any secret. When it cannot be written, the call is
/// refused with nothing written: no secret file, no record, no instance config.
#[test]
fn a_reconfigure_whose_boot_mark_cannot_be_written_makes_no_secret() {
    let key = common::SkKey::from_seed(74);
    let rig = node(&key);
    let mut template = first_template();
    template["secrets"] = json!(["API_KEY", "SESSION_KEY"]);
    template["generate"] = json!({ "API_KEY": "ak_", "SESSION_KEY": "sk_" });
    template["env"]["SESSION"] = json!("{{secret:SESSION_KEY}}");
    rig.template("app", template);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    // A directory where the boot record goes: its replacement cannot be renamed over it.
    fs::create_dir(
        rig.cfg
            .state_dir
            .join(arca::boot_unsettled::BOOT_UNSETTLED_FILE),
    )
    .expect("the directory");
    let writes = rig.fake.writes().len();
    let refused = approve_and_run(&rig, &key, &proposed).expect_err("refused");
    let message = format!("{refused:?}");
    assert!(
        message.contains("could not record that its boot is changing")
            && message.contains("The service was not changed"),
        "{message}"
    );
    assert!(!message.contains("are kept for the next card"), "{message}");
    assert!(
        !rig.cfg
            .state_dir
            .join("secrets/service-app/session-key")
            .exists(),
        "no secret was made"
    );
    assert_eq!(rig.fake.writes().len(), writes, "nothing written to Incus");
    assert!(
        !rig.service_config("app")
            .environment
            .contains_key("SESSION")
    );
    assert!(
        instance(&rig, "app")["config"]
            .get("environment.SESSION")
            .is_none()
    );
}

/// The template `app` as an engine: an inference marker and an entrypoint the first template does not have.
fn engine_with_entrypoint() -> Value {
    let mut engine = first_template();
    engine["inference"] = json!(true);
    engine["entrypoint"] = json!(["/usr/bin/app", "serve"]);
    engine
}

/// Astra round 7 #1: a stopped service whose record named no entrypoint and no inference marker is reconfigured to an
/// entrypoint and the marker. The node's write reaches Incus (the instance takes the new entrypoint) and its outcome is
/// not known, so the write is refused. The record is put back exactly (no entrypoint, the marker false), but the
/// instance still carries the new entrypoint: the boot mark stays, and the answer says the entrypoint was not put back.
#[test]
fn a_refused_reconfigure_that_leaves_a_new_entrypoint_on_the_instance_keeps_its_boot_unsettled() {
    let key = common::SkKey::from_seed(77);
    let rig = node(&key);
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    assert!(rig.service_config("app").entrypoint.is_none());
    assert_ne!(rig.service_config("app").inference, Some(true));
    rig.template("app", engine_with_entrypoint());
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    rig.fake.drop_patch_answer("/1.0/instances/app", true);
    rig.fake.set_operations_unreadable(true);
    let refused = approve_and_run(&rig, &key, &proposed).expect_err("the write is refused");
    rig.fake.set_operations_unreadable(false);
    let message = format!("{refused:?}");
    assert!(
        message.contains("the change was not applied")
            && message.contains("config was not put back as it was")
            && message.contains("oci.entrypoint")
            && message.contains("stays marked unsettled")
            && !message.contains("the service was not changed"),
        "{message}"
    );
    // The record is exactly as before; the instance keeps the entrypoint the refused write put on it.
    assert!(rig.service_config("app").entrypoint.is_none());
    assert_ne!(rig.service_config("app").inference, Some(true));
    assert_eq!(
        instance(&rig, "app")["config"]["oci.entrypoint"],
        "/usr/bin/app serve"
    );
    assert!(
        boot_unsettled(&rig),
        "never undone while the new entrypoint remains"
    );
    let apply = fs::read_to_string(rig.dir.join("service-updates.jsonl"))
        .expect("the journal")
        .lines()
        .rev()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .find(|line| line["step"] == "apply")
        .expect("an apply step");
    assert_eq!(apply["detail"]["configAsBefore"], false, "{apply}");
    assert!(
        apply["detail"]["configDiffers"]
            .as_array()
            .expect("the keys")
            .contains(&json!("oci.entrypoint")),
        "{apply}"
    );
    assert_eq!(apply["detail"]["bootAsBefore"], false, "{apply}");
}

/// Astra round 7 #1: the same change, refused before it reached the instance. The record is put back exactly and the
/// instance's entrypoint is as it was, so the boot is as it was before: the mark goes.
#[test]
fn a_refused_reconfigure_whose_entrypoint_never_landed_is_as_before() {
    let key = common::SkKey::from_seed(78);
    let rig = node(&key);
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    rig.template("app", engine_with_entrypoint());
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    rig.fake.set_reject_patch("/1.0/instances/app");
    let refused = approve_and_run(&rig, &key, &proposed).expect_err("the write is refused");
    let message = format!("{refused:?}");
    assert!(
        message.contains("the service was not changed") && !message.contains("stays marked"),
        "{message}"
    );
    let config = &instance(&rig, "app")["config"];
    assert!(config.get("oci.entrypoint").is_none(), "{config}");
    assert!(config.get("user.arca.entrypoint").is_none(), "{config}");
    assert!(rig.service_config("app").entrypoint.is_none());
    assert_ne!(rig.service_config("app").inference, Some(true));
    assert!(!boot_unsettled(&rig));
}

/// Astra round 7 #3: the reconfigure's restart is refused because the instance was recreated (another uuid under the
/// name). Recovery reads the replacement, tells its state as unknown, and sends it nothing.
#[test]
fn a_reconfigure_restart_refused_for_a_recreated_instance_starts_nothing() {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let state = "/1.0/instances/app/state";
    let mut template = first_template();
    template["env"]["MODE"] = json!("two");
    // A probe of the same reconfigure: how many reads it makes before its restart.
    let key = common::SkKey::from_seed(80);
    let probe = node(&key);
    probe.template("app", template.clone());
    let proposed = propose(&probe, json!({ "name": "app" })).expect("proposed");
    let from = probe.fake.requests().len();
    approve_and_run(&probe, &key, &proposed).expect("runs");
    let all = probe.fake.requests();
    let at = all[from..]
        .iter()
        .position(|request| request.method == "PUT" && request.path.starts_with(state))
        .expect("a restart");
    let reads = all[from..from + at]
        .iter()
        .filter(|request| request.method == "GET" && request.path.starts_with(&path))
        .count();
    let reads = u32::try_from(reads).expect("a count");

    let key = common::SkKey::from_seed(81);
    let rig = node(&key);
    rig.template("app", template);
    let mut replacement = instance(&rig, "app");
    replacement["config"]["volatile.uuid"] = json!("00000000-0000-4000-8000-0000000beef0");
    replacement["status"] = json!("Stopped");
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    // The restart's own read finds the replacement, and so does every read after it.
    rig.fake.pass_reads(&path, reads - 1);
    rig.fake.answer_reads(&path, 10, replacement);
    let failed = approve_and_run(&rig, &key, &proposed).expect_err("the restart is refused");
    let message = format!("{failed:?}");
    assert!(message.contains("the restart failed"), "{message}");
    assert!(message.contains("could not be told"), "{message}");
    assert!(
        rig.fake.state_actions(PROJECT, "app")[before..].is_empty(),
        "no restart and no start reached either instance"
    );
    let restart = fs::read_to_string(rig.dir.join("service-updates.jsonl"))
        .expect("the journal")
        .lines()
        .rev()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .find(|line| line["step"] == "restart")
        .expect("a restart step");
    assert_eq!(restart["detail"]["power"], "unknown", "{restart}");
    assert!(boot_unsettled(&rig));
}

/// Round 8 (Neon #1): a stopped service reconfigured to a change of its environment alone (the inference marker and
/// `MODE`, no entrypoint). The node's write reaches Incus and its outcome is not known, so the write is refused; the
/// record put back to what the node last applied writes nothing to the instance, which keeps the new environment. The
/// whole managed config is read back, not only the entrypoint: the mark stays and the answer names the key that differs.
#[test]
fn a_refused_environment_only_reconfigure_left_on_the_instance_keeps_its_boot_unsettled() {
    let key = common::SkKey::from_seed(120);
    let rig = node(&key);
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    assert_eq!(instance(&rig, "app")["config"]["environment.MODE"], "one");
    let mut template = first_template();
    template["inference"] = json!(true);
    template["env"]["MODE"] = json!("inference");
    rig.template("app", template);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    rig.fake.drop_patch_answer("/1.0/instances/app", true);
    rig.fake.set_operations_unreadable(true);
    let refused = approve_and_run(&rig, &key, &proposed).expect_err("the write is refused");
    rig.fake.set_operations_unreadable(false);
    let message = format!("{refused:?}");
    assert!(
        message.contains("the change was not applied")
            && message.contains("config was not put back as it was")
            && message.contains("environment.MODE")
            && message.contains("stays marked unsettled")
            && !message.contains("the service was not changed"),
        "{message}"
    );
    assert_ne!(rig.service_config("app").inference, Some(true));
    assert_eq!(
        instance(&rig, "app")["config"]["environment.MODE"],
        "inference",
        "the instance keeps the environment the refused write put there"
    );
    assert!(
        boot_unsettled(&rig),
        "never undone while the config differs"
    );
    let apply = journal_step(&rig, "apply");
    assert_eq!(apply["detail"]["configAsBefore"], false, "{apply}");
    assert_eq!(apply["detail"]["bootAsBefore"], false, "{apply}");
    assert!(
        apply["detail"]["configDiffers"]
            .as_array()
            .expect("the keys")
            .contains(&json!("environment.MODE")),
        "{apply}"
    );
}

/// Round 9 (Astra #1): a stopped service reconfigured to a change of its environment. The node's write reaches Incus,
/// which neither answers nor applies it yet, and its operations cannot be read: the intent has no outcome. The record
/// is put back, and the instance read after it still shows the config from before, but the write may land after that
/// read. Its outcome is open, so the boot is never told as unchanged: the mark stays and the answer says so.
#[test]
fn a_refused_reconfigure_whose_write_is_still_open_keeps_its_boot_unsettled() {
    let key = common::SkKey::from_seed(128);
    let rig = node(&key);
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    let mut template = first_template();
    template["inference"] = json!(true);
    template["env"]["MODE"] = json!("inference");
    rig.template("app", template);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    rig.fake.drop_patch_answer("/1.0/instances/app", false);
    rig.fake.set_operations_unreadable(true);
    let refused = approve_and_run(&rig, &key, &proposed).expect_err("the write is refused");
    rig.fake.set_operations_unreadable(false);
    let message = format!("{refused:?}");
    assert!(
        message.contains("the change was not applied")
            && message.contains("outcome is still open")
            && message.contains("stays marked unsettled")
            && !message.contains("the service was not changed"),
        "{message}"
    );
    assert_ne!(rig.service_config("app").inference, Some(true));
    assert_eq!(
        instance(&rig, "app")["config"]["environment.MODE"],
        "one",
        "the read after the put-back still shows the config from before"
    );
    assert!(boot_unsettled(&rig), "never undone while the write is open");
    let apply = journal_step(&rig, "apply");
    assert_eq!(apply["detail"]["intentOpen"], true, "{apply}");
    assert_eq!(apply["detail"]["bootAsBefore"], false, "{apply}");
    assert_eq!(apply["detail"]["configAsBefore"], Value::Null, "{apply}");
    assert_eq!(journal_step(&rig, "end")["detail"]["intentOpen"], true);
}

/// Round 9 (Astra #3), Round 13 (Astra HIGH #2): the reconfigure's restart is taken by Incus, which closes the
/// connection before its answer's head: the reply and the operation's id in it are lost, and Incus shows the instance
/// stopped between the restart's halves. The restart may still be running: no start and no put-back are sent, and the
/// restart is listed as unacknowledged, so the next reconfigure is refused inside the settle window with nothing sent.
#[test]
fn a_reconfigure_restart_whose_reply_is_lost_is_sent_no_start() {
    let key = common::SkKey::from_seed(129);
    let mut rig = node(&key);
    rig.template("app", mode_two());
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    rig.fake.drop_state_answer(PROJECT, "app", "Stopped");
    let patches = instance_patches(&rig);
    let failed = approve_and_run(&rig, &key, &proposed).expect_err("the restart is not confirmed");
    let CallError::Refused { code, message } = &failed else {
        panic!("{failed:?}");
    };
    assert_eq!(code, "update_unsettled", "{message}");
    assert!(message.contains("Nothing was put back"), "{message}");
    assert!(
        message.contains("without rebuilding its root disk"),
        "{message}"
    );
    assert!(
        rig.fake.state_actions(PROJECT, "app")[before..].is_empty(),
        "the lost restart is the only state request: no start"
    );
    assert_eq!(instance_patches(&rig), patches + 1, "no put-back");
    let restart = journal_step(&rig, "restart");
    assert_eq!(restart["detail"]["unfinished"], true, "{restart}");
    assert_eq!(restart["detail"]["opPending"], true, "{restart}");
    assert_eq!(op_pending_kind(&rig), Some("unacknowledged".to_string()));
    assert!(boot_unsettled(&rig));
    let mut again = mode_two();
    again["env"]["MODE"] = json!("three");
    let refused = reconfigure_to(&rig, &key, again).expect_err("refused");
    assert!(
        format!("{refused:?}").contains("its answer was lost"),
        "{refused:?}"
    );
    assert!(rig.fake.state_actions(PROJECT, "app")[before..].is_empty());
    assert_eq!(instance_patches(&rig), patches + 1, "nothing sent over it");

    // Round 14 (Astra HIGH #3): once Incus is idle (the restart done, the settle window passed), the same change
    // proposed again has nothing left to write: it restarts the service, reads it back and settles its boot.
    rig.fake.set_instance_status(PROJECT, "app", "Running");
    rig.handlers = arca::handlers::service_handlers(
        rig.kernel.clone(),
        Arc::new(|| NOW + arca::boot_unsettled::UNACKED_SETTLE_MS),
        rig.cfg.clone(),
    )
    .into_iter()
    .collect();
    let done = reconfigure_to(&rig, &key, mode_two()).expect("restarted and verified");
    assert_eq!(done["changes"], json!({}), "{done}");
    assert_eq!(done["restarted"], true, "{done}");
    assert_eq!(done["running"], true, "{done}");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["restart".to_string()]
    );
    assert_eq!(instance_patches(&rig), patches + 1, "nothing written");
    assert!(!boot_unsettled(&rig), "{done}");
    assert_eq!(op_pending_kind(&rig), None);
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

/// The kind of `app`'s entry in the pending-operation record, when it has one.
fn op_pending_kind(rig: &Rig) -> Option<String> {
    let text = fs::read_to_string(rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE)).ok()?;
    let record: Value = serde_json::from_str(&text).expect("the record");
    record["entries"]["service-app"]["kind"]
        .as_str()
        .map(str::to_string)
}

/// Round 13 (Astra HIGH #2): an operation an update sent to `app` may still be running: it is listed in the pending
/// record (a lost answer, saved now), and later Incus runs an operation on the instance. A standalone reconfigure,
/// approved, is refused under the claim before its first write, in both cases: no PATCH, no restart.
#[test]
fn a_reconfigure_is_refused_over_an_operation_an_update_may_still_run() {
    let key = common::SkKey::from_seed(140);
    let rig = node(&key);
    let path = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);
    fs::write(
        &path,
        json!({
            "version": 2,
            "entries": { "service-app": { "kind": "unacknowledged", "sinceMs": NOW } },
            "unlisted": false
        })
        .to_string(),
    )
    .expect("the pending record");
    fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).expect("0600");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let patches = instance_patches(&rig);
    let record = serde_json::to_value(rig.service_config("app")).expect("the record");
    let refused = reconfigure_to(&rig, &key, mode_two()).expect_err("refused");
    assert!(
        format!("{refused:?}").contains("its answer was lost"),
        "{refused:?}"
    );
    assert!(
        format!("{refused:?}").contains("Nothing was changed"),
        "{refused:?}"
    );

    fs::remove_file(&path).expect("no pending record");
    let operation = rig.fake.hold_operation(&arca_kernel::ownership::ObjectRef {
        kind: arca_kernel::ownership::IncusKind::Instance,
        project: PROJECT.to_string(),
        parent: None,
        name: "app".to_string(),
        uuid: None,
    });
    let refused = reconfigure_to(&rig, &key, mode_two()).expect_err("refused");
    rig.fake.release_operation(&operation);
    assert!(
        format!("{refused:?}").contains("still running an operation"),
        "{refused:?}"
    );
    assert!(rig.fake.state_actions(PROJECT, "app")[before..].is_empty());
    assert_eq!(instance_patches(&rig), patches, "no PATCH");
    assert_eq!(
        serde_json::to_value(rig.service_config("app")).expect("the record"),
        record,
        "the record is as it was"
    );
}

/// Round 10 (Astra #3): a stopped service's first reconfigure changes its environment, and the node's write reaches
/// Incus, which neither answers nor applies it yet: the provider keeps its inverse because it may land later, and the
/// record is put back. A second approved reconfigure then changes only the record's inference marker, which writes
/// nothing to the instance, and its read back still shows the environment from before. The first write may still land,
/// so the second one never settles the boot: the journal says the write is open and the mark stays.
#[test]
fn a_later_reconfigure_that_writes_nothing_never_settles_over_an_earlier_open_write() {
    let key = common::SkKey::from_seed(130);
    let rig = node(&key);
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    rig.template("app", mode_two());
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    rig.fake.drop_patch_answer("/1.0/instances/app", false);
    let refused = approve_and_run(&rig, &key, &proposed).expect_err("the write is refused");
    assert!(
        format!("{refused:?}").contains("outcome is still open"),
        "{refused:?}"
    );
    assert_eq!(journal_step(&rig, "apply")["detail"]["intentOpen"], true);
    assert!(boot_unsettled(&rig));

    let mut template = first_template();
    template["inference"] = json!(true);
    let done = reconfigure_to(&rig, &key, template).expect("the marker is recorded");
    assert_eq!(done["reconfigured"], true, "{done}");
    assert_eq!(rig.service_config("app").inference, Some(true));
    assert!(
        done["message"]
            .as_str()
            .unwrap_or_default()
            .contains("an earlier write's outcome is still open"),
        "{done}"
    );
    let read_back = journal_step(&rig, "read back");
    assert_eq!(read_back["detail"]["intentOpen"], true, "{read_back}");
    assert_eq!(read_back["detail"]["settled"], false, "{read_back}");
    assert!(
        boot_unsettled(&rig),
        "never settled while an earlier write may still land"
    );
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

/// The template `app` with `MODE` moved to `two`: a change of one environment key.
fn mode_two() -> Value {
    let mut template = first_template();
    template["env"]["MODE"] = json!("two");
    template
}

/// On a node of its own (its instance stopped first when `stopped`), an approved reconfigure to [`mode_two`]: how many
/// reads of `app` it makes from its approval on before its final read back, and how many follow that read (the answer's
/// `/run` read).
fn reads_before_the_read_back(seed: u8, stopped: bool) -> (u32, u32) {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let key = common::SkKey::from_seed(seed);
    let probe = node(&key);
    if stopped {
        probe.fake.set_instance_status(PROJECT, "app", "Stopped");
    }
    probe.template("app", mode_two());
    let proposed = propose(&probe, json!({ "name": "app" })).expect("proposed");
    let from = probe.fake.requests().len();
    let done = approve_and_run(&probe, &key, &proposed).expect("runs");
    assert_eq!(done["readBack"]["matches"], true, "{done}");
    let reads = probe.fake.requests()[from..]
        .iter()
        .filter(|request| request.method == "GET" && request.path.starts_with(&path))
        .count();
    // The answer of a service that keeps `/run` in memory reads the instance twice more to say where `/run` is.
    let after = if done.get("run").is_some() { 2 } else { 0 };
    let reads = u32::try_from(reads).expect("a count");
    (reads - 1 - after, after)
}

/// Round 8 (Astra #3): a stopped service reconfigured while another instance is made under its name, stopped too,
/// before the final read back. The read back is bound to the instance the change was made on: the other one tells no
/// power and no config of it, so the reconfigure does not settle and the boot mark stays.
#[test]
fn a_stopped_reconfigure_whose_final_read_finds_another_instance_never_settles() {
    let (before, after) = reads_before_the_read_back(121, true);
    let key = common::SkKey::from_seed(122);
    let rig = node(&key);
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    rig.template("app", mode_two());
    let mut replacement = instance(&rig, "app");
    replacement["config"]["volatile.uuid"] = json!("00000000-0000-4000-8000-0000000beef1");
    replacement["config"]["environment.MODE"] = json!("two");
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    let path = format!("/1.0/instances/app?project={PROJECT}");
    rig.fake.pass_reads(&path, before);
    rig.fake.answer_reads(&path, 1 + after, replacement);
    let done = approve_and_run(&rig, &key, &proposed).expect("the record is written");
    assert_eq!(done["reconfigured"], true, "{done}");
    assert_eq!(done["readBack"]["matches"], false, "{done}");
    assert!(
        done["readBack"]["differs"]
            .as_array()
            .expect("differs")
            .contains(&json!("(the instance under the name is another one)")),
        "{done}"
    );
    assert!(
        boot_unsettled(&rig),
        "another instance never settles the mark"
    );
    let read_back = journal_step(&rig, "read back");
    assert_eq!(read_back["detail"]["settled"], false, "{read_back}");
    assert_eq!(read_back["detail"]["stateUnknown"], true, "{read_back}");
}

/// Round 8 (Neon M1): a running service reconfigured and restarted, whose final read finds it `Starting` with its config
/// as applied. Its power after the restart is not the one claimed: the state is told as unknown, and the reconfigure
/// does not settle, so the boot mark stays.
#[test]
fn a_restarted_reconfigure_whose_final_read_is_starting_never_settles() {
    let (before, after) = reads_before_the_read_back(123, false);
    let key = common::SkKey::from_seed(124);
    let rig = node(&key);
    rig.template("app", mode_two());
    let mut starting = instance(&rig, "app");
    starting["status"] = json!("Starting");
    starting["config"]["environment.MODE"] = json!("two");
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    let path = format!("/1.0/instances/app?project={PROJECT}");
    rig.fake.pass_reads(&path, before);
    rig.fake.answer_reads(&path, 1 + after, starting);
    let done = approve_and_run(&rig, &key, &proposed).expect("restarted");
    assert_eq!(done["restarted"], true, "{done}");
    assert_eq!(done["running"], false, "{done}");
    assert_eq!(done["readBack"]["matches"], true, "{done}");
    assert!(
        done["message"]
            .as_str()
            .expect("a message")
            .contains("not read back running after the restart"),
        "{done}"
    );
    assert!(boot_unsettled(&rig), "a power not confirmed never settles");
    let read_back = journal_step(&rig, "read back");
    assert_eq!(read_back["detail"]["stateUnknown"], true, "{read_back}");
    assert_eq!(read_back["detail"]["settled"], false, "{read_back}");
}

/// Round 8 (Astra #4), Round 13 (Astra HIGH #2): the reconfigure's restart is still running in Incus when Arca's wait
/// on it breaks off, and Incus reports the instance stopped between the restart's halves. A start sent then would be a
/// second one, and a put-back would write the instance under it: nothing more is sent, and the restart is listed as
/// registered.
#[test]
fn an_unfinished_reconfigure_restart_is_sent_no_start() {
    let key = common::SkKey::from_seed(125);
    let rig = node(&key);
    rig.template("app", mode_two());
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    let held = rig.fake.hold_state(PROJECT, "app");
    rig.fake
        .fail_reads(&format!("/1.0/operations/{}", held.as_str()), 1, 500);
    let patches = instance_patches(&rig);
    let failed = approve_and_run(&rig, &key, &proposed).expect_err("the restart is not confirmed");
    let message = format!("{failed:?}");
    assert!(message.contains("update_unsettled"), "{message}");
    assert!(message.contains("Nothing was put back"), "{message}");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["restart".to_string()],
        "no start after the restart"
    );
    assert_eq!(rig.fake.joined_starts(PROJECT, "app"), 0);
    assert_eq!(instance_patches(&rig), patches + 1, "no put-back");
    let restart = journal_step(&rig, "restart");
    assert_eq!(restart["detail"]["unfinished"], true, "{restart}");
    assert_eq!(op_pending_kind(&rig), Some("registered".to_string()));
    assert!(boot_unsettled(&rig));
    rig.fake.release_operation(&held);
}

/// Round 16 (Astra HIGH #4, Neon HIGH #1): the reconfigure's restart fails for sure (Incus fails its start half, so it
/// ends stopped), and the start that brings it back loses its answer. That start may still be running: the reconfigure
/// ends unsettled, journals it unfinished and pending on its restart and end, and advises no second start.
#[test]
fn a_reconfigure_whose_recovery_start_reply_is_lost_ends_unsettled() {
    let key = common::SkKey::from_seed(141);
    let rig = node(&key);
    rig.template("app", mode_two());
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    rig.fake.refuse_start_once(PROJECT, "app");
    rig.fake
        .drop_state_answer_after(PROJECT, "app", "Stopped", 1);
    let failed = approve_and_run(&rig, &key, &proposed).expect_err("the restart fails");
    let CallError::Refused { code, message } = failed else {
        panic!("a refusal was expected, got {failed:?}");
    };
    assert_eq!(code, "update_unsettled", "{message}");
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
    assert_eq!(op_pending_kind(&rig), Some("unacknowledged".to_string()));
    assert!(boot_unsettled(&rig));
}

/// Round 8 (Astra #4, Neon L3): the reconfigure's restart fails at its start half and leaves the service stopped.
/// Recovery starts it: Incus takes the start, and the read that would confirm it answers 500. That says nothing of the
/// start, so the power is told as unknown, never as stopped.
#[test]
fn a_recovery_start_whose_confirming_read_fails_is_unknown_and_never_stopped() {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let reads = |rig: &Rig, from: usize| {
        rig.fake.requests()[from..]
            .iter()
            .filter(|request| request.method == "GET" && request.path.starts_with(&path))
            .count()
    };
    // A probe of the same reconfigure: its restart is refused at its start half and recovery starts it.
    let key = common::SkKey::from_seed(126);
    let probe = node(&key);
    probe.template("app", mode_two());
    let proposed = propose(&probe, json!({ "name": "app" })).expect("proposed");
    probe.fake.refuse_start_once(PROJECT, "app");
    let from = probe.fake.requests().len();
    let failed = approve_and_run(&probe, &key, &proposed).expect_err("the restart fails");
    assert!(
        format!("{failed:?}").contains("The service is running."),
        "{failed:?}"
    );
    assert_eq!(
        journal_step(&probe, "restart")["detail"]["power"],
        "running"
    );
    // Recovery's start is the last state change, and the read confirming it the last read.
    let all = u32::try_from(reads(&probe, from)).expect("a count");

    let key = common::SkKey::from_seed(127);
    let rig = node(&key);
    rig.template("app", mode_two());
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    rig.fake.refuse_start_once(PROJECT, "app");
    let before = rig.fake.state_actions(PROJECT, "app").len();
    rig.fake.pass_reads(&path, all - 1);
    rig.fake.fail_reads(&path, 1, 500);
    let failed = approve_and_run(&rig, &key, &proposed).expect_err("the restart fails");
    let message = format!("{failed:?}");
    assert!(message.contains("could not be told"), "{message}");
    assert!(!message.contains("The service is stopped"), "{message}");
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[before..],
        ["restart".to_string(), "start".to_string()],
        "one recovery start, taken by Incus"
    );
    let restart = journal_step(&rig, "restart");
    assert_eq!(restart["detail"]["power"], "unknown", "{restart}");
    assert!(boot_unsettled(&rig));
}

/// The objects `service-app` holds a write open on, as `service-write-open.json` says; none when there is no file.
fn open_targets(rig: &Rig) -> Vec<String> {
    let path = rig.dir.join(arca::boot_unsettled::WRITE_OPEN_FILE);
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let state: Value = serde_json::from_str(&text).expect("the open-write record");
    state["entries"]["service-app"]
        .as_array()
        .map(|targets| {
            targets
                .iter()
                .map(|target| target.as_str().expect("a target").to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// Writes `service-write-open.json` holding `targets` open for `service-app`, as an earlier call leaves it, and marks
/// the boot unsettled as that call would have.
fn carry(rig: &Rig, targets: &[&str]) {
    let path = rig.dir.join(arca::boot_unsettled::WRITE_OPEN_FILE);
    fs::write(
        &path,
        json!({ "version": 2, "entries": { "service-app": targets }, "unlisted": false })
            .to_string(),
    )
    .expect("the record");
    fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).expect("0600");
    let boot = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    fs::write(
        &boot,
        json!({ "version": 1, "entries": { "service-app": true }, "unlisted": false }).to_string(),
    )
    .expect("the boot record");
    fs::set_permissions(&boot, std::os::unix::fs::PermissionsExt::from_mode(0o600)).expect("0600");
}

/// The instance's own object as the open-write record names it.
fn app_target() -> String {
    format!("instance/{PROJECT}//app")
}

/// The service's network ACL as the provider names it in its effects: in the `default` project, named for the
/// service's project and name.
fn app_acl_target() -> String {
    format!("acl/default//{PROJECT}-svc-app")
}

/// The PATCHes of the service's network ACL sent so far.
fn acl_patches(rig: &Rig) -> usize {
    rig.fake
        .requests()
        .iter()
        .filter(|request| {
            request.method == "PATCH"
                && request
                    .path
                    .starts_with(&format!("/1.0/network-acls/{PROJECT}-svc-app"))
        })
        .count()
}

/// Round 11 (Astra HIGH #1 + Neon HIGH #2): an earlier call left the health port's ACL PATCH open. A later reconfigure
/// that changes only the environment writes the instance alone: its PATCH, landed and converged under the instance's
/// own `If-Match`, says nothing of the ACL, which may still land. The ACL stays open, the boot is not settled, and the
/// answer says an earlier write is still open. Only a write to that same object takes it off.
#[test]
fn an_instance_only_reconfigure_never_settles_over_an_open_acl_write() {
    let key = common::SkKey::from_seed(131);
    let rig = node(&key);
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    let acl = app_acl_target();
    carry(&rig, &[acl.as_str()]);
    let done = reconfigure_to(&rig, &key, mode_two()).expect("reconfigured");
    assert_eq!(instance(&rig, "app")["config"]["environment.MODE"], "two");
    let read_back = journal_step(&rig, "read back");
    assert_eq!(read_back["detail"]["intentOpen"], true, "{read_back}");
    assert_eq!(read_back["detail"]["settled"], false, "{read_back}");
    assert!(
        done["message"]
            .as_str()
            .unwrap_or_default()
            .contains("an earlier write's outcome is still open"),
        "{done}"
    );
    assert!(
        boot_unsettled(&rig),
        "an instance PATCH never clears an open ACL PATCH"
    );
    assert_eq!(open_targets(&rig), vec![acl]);
}

/// Round 11 (Astra HIGH #1 + Neon HIGH #2): an earlier call left a PATCH of the instance open, and one of another
/// object (its ACL). A reconfigure that writes the instance, landed and converged, takes the instance off: its PATCH
/// went under the instance's `If-Match`, so the earlier one can no longer land. The ACL's stays, and with it the mark.
/// With the instance's alone open, the same reconfigure settles the boot.
#[test]
fn a_write_supersedes_only_the_open_write_of_its_own_object() {
    let key = common::SkKey::from_seed(132);
    let rig = node(&key);
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    let acl = app_acl_target();
    carry(&rig, &[acl.as_str(), app_target().as_str()]);
    reconfigure_to(&rig, &key, mode_two()).expect("reconfigured");
    assert_eq!(
        open_targets(&rig),
        vec![acl],
        "the instance's write went, the ACL's stayed"
    );
    assert_eq!(journal_step(&rig, "read back")["detail"]["settled"], false);
    assert!(boot_unsettled(&rig));

    // The instance's own open write alone: the same kind of write supersedes it, and the boot is settled.
    let key = common::SkKey::from_seed(133);
    let rig = node(&key);
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    carry(&rig, &[app_target().as_str()]);
    reconfigure_to(&rig, &key, mode_two()).expect("reconfigured");
    assert!(open_targets(&rig).is_empty(), "{:?}", open_targets(&rig));
    let read_back = journal_step(&rig, "read back");
    assert_eq!(read_back["detail"]["intentOpen"], false, "{read_back}");
    assert_eq!(read_back["detail"]["settled"], true, "{read_back}");
    assert!(!boot_unsettled(&rig));
}

/// Round 12 (Astra HIGH #1): an earlier call left the service's ACL PATCH open. A later reconfigure whose own write
/// PATCHes that same ACL, landed and converged, still does not take it off: Incus 7.6 checks an ACL's ETag before it
/// applies the update and writes the database without it, so the earlier PATCH may still commit after this one. The
/// ACL stays open, the boot is not settled, and the answer says an earlier write is still open.
#[test]
fn a_later_acl_patch_never_settles_over_an_earlier_open_acl_patch() {
    let key = common::SkKey::from_seed(138);
    let rig = node(&key);
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    let acl = app_acl_target();
    carry(&rig, &[acl.as_str()]);
    // The ACL drifted from what the record says: the reconfigure's reconcile PATCHes it back.
    let path = format!("/1.0/network-acls/{PROJECT}-svc-app?project=default");
    let config = rig.get(&path).expect("the service's ACL")["config"].clone();
    rig.edit(
        "PATCH",
        &path,
        json!({
            "config": config,
            "ingress": [{ "action": "allow", "state": "enabled", "source": "198.51.100.9/32" }],
            "egress": [{ "action": "allow", "state": "enabled", "destination": "198.51.100.9/32" }],
        }),
    );
    let before = acl_patches(&rig);
    let done = reconfigure_to(&rig, &key, mode_two()).expect("reconfigured");
    assert!(
        acl_patches(&rig) > before,
        "the reconfigure PATCHed the ACL itself"
    );
    let read_back = journal_step(&rig, "read back");
    assert_eq!(read_back["detail"]["intentOpen"], true, "{read_back}");
    assert_eq!(read_back["detail"]["settled"], false, "{read_back}");
    assert!(
        done["message"]
            .as_str()
            .unwrap_or_default()
            .contains("an earlier write's outcome is still open"),
        "{done}"
    );
    assert!(
        boot_unsettled(&rig),
        "a later ACL PATCH never settles the boot"
    );
    assert_eq!(open_targets(&rig), vec![acl]);
}

/// Round 11 (Astra HIGH #1): a record that cannot be trusted names every object of every entry open (`*`). A write to
/// the instance alone does not take that off: only a later change that rewrote every object of the entry would.
#[test]
fn an_entry_wide_open_record_is_not_taken_off_by_a_write_to_one_object() {
    let key = common::SkKey::from_seed(134);
    let rig = node(&key);
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    carry(&rig, &["*"]);
    reconfigure_to(&rig, &key, mode_two()).expect("reconfigured");
    assert_eq!(open_targets(&rig), vec!["*".to_string()]);
    assert_eq!(
        journal_step(&rig, "read back")["detail"]["intentOpen"],
        true
    );
    assert!(boot_unsettled(&rig));
}

/// Round 11 (Astra HIGH #2 + Neon HIGH #1): a reconfigure whose restart fails puts the record back, and that put-back's
/// PATCH is taken by Incus, which drops its answer. The put-back is a write whose outcome is not known: it is carried
/// to later calls before anything else, so the answer never says the config is as it was, and a retry never settles
/// over it unless it rewrote the instance itself.
#[test]
fn a_failed_restarts_put_back_whose_answer_is_lost_is_carried_open() {
    let key = common::SkKey::from_seed(135);
    let rig = node(&key);
    rig.template("app", mode_two());
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    // The restart ends in Incus's own failure: it runs no more, so the record is put back (a restart that may still
    // run gets no put-back at all).
    rig.fake.hold_state_ending(
        PROJECT,
        "app",
        std::time::Duration::from_millis(20),
        Some("the restart failed"),
    );
    rig.fake
        .drop_patch_answer_after("/1.0/instances/app", false, 1);
    rig.fake.set_operations_unreadable(true);
    let failed = approve_and_run(&rig, &key, &proposed).expect_err("the restart fails");
    rig.fake.set_operations_unreadable(false);
    let message = format!("{failed:?}");
    assert!(message.contains("the restart failed"), "{message}");
    assert!(
        !message.contains("its instance's config are as they were"),
        "{message}"
    );
    let restart = journal_step(&rig, "restart");
    assert_eq!(restart["detail"]["intentOpen"], true, "{restart}");
    assert_eq!(journal_step(&rig, "end")["detail"]["intentOpen"], true);
    assert!(
        open_targets(&rig).contains(&app_target()),
        "{:?}",
        open_targets(&rig)
    );
    assert!(boot_unsettled(&rig));

    // The put-back never landed, so the instance is not what the record says: a retry's apply writes the instance
    // again, under its own `If-Match`, and only that landed and converged write takes the open object off.
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    let patches = |rig: &Rig| {
        rig.fake
            .requests()
            .iter()
            .filter(|request| {
                request.method == "PATCH" && request.path.starts_with("/1.0/instances/app")
            })
            .count()
    };
    let before = patches(&rig);
    let mut template = first_template();
    template["inference"] = json!(true);
    reconfigure_to(&rig, &key, template).expect("the retry runs");
    assert!(
        patches(&rig) > before,
        "the retry wrote the instance itself"
    );
    assert!(
        !open_targets(&rig).contains(&app_target()),
        "{:?}",
        open_targets(&rig)
    );
}

/// Round 11 (Astra HIGH #2 + Neon HIGH #1): a refused reconfigure whose write is still open, on a node whose open-write
/// record cannot be written (a directory where the file goes). The open write's record is saved before anything is
/// put back; since it cannot be, the record is not put back (the kernel keeps the write open), the mark stays, and the
/// answer says the open write's record could not be saved. A later reconfigure never settles over it.
#[test]
fn a_refused_reconfigure_whose_open_record_cannot_be_saved_puts_nothing_back() {
    let key = common::SkKey::from_seed(136);
    let rig = node(&key);
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    let mut template = first_template();
    template["inference"] = json!(true);
    template["env"]["MODE"] = json!("inference");
    rig.template("app", template);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    fs::create_dir(rig.dir.join(arca::boot_unsettled::WRITE_OPEN_FILE)).expect("a directory");
    rig.fake.drop_patch_answer("/1.0/instances/app", false);
    rig.fake.set_operations_unreadable(true);
    let refused = approve_and_run(&rig, &key, &proposed).expect_err("the write is refused");
    rig.fake.set_operations_unreadable(false);
    let message = format!("{refused:?}");
    assert!(
        message.contains("could not save the record of that open write")
            && message.contains("was not put back")
            && message.contains("stays marked unsettled"),
        "{message}"
    );
    let apply = journal_step(&rig, "apply");
    assert_eq!(apply["detail"]["openRecordSaved"], false, "{apply}");
    assert_eq!(apply["detail"]["restored"], false, "{apply}");
    assert_eq!(apply["detail"]["intentOpen"], true, "{apply}");
    assert_eq!(
        rig.service_config("app").inference,
        Some(true),
        "the record keeps the change: nothing was put back"
    );
    assert!(boot_unsettled(&rig));

    // The record still cannot be written: the kernel's open write is saved before anything is proposed, and since it
    // cannot be, the later reconfigure is refused before it proposes anything, and settles nothing.
    let refused = reconfigure_to(&rig, &key, mode_two()).expect_err("nothing is proposed");
    let message = format!("{refused:?}");
    assert!(
        message.contains("could not save the record of that open write")
            && message.contains("nothing was proposed over it"),
        "{message}"
    );
    assert!(boot_unsettled(&rig));
}

/// Round 12 (Astra HIGH #2): as above, the refused reconfigure could not save its open write, so it put nothing back
/// and the kernel keeps the entry unconverged. Once the record can be written again, a retry to the settings the kernel
/// last applied would hit its converged state and send nothing, which would let the kernel list nothing open: the
/// kernel's open objects are saved first, before that proposal, so the retry ends with the write still open and the
/// boot unsettled.
#[test]
fn a_retry_to_the_converged_settings_saves_the_kernels_open_write_before_it_proposes() {
    let key = common::SkKey::from_seed(139);
    let rig = node(&key);
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    let mut template = first_template();
    template["inference"] = json!(true);
    template["env"]["MODE"] = json!("inference");
    rig.template("app", template);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    let record = rig.dir.join(arca::boot_unsettled::WRITE_OPEN_FILE);
    fs::create_dir(&record).expect("a directory");
    rig.fake.drop_patch_answer("/1.0/instances/app", false);
    rig.fake.set_operations_unreadable(true);
    approve_and_run(&rig, &key, &proposed).expect_err("the write is refused");
    rig.fake.set_operations_unreadable(false);
    assert_eq!(
        journal_step(&rig, "apply")["detail"]["openRecordSaved"],
        false
    );
    fs::remove_dir(&record).expect("writable again");
    assert!(open_targets(&rig).is_empty(), "nothing was saved yet");

    // The settings the kernel last applied: the retry's own write sends nothing, and settles nothing.
    let patches = rig
        .fake
        .requests()
        .iter()
        .filter(|request| {
            request.method == "PATCH" && request.path.starts_with("/1.0/instances/app")
        })
        .count();
    let done = reconfigure_to(&rig, &key, first_template()).expect("the retry runs");
    let after = rig
        .fake
        .requests()
        .iter()
        .filter(|request| {
            request.method == "PATCH" && request.path.starts_with("/1.0/instances/app")
        })
        .count();
    assert_eq!(
        after, patches,
        "the kernel's converged settings: nothing sent"
    );
    let saved = open_targets(&rig);
    assert!(
        saved.contains(&app_target()),
        "the kernel's open write was saved first: {saved:?}"
    );
    let read_back = journal_step(&rig, "read back");
    assert_eq!(read_back["detail"]["settled"], false, "{done} {read_back}");
    assert_eq!(
        read_back["detail"]["intentOpen"], true,
        "{done} {read_back}"
    );
    assert!(boot_unsettled(&rig));
}

/// Round 11 (Astra HIGH #3): a root marked as maybe not its record's image stays marked through a reconfigure, which
/// settles the config and the boot it reads back but rebuilds nothing.
#[test]
fn a_reconfigure_never_settles_a_root_in_doubt() {
    let key = common::SkKey::from_seed(137);
    let rig = node(&key);
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    let path = rig.dir.join(arca::boot_unsettled::IMAGE_UNSETTLED_FILE);
    let marked = json!({ "version": 1, "entries": { "service-app": true }, "unlisted": false });
    fs::write(&path, marked.to_string()).expect("the record");
    fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).expect("0600");
    reconfigure_to(&rig, &key, mode_two()).expect("reconfigured");
    assert_eq!(journal_step(&rig, "read back")["detail"]["settled"], true);
    assert_eq!(
        serde_json::from_str::<Value>(&fs::read_to_string(&path).expect("the record"))
            .expect("JSON"),
        marked
    );
}

/// What the boot record says now.
fn boot_record_of(rig: &Rig) -> Value {
    serde_json::from_str(
        &fs::read_to_string(rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE))
            .expect("the boot record"),
    )
    .expect("JSON")
}

/// Incus is confirmed idle, and the operator takes the pending entry off as docs/OPERATING.md says.
fn pending_cleared(rig: &Rig) {
    let pending = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);
    fs::write(
        &pending,
        json!({ "version": 2, "entries": {}, "unlisted": false }).to_string(),
    )
    .expect("the pending record");
    fs::set_permissions(&pending, fs::Permissions::from_mode(0o600)).expect("private");
}

/// Round 17 (Astra HIGH #2): a reconfigure that stops a live service to give it a memory `/run` records the start it
/// owes, bound to its instance, before the stop. Its start loses its answer and leaves it stopped: the next reconfigure
/// (nothing left to write) starts it and checks its health; a service that exits during that check keeps the
/// obligation and its mark, and the one after starts it again and settles it running. Never settled stopped.
#[test]
fn a_reconfigure_stopped_for_a_memory_run_owes_a_start_checked_by_the_next_one() {
    let key = common::SkKey::from_seed(171);
    let rig = node_with_run_on_disk(&key, true);
    let uuid = instance(&rig, "app")["config"]["volatile.uuid"].clone();
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    rig.fake
        .drop_state_answer_after(PROJECT, "app", "Stopped", 1);
    let from = rig.fake.service_requests().len();
    let failed = approve_and_run(&rig, &key, &proposed).expect_err("the start's end is not known");
    assert!(
        format!("{failed:?}").contains("update_unsettled"),
        "{failed:?}"
    );
    assert_eq!(
        states_since(&rig, from),
        vec![json!("stop"), json!("start")]
    );
    assert_eq!(instance(&rig, "app")["status"], "Stopped");
    assert!(boot_unsettled(&rig));
    assert_eq!(
        boot_record_of(&rig)["resume"],
        json!({ "service-app": uuid }),
        "recorded before the stop"
    );
    pending_cleared(&rig);

    // Nothing is left to write: the start it owes is made and checked. It exits during its health check.
    rig.fake.exit_after_next_start(PROJECT, "app", 2, "");
    let again = propose(&rig, json!({ "name": "app" })).expect("an empty-diff card");
    assert_eq!(again["args"]["changes"], json!({}));
    let from = rig.fake.service_requests().len();
    let failed = approve_and_run(&rig, &key, &again).expect_err("it did not stay up");
    assert!(
        format!("{failed:?}").contains("did not come back healthy"),
        "{failed:?}"
    );
    assert_eq!(states_since(&rig, from), vec![json!("start")]);
    let health = journal_step(&rig, "health");
    assert_eq!(health["ok"], false, "{health}");
    assert!(boot_unsettled(&rig));
    assert_eq!(
        boot_record_of(&rig)["resume"],
        json!({ "service-app": uuid }),
        "still owed"
    );

    let again = propose(&rig, json!({ "name": "app" })).expect("an empty-diff card");
    let from = rig.fake.service_requests().len();
    let done = approve_and_run(&rig, &key, &again).expect("started and verified");
    assert_eq!(states_since(&rig, from), vec![json!("start")]);
    assert_eq!(instance(&rig, "app")["status"], "Running");
    assert_eq!(journal_step(&rig, "health")["ok"], true);
    assert!(!boot_unsettled(&rig), "{done}");
    assert!(boot_record_of(&rig).get("resume").is_none());
}

/// Round 17 (Astra HIGH #1): a stopped service whose memory `/run` is not proven (an emptying was refused and left the
/// image's files on its disk) is emptied by a boot-only retry. The owner starts it while the retry looks at `/run`:
/// the retry empties it under the service's power lock, so the start lands after the emptying and Incus mounts a memory
/// `/run`; the emptying never runs against a started guest.
#[test]
fn an_owners_start_during_a_retrys_run_emptying_lands_after_it() {
    let key = common::SkKey::from_seed(172);
    let rig = node_with_run_on_disk(&key, false);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    // One entry is not root's while the reconfigure runs: its emptying is refused and leaves `/run` on the disk.
    rig.fake.set_image_run_owner("/run/motd", 1000);
    let _ = approve_and_run(&rig, &key, &proposed);
    rig.fake.set_image_run_owner("/run/motd", 0);
    assert!(rig.service_config("app").run_tmpfs);
    assert!(
        !rig.fake.run_on_disk(PROJECT, "app").is_empty(),
        "left on the disk"
    );
    assert_eq!(instance(&rig, "app")["status"], "Stopped");
    let boot = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    fs::write(
        &boot,
        json!({ "version": 1, "entries": { "service-app": true }, "unlisted": false }).to_string(),
    )
    .expect("the boot record");
    fs::set_permissions(&boot, fs::Permissions::from_mode(0o600)).expect("private");

    let rig = Arc::new(rig);
    let owner = rig.owner();
    let recovery = |line: &Value| line["step"] == "begin" && line["detail"]["recovery"] == true;
    let begun = rig.journal_count(recovery);
    rig.fake.slow_reads(
        "/1.0/instances/app/files",
        2,
        std::time::Duration::from_millis(1000),
    );
    let retry = {
        let rig = Arc::clone(&rig);
        std::thread::spawn(move || {
            rig.call("service_update", json!({ "name": "app", "digest": DIGEST }))
        })
    };
    rig.until_journal(begun, recovery);
    let started = owner
        .run(
            arca_incus::StateAction::Start,
            PROJECT,
            "app",
            "doctor",
            None,
            NOW,
        )
        .expect("the owner's start");
    let _ = retry.join().expect("the retry");
    assert_eq!(started["changed"], true, "{started}");
    assert_eq!(instance(&rig, "app")["status"], "Running");
    assert!(rig.fake.run_on_disk(PROJECT, "app").is_empty());
    assert!(
        rig.fake.run_in_memory(PROJECT, "app"),
        "started only once /run was emptied"
    );
}

/// Writes `app`'s boot record: marked, and owing a start bound to its instance `uuid`.
fn owing_start(rig: &Rig, uuid: &Value) {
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
    fs::set_permissions(&boot, fs::Permissions::from_mode(0o600)).expect("private");
}

/// Round 18 (Astra HIGH #3): a stopped service owes a start an earlier retry left to make, bound to its instance, and a
/// reconfigure with a real change is approved. The change is applied for its next start, but the obligation and the
/// mark stay: the reconfigure proposed next (nothing left to write) starts it and checks its health, and only that
/// settles it.
#[test]
fn a_changed_reconfigure_of_a_stopped_service_that_owes_a_start_keeps_the_obligation() {
    let key = common::SkKey::from_seed(181);
    let rig = node(&key);
    rig.edit(
        "PUT",
        &format!("/1.0/instances/app/state?project={PROJECT}"),
        json!({ "action": "stop" }),
    );
    let uuid = instance(&rig, "app")["config"]["volatile.uuid"].clone();
    owing_start(&rig, &uuid);
    let from = rig.fake.service_requests().len();
    let done = reconfigure_to(&rig, &key, mode_two()).expect("applied");
    assert_eq!(done["reconfigured"], true, "{done}");
    assert!(states_since(&rig, from).is_empty(), "nothing started here");
    assert_eq!(journal_step(&rig, "read back")["detail"]["settled"], false);
    assert!(boot_unsettled(&rig));
    assert_eq!(
        boot_record_of(&rig)["resume"],
        json!({ "service-app": uuid }),
        "still owed"
    );

    let again = propose(&rig, json!({ "name": "app" })).expect("an empty-diff card");
    assert_eq!(again["args"]["changes"], json!({}));
    let from = rig.fake.service_requests().len();
    approve_and_run(&rig, &key, &again).expect("started and verified");
    assert_eq!(states_since(&rig, from), vec![json!("start")]);
    assert_eq!(journal_step(&rig, "health")["ok"], true);
    assert_eq!(instance(&rig, "app")["status"], "Running");
    assert!(!boot_unsettled(&rig));
    assert!(boot_record_of(&rig).get("resume").is_none());
}

/// Round 18 (Astra HIGH #3): a reconfigure gives a stopped service a memory `/run`, and the emptying of its disk's
/// `/run` is refused (an entry is not root's). The files stay on the disk, so the boot is never settled over them.
#[test]
fn a_changed_reconfigure_whose_run_emptying_is_refused_never_settles() {
    let key = common::SkKey::from_seed(182);
    let rig = node_with_run_on_disk(&key, false);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    rig.fake.set_image_run_owner("/run/motd", 1000);
    let done = approve_and_run(&rig, &key, &proposed).expect("applied");
    assert!(
        !rig.fake.run_on_disk(PROJECT, "app").is_empty(),
        "left on the disk"
    );
    let read_back = journal_step(&rig, "read back");
    assert_eq!(read_back["detail"]["settled"], false, "{done} {read_back}");
    assert_eq!(read_back["detail"]["runEmptied"], false, "{read_back}");
    assert!(boot_unsettled(&rig));
}

/// Round 18 (Astra HIGH #3): a reconfigure stops a live service to give it a memory `/run`, records the start it owes,
/// empties `/run` and starts it. The service exits during its health check: the change stays applied, but the mark and
/// the obligation stay too, so the next reconfigure starts it again and checks it.
#[test]
fn a_changed_reconfigure_whose_started_service_fails_its_health_keeps_the_mark_and_the_obligation()
{
    let key = common::SkKey::from_seed(183);
    let rig = node_with_run_on_disk(&key, true);
    let uuid = instance(&rig, "app")["config"]["volatile.uuid"].clone();
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    rig.fake.exit_after_next_start(PROJECT, "app", 2, "");
    let from = rig.fake.service_requests().len();
    let failed = approve_and_run(&rig, &key, &proposed).expect_err("it did not stay up");
    assert!(
        format!("{failed:?}").contains("did not come back healthy"),
        "{failed:?}"
    );
    assert_eq!(
        states_since(&rig, from),
        vec![json!("stop"), json!("start")]
    );
    assert_eq!(journal_step(&rig, "health")["ok"], false);
    assert!(rig.service_config("app").run_tmpfs, "the change is applied");
    assert!(boot_unsettled(&rig));
    assert_eq!(
        boot_record_of(&rig)["resume"],
        json!({ "service-app": uuid }),
        "still owed"
    );
}

/// Round 19 (Astra HIGH #4): after a first reconfigure of a stopped service persisted `run_tmpfs=true` while Incus
/// refused `/run` emptying (keeping the boot mark), a second unrelated changed reconfigure must NOT assume `/run` is
/// empty or clear the boot mark (nor fabricate `runEmptied: true`). It retries emptying, preserves the boot mark while
/// emptying still fails, and settles with `runEmptied: true` only once disk `/run` is actually emptied.
#[test]
fn a_second_unrelated_reconfigure_keeps_the_boot_mark_until_run_emptying_succeeds() {
    let key = common::SkKey::from_seed(194);
    let rig = node_with_run_on_disk(&key, false);
    // First reconfigure enables runTmpfs=true, but /run/motd is non-root so Incus refuses emptying.
    let first_card = propose(&rig, json!({ "name": "app" })).expect("first card");
    rig.fake.set_image_run_owner("/run/motd", 1000);
    let _ = approve_and_run(&rig, &key, &first_card).expect("first applied");
    assert!(rig.service_config("app").run_tmpfs);
    assert!(!rig.fake.run_on_disk(PROJECT, "app").is_empty());
    assert!(boot_unsettled(&rig));

    // Second, unrelated reconfigure (MODE=two, runTmpfs already true) while /run/motd is still non-root.
    let second = reconfigure_to(&rig, &key, mode_two()).expect("second applied");
    assert_eq!(second["reconfigured"], true, "{second}");
    assert!(
        !rig.fake.run_on_disk(PROJECT, "app").is_empty(),
        "files still on disk"
    );
    let read_back = journal_step(&rig, "read back");
    assert_eq!(
        read_back["detail"]["settled"], false,
        "must not settle while /run still has files on disk: {read_back}"
    );
    assert_eq!(
        read_back["detail"]["runEmptied"], false,
        "must not claim runEmptied=true when emptying failed: {read_back}"
    );
    assert!(boot_unsettled(&rig), "boot mark must stay retained");

    // Once the ownership obstruction is fixed, a third unrelated change empties /run and settles honestly.
    rig.fake.set_image_run_owner("/run/motd", 0);
    let mut mode_three = first_template();
    mode_three["env"]["MODE"] = json!("three");
    let third = reconfigure_to(&rig, &key, mode_three).expect("third applied");
    assert_eq!(third["reconfigured"], true, "{third}");
    assert!(
        rig.fake.run_on_disk(PROJECT, "app").is_empty(),
        "disk /run emptied"
    );
    let read_back = journal_step(&rig, "read back");
    assert_eq!(read_back["detail"]["settled"], true, "{read_back}");
    assert_eq!(read_back["detail"]["runEmptied"], true, "{read_back}");
    assert!(!boot_unsettled(&rig), "boot mark cleared once emptied");
}

/// Round 20 (Astra #4): on a live service that ALREADY has a proven memory-backed `/run`, an existing boot mark
/// (`doubted_before == true`), and NO owed `resume` start, an unrelated environment edit MUST pass a health check
/// before discharging the boot mark (`mark.settle()`); if health fails, the boot mark MUST remain intact, and only
/// clears once health succeeds!
#[test]
fn a_changed_reconfigure_on_doubted_live_service_with_proven_memory_run_requires_health_before_settling()
 {
    use std::os::unix::fs::PermissionsExt;

    let key = common::SkKey::from_seed(204);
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
    rig.handlers = arca::handlers::service_handlers_updating(
        rig.kernel.clone(),
        Arc::new(|| NOW),
        rig.cfg.clone(),
        None,
        arca::handlers::UpdateOptions {
            probe: Arc::new(|_, _, _, _, _| true),
            pace: std::time::Duration::from_millis(10),
        },
    )
    .into_iter()
    .collect();
    let mut tmpl = first_template();
    rig.template("app", tmpl.clone());
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create");
    rig.allow_low_level();
    // Prove memory-backed `/run` is already active on the live service, and mark its boot in doubt with NO resume!
    assert!(rig.service_config("app").run_tmpfs);
    assert!(rig.fake.run_in_memory(PROJECT, "app"));
    let boot_path = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    fs::write(
        &boot_path,
        json!({ "version": 1, "entries": { "service-app": true }, "unlisted": false }).to_string(),
    )
    .expect("boot mark");
    fs::set_permissions(&boot_path, fs::Permissions::from_mode(0o600)).expect("0600");
    assert!(boot_unsettled(&rig));

    // Unrelated environment edit while health check FAILS: `exit_after_next_start(..., 3, "")` keeps the instance
    // Running through restart confirm (read #1) and the would-be final read (read #2 if health check is skipped!),
    // then exits on read #3 inside `stays_running` so skipping health check erroneously settles while checking health
    // fails promptly (~20ms) and preserves the boot mark!
    tmpl["env"]["MODE"] = json!("two");
    rig.template("app", tmpl.clone());
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    rig.fake.exit_after_next_start(PROJECT, "app", 3, "");
    let err = approve_and_run(&rig, &key, &proposed)
        .expect_err("reconfigure on doubted live service must fail when health check fails");
    assert!(
        format!("{err:?}").contains("did not come back healthy"),
        "{err:?}"
    );
    assert_eq!(journal_step(&rig, "health")["ok"], false);
    assert!(
        boot_unsettled(&rig),
        "boot mark must NOT be cleared when health check fails"
    );

    // Bring service back up; once health check SUCCEEDS, a subsequent edit settles the boot mark honestly!
    rig.fake.set_instance_status(PROJECT, "app", "Running");
    tmpl["env"]["MODE"] = json!("three");
    tmpl["health"] = json!({ "port": 8080, "httpPath": "/healthz" });
    rig.template("app", tmpl);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");
    let done =
        approve_and_run(&rig, &key, &proposed).expect("reconfigure settles once health succeeds");
    assert_eq!(done["reconfigured"], true, "{done}");
    assert_eq!(journal_step(&rig, "health")["ok"], true);
    let read_back = journal_step(&rig, "read back");
    assert_eq!(read_back["detail"]["settled"], true, "{read_back}");
    assert!(
        !boot_unsettled(&rig),
        "boot mark must clear once health succeeds"
    );
}

/// Round 21 (Astra #5c, Fix 4a): when the live Incus instance and its `InFlight` pending marker agree on UUID B
/// while the kernel still holds UUID A, a changed reconfigure MUST verify live identity against the kernel BEFORE
/// evaluating stale-marker clearing — refusing as not the instance Arca created AND leaving UUID B's `InFlight`
/// marker and `opUuid` completely untouched!
#[test]
fn reconfigure_identity_refusal_keeps_live_incarnations_pending_marker() {
    let key = common::SkKey::from_seed(214);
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
    let mut tmpl = first_template();
    rig.template("app", tmpl.clone());
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create");
    rig.allow_low_level();

    // Prepare a changed reconfigure card while kernel still holds original UUID A.
    tmpl["env"]["MODE"] = json!("two");
    rig.template("app", tmpl);
    let proposed = propose(&rig, json!({ "name": "app" })).expect("proposed");

    // Live Incus instance and its InFlight pending marker both agree on UUID B ("replacement-for-review").
    let live_b = "replacement-for-review";
    rig.fake
        .set_instance_config(PROJECT, "app", "volatile.uuid", live_b);
    let pending_path = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);
    let expected_pending = json!({
        "version": 2,
        "entries": { "service-app": { "kind": "inFlight" } },
        "opUuids": { "service-app": live_b },
        "unlisted": false
    });
    fs::write(&pending_path, expected_pending.to_string()).expect("pending file");
    fs::set_permissions(&pending_path, fs::Permissions::from_mode(0o600)).expect("0600");

    let err = approve_and_run(&rig, &key, &proposed)
        .expect_err("reconfigure must refuse when live Incus UUID differs from kernel UUID");
    assert!(
        format!("{err:?}").contains("its instance is not the one Arca created for it"),
        "{err:?}"
    );
    let after: Value =
        serde_json::from_str(&fs::read_to_string(&pending_path).expect("read pending"))
            .expect("json");
    assert_eq!(
        after, expected_pending,
        "reconfigure identity refusal MUST preserve the live incarnation's InFlight marker and opUuid"
    );
}
