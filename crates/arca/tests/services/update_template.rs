//! `service_update` with `withTemplate`: the new image and what the service's CURRENT template says go in with one
//! owner card and one restart, and a rollback puts back both. Every value is synthetic.
use super::*;

#[test]
fn container_options_template_update_and_rollback_keep_the_creation_settings() {
    for healthy in [true, false] {
        let key = common::SkKey::from_seed(81);
        let up = Arc::new(AtomicBool::new(healthy));
        let rig = bare_node(&up, Some(&key));
        let mut template = first();
        template["portIsolation"] = json!(true);
        template["rootSize"] = json!("30GiB");
        rig.template("app", template);
        rig.call(
            "service_create",
            json!({ "name": "app", "template": "app" }),
        )
        .expect("created");
        let devices = instance(&rig)["devices"].clone();
        assert_eq!(devices["eth0"]["security.port_isolation"], "true");
        assert_eq!(devices["root"]["size"], "30GiB");
        rig.template("app", second());
        let proposed = propose_update(&rig, with_template()).expect("proposed");
        let result = approve(&rig, &key, &proposed);
        if healthy {
            result.expect("updated");
        } else {
            assert_eq!(refusal_words(result).0, "rolled_back");
        }
        assert_eq!(instance(&rig)["devices"], devices);
        let record = serde_json::to_value(rig.service_config("app")).unwrap();
        assert_eq!(record["portIsolation"], true);
        assert_eq!(record["rootSize"], "30GiB");
    }
}

/// The shell-form start command of the second template, quotes and `$HOME` in it, as an operator writes it.
const SHELL_SCRIPT: &str =
    "unset APP_PATH; cd \"$HOME\"; exec /opt/app/bin/app serve --no-active-app --port 8080";

/// The template `app` is made from first: one plain value and no entrypoint, so the image's own runs.
fn first() -> Value {
    let mut template = app_template();
    template["env"] = json!({ "MODE": "one" });
    template
}

/// The template as it says later: a shell-form entrypoint and a new environment value.
fn second() -> Value {
    let mut template = first();
    template["env"] = json!({ "MODE": "one", "APP_CONTROL_DATABASE": "app" });
    template["entrypoint"] = json!(["/bin/sh", "-ec", SHELL_SCRIPT]);
    template
}

/// A node whose owner holds `key`, with `app` made from [`first`] and running, the health check answering as `up` says.
/// `snapshots` lets the project take a snapshot, which no project Arca makes does.
fn node(up: &Arc<AtomicBool>, key: &common::SkKey, snapshots: bool) -> Rig {
    let rig = bare_node(up, Some(key));
    rig.template("app", first());
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create");
    if snapshots {
        let path = format!("/1.0/projects/{PROJECT}");
        let mut config = rig.get(&path).expect("the project")["config"].clone();
        config["restricted.snapshots"] = json!("allow");
        rig.edit("PATCH", &path, json!({ "config": config }));
    }
    rig
}

/// Each approval in these tests is signed with a nonce of its own.
static NONCE: AtomicU64 = AtomicU64::new(0x7100);

/// The owner approves `proposed` and the approved action runs through the node's own handlers.
fn approve(rig: &Rig, key: &common::SkKey, proposed: &Value) -> Result<Value, CallError> {
    let id = proposed["id"].as_str().expect("an id");
    let statement = arca::handlers::action_statement(
        "node1",
        id,
        "service_update",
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

fn with_template() -> Value {
    json!({ "name": "app", "digest": NEW, "withTemplate": true, "timeoutSeconds": 1 })
}

fn config(rig: &Rig) -> Value {
    instance(rig)["config"].clone()
}

fn row<'a>(details: &'a Value, label: &str) -> Option<&'a str> {
    details
        .as_array()
        .expect("details")
        .iter()
        .find(|row| row["label"] == label)
        .and_then(|row| row["value"].as_str())
}

/// The script inside a shell entrypoint as Incus will run it: the third argument Incus splits `oci.entrypoint` into,
/// decoded from the one word Arca makes of it.
fn script_of(entrypoint: &str) -> String {
    use base64::Engine as _;
    let args = arca_incus::oci_entrypoint_args(entrypoint).expect("Incus splits it");
    assert_eq!(args[..2], ["/bin/sh", "-ec"], "{args:?}");
    let word = &args[2];
    let encoded = word
        .split_once("echo${IFS}")
        .and_then(|(_, rest)| rest.split_once("|base64"))
        .map(|(encoded, _)| encoded)
        .unwrap_or_else(|| panic!("an encoded script: {word}"));
    String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("base64"),
    )
    .expect("utf-8")
}

#[test]
fn one_card_moves_the_image_and_the_template_from_no_entrypoint_to_a_shell_one_with_one_restart() {
    let key = common::SkKey::from_seed(81);
    let up = Arc::new(AtomicBool::new(true));
    let rig = node(&up, &key, false);
    assert!(
        config(&rig).get("oci.entrypoint").is_none(),
        "the image's own runs"
    );
    rig.template("app", second());

    let proposed = propose_update(&rig, with_template()).expect("proposed");
    // The card binds the digest and the template's difference, both shown.
    let changes = &proposed["args"]["changes"];
    assert_eq!(
        changes["environment"],
        json!([{ "key": "APP_CONTROL_DATABASE", "value": "app", "change": "added" }]),
        "{proposed}"
    );
    assert_eq!(changes["entrypoint"]["from"], "the image's own");
    let details = &proposed["details"];
    assert_eq!(row(details, "Digest"), Some(NEW));
    assert_eq!(row(details, "Env APP_CONTROL_DATABASE"), Some("added: app"));
    assert!(row(details, "Entrypoint").is_some(), "{details}");
    assert_eq!(
        row(details, "Template changes"),
        Some("environment value 1 added; its entrypoint")
    );
    let summary = proposed["summary"].as_str().expect("a summary");
    assert!(summary.contains("one restart"), "{summary}");

    let actions = rig.fake.state_actions(PROJECT, "app").len();
    let done = approve(&rig, &key, &proposed).expect("runs");
    assert_eq!(done["updated"], true, "{done}");
    assert_eq!(done["readBack"]["matches"], true, "{done}");
    assert_eq!(&done["changes"], changes);

    // One interruption: one stop before the rebuild and one start after it, and no restart.
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[actions..],
        ["stop", "start"]
    );
    assert_eq!(rig.fake.rebuilds(PROJECT, "app"), vec!["registry"]);

    // The instance runs the new image with the template's environment and its shell-form entrypoint, byte for byte.
    let after = config(&rig);
    assert_eq!(instance(&rig)["status"], "Running");
    assert_eq!(after["environment.APP_CONTROL_DATABASE"], "app");
    assert_eq!(after["environment.MODE"], "one");
    let entrypoint = after["oci.entrypoint"].as_str().expect("an entrypoint");
    assert_eq!(script_of(entrypoint), SHELL_SCRIPT);
    let record = rig.service_config("app");
    assert_eq!(record.entrypoint.as_deref(), Some(entrypoint));
    assert_eq!(alias_of_record(&rig), format!("app@{NEW}"));

    let steps: Vec<String> = journal(&rig).into_iter().map(|(step, _)| step).collect();
    assert_eq!(
        steps,
        [
            "begin",
            "stop",
            "rebuild",
            "apply",
            "empty /run",
            "start",
            "health",
            "record",
            "read back",
            "end"
        ]
    );
    // Nothing is left to do: a reconcile writes nothing more.
    let writes = rig.fake.writes().len();
    rig.apply(&rig.service_config("app")).expect("reconcile");
    assert_eq!(rig.fake.writes().len(), writes);
}

#[test]
fn a_failed_health_check_puts_back_the_old_root_and_no_entrypoint_exactly() {
    for snapshots in [false, true] {
        let key = common::SkKey::from_seed(82);
        let up = Arc::new(AtomicBool::new(false));
        let rig = node(&up, &key, snapshots);
        let before = rig.service_config("app");
        let old_alias = alias_of_record(&rig);
        let old_config = config(&rig);
        rig.template("app", second());
        let proposed = propose_update(&rig, with_template()).expect("proposed");

        let actions = rig.fake.state_actions(PROJECT, "app").len();
        let (code, message) = refusal_words(approve(&rig, &key, &proposed));
        assert_eq!(code, "rolled_back", "{message}");
        assert!(message.contains("health check"), "{message}");
        assert!(
            message.contains("its old settings are back in its record and its instance's config"),
            "{message}"
        );

        assert_eq!(
            rig.fake.rebuilds(PROJECT, "app"),
            vec!["registry", "registry"]
        );
        assert!(rig.fake.restores(PROJECT, "app").is_empty());
        // The old record, exactly: no entrypoint, the old environment, the old digest.
        let record = rig.service_config("app");
        assert_eq!(record.entrypoint, None);
        assert_eq!(record.environment, before.environment);
        assert_eq!(record.ports, before.ports);
        assert_eq!(alias_of_record(&rig), old_alias);
        // And the old config on the instance: the template's entrypoint and its new value are gone, so the image's own
        // command runs again.
        let after = config(&rig);
        assert!(after.get("oci.entrypoint").is_none(), "{after}");
        assert!(after.get(service::ENTRYPOINT_KEY).is_none(), "{after}");
        assert!(
            after.get("environment.APP_CONTROL_DATABASE").is_none(),
            "{after}"
        );
        assert_eq!(after["environment.MODE"], old_config["environment.MODE"]);
        assert_eq!(instance(&rig)["status"], "Running");
        // The new version was started once, then the old one: two starts, no restart.
        assert_eq!(
            rig.fake.state_actions(PROJECT, "app")[actions..],
            ["stop", "start", "stop", "start"]
        );
        let steps = journal(&rig);
        assert!(steps.contains(&("put back".to_string(), true)), "{steps:?}");
    }
}

#[test]
fn an_exec_form_entrypoint_moves_to_the_shell_form_and_a_rollback_puts_the_exec_form_back() {
    let key = common::SkKey::from_seed(83);
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_node(&up, Some(&key));
    let mut exec = first();
    exec["entrypoint"] = json!(["/opt/app/bin/app", "serve", "--port", "8080"]);
    rig.template("app", exec);
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create");
    let old = config(&rig)["oci.entrypoint"]
        .as_str()
        .expect("the exec form")
        .to_string();
    assert_eq!(old, "/opt/app/bin/app serve --port 8080");
    let mut shell = second();
    shell["env"] = json!({ "MODE": "one" });
    rig.template("app", shell);

    // A failed health check first: the exec form comes back on the record and on the instance.
    up.store(false, Ordering::SeqCst);
    let proposed = propose_update(&rig, with_template()).expect("proposed");
    assert_eq!(
        proposed["args"]["changes"]["entrypoint"]["from"],
        old.as_str()
    );
    let (code, message) = refusal_words(approve(&rig, &key, &proposed));
    assert_eq!(code, "rolled_back", "{message}");
    assert_eq!(config(&rig)["oci.entrypoint"], old.as_str());
    assert_eq!(
        rig.service_config("app").entrypoint.as_deref(),
        Some(old.as_str())
    );

    // Then the same card made again, healthy: the shell form, byte for byte.
    up.store(true, Ordering::SeqCst);
    let proposed = propose_update(&rig, with_template()).expect("proposed again");
    let done = approve(&rig, &key, &proposed).expect("runs");
    assert_eq!(done["readBack"]["matches"], true, "{done}");
    let entrypoint = config(&rig)["oci.entrypoint"]
        .as_str()
        .expect("an entrypoint")
        .to_string();
    assert_eq!(script_of(&entrypoint), SHELL_SCRIPT);
}

#[test]
fn the_card_binds_the_template_difference_and_an_edit_after_proposing_needs_a_new_card() {
    let key = common::SkKey::from_seed(84);
    let up = Arc::new(AtomicBool::new(true));
    let rig = node(&up, &key, false);
    rig.template("app", second());
    let proposed = propose_update(&rig, with_template()).expect("proposed");

    // What a caller sends as changes is never kept: the node works them out.
    let mut forged = with_template();
    forged["changes"] = json!({ "environment": [] });
    let again = propose_update(&rig, forged).expect("proposed with forged changes");
    assert_eq!(again["args"]["changes"], proposed["args"]["changes"]);
    assert_eq!(again["argsDigest"], proposed["argsDigest"]);

    // The template changes after the card was made: another difference is another digest, and the old card's run
    // changes nothing.
    let mut third = second();
    third["env"]["APP_CONTROL_DATABASE"] = json!("other");
    rig.template("app", third);
    let moved = propose_update(&rig, with_template()).expect("proposed after the edit");
    assert_ne!(moved["argsDigest"], proposed["argsDigest"]);
    let before = config(&rig);
    let actions = rig.fake.state_actions(PROJECT, "app").len();
    let (_, message) = refusal_words(approve(&rig, &key, &proposed));
    assert!(
        message.contains("changed since the owner's card was made")
            && message.ends_with("Nothing was changed"),
        "{message}"
    );
    assert!(rig.fake.rebuilds(PROJECT, "app").is_empty());
    assert_eq!(rig.fake.state_actions(PROJECT, "app").len(), actions);
    assert_eq!(config(&rig), before);

    // A different start command alone is a different card too.
    let mut fourth = second();
    fourth["entrypoint"] = json!(["/bin/sh", "-ec", format!("{SHELL_SCRIPT} --verbose")]);
    rig.template("app", fourth);
    let other = propose_update(&rig, with_template()).expect("proposed");
    assert_ne!(other["argsDigest"], moved["argsDigest"]);
}

#[test]
fn what_service_reconfigure_would_refuse_is_refused_in_words_and_changes_nothing() {
    let key = common::SkKey::from_seed(85);
    let up = Arc::new(AtomicBool::new(true));
    let rig = node(&up, &key, false);
    rig.template("app", second());
    let before = config(&rig);

    // Only an approved card runs it.
    let (_, message) = refusal_words(update(&rig, with_template()));
    assert!(
        message.contains("only from a card the owner approved")
            && message.ends_with("Nothing was changed"),
        "{message}"
    );
    // A template that is now a virtual machine's.
    let mut vm = second();
    vm["kind"] = json!("vm");
    vm["vm"] = json!({ "cpu": 1, "memory": "1GiB", "disk": "8GiB" });
    rig.template("app", vm);
    if let Ok(proposed) = propose_update(&rig, with_template()) {
        panic!("a card for a virtual machine's template: {proposed}");
    }
    rig.template("app", second());
    // Not with follow or noNewPrivileges, and not without a digest.
    for (args, word) in [
        (
            json!({ "name": "app", "follow": true, "withTemplate": true }),
            "withTemplate",
        ),
        (
            json!({ "name": "app", "digest": NEW, "withTemplate": true, "noNewPrivileges": true }),
            "noNewPrivileges",
        ),
        (
            json!({ "name": "app", "withTemplate": true }),
            "withTemplate",
        ),
        (
            json!({ "name": "app", "digest": NEW, "withTemplate": "yes" }),
            "withTemplate",
        ),
    ] {
        match propose_update(&rig, args.clone()) {
            Err(CallError::Invalid(why)) => assert!(why.contains(word), "{args}: {why}"),
            other => panic!("{args}: {other:?}"),
        }
    }
    // A direct call that states changes without the flag; a proposal drops what a caller sent there.
    match update(&rig, json!({ "name": "app", "digest": NEW, "changes": {} })) {
        Err(CallError::Invalid(why)) => assert!(why.starts_with("changes:"), "{why}"),
        other => panic!("{other:?}"),
    }
    // The digest the service runs: there is no image to go in with.
    let (_, message) = refusal_words(propose_update(
        &rig,
        json!({ "name": "app", "digest": DIGEST, "withTemplate": true }),
    ));
    assert!(message.contains("service_reconfigure"), "{message}");
    assert!(rig.fake.rebuilds(PROJECT, "app").is_empty());
    assert_eq!(config(&rig), before);
}

#[test]
fn without_the_flag_an_update_keeps_the_record_and_answers_as_before() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    let before = rig.service_config("app");
    let mut changed = app_template();
    changed["env"] = json!({ "NEW_KEY": "x" });
    changed["entrypoint"] = json!(["/bin/sh", "-ec", SHELL_SCRIPT]);
    rig.template("app", changed);

    let actions = rig.fake.state_actions(PROJECT, "app").len();
    let done = update(&rig, json!({ "name": "app", "digest": NEW })).expect("update");
    let mut keys: Vec<&str> = done
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    // As before, and `run`, which every service that keeps `/run` in memory answers.
    assert_eq!(
        keys,
        ["digest", "message", "run", "service", "snapshot", "updated"]
    );
    assert_eq!(done["run"], "memory", "{done}");
    let after = rig.service_config("app");
    assert_eq!(after.environment, before.environment);
    assert_eq!(after.entrypoint, before.entrypoint);
    assert!(config(&rig).get("oci.entrypoint").is_none());
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[actions..],
        ["stop", "start"]
    );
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
}

/// The template of a service reached at its address on `droidd`, one of `ports`: no lan proxy.
fn direct(ports: [u16; 2], droidd: u16) -> Value {
    let mut template = first();
    template.as_object_mut().expect("an object").remove("lan");
    template["ports"] = json!(ports);
    template["droiddPort"] = json!(droidd);
    template
}

#[test]
fn the_health_check_looks_at_the_port_the_template_moves_the_service_to_never_the_old_one() {
    // The first port was the droidd port, so the old version was probed there. The template moves the first port to
    // one the node's firewall does not open to it: the new version is checked by staying running, never at 8080.
    let key = common::SkKey::from_seed(87);
    let up = Arc::new(AtomicBool::new(true));
    let mut rig = bare_node(&up, Some(&key));
    rig.template("app", direct([8080, 9090], 8080));
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create");
    let probed = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&probed);
    handlers_with(
        &mut rig,
        Arc::new(|| NOW),
        Arc::new(move |_, port, _, _, _| {
            log.lock().unwrap().push(port);
            port == 9090
        }),
    );
    let mut moved = direct([9090, 8080], 8080);
    moved["entrypoint"] = json!(["/bin/sh", "-ec", SHELL_SCRIPT]);
    rig.template("app", moved);
    let proposed = propose_update(
        &rig,
        json!({ "name": "app", "digest": NEW, "withTemplate": true }),
    )
    .expect("proposed");
    assert!(
        proposed["args"]["changes"].get("ports").is_some(),
        "{proposed}"
    );
    let done = approve(&rig, &key, &proposed).expect("the new version runs");
    assert_eq!(done["updated"], true, "{done}");
    assert!(
        done["message"]
            .as_str()
            .unwrap()
            .contains("kept running for 10 s")
    );
    assert!(probed.lock().unwrap().is_empty(), "{:?}", probed.lock());
    assert_eq!(rig.service_config("app").ports, vec![9090, 8080]);

    // The other way round: the first port the template moves to is the droidd port, so the new version is probed
    // there, at the service's own address, where it now listens.
    let key = common::SkKey::from_seed(88);
    let mut rig = bare_node(&up, Some(&key));
    rig.template("app", direct([8080, 9090], 9090));
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create");
    let probed = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&probed);
    handlers_with(
        &mut rig,
        Arc::new(|| NOW),
        Arc::new(move |address, port, forwarded, _, _| {
            log.lock()
                .unwrap()
                .push((address.to_string(), port, forwarded));
            port == 9090
        }),
    );
    rig.template("app", direct([9090, 8080], 9090));
    let proposed = propose_update(&rig, with_template()).expect("proposed");
    approve(&rig, &key, &proposed).expect("the new version answers on 9090");
    let seen = probed.lock().unwrap().clone();
    assert!(!seen.is_empty(), "the new version was probed");
    let address = rig.service_config("app").ipv4;
    assert!(
        seen.iter()
            .all(|probe| *probe == (address.clone(), 9090, false)),
        "{seen:?}"
    );
}

#[test]
fn a_secret_set_while_the_update_runs_leaves_the_template_unwritten_and_the_rollback_keeps_that_record()
 {
    let key = common::SkKey::from_seed(89);
    let up = Arc::new(AtomicBool::new(true));
    let mut rig = bare_node(&up, Some(&key));
    let mut with_secret = first();
    with_secret["secrets"] = json!(["TOKEN"]);
    rig.template("app", with_secret);
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create");
    let mut later = second();
    later["secrets"] = json!(["TOKEN"]);
    rig.template("app", later);

    // The node's clock is the test's hook: when the update journal's last line is its stop, the operator sets the
    // secret, once, while the instance is stopped and before the template's settings are written.
    let journal_file = rig.dir.join("service-updates.jsonl");
    let setter: Arc<std::sync::OnceLock<Arc<dyn ToolHandler>>> =
        Arc::new(std::sync::OnceLock::new());
    let fired = Arc::new(AtomicBool::new(false));
    let clock = {
        let setter = Arc::clone(&setter);
        let fired = Arc::clone(&fired);
        Arc::new(move || {
            let stopped = fs::read_to_string(&journal_file)
                .ok()
                .and_then(|text| text.lines().last().map(str::to_string))
                .and_then(|line| serde_json::from_str::<Value>(&line).ok())
                .is_some_and(|line| line["step"] == "stop");
            if stopped && !fired.swap(true, Ordering::SeqCst) {
                setter
                    .get()
                    .expect("the handlers")
                    .call(
                        json!({ "name": "app", "key": "TOKEN", "value": "set-meanwhile" }),
                        &Caller {
                            token_id: "operator".into(),
                            scope: Scope::Operator,
                            tools: None,
                            limits: Default::default(),
                        },
                    )
                    .expect("the secret is set meanwhile");
            }
            NOW
        })
    };
    handlers_with(&mut rig, clock, Arc::new(|_, _, _, _, _| true));
    assert!(
        setter
            .set(Arc::clone(&rig.handlers["service_secret_set"]))
            .is_ok()
    );
    let proposed = propose_update(&rig, with_template()).expect("proposed");
    let actions = rig.fake.state_actions(PROJECT, "app").len();
    let (code, message) = refusal_words(approve(&rig, &key, &proposed));
    assert!(fired.load(Ordering::SeqCst), "the hook ran");
    assert_eq!(code, "rolled_back", "{message}");
    assert!(
        message.contains("a link or a secret was set meanwhile"),
        "{message}"
    );
    assert!(
        !message.contains("its old settings are back"),
        "nothing was written, so nothing was put back: {message}"
    );

    // The record is the one the operator left: the secret stays, and none of the template's settings went in.
    let record = rig.service_config("app");
    assert!(
        record.secret_refs.contains_key("TOKEN"),
        "{:?}",
        record.secret_refs
    );
    assert_eq!(record.entrypoint, None);
    assert!(!record.environment.contains_key("APP_CONTROL_DATABASE"));
    let after = config(&rig);
    assert!(after.get("oci.entrypoint").is_none(), "{after}");
    assert!(after.get(service::ENTRYPOINT_KEY).is_none(), "{after}");
    // The old version runs again from its own digest, with one stop and one start: no second restart.
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[actions..],
        ["stop", "start"]
    );
    let steps = journal(&rig);
    assert!(steps.contains(&("apply".to_string(), false)), "{steps:?}");
    assert!(
        !steps.iter().any(|(step, _)| step == "put back"),
        "{steps:?}"
    );
}

/// PATCHes the instance's config as an operator would with Incus, outside Arca.
fn patch_instance(rig: &Rig, add: Value) {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let mut config = rig.get(&path).expect("the instance")["config"].clone();
    for (key, value) in add.as_object().expect("an object") {
        config[key] = value.clone();
    }
    rig.edit("PATCH", &path, json!({ "config": config }));
}

#[test]
fn an_operator_entrypoint_on_a_service_whose_record_names_none_is_never_taken_off() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    assert_eq!(rig.service_config("app").entrypoint, None);
    patch_instance(&rig, json!({ "oci.entrypoint": "/opt/own serve" }));
    rig.apply(&rig.service_config("app")).expect("reconcile");
    let after = config(&rig);
    assert_eq!(after["oci.entrypoint"], "/opt/own serve", "{after}");
    assert!(after.get(service::ENTRYPOINT_KEY).is_none(), "{after}");
}

#[test]
fn a_marked_entrypoint_an_operator_changed_since_is_left_and_only_the_mark_goes() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    patch_instance(
        &rig,
        json!({ "oci.entrypoint": "/opt/changed serve", service::ENTRYPOINT_KEY: "/opt/arca wrote" }),
    );
    rig.apply(&rig.service_config("app")).expect("reconcile");
    let after = config(&rig);
    assert_eq!(after["oci.entrypoint"], "/opt/changed serve", "{after}");
    assert!(after.get(service::ENTRYPOINT_KEY).is_none(), "{after}");
}

#[test]
fn a_marked_entrypoint_still_as_written_goes_when_the_record_names_none() {
    let up = Arc::new(AtomicBool::new(true));
    let rig = rig(&up);
    patch_instance(
        &rig,
        json!({ "oci.entrypoint": "/opt/arca wrote", service::ENTRYPOINT_KEY: "/opt/arca wrote" }),
    );
    rig.apply(&rig.service_config("app")).expect("reconcile");
    let after = config(&rig);
    assert!(after.get("oci.entrypoint").is_none(), "{after}");
    assert!(after.get(service::ENTRYPOINT_KEY).is_none(), "{after}");
}

/// A service made before Arca kept `/run` in memory (its template then said `runTmpfs: false`, so its image's `/run` is
/// on its disk), whose template now says nothing of it: the withTemplate card carries the `/run` row, and the one
/// restart of the update empties the new root's `/run` after the template's record goes in, so it starts with a memory
/// `/run`, as a reconfigure gives it.
#[test]
fn an_older_service_gets_a_memory_run_with_its_new_image_in_the_one_restart() {
    let key = common::SkKey::from_seed(88);
    let up = Arc::new(AtomicBool::new(true));
    let rig = bare_node(&up, Some(&key));
    rig.fake
        .set_image_run(&["/run/lock/", "/run/lock/.keep", "/run/motd"]);
    let mut before = first();
    before["runTmpfs"] = json!(false);
    rig.template("app", before);
    rig.call(
        "service_create",
        json!({ "name": "app", "template": "app" }),
    )
    .expect("create");
    assert!(!rig.service_config("app").run_tmpfs);
    assert!(!rig.fake.run_in_memory(PROJECT, "app"));
    assert!(config(&rig).get(service::RUN_TMPFS_KEY).is_none());
    rig.template("app", first());

    let proposed = propose_update(&rig, with_template()).expect("proposed");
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
    assert_eq!(row(details, "Template changes"), Some("its /run"));

    let actions = rig.fake.state_actions(PROJECT, "app").len();
    let done = approve(&rig, &key, &proposed).expect("runs");
    assert_eq!(done["updated"], true, "{done}");
    assert_eq!(done["run"], "memory", "{done}");
    assert!(done.get("runNote").is_none(), "{done}");
    assert_eq!(done["readBack"]["matches"], true, "{done}");
    // One stop and one start: the new root's /run was emptied between them, so the start mounted a memory /run.
    assert_eq!(
        rig.fake.state_actions(PROJECT, "app")[actions..],
        ["stop", "start"]
    );
    assert_eq!(rig.fake.rebuilds(PROJECT, "app"), vec!["registry"]);
    assert!(rig.fake.run_on_disk(PROJECT, "app").is_empty());
    assert!(rig.fake.run_in_memory(PROJECT, "app"));
    assert_eq!(config(&rig)[service::RUN_TMPFS_KEY], "true");
    assert!(rig.service_config("app").run_tmpfs);
    assert_eq!(alias_of_record(&rig), format!("app@{NEW}"));

    let steps: Vec<String> = journal(&rig).into_iter().map(|(step, _)| step).collect();
    let at = |name: &str| {
        steps
            .iter()
            .position(|step| step == name)
            .unwrap_or_else(|| panic!("{name} in {steps:?}"))
    };
    assert!(at("rebuild") < at("apply"), "{steps:?}");
    assert!(at("apply") < at("empty /run"), "{steps:?}");
    assert!(at("empty /run") < at("start"), "{steps:?}");
    assert!(journal(&rig).contains(&("empty /run".to_string(), true)));

    // Nothing is left to do: a reconcile writes nothing more.
    let writes = rig.fake.writes().len();
    rig.apply(&rig.service_config("app")).expect("reconcile");
    assert_eq!(rig.fake.writes().len(), writes);
}

/// The same older service, whose withTemplate update fails its health check: the rollback puts back the old record
/// (`runTmpfs: false`) and the old root, and leaves that root's `/run` as the image has it. Only the new version's root
/// was emptied, so the old version starts with `/run` on its disk, as it ran before the update.
#[test]
fn a_rollback_of_an_older_service_leaves_the_old_roots_run_on_its_disk() {
    for snapshots in [false, true] {
        let key = common::SkKey::from_seed(89);
        let up = Arc::new(AtomicBool::new(false));
        let rig = bare_node(&up, Some(&key));
        rig.fake
            .set_image_run(&["/run/lock/", "/run/lock/.keep", "/run/motd"]);
        let mut before = first();
        before["runTmpfs"] = json!(false);
        rig.template("app", before);
        rig.call(
            "service_create",
            json!({ "name": "app", "template": "app" }),
        )
        .expect("create");
        if snapshots {
            let path = format!("/1.0/projects/{PROJECT}");
            let mut config = rig.get(&path).expect("the project")["config"].clone();
            config["restricted.snapshots"] = json!("allow");
            rig.edit("PATCH", &path, json!({ "config": config }));
        }
        rig.template("app", first());
        let proposed = propose_update(&rig, with_template()).expect("proposed");
        assert_eq!(
            proposed["args"]["changes"],
            json!({ "runTmpfs": { "from": false, "to": true } }),
            "{proposed}"
        );

        let (code, message) = refusal_words(approve(&rig, &key, &proposed));
        assert_eq!(code, "rolled_back", "{message}");
        assert!(message.contains("health check"), "{message}");
        assert_eq!(
            rig.fake.rebuilds(PROJECT, "app"),
            vec!["registry", "registry"]
        );
        assert!(rig.fake.restores(PROJECT, "app").is_empty());

        // The old record and config: no memory /run, and its root keeps what the image ships in /run.
        assert!(!rig.service_config("app").run_tmpfs);
        assert!(config(&rig).get(service::RUN_TMPFS_KEY).is_none());
        assert_eq!(instance(&rig)["status"], "Running");
        assert!(
            !rig.fake.run_on_disk(PROJECT, "app").is_empty(),
            "snapshots {snapshots}"
        );
        assert!(!rig.fake.run_in_memory(PROJECT, "app"));

        // The new root was emptied before its start; nothing was emptied after the old root came back.
        let steps: Vec<String> = journal(&rig).into_iter().map(|(step, _)| step).collect();
        let back = steps
            .iter()
            .position(|step| step == "rebuild back")
            .unwrap_or_else(|| panic!("the old root in {steps:?}"));
        let emptied: Vec<usize> = steps
            .iter()
            .enumerate()
            .filter(|(_, step)| *step == "empty /run")
            .map(|(at, _)| at)
            .collect();
        assert_eq!(emptied.len(), 1, "{steps:?}");
        assert!(emptied[0] < back, "{steps:?}");
    }
}

#[test]
fn an_update_with_its_template_shows_and_records_the_inference_marker_each_way() {
    // (the record's marker before, or `None` for a record made before it was kept; the template's marker after)
    for (seed, held, to) in [
        (91, Some(false), true),
        (92, Some(true), false),
        (93, None, false),
    ] {
        let key = common::SkKey::from_seed(seed);
        let up = Arc::new(AtomicBool::new(true));
        let rig = bare_node(&up, Some(&key));
        let mut template = first();
        template["inference"] = json!(held.unwrap_or(false));
        rig.template("app", template);
        rig.call(
            "service_create",
            json!({ "name": "app", "template": "app" }),
        )
        .expect("create");
        if held.is_none() {
            rig.forget_inference("app");
        }
        let mut template = second();
        template["inference"] = json!(to);
        rig.template("app", template);
        let proposed = propose_update(&rig, with_template()).expect("proposed");
        assert_eq!(
            proposed["args"]["changes"]["inference"],
            json!({ "from": held, "to": to }),
            "{proposed}"
        );
        let mut args = proposed["args"].clone();
        args["approval"] = json!("a one-shot grant");
        let verb = arca_api::verb("service_update").expect("a published verb");
        arca_api::conforms(&(verb.params)(), &args)
            .unwrap_or_else(|why| panic!("service_update args do not conform: {why}: {args}"));
        let details = &proposed["details"];
        let words = row(details, "Inference engine").expect("an inference row");
        assert!(words.contains("KV-cache"), "{words}");
        assert!(
            row(details, "Template changes")
                .expect("a count")
                .contains("whether it is an inference engine"),
            "{details}"
        );
        let done = approve(&rig, &key, &proposed).expect("runs");
        assert_eq!(done["updated"], true, "{done}");
        assert_eq!(
            done["changes"]["inference"],
            json!({ "from": held, "to": to })
        );
        assert_eq!(rig.service_config("app").inference, Some(to), "{seed}");
    }
}

/// Astra round 4 #3 and Neon B1: an update with its template whose final read back fails does not settle the service's
/// boot; one read back as applied does.
#[test]
fn an_update_with_its_template_settles_the_boot_only_when_its_config_reads_back() {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let reads = |rig: &Rig| {
        rig.fake
            .requests()
            .iter()
            .filter(|request| request.method == "GET" && request.path.starts_with(&path))
            .count()
    };
    let unsettled =
        |rig: &Rig| arca::boot_unsettled::unsettled(&rig.cfg, &EntryId("service-app".into()));
    // As it runs: how many times it reads the instance before its read back, which matches.
    let key = common::SkKey::from_seed(94);
    let up = Arc::new(AtomicBool::new(true));
    let rig = node(&up, &key, false);
    rig.template("app", second());
    let proposed = propose_update(&rig, with_template()).expect("proposed");
    let before = reads(&rig);
    let done = approve(&rig, &key, &proposed).expect("updated");
    assert_eq!(done["readBack"]["matches"], true, "{done}");
    assert!(
        !unsettled(&rig),
        "started on its config, read back as applied"
    );
    let count = super::super::reconfigure::reads_before_read_back(reads(&rig) - before, &done);
    // The same update on a node of its own, its read back failing.
    let key = common::SkKey::from_seed(95);
    let rig = node(&up, &key, false);
    rig.template("app", second());
    let proposed = propose_update(&rig, with_template()).expect("proposed");
    rig.fake.pass_reads(&path, count);
    rig.fake.fail_reads(&path, 1, 500);
    let done = approve(&rig, &key, &proposed).expect("updated");
    // Round 14 (Astra HIGH #7): a final read that failed is told as such, never as config drift at a pseudo-key.
    assert_eq!(
        done["readBack"],
        json!({ "matches": false, "differs": [] }),
        "{done}"
    );
    let message = done["message"].as_str().unwrap_or_default();
    assert!(message.contains("could not be read"), "{message}");
    assert!(!message.contains("differs"), "{message}");
    assert!(unsettled(&rig), "an unverified read back never settles");
}

/// Astra round 5 #5: an update with its template takes the boot mark before it makes the template's secrets. When the
/// mark cannot be written, the update is refused with nothing written: no secret file, no stop, no rebuild.
#[test]
fn an_update_with_its_template_whose_boot_mark_cannot_be_written_makes_no_secret() {
    let key = common::SkKey::from_seed(96);
    let up = Arc::new(AtomicBool::new(true));
    let rig = node(&up, &key, false);
    let mut template = second();
    template["secrets"] = json!(["SESSION_KEY"]);
    template["generate"] = json!({ "SESSION_KEY": "sk_" });
    template["env"]["SESSION"] = json!("{{secret:SESSION_KEY}}");
    rig.template("app", template);
    let proposed = propose_update(&rig, with_template()).expect("proposed");
    // A directory where the boot record goes: its replacement cannot be renamed over it.
    fs::create_dir(
        rig.cfg
            .state_dir
            .join(arca::boot_unsettled::BOOT_UNSETTLED_FILE),
    )
    .expect("the directory");
    let actions = rig.fake.state_actions(PROJECT, "app").len();
    let refused = approve(&rig, &key, &proposed).expect_err("refused");
    let message = format!("{refused:?}");
    assert!(
        message.contains("could not record that its boot is changing")
            && message.contains("Nothing was changed"),
        "{message}"
    );
    assert!(
        !rig.cfg
            .state_dir
            .join("secrets/service-app/session-key")
            .exists(),
        "no secret was made"
    );
    assert_eq!(rig.fake.state_actions(PROJECT, "app").len(), actions);
    assert!(rig.fake.rebuilds(PROJECT, "app").is_empty());
    assert!(
        !rig.service_config("app")
            .environment
            .contains_key("SESSION")
    );
    assert_eq!(instance(&rig)["status"], "Running");
}

/// Round 8 (Astra #2): a service whose record names no entrypoint runs one its operator set on the instance. An update
/// with the template that names one fails its health check, and the rollback puts the record back exactly, which takes
/// the template's marked entrypoint off the instance but cannot give back the operator's. The entrypoint is read back
/// against the one the instance had before the update: it differs, so the boot mark stays and the answer says so, never
/// that the old entrypoint is back.
#[test]
fn a_rollback_that_cannot_give_back_an_operators_entrypoint_keeps_the_boot_unsettled() {
    let key = common::SkKey::from_seed(130);
    let up = Arc::new(AtomicBool::new(false));
    let rig = node(&up, &key, false);
    assert_eq!(rig.service_config("app").entrypoint, None);
    patch_instance(&rig, json!({ "oci.entrypoint": "/opt/own serve" }));
    rig.template("app", second());
    let proposed = propose_update(&rig, with_template()).expect("proposed");
    let (code, message) = refusal_words(approve(&rig, &key, &proposed));
    assert_eq!(code, "rolled_back", "{message}");
    assert!(
        message.contains("entrypoint is not the one it had before the update")
            && message.contains("oci.entrypoint")
            && message.contains("stays marked unsettled")
            && !message.contains("its entrypoint among them"),
        "{message}"
    );
    assert_eq!(rig.service_config("app").entrypoint, None);
    assert_ne!(
        config(&rig).get("oci.entrypoint"),
        Some(&json!("/opt/own serve")),
        "the operator's entrypoint is not back"
    );
    assert!(
        arca::boot_unsettled::unsettled(&rig.cfg, &EntryId("service-app".into())),
        "never undone while the entrypoint differs"
    );
    let end = fs::read_to_string(rig.dir.join("service-updates.jsonl"))
        .expect("the journal")
        .lines()
        .rev()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .find(|line| line["step"] == "end")
        .expect("an end");
    assert_eq!(end["detail"]["entrypointAsBefore"], false, "{end}");
    assert_eq!(end["detail"]["sameInstance"], true, "{end}");
}

/// Round 9 (Astra #2, Neon #1): an update with the template whose change is its environment alone (the inference marker
/// and `MODE`). The template's write reaches Incus and is applied there, but its answer is lost and its operations cannot
/// be read: its outcome is not known, so it is refused. The old record put back to what the node last applied writes
/// nothing to the instance, and the old root rebuilt keeps the instance's config, so the new environment stays. The
/// rollback reads back the whole managed config, not only the entrypoint: it differs at `environment.MODE`, so the boot
/// mark stays, and the answer never says the old settings are back on the instance or that the old version runs again.
#[test]
fn a_rollback_whose_refused_template_environment_stays_on_the_instance_keeps_the_boot_unsettled() {
    let key = common::SkKey::from_seed(131);
    let up = Arc::new(AtomicBool::new(true));
    let rig = node(&up, &key, false);
    assert_eq!(config(&rig)["environment.MODE"], "one");
    let mut template = first();
    template["inference"] = json!(true);
    template["env"]["MODE"] = json!("inference");
    rig.template("app", template);
    let proposed = propose_update(&rig, with_template()).expect("proposed");
    rig.fake.drop_patch_answer("/1.0/instances/app", true);
    rig.fake.set_operations_unreadable(true);
    let result = approve(&rig, &key, &proposed);
    rig.fake.set_operations_unreadable(false);
    let (code, message) = refusal_words(result);
    assert_eq!(code, "rolled_back", "{message}");
    assert!(
        message.contains("environment.MODE")
            && message.contains("stays marked unsettled")
            && !message.contains("its instance's config, its entrypoint among them")
            && !message.contains("running again"),
        "{message}"
    );
    assert_eq!(
        config(&rig)["environment.MODE"],
        "inference",
        "the instance keeps the environment the refused write put there"
    );
    assert_ne!(rig.service_config("app").inference, Some(true));
    assert!(
        arca::boot_unsettled::unsettled(&rig.cfg, &EntryId("service-app".into())),
        "never undone while the config differs"
    );
    let end = fs::read_to_string(rig.dir.join("service-updates.jsonl"))
        .expect("the journal")
        .lines()
        .rev()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .find(|line| line["step"] == "end")
        .expect("an end");
    assert_eq!(end["detail"]["configAsBefore"], false, "{end}");
    assert!(
        end["detail"]["configDiffers"]
            .as_array()
            .expect("the keys")
            .contains(&json!("environment.MODE")),
        "{end}"
    );
    assert_eq!(end["detail"]["intentOpen"], true, "{end}");
    assert_eq!(end["detail"]["sameInstance"], true, "{end}");
}

/// Round 11 (Astra HIGH #3): a card `withTemplate` for the digest the record names is refused while the root is known
/// to run it, and made while the root is in doubt: the run then rebuilds the image, which the template goes in with.
#[test]
fn a_template_card_for_the_record_digest_is_made_while_the_root_is_in_doubt() {
    let key = common::SkKey::from_seed(86);
    let up = Arc::new(AtomicBool::new(true));
    let rig = node(&up, &key, false);
    rig.template("app", second());
    let same =
        json!({ "name": "app", "digest": DIGEST, "withTemplate": true, "timeoutSeconds": 1 });
    let refused = propose_update(&rig, same.clone()).expect_err("nothing to ride on");
    assert!(
        format!("{refused:?}").contains("already runs this digest"),
        "{refused:?}"
    );
    let path = rig.dir.join(arca::boot_unsettled::IMAGE_UNSETTLED_FILE);
    fs::write(
        &path,
        json!({ "version": 1, "entries": { "service-app": true }, "unlisted": false }).to_string(),
    )
    .expect("the record");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("0600");
    let proposed = propose_update(&rig, same).expect("a card while the root is in doubt");
    let rebuilt = rig.fake.rebuilds(PROJECT, "app").len();
    let done = approve(&rig, &key, &proposed).expect("it runs");
    assert_eq!(done["updated"], true, "{done}");
    assert_eq!(rig.fake.rebuilds(PROJECT, "app").len(), rebuilt + 1);
}

/// Round 12 (Astra HIGH #4): an update with its template is rebuilt, started and healthy, and its record names the
/// new image, but its final read finds another instance under the name. The root is not confirmed to be the new image:
/// its mark stays with the boot's, and the answer never says the service runs the digest.
/// Fails unless `done` is a `service_update` result as the published schema says it.
fn conforms_to_the_update_result(done: &Value) {
    let verb = arca_api::verb("service_update").expect("a published verb");
    arca_api::conforms(&(verb.result)(), done)
        .unwrap_or_else(|why| panic!("the service_update result does not conform: {why}: {done}"));
}

#[test]
fn an_update_with_its_template_whose_final_read_sees_a_replacement_keeps_both_marks() {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let reads = |rig: &Rig| {
        rig.fake
            .requests()
            .iter()
            .filter(|request| request.method == "GET" && request.path.starts_with(&path))
            .count()
    };
    let entry = EntryId("service-app".into());
    // As it runs: how many times it reads the instance before its final read.
    let key = common::SkKey::from_seed(97);
    let up = Arc::new(AtomicBool::new(true));
    let rig = node(&up, &key, false);
    rig.template("app", second());
    let proposed = propose_update(&rig, with_template()).expect("proposed");
    let before = reads(&rig);
    let done = approve(&rig, &key, &proposed).expect("updated");
    assert_eq!(done["imageConfirmed"], true, "{done}");
    // Round 16 (Astra HIGH #8): the answer is the published result, whose properties are closed.
    conforms_to_the_update_result(&done);
    let count = super::super::reconfigure::reads_before_read_back(reads(&rig) - before, &done);

    // The same update on a node of its own, its final read answered by a replacement.
    let key = common::SkKey::from_seed(98);
    let rig = node(&up, &key, false);
    rig.template("app", second());
    let proposed = propose_update(&rig, with_template()).expect("proposed");
    let mut replacement = instance(&rig);
    replacement["config"]["volatile.uuid"] = json!("00000000-0000-4000-8000-0000000beef1");
    rig.fake.pass_reads(&path, count);
    rig.fake.answer_reads(&path, 1, replacement);
    let done = approve(&rig, &key, &proposed).expect("answered");
    let message = done["message"].as_str().unwrap_or_default();
    assert_eq!(done["imageConfirmed"], false, "{done}");
    assert!(
        !message.contains(&format!("runs {NEW}")),
        "never claims the digest: {message}"
    );
    assert!(message.contains("not confirmed to run"), "{message}");
    // Round 15 (Astra H7 note): the replacement's power is not the service's.
    assert_eq!(done["running"], Value::Null, "{done}");
    conforms_to_the_update_result(&done);
    let image = fs::read_to_string(rig.dir.join(arca::boot_unsettled::IMAGE_UNSETTLED_FILE))
        .expect("the root's record");
    assert_eq!(
        serde_json::from_str::<Value>(&image).expect("JSON")["entries"]["service-app"],
        true,
        "the root stays in doubt: {image}"
    );
    assert!(
        arca::boot_unsettled::unsettled(&rig.cfg, &entry),
        "the boot stays in doubt"
    );
    let end = fs::read_to_string(rig.dir.join("service-updates.jsonl"))
        .expect("the journal")
        .lines()
        .rev()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .find(|line| line["step"] == "end")
        .expect("an end");
    assert_eq!(end["detail"]["imageSettled"], false, "{end}");
    assert_eq!(end["detail"]["settled"], false, "{end}");
    assert_eq!(end["detail"]["sameInstance"], false, "{end}");
}

/// Round 12 (Astra MEDIUM #2), Round 15 (Astra HIGH #7, Neon MEDIUM #2): a card `withTemplate` for the record's digest
/// is decided as the run decides it. Only a root in doubt is rebuilt for the image it names, so only then is the card
/// made, and it runs; a write the kernel holds open (or a boot in doubt) with a settled root makes the run restart the
/// service and refuse a template, so the card is refused too, and an approved card is refused once the root settled.
#[test]
fn a_template_card_for_the_record_digest_is_made_only_while_its_root_is_in_doubt() {
    let key = common::SkKey::from_seed(99);
    let up = Arc::new(AtomicBool::new(true));
    let rig = node(&up, &key, false);
    rig.template("app", second());
    let same =
        json!({ "name": "app", "digest": DIGEST, "withTemplate": true, "timeoutSeconds": 1 });
    let refused = propose_update(&rig, same.clone()).expect_err("nothing to ride on");
    assert!(
        format!("{refused:?}").contains("already runs this digest"),
        "{refused:?}"
    );
    // An ordinary write of the service's record, outside any update, whose instance PATCH lost its answer and did not
    // land: the kernel keeps the entry open, and nothing is written to the durable records.
    rig.fake.drop_patch_answer("/1.0/instances/app", false);
    {
        let mut kernel = rig.kernel.lock().expect("kernel");
        let mut entry = kernel
            .entries()
            .iter()
            .find(|entry| entry.id.0 == "service-app")
            .expect("the record")
            .clone();
        entry.config["environment"]["MODE"] = json!("drifted");
        let _ = kernel.propose(vec![arca::desired_store::EntryChange::Put(entry)], NOW);
    }
    for file in [
        arca::boot_unsettled::BOOT_UNSETTLED_FILE,
        arca::boot_unsettled::IMAGE_UNSETTLED_FILE,
        arca::boot_unsettled::WRITE_OPEN_FILE,
    ] {
        assert!(!rig.dir.join(file).exists(), "{file}: kernel-only");
    }
    let refused = propose_update(&rig, same.clone()).expect_err("the root is settled");
    assert!(
        format!("{refused:?}").contains("already runs this digest"),
        "{refused:?}"
    );
    // The root in doubt: the card is made. Approved once the root settled, the run refuses it as the card would be.
    let image = rig.dir.join(arca::boot_unsettled::IMAGE_UNSETTLED_FILE);
    fs::write(
        &image,
        json!({ "version": 1, "entries": { "service-app": true }, "unlisted": false }).to_string(),
    )
    .expect("the root's record");
    fs::set_permissions(&image, fs::Permissions::from_mode(0o600)).expect("private");
    let proposed = propose_update(&rig, same.clone()).expect("a card while the root is in doubt");
    assert_eq!(proposed["args"]["withTemplate"], true, "{proposed}");
    fs::remove_file(&image).expect("the root settled");
    let refused = approve(&rig, &key, &proposed).expect_err("the root is settled now");
    assert!(
        format!("{refused:?}").contains("already runs this digest"),
        "{refused:?}"
    );

    // On a node of its own with only its root in doubt, the card is made and runs: the root is rebuilt with the template.
    let key = common::SkKey::from_seed(106);
    let rig = node(&up, &key, false);
    rig.template("app", second());
    let image = rig.dir.join(arca::boot_unsettled::IMAGE_UNSETTLED_FILE);
    fs::write(
        &image,
        json!({ "version": 1, "entries": { "service-app": true }, "unlisted": false }).to_string(),
    )
    .expect("the root's record");
    fs::set_permissions(&image, fs::Permissions::from_mode(0o600)).expect("private");
    let proposed = propose_update(&rig, same).expect("a card while the root is in doubt");
    let done = approve(&rig, &key, &proposed).expect("rebuilt with its template");
    assert_eq!(done["updated"], true, "{done}");
    assert_eq!(done["imageConfirmed"], true, "{done}");
    assert_eq!(rig.fake.rebuilds(PROJECT, "app").len(), 1, "{done}");
}

/// How a template update of `app` reads its instance, measured on a node of its own: the reads before its final read
/// (for [`FakeIncus::pass_reads`]), and which read after its start the final one is.
fn final_read_at(seed: u8) -> (u32, u32) {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let key = common::SkKey::from_seed(seed);
    let up = Arc::new(AtomicBool::new(true));
    let rig = node(&up, &key, false);
    rig.template("app", second());
    let proposed = propose_update(&rig, with_template()).expect("proposed");
    let from = rig.fake.requests().len();
    let done = approve(&rig, &key, &proposed).expect("updated");
    assert_eq!(done["imageConfirmed"], true, "{done}");
    assert_eq!(done["running"], true, "{done}");
    let requests = rig.fake.requests()[from..].to_vec();
    let reads = |from: usize| {
        requests[from..]
            .iter()
            .filter(|request| request.method == "GET" && request.path.starts_with(&path))
            .count()
    };
    let before = super::super::reconfigure::reads_before_read_back(reads(0), &done);
    let start = requests
        .iter()
        .rposition(|request| {
            request.method == "PUT" && request.path.starts_with("/1.0/instances/app/state")
        })
        .expect("the start");
    let after = reads(start) - 2 * usize::from(done.get("run").is_some());
    (before, u32::try_from(after).expect("a count"))
}

/// The `end` line of the last update in `rig`'s journal.
fn last_end(rig: &Rig) -> Value {
    fs::read_to_string(rig.dir.join("service-updates.jsonl"))
        .expect("the journal")
        .lines()
        .rev()
        .map(|line| serde_json::from_str::<Value>(line).expect("a JSON line"))
        .find(|line| line["step"] == "end")
        .expect("an end")
}

/// Round 13 (Astra HIGH #5): an update with its template is rebuilt, started and healthy, and the service exits
/// before the final read, which finds the same instance, its config as applied, stopped. The image on disk is confirmed
/// and its mark taken off, but the boot stays unsettled and the answer never says the service runs the digest.
#[test]
fn an_update_with_its_template_whose_service_stopped_before_the_final_read_keeps_the_boot_mark() {
    let (_, after_start) = final_read_at(101);
    let entry = EntryId("service-app".into());
    let key = common::SkKey::from_seed(102);
    let up = Arc::new(AtomicBool::new(true));
    let rig = node(&up, &key, false);
    rig.template("app", second());
    let proposed = propose_update(&rig, with_template()).expect("proposed");
    // Running for every read after the start but the final one.
    rig.fake
        .exit_after_next_start(PROJECT, "app", after_start - 1, "exited");
    let done = approve(&rig, &key, &proposed).expect("answered");
    let message = done["message"].as_str().unwrap_or_default();
    assert_eq!(done["imageConfirmed"], true, "{done}");
    assert_eq!(done["running"], false, "{done}");
    assert_eq!(done["readBack"]["matches"], true, "{done}");
    assert!(
        !message.contains(&format!("runs {NEW}")),
        "never claims the digest runs: {message}"
    );
    assert!(
        message.contains("not running on the final read"),
        "{message}"
    );
    assert!(
        arca::boot_unsettled::unsettled(&rig.cfg, &entry),
        "the boot stays in doubt"
    );
    let end = last_end(&rig);
    assert_eq!(end["detail"]["imageConfirmed"], true, "{end}");
    assert_eq!(end["detail"]["imageSettled"], true, "{end}");
    assert_eq!(end["detail"]["running"], false, "{end}");
    assert_eq!(end["detail"]["settled"], false, "{end}");
}

/// Round 13 (Astra HIGH #5): the final read finds the same instance running, but its config differs from what the
/// template says. The answer reports that drift as observed, and never says the service runs what its template says.
#[test]
fn an_update_with_its_template_whose_final_read_differs_reports_the_drift() {
    let (before_final, _) = final_read_at(103);
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let entry = EntryId("service-app".into());
    let key = common::SkKey::from_seed(104);
    let up = Arc::new(AtomicBool::new(true));
    let rig = node(&up, &key, false);
    rig.template("app", second());
    let proposed = propose_update(&rig, with_template()).expect("proposed");
    // The same instance, running, with its config from before the template's write.
    let drifted = instance(&rig);
    rig.fake.pass_reads(&path, before_final);
    rig.fake.answer_reads(&path, 1, drifted);
    let done = approve(&rig, &key, &proposed).expect("answered");
    let message = done["message"].as_str().unwrap_or_default();
    assert_eq!(done["imageConfirmed"], true, "{done}");
    assert_eq!(done["running"], true, "{done}");
    assert_eq!(done["readBack"]["matches"], false, "{done}");
    assert!(
        !message.contains("and what its template says now"),
        "{message}"
    );
    assert!(
        message.contains("differs from what its template says"),
        "{message}"
    );
    assert!(arca::boot_unsettled::unsettled(&rig.cfg, &entry));
    assert_eq!(last_end(&rig)["detail"]["settled"], false);

    // Round 15 (Astra HIGH #1, Neon HIGH #1): the root is confirmed and the boot stays in doubt, and the drift is real
    // on the instance: its environment is not its record's. A plain retry at the same digest and an empty-diff
    // reconfigure both restart the service to verify its boot, and neither settles it over that drift.
    let image = fs::read_to_string(rig.dir.join(arca::boot_unsettled::IMAGE_UNSETTLED_FILE))
        .expect("the root's record");
    assert_ne!(
        serde_json::from_str::<Value>(&image).expect("JSON")["entries"]["service-app"],
        true,
        "the root is settled: {image}"
    );
    rig.edit(
        "PATCH",
        &path,
        json!({ "config": { "environment.MODE": "drifted" } }),
    );
    let retried = rig
        .call("service_update", json!({ "name": "app", "digest": NEW }))
        .expect("restarted to verify its boot");
    let message = retried["message"].as_str().unwrap_or_default();
    assert_eq!(retried["restarted"], true, "{retried}");
    assert!(!message.contains("its boot is settled"), "{message}");
    assert!(
        message.contains("differs from what its record says at MODE"),
        "{message}"
    );
    assert!(arca::boot_unsettled::unsettled(&rig.cfg, &entry));
    let end = last_end(&rig);
    assert_eq!(end["detail"]["settled"], false, "{end}");
    assert_eq!(end["detail"]["configDiffers"], json!(["MODE"]), "{end}");
    let proposed = super::super::reconfigure::propose(&rig, json!({ "name": "app" }))
        .expect("an empty-diff card");
    let reconfigured = super::super::reconfigure::approve_and_run(&rig, &key, &proposed)
        .expect("restarted to verify its boot");
    assert_eq!(reconfigured["changes"], json!({}), "{reconfigured}");
    assert_eq!(reconfigured["restarted"], true, "{reconfigured}");
    let message = reconfigured["message"].as_str().unwrap_or_default();
    assert!(!message.contains("its boot is settled"), "{message}");
    assert!(arca::boot_unsettled::unsettled(&rig.cfg, &entry));
    assert_eq!(last_end(&rig)["detail"]["settled"], false);
}

/// Marks `app`'s boot in doubt and nothing else: its root holds its record's image.
fn boot_marked(rig: &Rig) {
    let path = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    fs::write(
        &path,
        json!({ "version": 1, "entries": { "service-app": true }, "unlisted": false }).to_string(),
    )
    .expect("the boot record");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("private");
}

/// Round 16 (Astra HIGH #1, Neon MEDIUM #2): a setting the record no longer names survives on the instance where the
/// writer would take it off: an `environment.*` key the instance's mark lists as Arca's, or an entrypoint that is still
/// the one Arca marked as written. A plain retry at the same digest and an empty-diff reconfigure both restart the
/// service to verify its boot, and neither settles it over that residue.
#[test]
fn a_boot_only_retry_never_settles_over_a_removed_setting_the_writer_would_take_off() {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    let residues = [
        (
            "OLD",
            json!({ "environment.OLD": "x", arca::service::ENVKEYS_KEY: "MODE,OLD" }),
        ),
        (
            "oci.entrypoint",
            json!({ "oci.entrypoint": "/bin/old", arca::service::ENTRYPOINT_KEY: "/bin/old" }),
        ),
    ];
    let mut seed = 143;
    for (key_name, residue) in residues {
        for verb in ["service_update", "service_reconfigure"] {
            let key = common::SkKey::from_seed(seed);
            seed += 1;
            let up = Arc::new(AtomicBool::new(true));
            let rig = node(&up, &key, false);
            rig.edit("PATCH", &path, json!({ "config": residue.clone() }));
            boot_marked(&rig);
            let answer = if verb == "service_update" {
                rig.call("service_update", json!({ "name": "app", "digest": DIGEST }))
                    .expect("restarted to verify its boot")
            } else {
                let proposed = super::super::reconfigure::propose(&rig, json!({ "name": "app" }))
                    .expect("an empty-diff card");
                let done = super::super::reconfigure::approve_and_run(&rig, &key, &proposed)
                    .expect("restarted to verify its boot");
                assert_eq!(done["changes"], json!({}), "{verb} {key_name}: {done}");
                done
            };
            let message = answer["message"].as_str().unwrap_or_default();
            assert_eq!(answer["restarted"], true, "{verb} {key_name}: {answer}");
            assert!(
                !message.contains("its boot is settled"),
                "{verb} {key_name}: {message}"
            );
            assert!(
                arca::boot_unsettled::unsettled(&rig.cfg, &EntryId("service-app".into())),
                "{verb} {key_name}"
            );
            let end = last_end(&rig);
            assert_eq!(end["detail"]["settled"], false, "{verb} {key_name}: {end}");
            assert!(
                end["detail"]["configDiffers"]
                    .as_array()
                    .is_some_and(|keys| keys.contains(&json!(key_name))),
                "{verb} {key_name}: {end}"
            );
        }
    }
}

/// Round 16 (Astra HIGH #1): a `raw.lxc` the operator set, on a service whose record names none, is the operator's: the
/// writer leaves it, so a boot-only retry does not count it as drift, and the boot settles.
#[test]
fn an_operators_raw_lxc_does_not_keep_a_boot_only_retry_unsettled() {
    let path = format!("/1.0/instances/app?project={PROJECT}");
    for (seed, verb) in [(147, "service_update"), (148, "service_reconfigure")] {
        let key = common::SkKey::from_seed(seed);
        let up = Arc::new(AtomicBool::new(true));
        let rig = node(&up, &key, false);
        assert!(!rig.service_config("app").no_new_privileges);
        rig.allow_low_level();
        rig.edit(
            "PATCH",
            &path,
            json!({ "config": { "raw.lxc": "lxc.apparmor.profile=unconfined" } }),
        );
        boot_marked(&rig);
        let answer = if verb == "service_update" {
            rig.call("service_update", json!({ "name": "app", "digest": DIGEST }))
                .expect("restarted to verify its boot")
        } else {
            let proposed = super::super::reconfigure::propose(&rig, json!({ "name": "app" }))
                .expect("an empty-diff card");
            super::super::reconfigure::approve_and_run(&rig, &key, &proposed)
                .expect("restarted to verify its boot")
        };
        let message = answer["message"].as_str().unwrap_or_default();
        assert!(message.contains("its boot is settled"), "{verb}: {message}");
        assert!(
            !arca::boot_unsettled::unsettled(&rig.cfg, &EntryId("service-app".into())),
            "{verb}"
        );
        assert_eq!(
            config(&rig)["raw.lxc"],
            "lxc.apparmor.profile=unconfined",
            "the operator's raw.lxc is left as it is"
        );
    }
}

/// Round 14 (Astra HIGH #7): the guest says it is ready, so the final read finds the same instance `Ready`, its config
/// as the template says. `Ready` is live, as the start's confirmation and the health check take it: the update runs the
/// digest, its config read back as applied, and the boot settles.
#[test]
fn an_update_with_its_template_whose_final_read_is_ready_runs_and_settles() {
    let entry = EntryId("service-app".into());
    let key = common::SkKey::from_seed(105);
    let up = Arc::new(AtomicBool::new(true));
    let mut rig = node(&up, &key, false);
    rig.template("app", second());
    let proposed = propose_update(&rig, with_template()).expect("proposed");
    // The guest reports `Ready` from its health check on.
    let fake = Arc::clone(&rig.fake);
    handlers_with(
        &mut rig,
        Arc::new(|| NOW),
        Arc::new(move |_, _, _, _, _| {
            fake.set_instance_status(PROJECT, "app", "Ready");
            true
        }),
    );
    let done = approve(&rig, &key, &proposed).expect("updated");
    assert_eq!(instance(&rig)["status"], "Ready");
    assert_eq!(done["imageConfirmed"], true, "{done}");
    assert_eq!(done["running"], true, "{done}");
    assert_eq!(done["readBack"]["matches"], true, "{done}");
    let message = done["message"].as_str().unwrap_or_default();
    assert!(message.contains(&format!("runs {NEW}")), "{message}");
    assert!(!arca::boot_unsettled::unsettled(&rig.cfg, &entry));
    assert_eq!(last_end(&rig)["detail"]["settled"], true);
}

/// Round 17 (Astra HIGH #6): the residue of [`a_boot_only_retry_never_settles_over_a_removed_setting_the_writer_would_take_off`]
/// (`environment.OLD` still on the instance and listed in its mark, the record naming no OLD), then an unrelated partial
/// edit restricted to another key (`environmentPatch: ["MODE"]`, as a secret or link edit makes). The edit writes MODE
/// and skips OLD's removal, and keeps OLD in the mark: a partial edit never takes the mark off a removal it did not
/// make. A boot-only retry still counts OLD as drift and never settles over it.
#[test]
fn a_partial_edit_keeps_the_mark_of_a_removal_it_skipped_and_the_retry_still_sees_it() {
    let key = common::SkKey::from_seed(174);
    let up = Arc::new(AtomicBool::new(true));
    let rig = node(&up, &key, false);
    let path = format!("/1.0/instances/app?project={PROJECT}");
    rig.edit(
        "PATCH",
        &path,
        json!({ "config": { "environment.OLD": "x", arca::service::ENVKEYS_KEY: "MODE,OLD" } }),
    );
    {
        let mut kernel = rig.kernel.lock().expect("the kernel");
        let mut entry = kernel
            .entries()
            .iter()
            .find(|entry| entry.id.0 == "service-app")
            .cloned()
            .expect("app");
        entry.config["environment"]["MODE"] = json!("edited");
        entry.config["environmentPatch"] = json!(["MODE"]);
        entry.digest = Digest::of(
            arca_kernel::canon::canonical_json(&entry.config)
                .expect("canonical")
                .as_bytes(),
        );
        kernel
            .propose(vec![arca::desired_store::EntryChange::Put(entry)], NOW)
            .expect("the partial edit is applied");
    }
    let config = rig.get(&path).expect("the instance")["config"].clone();
    assert_eq!(config["environment.MODE"], "edited", "{config}");
    assert_eq!(config["environment.OLD"], "x", "its removal was skipped");
    let marked: Vec<&str> = config[arca::service::ENVKEYS_KEY]
        .as_str()
        .expect("the mark")
        .split(',')
        .collect();
    assert!(marked.contains(&"OLD"), "the mark keeps OLD: {config}");
    assert!(marked.contains(&"MODE"), "{config}");

    boot_marked(&rig);
    let answer = rig
        .call("service_update", json!({ "name": "app", "digest": DIGEST }))
        .expect("restarted to verify its boot");
    let message = answer["message"].as_str().unwrap_or_default();
    assert!(!message.contains("its boot is settled"), "{message}");
    assert!(arca::boot_unsettled::unsettled(
        &rig.cfg,
        &EntryId("service-app".into())
    ));
    let end = last_end(&rig);
    assert!(
        end["detail"]["configDiffers"]
            .as_array()
            .is_some_and(|keys| keys.contains(&json!("OLD"))),
        "{end}"
    );
}

fn stopped_template_recovery_case(
    seed: u8,
    read_override: Option<(u32, Value, &str)>,
) -> (u32, Value, Value, Value, Value, bool) {
    let key = common::SkKey::from_seed(seed);
    let up = Arc::new(AtomicBool::new(true));
    let rig = node(&up, &key, false);
    let path = format!("/1.0/instances/app?project={PROJECT}");
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    rig.template("app", second());
    root_in_doubt(&rig);
    let proposed = propose_update(
        &rig,
        json!({
            "name": "app",
            "digest": DIGEST,
            "withTemplate": true,
            "timeoutSeconds": 1,
        }),
    )
    .expect("proposed");
    if let Some((pass, mut sample, change)) = read_override {
        let current = instance(&rig);
        sample["config"]["volatile.uuid"] = current["config"]["volatile.uuid"].clone();
        match change {
            "freeze" => {
                sample["status"] = json!("Frozen");
            }
            "starting" => {
                sample["status"] = json!("Starting");
            }
            "limit_cpu" => {
                sample["config"]["limits.cpu"] = json!("7");
            }
            "limit_memory" => {
                sample["config"]["limits.memory"] = json!("999MiB");
            }
            "sentinel" => {
                sample["status"] = json!("Running");
                sample["config"]["oci.entrypoint"] = json!("review-fixture-entrypoint");
            }
            "tmpfs" => {
                assert_eq!(sample["config"][service::RUN_TMPFS_KEY], "true");
                sample["config"]
                    .as_object_mut()
                    .unwrap()
                    .remove(service::RUN_TMPFS_KEY);
            }
            "device" => {
                assert_eq!(sample["devices"]["data"]["path"], "/data");
                sample["devices"].as_object_mut().unwrap().remove("data");
            }
            "data_path" => {
                assert_eq!(sample["devices"]["data"]["path"], "/data");
                sample["devices"]["data"]["path"] = json!("/wrong-data");
            }
            "root_size" => {
                sample["devices"]["root"]["size"] = json!("999GiB");
            }
            "eth0_acl" => {
                sample["devices"]["eth0"]["security.acls"] = json!("wrong-acl");
            }
            "other" => {
                sample["config"]["volatile.uuid"] = json!("different-instance");
            }
            "stopping" => {
                sample["status"] = json!("Stopping");
            }
            "unknown" => {
                sample["status"] = json!("Unknown");
            }
            other => panic!("unexpected override kind {other}"),
        }
        rig.fake.pass_reads(&path, pass);
        rig.fake.answer_reads(&path, 1, sample);
    }
    let from = rig.fake.requests().len();
    let actions = rig.fake.state_actions(PROJECT, "app").len();
    let done = approve(&rig, &key, &proposed).expect("rebuilt");
    let count = rig.fake.requests()[from..]
        .iter()
        .filter(|r| r.method == "GET" && r.path.starts_with(&path))
        .count();
    let prior = super::super::reconfigure::reads_before_read_back(count, &done);
    assert!(
        rig.fake.state_actions(PROJECT, "app")[actions..].is_empty(),
        "stopped same-digest recovery must send zero power actions"
    );
    let end = last_end(&rig);
    let boot = unsettled(&rig);
    (prior, instance(&rig), proposed, done, end, boot)
}

/// Round 25 (Astra HIGH #1): stopped `withTemplate` recovery must only settle as stopped and report
/// `"kept stopped"` when the final read positively confirms `Stopped`. Indeterminate states such as
/// `Frozen` or `Starting` MUST keep the boot mark unsettled and NOT claim `"kept stopped"`.
#[test]
fn stopped_template_recovery_keeps_boot_unsettled_on_frozen_or_indeterminate_final_read() {
    let (pass, state, _, clean_done, clean_end, clean_unsettled) =
        stopped_template_recovery_case(161, None);
    assert!(!clean_unsettled, "clean Stopped control must settle");
    assert_eq!(state["status"], "Stopped");
    assert_eq!(clean_end["detail"]["settled"], true, "{clean_end}");
    assert_eq!(clean_end["detail"]["stopped"], true, "{clean_end}");
    assert!(
        clean_done["message"]
            .as_str()
            .unwrap_or_default()
            .contains("kept stopped"),
        "{clean_done}"
    );

    for (seed, kind) in [(162, "freeze"), (163, "starting")] {
        let (_, _, _, done, end, boot) =
            stopped_template_recovery_case(seed, Some((pass, state.clone(), kind)));
        assert!(
            boot,
            "{kind} final read must keep the boot mark unsettled: done={done}, end={end}"
        );
        assert_eq!(end["detail"]["settled"], false, "{kind}: {end}");
        assert_eq!(end["detail"]["stopped"], false, "{kind}: {end}");
        assert!(
            !done["message"]
                .as_str()
                .unwrap_or_default()
                .contains("kept stopped"),
            "{kind} final read must not claim kept stopped: {done}"
        );
    }

    // Final-read injection control: confirm the scripted readback overrides power and config.
    let (_, _, _, sentinel_done, _, sentinel_unsettled) =
        stopped_template_recovery_case(164, Some((pass, state, "sentinel")));
    assert_eq!(sentinel_done["running"], true, "{sentinel_done}");
    assert_eq!(
        sentinel_done["readBack"]["matches"], false,
        "{sentinel_done}"
    );
    assert!(
        sentinel_done["readBack"]["differs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k == "oci.entrypoint"),
        "{sentinel_done}"
    );
    assert!(sentinel_unsettled);
}

/// Round 25 (Astra HIGH #2): `withTemplate` readback must compare the WHOLE managed config against
/// the resulting desired record — including unchanged `limits.cpu` / `limits.memory` — and keep
/// the boot marker unsettled whenever any managed key differs (on both stopped and running paths).
#[test]
fn stopped_template_recovery_keeps_boot_unsettled_on_unchanged_managed_config_drift() {
    let (pass, state, _, clean_done, _, clean_unsettled) =
        stopped_template_recovery_case(165, None);
    assert!(!clean_unsettled, "clean control must settle");
    assert_eq!(clean_done["readBack"]["matches"], true, "{clean_done}");
    assert_eq!(clean_done["readBack"]["differs"], json!([]), "{clean_done}");

    for (seed, kind, expected_key) in [
        (166, "limit_cpu", "limits.cpu"),
        (167, "limit_memory", "limits.memory"),
    ] {
        let (_, _, _, done, end, boot) =
            stopped_template_recovery_case(seed, Some((pass, state.clone(), kind)));
        assert!(
            boot,
            "drift in unchanged {expected_key} must keep the boot mark unsettled: done={done}"
        );
        assert_eq!(done["readBack"]["matches"], false, "{done}");
        assert!(
            done["readBack"]["differs"]
                .as_array()
                .is_some_and(|keys| keys.iter().any(|k| k == expected_key)),
            "readBack.differs must list {expected_key}: {done}"
        );
        assert_eq!(end["detail"]["settled"], false, "{end}");
    }

    // Running-path control: unchanged `limits.cpu` drift on a normal running `withTemplate` update
    // must ALSO report `readBack.matches: false`, list `limits.cpu`, and keep the boot mark.
    let key_run = common::SkKey::from_seed(168);
    let up_run = Arc::new(AtomicBool::new(true));
    let rig_run = node(&up_run, &key_run, false);
    let path_run = format!("/1.0/instances/app?project={PROJECT}");
    rig_run.template("app", second());
    let proposed_run = propose_update(&rig_run, with_template()).expect("proposed");
    let from_clean = rig_run.fake.requests().len();
    let done_clean = approve(&rig_run, &key_run, &proposed_run).expect("clean running");
    assert!(!unsettled(&rig_run), "clean running update settles");
    let count_run = rig_run.fake.requests()[from_clean..]
        .iter()
        .filter(|r| r.method == "GET" && r.path.starts_with(&path_run))
        .count();
    let prior_run = super::super::reconfigure::reads_before_read_back(count_run, &done_clean);
    let running_state = instance(&rig_run);

    let key_drift = common::SkKey::from_seed(169);
    let up_drift = Arc::new(AtomicBool::new(true));
    let rig_drift = node(&up_drift, &key_drift, false);
    let path_drift = format!("/1.0/instances/app?project={PROJECT}");
    rig_drift.template("app", second());
    let proposed_drift = propose_update(&rig_drift, with_template()).expect("proposed");
    let mut drifted = running_state;
    drifted["config"]["volatile.uuid"] = instance(&rig_drift)["config"]["volatile.uuid"].clone();
    drifted["config"]["limits.cpu"] = json!("7");
    rig_drift.fake.pass_reads(&path_drift, prior_run);
    rig_drift.fake.answer_reads(&path_drift, 1, drifted);
    let done_drift = approve(&rig_drift, &key_drift, &proposed_drift).expect("running drifted");
    assert_eq!(done_drift["readBack"]["matches"], false, "{done_drift}");
    assert!(
        done_drift["readBack"]["differs"]
            .as_array()
            .is_some_and(|keys| keys.iter().any(|k| k == "limits.cpu")),
        "running path must report unchanged limits.cpu drift: {done_drift}"
    );
    assert!(
        unsettled(&rig_drift),
        "running path with unchanged limits.cpu drift must keep boot mark unsettled"
    );
}

/// Round 25 (Astra MEDIUM #6): the `withTemplate` approval card must qualify its restart wording
/// rather than unconditionally promising `"(one restart)"` when same-digest recovery keeps a
/// stopped container stopped.
#[test]
fn stopped_template_recovery_card_qualifies_restart_wording() {
    let (_, state, proposed, done, end, boot) = stopped_template_recovery_case(170, None);
    let summary = proposed["summary"].as_str().expect("summary");
    assert!(
        !summary.ends_with("(one restart)"),
        "card summary must qualify restart wording rather than unconditionally promising one restart: {summary}"
    );
    assert!(
        summary.contains("if running") && summary.contains("kept stopped"),
        "card summary must accurately describe running vs stopped same-digest recovery: {summary}"
    );
    let effect = row(&proposed["details"], "Effect").expect("Effect row");
    assert!(
        effect.contains("if running") && effect.contains("keeps it stopped"),
        "card Effect detail must qualify stopped same-digest recovery: {effect}"
    );
    assert_eq!(state["status"], "Stopped");
    assert_eq!(end["detail"]["settled"], true, "{end}");
    assert!(!boot, "clean stopped recovery settles: {done}");
}

fn template_readback_matrix_case(
    stopped: bool,
    writes: bool,
    field: Option<&str>,
    seed: u8,
    previous: Option<(u32, Value)>,
) -> (u32, Value, Value, bool) {
    let key = common::SkKey::from_seed(seed);
    let rig = node(&Arc::new(AtomicBool::new(true)), &key, false);
    if stopped {
        rig.fake.set_instance_status(PROJECT, "app", "Stopped");
        root_in_doubt(&rig);
    }
    if writes {
        rig.template("app", second());
    }
    let payload = json!({
        "name": "app",
        "digest": if stopped { DIGEST } else { NEW },
        "withTemplate": true,
        "timeoutSeconds": 1,
    });
    let proposed = propose_update(&rig, payload).unwrap();
    let path = format!("/1.0/instances/app?project={PROJECT}");
    if let Some((pass, mut state)) = previous {
        state["config"]["volatile.uuid"] = instance(&rig)["config"]["volatile.uuid"].clone();
        match field.unwrap() {
            "cpu" => state["config"]["limits.cpu"] = json!("9"),
            "tmpfs" => {
                assert_eq!(state["config"][service::RUN_TMPFS_KEY], "true");
                state["config"]
                    .as_object_mut()
                    .unwrap()
                    .remove(service::RUN_TMPFS_KEY);
            }
            "device" => {
                assert_eq!(state["devices"]["data"]["path"], "/data");
                state["devices"].as_object_mut().unwrap().remove("data");
            }
            other => panic!("unexpected field {other}"),
        }
        rig.fake.pass_reads(&path, pass);
        rig.fake.answer_reads(&path, 1, state);
    }
    let from = rig.fake.requests().len();
    let done = approve(&rig, &key, &proposed).unwrap();
    let count = rig.fake.requests()[from..]
        .iter()
        .filter(|r| r.method == "GET" && r.path.starts_with(&path))
        .count();
    let pass = super::super::reconfigure::reads_before_read_back(count, &done);
    if !writes {
        assert_eq!(done["changes"], json!({}), "{done}");
    }
    (pass, instance(&rig), done, unsettled(&rig))
}

/// Round 26 (Astra HIGH #1): `boot_differs` and template readback must check ALL writer-owned
/// config keys (`user.arca.runtmpfs`, etc.) AND all managed devices (`data`, `root`, `eth0`,
/// etc.) and their properties across every combination of stopped/running and write/no-write.
#[test]
fn template_readback_detects_runtmpfs_and_managed_device_drift_across_stopped_running_and_nowrite()
{
    let (pass, state, _, clean, end, mark) = stopped_template_recovery_case(202, None);
    assert!(!mark && clean["readBack"]["matches"] == true && end["detail"]["stopped"] == true);

    for (seed, mode, expected_key) in [
        (203, "tmpfs", service::RUN_TMPFS_KEY),
        (204, "device", "device.data"),
        (205, "data_path", "device.data.path"),
        (206, "root_size", "device.root.size"),
        (207, "eth0_acl", "device.eth0.security.acls"),
    ] {
        let (_, _, _, done, end, boot) =
            stopped_template_recovery_case(seed, Some((pass, state.clone(), mode)));
        assert!(
            boot && done["readBack"]["matches"] == false && end["detail"]["settled"] == false,
            "mode={mode} boot={boot} done={done} end={end}"
        );
        assert!(
            done["readBack"]["differs"]
                .as_array()
                .is_some_and(|keys| keys.iter().any(|k| k == expected_key)),
            "mode={mode} must list {expected_key} in readBack.differs: {done}"
        );
    }

    for (stopped, writes, seed_base) in
        [(false, true, 210), (false, false, 214), (true, false, 218)]
    {
        let (pass, state, done, _) =
            template_readback_matrix_case(stopped, writes, None, seed_base, None);
        assert_eq!(done["readBack"]["matches"], true, "control: {done}");
        for (offset, (field, expected_key)) in [
            ("cpu", "limits.cpu"),
            ("tmpfs", service::RUN_TMPFS_KEY),
            ("device", "device.data"),
        ]
        .into_iter()
        .enumerate()
        {
            let (_, _, done, boot) = template_readback_matrix_case(
                stopped,
                writes,
                Some(field),
                seed_base + 1 + offset as u8,
                Some((pass, state.clone())),
            );
            assert!(
                boot && done["readBack"]["matches"] == false,
                "stopped={stopped} writes={writes} field={field} boot={boot} done={done}"
            );
            assert!(
                done["readBack"]["differs"]
                    .as_array()
                    .is_some_and(|keys| keys.iter().any(|k| k == expected_key)),
                "stopped={stopped} writes={writes} field={field} must list {expected_key}: {done}"
            );
        }
    }
}

/// Round 26 (Astra MEDIUM #7): `ReadBack.stopped` must be `Option<bool>` so an unobserved /
/// replaced target journals `"sameInstance": false, "running": null, "stopped": null, "settled": false`
/// while indeterminate observed states (`Stopping`, `Unknown`) journal `"stopped": false`.
#[test]
fn stopped_template_readback_journals_null_stopped_for_unobserved_target_and_false_for_indeterminate()
 {
    let (pass, state, _, clean, end, mark) = stopped_template_recovery_case(222, None);
    assert!(!mark && clean["readBack"]["matches"] == true && end["detail"]["stopped"] == true);

    let (_, _, _, done_other, end_other, boot_other) =
        stopped_template_recovery_case(223, Some((pass, state.clone(), "other")));
    assert_eq!(end_other["detail"]["sameInstance"], false, "{end_other}");
    assert_eq!(end_other["detail"]["settled"], false, "{end_other}");
    assert!(boot_other && done_other["running"].is_null());
    assert!(
        end_other["detail"]["stopped"].is_null(),
        "unobserved/replaced target must journal stopped: null: {end_other}"
    );
    assert!(
        !done_other["message"]
            .as_str()
            .unwrap()
            .contains("kept stopped"),
        "{done_other}"
    );

    for (seed, mode) in [(224, "stopping"), (225, "unknown")] {
        let (_, _, _, done, end, boot) =
            stopped_template_recovery_case(seed, Some((pass, state.clone(), mode)));
        assert!(
            boot && end["detail"]["settled"] == false && end["detail"]["stopped"] == false,
            "mode={mode} boot={boot} end={end}"
        );
        assert!(
            !done["message"].as_str().unwrap().contains("kept stopped"),
            "mode={mode} must not claim kept stopped: {done}"
        );
    }
}

/// Round 26 (Astra MEDIUM #8): the `withTemplate` approval card `summary` and `Effect` row must
/// qualify BOTH owner-stopped-with-no-start-owed and known-rollback-image conditions, verified on
/// a stopped service that owes a start (where approval starts it and returns `running: true`).
#[test]
fn with_template_approval_card_qualifies_owed_start_and_known_rollback_image() {
    let key = common::SkKey::from_seed(226);
    let rig = node(&Arc::new(AtomicBool::new(true)), &key, false);
    rig.fake.set_instance_status(PROJECT, "app", "Stopped");
    rig.template("app", second());
    root_in_doubt(&rig);
    let uuid = instance(&rig)["config"]["volatile.uuid"].clone();
    let path = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    fs::write(
        &path,
        json!({
            "version": 1,
            "entries": { "service-app": true },
            "unlisted": false,
            "resume": { "service-app": uuid },
        })
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    let card = propose_update(
        &rig,
        json!({
            "name": "app",
            "digest": DIGEST,
            "withTemplate": true,
            "timeoutSeconds": 1,
        }),
    )
    .unwrap();
    let from = rig.fake.state_actions(PROJECT, "app").len();
    let done = approve(&rig, &key, &card).unwrap();
    let actions = &rig.fake.state_actions(PROJECT, "app")[from..];
    assert!(
        actions.iter().any(|a| a == "start") && done["running"] == true,
        "owed start must start the stopped service: actions={actions:?} done={done}"
    );
    let summary = card["summary"].as_str().unwrap();
    assert!(
        !summary.contains("kept stopped on same-digest recovery if already stopped"),
        "summary must not unconditionally promise kept stopped if already stopped: {summary}"
    );
    assert!(
        summary.contains("no start owed") && summary.contains("stopped by its owner"),
        "summary must qualify owner-stopped and no-start-owed conditions: {summary}"
    );
    let effect = row(&card["details"], "Effect").expect("Effect row");
    assert!(
        effect.contains("no start is owed") && effect.contains("stopped by its owner"),
        "Effect must qualify owner-stopped and no-start-owed conditions: {effect}"
    );
    assert!(
        effect.contains("when the old image is known"),
        "Effect must qualify automatic image rollback on known old image: {effect}"
    );
}
