//! Settings given at `service_create` for one service of a virtual-machine template that lists `createSettings`,
//! against a fake Incus: what is taken, what is refused before any write, what the record keeps, what the machine is
//! given, what `service_status` shows and what the owner's card shows. Every value is synthetic.
use super::*;

fn doctor_caller() -> Caller {
    doctor()
}

/// A template whose create may set four of its settings, and may not set its pin or its API address.
fn pool_template() -> Value {
    json!({
        "name": "pool",
        "kind": "virtual-machine",
        "image": "images:debian/13/cloud",
        "limits": { "cpu": "2", "memory": "4GiB" },
        "rootSize": "20GiB",
        "settings": {
            "url": "https://git.example/example-org",
            "group": 1,
            "ratio": 1.5,
            "open": false,
            "classes": [{ "name": "small", "labels": ["a"], "cpu": 2, "memory": "2GiB", "slots": 1 }],
            "limits": { "slots": 2 },
            "pin": "registry.example/runner@sha256:1111",
            "note": "plain text"
        },
        "createSettings": ["url", "group", "ratio", "open", "classes", "limits", "note"]
    })
}

fn rig() -> Rig {
    let rig = Rig::with(mixed_kernel(&["br0"], roomy()), None, vec![]);
    rig.template("pool", pool_template());
    rig
}

fn create_with(rig: &Rig, name: &str, settings: Value) -> Result<Value, CallError> {
    rig.call(
        "service_create",
        json!({ "name": name, "template": "pool", "settings": settings }),
    )
}

/// The settings object a machine's create carried, decoded from its cloud-init data in Incus.
fn guest_settings(rig: &Rig, name: &str) -> Value {
    use base64::Engine as _;
    let config = instance(rig, name)["config"].clone();
    let vendor = config["cloud-init.vendor-data"]
        .as_str()
        .expect("vendor data");
    let content = vendor
        .lines()
        .find_map(|line| line.strip_prefix("  content: "))
        .expect("the content line");
    serde_json::from_slice(
        &base64::engine::general_purpose::STANDARD
            .decode(content)
            .expect("base64"),
    )
    .expect("json")
}

#[test]
fn a_create_replaces_the_settings_its_template_lists_and_the_machine_gets_the_merged_object() {
    let rig = rig();
    let given = json!({
        "url": "https://git.example/another-org",
        "group": 7,
        "classes": [{ "name": "large", "labels": ["a", "b"], "slots": 3 }]
    });
    create_with(&rig, "p1", given.clone()).expect("create");
    // The machine reads the template's settings with the three values in place of the defaults.
    let mut expected = pool_template()["settings"].clone();
    for (key, value) in given.as_object().unwrap() {
        expected[key] = value.clone();
    }
    assert_eq!(guest_settings(&rig, "p1"), expected);
    // The record keeps what was asked for, beside the data the machine was given.
    let record = entry(&rig, "service-p1").config;
    assert_eq!(record["vm"]["settings"], given);
    // service_status shows the settings the machine was created with.
    let status = rig
        .call("service_status", json!({ "name": "p1" }))
        .expect("status");
    assert_eq!(status["settings"], expected);
    // A template edited afterwards changes nothing for the machine that exists: its settings are its create's.
    let mut edited = pool_template();
    edited["settings"]["note"] = json!("edited later");
    rig.template("pool", edited);
    assert_eq!(
        rig.call("service_status", json!({ "name": "p1" }))
            .expect("status")["settings"],
        expected
    );
    rig.template("pool", pool_template());

    // With no settings, and with an empty object, the machine gets the template's own and the record has no key:
    // it is the record, and the request, of before.
    for (name, args) in [
        ("p2", json!({ "name": "p2", "template": "pool" })),
        (
            "p3",
            json!({ "name": "p3", "template": "pool", "settings": {} }),
        ),
    ] {
        rig.call("service_create", args).expect("create");
        assert_eq!(guest_settings(&rig, name), pool_template()["settings"]);
        assert!(
            entry(&rig, &format!("service-{name}")).config["vm"]
                .get("settings")
                .is_none()
        );
    }
    assert_eq!(
        instance(&rig, "p2")["config"]["cloud-init.vendor-data"],
        instance(&rig, "p3")["config"]["cloud-init.vendor-data"]
    );
    // A machine without settings shows none.
    rig.call("service_create", json!({ "name": "ws1", "template": "ws" }))
        .expect("a plain machine");
    assert!(
        rig.call("service_status", json!({ "name": "ws1" }))
            .expect("status")
            .get("settings")
            .is_none()
    );
    no_open_intent(&rig);
}

#[test]
fn a_setting_the_template_does_not_list_a_wrong_type_or_a_loose_address_is_refused_before_any_write()
 {
    let rig = rig();
    let before = rig.fake.writes().len();
    let lets = "it lets a create set url, group, ratio, open, classes, limits, note";
    for (settings, why) in [
        // A key the template does not list: its pin, and a key it does not have at all.
        (
            json!({ "pin": "registry.example/other@sha256:2222" }),
            format!("settings.pin: template pool does not let a create set it; {lets}"),
        ),
        (
            json!({ "enterprise": true }),
            format!("settings.enterprise: template pool does not let a create set it; {lets}"),
        ),
        // The type is the template default's.
        (
            json!({ "group": "7" }),
            "settings.group: expected a whole number, the type of the template's default".into(),
        ),
        (
            json!({ "group": 7.5 }),
            "settings.group: expected a whole number, the type of the template's default".into(),
        ),
        (
            json!({ "ratio": 2 }),
            "settings.ratio: expected a number, the type of the template's default".into(),
        ),
        (
            json!({ "open": "yes" }),
            "settings.open: expected true or false, the type of the template's default".into(),
        ),
        (
            json!({ "classes": { "name": "small" } }),
            "settings.classes: expected a list, the type of the template's default".into(),
        ),
        (
            json!({ "limits": [2] }),
            "settings.limits: expected an object, the type of the template's default".into(),
        ),
        (
            json!({ "url": null }),
            "settings.url: expected a string, the type of the template's default".into(),
        ),
        // No control character, in a string or in a key, however deep; and no character that reorders or hides the
        // text on the owner's card (a right-to-left override, a zero-width space).
        (
            json!({ "note": "two\nlines" }),
            "settings.note: a value holds no control character and no character that reorders or hides text".into(),
        ),
        (
            json!({ "classes": [{ "name": "a\u{1b}[31m" }] }),
            "settings.classes[1].name: a value holds no control character and no character that reorders or hides text".into(),
        ),
        (
            json!({ "limits": { "a\tb": 1 } }),
            "settings.limits: a key holds no control character and no character that reorders or hides text".into(),
        ),
        (
            json!({ "note": "pay \u{202e}eno ot\u{202c} nobody" }),
            "settings.note: a value holds no control character and no character that reorders or hides text".into(),
        ),
        (
            json!({ "classes": [{ "name": "small" }, { "name": "sm\u{200b}all" }] }),
            "settings.classes[2].name: a value holds no control character and no character that reorders or hides text".into(),
        ),
        // Every element of a list is like the default's first: the same types, and no key it does not have.
        (
            json!({ "classes": [[[[[[[[[1]]]]]]]]] }),
            "settings.classes[1]: expected an object, the type of the template's default".into(),
        ),
        (
            json!({ "classes": [{ "name": "small", "slots": "3" }] }),
            "settings.classes[1].slots: expected a whole number, the type of the template's default".into(),
        ),
        (
            json!({ "classes": [{ "name": "small", "labels": "a" }] }),
            "settings.classes[1].labels: expected a list, the type of the template's default".into(),
        ),
        (
            json!({ "classes": [{ "name": "small", "colour": "red" }] }),
            "settings.classes[1].colour: the template's default has no such key (it has cpu, labels, memory, name, slots)".into(),
        ),
        // A number must read back the same when the create is approved: 2.0 would come back as 2, and a whole
        // number of 2^53 or more as another number. Either would spend the owner's approval on an error.
        (
            json!({ "classes": [{ "name": "small", "cpu": 2.0 }] }),
            "settings.classes[1].cpu: expected a whole number, the type of the template's default".into(),
        ),
        (
            json!({ "ratio": 2.0 }),
            "settings.ratio: a number is a whole number below 2^53 written without a fraction, or a number with a fraction: anything else does not read back the same when the create is approved".into(),
        ),
        (
            json!({ "group": 9007199254740992u64 }),
            "settings.group: a number is a whole number below 2^53 written without a fraction, or a number with a fraction: anything else does not read back the same when the create is approved".into(),
        ),
        (
            json!({ "group": -1 }),
            "settings.group: expected a whole number of 0 or more".into(),
        ),
        // A size is a size, above zero, that no arithmetic can overflow; a memory is at most the machine's.
        (
            json!({ "classes": [{ "name": "small", "memory": "8589934592GiB" }] }),
            "settings.classes[1].memory: expected a size such as 2GiB, above zero and at most the machine's memory (4GiB)".into(),
        ),
        (
            json!({ "classes": [{ "name": "small", "memory": "0GiB" }] }),
            "settings.classes[1].memory: expected a size such as 2GiB, above zero and at most the machine's memory (4GiB)".into(),
        ),
        (
            json!({ "classes": [{ "name": "small", "memory": "8GiB" }] }),
            "settings.classes[1].memory: expected a size such as 2GiB, above zero and at most the machine's memory (4GiB)".into(),
        ),
        (
            json!({ "classes": [{ "name": "small", "memory": "lots" }] }),
            "settings.classes[1].memory: expected a size such as 2GiB, above zero and at most the machine's memory (4GiB)".into(),
        ),
        // An address keeps the template's host: a create changes the path only.
        (
            json!({ "url": "https://elsewhere.example/example-org" }),
            "settings.url: its host is git.example, as in the template's default: a create changes the path only, since the machine sends its credential to that host".into(),
        ),
        (
            json!({ "url": "https://git.example:8443/example-org" }),
            "settings.url: its host is git.example, as in the template's default: a create changes the path only, since the machine sends its credential to that host".into(),
        ),
        (
            json!({ "url": "https://192.0.2.7/example-org" }),
            "settings.url: its host is git.example, as in the template's default: a create changes the path only, since the machine sends its credential to that host".into(),
        ),
    ] {
        assert_eq!(
            refusal(create_with(&rig, "p1", settings.clone())),
            why,
            "{settings}"
        );
    }
    // An address decides where the machine sends its credential: only a plain https address is taken.
    for url in [
        "http://git.example/example-org",
        "https://git.example@elsewhere.example/example-org",
        "https://user:word@git.example/example-org",
        "https://git.example#@elsewhere.example/example-org",
        "https://git.example/example-org?x=1",
        "https://git.example/example-org#frag",
        "https://git.example/%2e%2e/example-org",
        "https://git.example/../example-org",
        "https://git.example//example-org",
        "https://git.example\\@elsewhere.example/example-org",
        "https:///example-org",
        "https://-git.example/example-org",
        "https://git..example/example-org",
        "https://git.example:port/example-org",
        "https://git.example/example org",
        "git.example/example-org",
    ] {
        let why = refusal(create_with(&rig, "p1", json!({ "url": url })));
        assert!(
            why.starts_with("settings.url: expected an https address like the template's default, https://<host>/<path>, with a plain host name and path: no user or password (@)"),
            "{url}: {why}"
        );
    }
    // Not an object at all, and settings too large once merged.
    assert_eq!(
        refusal(create_with(&rig, "p1", json!(["url"]))),
        "settings: expected an object of setting names and values"
    );
    assert_eq!(
        refusal(create_with(
            &rig,
            "p1",
            json!({ "note": "x".repeat(17 * 1024) })
        )),
        "settings: with these values the settings of template pool pass 16KiB"
    );
    // A template that lists none takes none, a container template among them.
    for template in ["ws", "nats"] {
        assert_eq!(
            refusal(rig.call(
                "service_create",
                json!({ "name": "p1", "template": template, "settings": { "url": "https://git.example/x" } })
            )),
            format!("settings: template {template} lets a create set none (its createSettings lists none)")
        );
    }
    assert_eq!(rig.fake.writes().len(), before, "no refusal wrote anything");
    assert!(rig.entry_ids().iter().all(|id| id != "service-p1"));

    // What is taken: another path on the template's host (whatever the case of the host), and the host alone.
    for (name, url) in [
        ("p1", "https://GIT.example/example-org/example-repo"),
        ("p2", "https://git.example"),
    ] {
        create_with(&rig, name, json!({ "url": url })).expect("a plain https address");
        assert_eq!(guest_settings(&rig, name)["url"], url);
    }
}

#[test]
fn a_template_lists_only_keys_of_its_own_settings_and_only_a_virtual_machine_lists_any() {
    let rig = rig();
    let dir = rig.dir.join("templates");
    let load = |value: Value| {
        let mut value = value;
        value["name"] = json!("bad");
        rig.template("bad", value);
        service::load_template(&dir, "bad")
    };
    for listed in [
        json!(["url", "absent"]),
        json!(["url", "url"]),
        json!((0..33).map(|n| format!("k{n}")).collect::<Vec<_>>()),
    ] {
        let mut template = pool_template();
        template["createSettings"] = listed.clone();
        let error = load(template).expect_err("refused");
        assert!(
            error.message.contains(
                "createSettings lists at most 32 distinct keys of settings, each with its default there"
            ),
            "{listed}: {}",
            error.message
        );
    }
    // Without settings there is nothing to list.
    let mut template = vm_template();
    template["createSettings"] = json!(["url"]);
    assert!(load(template).expect_err("refused").message.contains(
        "createSettings lists at most 32 distinct keys of settings, each with its default there"
    ));
    let mut container = nats_template();
    container["createSettings"] = json!(["url"]);
    assert!(
        load(container).expect_err("refused").message.contains(
            "only a virtual-machine template has a firstBoot, settings or createSettings"
        )
    );
    // The shipped runner pool lets a create set its scope, slot sizes, memory policy, runner packages,
    // registration mode and cache policy.
    let shipped = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates");
    let pool =
        service::load_template(&shipped, "github-runner-pool").expect("the shipped template");
    assert_eq!(
        pool.create_settings,
        [
            "url",
            "runnerGroupId",
            "classes",
            "maxSlots",
            "memory",
            "aptPackages",
            "registration",
            "runnerGroup",
            "keepBetweenJobs"
        ]
    );
    assert_eq!(
        pool.settings.as_ref().expect("pool settings")["memory"],
        "reserved"
    );
    let ceiling = service::create_settings(&pool, Some(&json!({"memory": "ceiling"})))
        .expect("a create can choose the ceiling policy");
    assert_eq!(
        ceiling.merged.expect("merged settings")["memory"],
        "ceiling"
    );
}

#[test]
fn the_owners_card_shows_each_replaced_setting_and_a_proposal_with_a_refused_one_is_never_made() {
    let key = common::SkKey::from_seed(9);
    let rig = Rig::with(mixed_kernel(&["br0"], roomy()), Some(&key), vec![]);
    rig.template("pool", pool_template());
    let args = json!({
        "name": "p1", "template": "pool",
        "settings": {
            "url": "https://git.example/another-org",
            "group": 7,
            "classes": [
                { "name": "small", "labels": ["a", "b"], "cpu": 2, "memory": "1GiB", "slots": 3 },
                { "name": "large", "labels": ["a", "c"], "cpu": 2, "memory": "4GiB", "slots": 1 }
            ]
        }
    });
    let prepared = ActionKind::ServiceCreate
        .prepare(&args, None)
        .expect("the arguments fit the verb's schema");
    let details: Vec<(String, String)> = ActionKind::ServiceCreate
        .details(&prepared)
        .into_iter()
        .map(|row| (row.label, row.value))
        .collect();
    // One row per replaced setting, with its value in words. A list has one row for each element, so every class is
    // on the card whole: its memory and its slots are what the owner approves.
    let own = |label: &str, value: &str| (label.to_string(), value.to_string());
    assert_eq!(
        details,
        [
            own("Name", "p1"),
            own("Template", "pool"),
            own(
                "Setting classes 1",
                "cpu: 2; labels: a, b; memory: 1GiB; name: small; slots: 3"
            ),
            own(
                "Setting classes 2",
                "cpu: 2; labels: a, c; memory: 4GiB; name: large; slots: 1"
            ),
            own("Setting group", "7"),
            own("Setting url", "https://git.example/another-org"),
        ]
    );
    // The card cuts nothing a proposal carries: a setting whose row would pass 160 characters is refused when the
    // proposal is made, with the row and its length, so the owner never approves what the card does not show.
    let long = "x".repeat(161);
    let too_long = |settings: Value| {
        ActionKind::ServiceCreate
            .prepare(
                &json!({ "name": "p1", "template": "pool", "settings": settings }),
                None,
            )
            .expect_err("refused")
    };
    assert_eq!(
        too_long(json!({ "note": long })),
        "args/settings: the owner's card shows a setting in rows of at most 160 characters, and \"Setting note\" needs 161: shorten it, or give a list more and shorter elements"
    );
    let wide = too_long(json!({ "classes": [
        { "name": "small" },
        { "name": "large", "labels": (0..40).map(|n| format!("label-{n}")).collect::<Vec<_>>() }
    ] }));
    assert!(
        wide.starts_with("args/settings: the owner's card shows a setting in rows of at most 160 characters, and \"Setting classes 2\" needs "),
        "{wide}"
    );
    assert!(
        ActionKind::ServiceCreate
            .prepare(
                &json!({ "name": "p1", "template": "pool", "settings": { "note": "x".repeat(160) } }),
                None
            )
            .is_ok()
    );
    // The shipped runner pool's own classes, the value an owner is most likely to be shown, fit: one row a class,
    // each whole.
    let shipped = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates");
    let pool =
        service::load_template(&shipped, "github-runner-pool").expect("the shipped template");
    let classes = pool.settings.as_ref().expect("settings")["classes"].clone();
    assert!(classes.to_string().len() > 160, "one row would have cut it");
    let shown = ActionKind::ServiceCreate.details(
        &ActionKind::ServiceCreate
            .prepare(
                &json!({ "name": "ci", "template": "github-runner-pool", "settings": { "classes": classes } }),
                None,
            )
            .expect("the shipped classes can be proposed"),
    );
    let rows: Vec<(&str, &str)> = shown[2..]
        .iter()
        .map(|row| (row.label.as_str(), row.value.as_str()))
        .collect();
    assert_eq!(
        rows,
        [
            (
                "Setting classes 1",
                "cpu: 2; labels: self-hosted, linux, x64, arca; memory: 4GiB; name: standard; slots: 2"
            ),
            (
                "Setting classes 2",
                "cpu: 6; labels: self-hosted, linux, x64, arca-large; memory: 9GiB; name: large; slots: 2"
            ),
        ]
    );
    // A card never carries a control character, whatever the arguments hold.
    let odd = ActionKind::ServiceCreate.details(&json!({
        "name": "p1", "template": "pool", "settings": { "no\nte": "a\u{1b}[2Jb" }
    }));
    assert_eq!(
        (odd[2].label.as_str(), odd[2].value.as_str()),
        ("Setting no te", "a [2Jb")
    );

    let propose = |args: Value| {
        let handlers: HashMap<&'static str, Arc<dyn ToolHandler>> =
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
            .collect();
        handlers["action_propose"].call(
            json!({ "action": "service_create", "args": args }),
            &doctor_caller(),
        )
    };
    // A setting the create would refuse is refused when the proposal is made, for the same reason in the same
    // words: the owner is never shown it, and no approval is spent on it.
    for (settings, why) in [
        (
            json!({ "pin": "registry.example/other@sha256:2222" }),
            "settings.pin: template pool does not let a create set it",
        ),
        (
            json!({ "url": "https://git.example@elsewhere.example/example-org" }),
            "settings.url: expected an https address like the template's default",
        ),
        (
            json!({ "url": "https://elsewhere.example/example-org" }),
            "settings.url: its host is git.example, as in the template's default",
        ),
        (
            json!({ "group": "7" }),
            "settings.group: expected a whole number, the type of the template's default",
        ),
        (
            json!({ "group": -1 }),
            "settings.group: expected a whole number of 0 or more",
        ),
        (
            json!({ "classes": [{ "name": "small", "cpu": 2.0 }] }),
            "settings.classes[1].cpu: expected a whole number, the type of the template's default",
        ),
        (
            json!({ "classes": [{ "name": "small", "memory": "8589934592GiB" }] }),
            "settings.classes[1].memory: expected a size such as 2GiB, above zero and at most the machine's memory (4GiB)",
        ),
        (
            json!({ "note": "pay \u{202e}eno ot" }),
            "settings.note: a value holds no control character and no character that reorders or hides text",
        ),
    ] {
        let said = refusal(propose(
            json!({ "name": "p1", "template": "pool", "settings": settings }),
        ));
        assert!(said.starts_with(why), "{settings}: {said}");
    }
    assert!(rig.entry_ids().is_empty());
    // A good one is proposed with its rows, approved by the owner, and run by the same handler.
    let proposed = propose(args.clone()).expect("the proposal is recorded");
    let rows = proposed["details"].as_array().expect("details");
    assert!(
        rows.contains(
            &json!({ "label": "Setting url", "value": "https://git.example/another-org" })
        ),
        "{proposed}"
    );
    assert!(rows.contains(&json!({ "label": "Setting group", "value": "7" })));
    let proposal = rig
        .kernel
        .lock()
        .expect("kernel")
        .propose_action(
            ActionKind::ServiceCreate,
            // Bound as the node binds a proposal when it is made.
            common::bound_create(&rig.dir, args.clone()),
            NOW,
            None,
        )
        .expect("the proposal");
    let statement = action_statement(
        "node1",
        &proposal.id,
        "service_create",
        &proposal.args_digest,
        NOW,
        &"7".repeat(32),
    )
    .expect("the statement");
    let approval = common::approve_statement(&key, &statement);
    let approved = {
        let mut kernel = rig.kernel.lock().expect("kernel");
        approve_action(
            &mut kernel,
            &json!({ "plan": proposal.id, "approval": approval }),
            NOW,
        )
        .expect("the owner's approval verifies")
    };
    let executor = ActionExecutor::new(
        rig.handlers
            .iter()
            .map(|(verb, handler)| (*verb, Arc::clone(handler))),
    );
    executor
        .run(&approved.action, &approved.args, &approved.grant)
        .expect("the approved create runs");
    // The machine got exactly the values the owner was shown.
    let got = guest_settings(&rig, "p1");
    assert_eq!(got["url"], "https://git.example/another-org");
    assert_eq!(got["group"], 7);
    assert_eq!(got["pin"], pool_template()["settings"]["pin"]);
}

/// Kernel access is a container template's and settings at create are a virtual machine's: no template has both, and
/// each argument is refused in words for the other kind of template, before anything is written. A node holds a
/// service of each kind's template side by side.
#[test]
fn kernel_access_and_create_settings_belong_to_two_kinds_of_template_and_neither_takes_the_others_argument()
 {
    let rig = rig();
    let dir = rig.dir.join("templates");
    let load = |name: &str, value: Value| {
        let mut value = value;
        value["name"] = json!(name);
        rig.template(name, value);
        service::load_template(&dir, name)
    };
    // A virtual-machine template with kernel access, and a container template that lists settings for a create.
    let mut machine = pool_template();
    machine["kernelAccess"] = json!({ "port": 7461 });
    assert!(
        load("both1", machine)
            .expect_err("refused")
            .message
            .contains("or kernelAccess: they need a container's environment, image or devices")
    );
    let mut container = nats_template();
    container["kernelAccess"] = json!({ "port": 7461 });
    container["settings"] = json!({ "url": "https://git.example/example-org" });
    container["createSettings"] = json!(["url"]);
    assert!(
        load("both2", container)
            .expect_err("refused")
            .message
            .contains(
                "only a virtual-machine template has a firstBoot, settings or createSettings"
            )
    );
    // Each kind alone loads, and keeps what is its own.
    let mut kern = nats_template();
    kern["kernelAccess"] = json!({ "port": 7461 });
    let kern = load("kern", kern).expect("a container template with kernel access");
    assert!(kern.kernel_access.is_some() && kern.create_settings.is_empty());
    let pool = service::load_template(&dir, "pool").expect("the settings template");
    assert!(pool.kernel_access.is_none() && !pool.create_settings.is_empty());

    let before = rig.fake.writes().len();
    // The machine's create does not take the container's argument, with or without its own.
    for args in [
        json!({ "name": "p1", "template": "pool", "kernelAccess": { "port": 7461 } }),
        json!({ "name": "p1", "template": "pool", "kernelAccess": { "port": 7461 },
            "settings": { "url": "https://git.example/another-org" } }),
    ] {
        assert!(matches!(
            rig.call("service_create", args),
            Err(CallError::Invalid(why))
                if why == "kernelAccess: template pool gives its service no access to the kernel"
        ));
    }
    // The container's template does not take the machine's argument: its check says so, and a create with it is
    // refused before anything is written (on this node already for the kernel access it has no socket for).
    assert_eq!(
        service::create_settings(&kern, Some(&json!({ "url": "https://git.example/x" })))
            .expect_err("refused")
            .message,
        "settings: template kern lets a create set none (its createSettings lists none)"
    );
    assert!(
        refusal(rig.call(
            "service_create",
            json!({ "name": "k1", "template": "kern", "settings": { "url": "https://git.example/x" } })
        ))
        .starts_with("template kern gives its service access to this node's kernel, and this node has no socket for it")
    );
    assert_eq!(rig.fake.writes().len(), before, "no refusal wrote anything");

    // Side by side on one node: the machine with its settings, and beside it a container of a template with
    // kernel access, which this node (it sets no services socket) refuses for that reason and no other.
    create_with(
        &rig,
        "p1",
        json!({ "url": "https://git.example/another-org" }),
    )
    .expect("the machine");
    assert_eq!(
        guest_settings(&rig, "p1")["url"],
        "https://git.example/another-org"
    );
    let why = refusal(rig.call(
        "service_create",
        json!({ "name": "k1", "template": "kern" }),
    ));
    assert!(
        why.starts_with("template kern gives its service access to this node's kernel, and this node has no socket for it"),
        "{why}"
    );
    // The machine's status shows its settings and no kernel access.
    let status = rig
        .call("service_status", json!({ "name": "p1" }))
        .expect("status");
    assert!(status.get("settings").is_some() && status.get("kernelAccess").is_none());
}

fn propose_settings(rig: &Rig, settings: Value) -> Result<Value, CallError> {
    let handlers: HashMap<_, _> = arca::handlers::plan_handlers_served(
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
    .collect();
    handlers["action_propose"].call(
        json!({"action":"service_update","args":{"name":"p1","settings":settings,"changes":{"forged":true}}}), &doctor()
    )
}

fn approve_settings(rig: &Rig, key: &common::SkKey, card: &Value) -> Result<Value, CallError> {
    let statement = action_statement(
        common::HOST,
        card["id"].as_str().unwrap(),
        "service_update",
        card["argsDigest"].as_str().unwrap(),
        NOW,
        &format!("{:032x}", SEQ.fetch_add(1, Ordering::SeqCst)),
    )
    .unwrap();
    let approval = common::approve_statement(key, &statement);
    let approved = approve_action(
        &mut rig.kernel.lock().unwrap(),
        &json!({"plan":card["id"], "approval":approval}),
        NOW,
    )
    .unwrap();
    ActionExecutor::new(rig.handlers.iter().map(|(v, h)| (*v, h.clone()))).run(
        &approved.action,
        &approved.args,
        &approved.grant,
    )
}

#[test]
fn vm_settings_update_an_older_guest_on_the_approved_card() {
    let key = common::SkKey::from_seed(64);
    let rig = Rig::with(mixed_kernel(&["br0"], roomy()), Some(&key), vec![]);
    let mut template = pool_template();
    template["secrets"] = json!(["ACCESS_KEY"]);
    rig.template("pool", template.clone());
    create_with(&rig, "p1", json!({"note":"custom","group":3})).unwrap();
    rig.call(
        "service_secret_set",
        json!({"name":"p1","key":"ACCESS_KEY","value":"test fixture"}),
    )
    .unwrap();
    let life = super::vm_secrets::life(&rig, std::time::Duration::from_secs(1));
    super::vm_secrets::start(&life, "p1").unwrap();
    rig.fake.add_volume(
        PROJECT,
        "vmpool",
        "workspace-data",
        json!({"description":"persistent data"}),
    );
    rig.fake.set_instance_device(
        PROJECT,
        "p1",
        "work",
        json!({
            "type":"disk", "pool":"vmpool", "source":"workspace-data", "path":"/var/lib/workspace"
        }),
    );
    let volume_path =
        format!("/1.0/storage-pools/vmpool/volumes/custom/workspace-data?project={PROJECT}");
    let volume = rig.get(&volume_path).expect("attached volume");
    let data = "/var/lib/workspace/data";
    rig.fake.write_guest_file(PROJECT, "p1", data, b"retained");
    let files = rig.fake.service_files();
    let original = instance(&rig, "p1");
    let record = entry(&rig, "service-p1").config;
    let acl = "/1.0/network-acls/arcak-svc-svc-p1?project=default";
    let rules = rig.get(acl).unwrap();
    let seed = guest_settings(&rig, "p1");
    template["settings"]["signIn"] = json!("single");
    template["createSettings"]
        .as_array_mut()
        .unwrap()
        .push(json!("signIn"));
    template["settings"]["ratio"] = json!(4.5);
    rig.template("pool", template);

    let writes = rig.fake.writes().len();
    for invalid in [
        json!({"group":4,"missing":true}),
        json!({"group":"4"}),
        json!({"pin":"wrong"}),
    ] {
        propose_settings(&rig, invalid).expect_err("refused before approval");
    }
    let patch = json!({"signIn":"members","group":4});
    rig.call("service_update", json!({"name":"p1","settings":patch}))
        .expect_err("approval required");
    let stale = propose_settings(&rig, json!({"group":6})).unwrap();
    let card = propose_settings(&rig, patch).unwrap();
    let rows = card["details"].as_array().unwrap();
    for (label, value) in [
        ("Previous group", "3"),
        ("New group", "4"),
        ("Previous signIn", "(unset)"),
        ("New signIn", "\"members\""),
    ] {
        assert!(
            rows.contains(&json!({"label":label,"value":value})),
            "{card}"
        );
    }
    assert_eq!(rig.fake.writes().len(), writes);
    let result = approve_settings(&rig, &key, &card).unwrap();
    assert_eq!(result["restarted"], true);
    let requests = rig.fake.service_requests();
    let wrote = requests
        .iter()
        .position(|r| r.method == "POST" && r.path.ends_with(service::GUEST_SETTINGS_PATH))
        .unwrap();
    assert!(requests[wrote + 1..].iter().any(|r| r.method == "PUT"
        && serde_json::from_slice::<Value>(&r.body).is_ok_and(|v| v["action"] == "restart")));
    let changes = json!({"settings":{"signIn":{"new":"members"}, "group":{"old":3,"new":4}}});
    assert_eq!(result["changes"], changes);
    let mut expected = seed;
    expected["signIn"] = json!("members");
    expected["group"] = json!(4);
    let mut after_files = rig.fake.service_files();
    let contents = after_files
        .remove(&format!("{PROJECT}/p1:{}", service::GUEST_SETTINGS_PATH))
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&contents).unwrap(),
        expected
    );
    assert_eq!(after_files, files, "data and guest secret bytes");
    assert_eq!(
        rig.call("service_status", json!({"name":"p1"})).unwrap()["settings"],
        expected
    );
    assert_eq!(instance(&rig, "p1")["devices"], original["devices"]);
    assert_eq!(
        guest_settings(&rig, "p1")["group"],
        3,
        "cloud-init seed is untouched"
    );
    let after = entry(&rig, "service-p1").config;
    assert_eq!(rig.get(&volume_path).unwrap(), volume);
    for field in ["ipv4", "secretRefs"] {
        assert_eq!(after[field], record[field]);
    }
    assert_eq!(
        instance(&rig, "p1")["config"]["volatile.uuid"],
        original["config"]["volatile.uuid"]
    );
    assert_eq!(rig.get(acl).unwrap(), rules);
    let journal = fs::read_to_string(rig.dir.join("service-updates.jsonl")).unwrap();
    assert!(
        journal
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .any(|v| v["step"] == "begin" && v["detail"] == changes)
    );
    let writes = rig.fake.writes().len();
    let stale = approve_settings(&rig, &key, &stale).unwrap_err();
    assert!(
        stale
            .refusal()
            .unwrap()
            .1
            .contains("changed since the owner's card")
    );
    assert_eq!(rig.fake.writes().len(), writes);
}

#[test]
fn updating_stopped_vm_settings_returns_it_to_stopped() {
    let key = common::SkKey::from_seed(65);
    let rig = Rig::with(mixed_kernel(&["br0"], roomy()), Some(&key), vec![]);
    rig.template("pool", pool_template());
    rig.call(
        "service_create",
        json!({"name":"p1","template":"pool","start":false}),
    )
    .unwrap();
    rig.fake
        .set_last_used(PROJECT, "p1", "2020-01-01T00:00:00Z");
    let card = propose_settings(&rig, json!({"open":true})).unwrap();
    assert_eq!(
        approve_settings(&rig, &key, &card).unwrap()["updated"],
        true
    );
    assert_eq!(instance(&rig, "p1")["status"], "Stopped");
    let writes = rig.fake.writes().len();
    let card = propose_settings(&rig, json!({"open":true})).unwrap();
    assert_eq!(
        approve_settings(&rig, &key, &card).unwrap()["updated"],
        false
    );
    assert_eq!(rig.fake.writes().len(), writes);
}

#[test]
fn vm_settings_before_first_boot_update_the_seed_without_starting() {
    let key = common::SkKey::from_seed(66);
    let rig = Rig::with(mixed_kernel(&["br0"], roomy()), Some(&key), vec![]);
    rig.template("pool", pool_template());
    rig.call(
        "service_create",
        json!({"name":"p1","template":"pool","start":false}),
    )
    .unwrap();
    rig.fake
        .set_last_used(PROJECT, "p1", "0001-01-01T00:00:00Z");
    let card = propose_settings(&rig, json!({"group":5})).unwrap();
    let before = rig.fake.writes().len();
    assert_eq!(
        approve_settings(&rig, &key, &card).unwrap()["restarted"],
        false
    );
    assert_eq!(guest_settings(&rig, "p1")["group"], 5);
    assert!(rig.fake.service_files().is_empty());
    assert!(
        rig.fake.writes()[before..]
            .iter()
            .all(|r| !r.path.contains("/state?"))
    );
}

#[test]
fn vm_settings_restore_the_guest_file_and_record_if_the_restart_fails() {
    let key = common::SkKey::from_seed(67);
    let rig = Rig::with(mixed_kernel(&["br0"], roomy()), Some(&key), vec![]);
    rig.template("pool", pool_template());
    create_with(&rig, "p1", json!({"group":9})).unwrap();
    let old = guest_settings(&rig, "p1");
    rig.fake.hang_stop("p1", false);
    let card = propose_settings(&rig, json!({"group":5})).unwrap();
    let error = approve_settings(&rig, &key, &card).unwrap_err();
    assert!(
        error
            .refusal()
            .unwrap()
            .1
            .contains("could not restart the VM"),
        "{error:?}"
    );
    let files = rig.fake.service_files();
    let bytes = &files[&format!("{PROJECT}/p1:{}", service::GUEST_SETTINGS_PATH)];
    assert_eq!(serde_json::from_slice::<Value>(bytes).unwrap(), old);
    assert_eq!(
        rig.call("service_status", json!({"name":"p1"})).unwrap()["settings"],
        old
    );
}

fn pin_update_rig(start: bool, with_pin: bool) -> Rig {
    let rig = Rig::with(mixed_kernel(&["br0"], roomy()), None, vec![]);
    let mut template = pool_template();
    template["settings"]["pin"] = json!(format!("registry.example/runner@{DIGEST}"));
    if with_pin {
        template["update"] = json!({"pin":"pin"});
    }
    rig.template("pool", template);
    rig.call(
        "service_create",
        json!({"name":"p1","template":"pool","settings":{"group":9},"start":start}),
    )
    .unwrap();
    rig
}

fn vm_pin_update(rig: &Rig, digest: &str) -> Result<Value, CallError> {
    rig.call(
        "service_update",
        json!({"name":"p1","digest":digest,"timeoutSeconds":1}),
    )
}

fn vm_settings_file(rig: &Rig) -> Value {
    serde_json::from_slice(
        &rig.fake.service_files()[&format!("{PROJECT}/p1:{}", service::GUEST_SETTINGS_PATH)],
    )
    .unwrap()
}

fn vm_pin_journal(path: &std::path::Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn vm_pin_update_retries_after_interruption_following_the_restart() {
    let mut rig = pin_update_rig(true, true);
    let record = entry(&rig, "service-p1").config;
    let actions = rig.fake.state_actions(PROJECT, "p1").len();
    let digest = format!("registry.example/runner@sha256:{}", "2".repeat(64));
    let journal = rig.dir.join("service-updates.jsonl");
    rig.handlers = service_handlers(
        rig.kernel.clone(),
        Arc::new(move || {
            assert!(
                !vm_pin_journal(&journal)
                    .last()
                    .is_some_and(|row| row["step"] == "power" && row["ok"] == true),
                "simulated interruption after restart"
            );
            NOW
        }),
        rig.cfg.clone(),
    )
    .into_iter()
    .collect();
    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        vm_pin_update(&rig, &digest)
    }));
    assert!(interrupted.is_err());
    assert_eq!(vm_settings_file(&rig)["pin"], digest);
    assert_eq!(
        &rig.fake.state_actions(PROJECT, "p1")[actions..],
        ["restart"]
    );
    assert_eq!(entry(&rig, "service-p1").config, record);

    // The process restart discards the unwound handler and the poisoned in-memory gate.
    rig.kernel.lock().unwrap().write_gate().clear_poison();
    rig.handlers = service_handlers(rig.kernel.clone(), Arc::new(|| NOW), rig.cfg.clone())
        .into_iter()
        .collect();
    let requests = rig.fake.service_requests().len();
    assert_eq!(vm_pin_update(&rig, &digest).unwrap()["updated"], true);
    assert!(
        rig.fake.service_requests()[requests..]
            .iter()
            .any(|request| {
                request.method == "POST" && request.path.contains(service::GUEST_SETTINGS_PATH)
            })
    );
    assert_eq!(
        &rig.fake.state_actions(PROJECT, "p1")[actions..],
        ["restart", "restart"]
    );
    assert_eq!(
        entry(&rig, "service-p1").config["vm"]["settings"]["pin"],
        digest
    );
}

#[test]
fn vm_pin_update_refuses_an_unavailable_guest_agent_without_rollback() {
    let rig = pin_update_rig(true, true);
    let record = entry(&rig, "service-p1").config;
    let files = rig.fake.service_files();
    let requests = rig.fake.service_requests().len();
    let actions = rig.fake.state_actions(PROJECT, "p1");
    rig.fake.set_guest_agent_unready(2);

    let digest = format!("registry.example/runner@sha256:{}", "2".repeat(64));
    let error = vm_pin_update(&rig, &digest).unwrap_err();
    let (code, message) = error.refusal().unwrap();
    assert_eq!(code, "refused");
    assert!(message.ends_with("Nothing was changed"), "{message}");
    assert_eq!(entry(&rig, "service-p1").config, record);
    assert_eq!(rig.fake.service_files(), files);
    assert_eq!(rig.fake.state_actions(PROJECT, "p1"), actions);
    // The ownership and power checks read the instance; only one file request reaches the guest.
    let sent: Vec<_> = rig.fake.service_requests()[requests..]
        .iter()
        .filter(|request| request.path.contains("/files?"))
        .map(|request| (request.method.clone(), request.path.clone()))
        .collect();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].0, "POST");
    assert!(sent[0].1.contains(service::GUEST_SETTINGS_PATH), "{sent:?}");

    let rows = vm_pin_journal(&rig.dir.join("service-updates.jsonl"));
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[1]["step"], "guest settings");
    assert_eq!(rows[1]["ok"], false);
    assert_eq!(
        rows[1]["detail"]["why"],
        "could not write the guest settings file"
    );
    assert_eq!(rows[2]["detail"]["why"], rows[1]["detail"]["why"]);
}

#[test]
fn vm_pin_update_reports_failed_rollback_if_the_restored_vm_does_not_stay_running() {
    let mut rig = pin_update_rig(true, true);
    rig.handlers = arca::handlers::service_handlers_updating(
        rig.kernel.clone(),
        Arc::new(|| NOW),
        rig.cfg.clone(),
        None,
        arca::handlers::UpdateOptions {
            pace: std::time::Duration::from_millis(10),
            ..Default::default()
        },
    )
    .into_iter()
    .collect();
    // Both restarted versions stop during health checks. A temporary boot lasts long
    // enough to write the old file and restart onto it.
    rig.fake.exit_after_start(PROJECT, "p1", 8, "exited");
    let old = guest_settings(&rig, "p1");
    let record = entry(&rig, "service-p1").config;
    let actions = rig.fake.state_actions(PROJECT, "p1").len();

    let digest = format!("registry.example/runner@sha256:{}", "2".repeat(64));
    let error = vm_pin_update(&rig, &digest).unwrap_err();
    assert_eq!(error.refusal().unwrap().0, "rollback_failed");
    assert_eq!(vm_settings_file(&rig), old);
    assert_eq!(entry(&rig, "service-p1").config, record);
    assert_eq!(
        &rig.fake.state_actions(PROJECT, "p1")[actions..],
        ["restart", "start", "restart"]
    );
    assert_eq!(instance(&rig, "p1")["status"], "Stopped");
    let rows = vm_pin_journal(&rig.dir.join("service-updates.jsonl"));
    let failed = rows
        .iter()
        .find(|row| row["step"] == "restore health")
        .unwrap();
    assert_eq!(failed["ok"], false);
    assert_eq!(
        failed["detail"]["why"],
        "health check: the VM did not stay running"
    );
}

#[test]
fn vm_pin_update_writes_guest_and_record_and_restarts_without_rebuilding() {
    let rig = pin_update_rig(true, true);
    let before = instance(&rig, "p1");
    let actions = rig.fake.state_actions(PROJECT, "p1").len();
    let digest = format!("other.example/team/runner@sha256:{}", "2".repeat(64));
    let verb = arca_api::verb("service_update").unwrap();
    arca_api::conforms(&(verb.params)(), &json!({"name":"p1","digest":digest})).unwrap();

    let result = vm_pin_update(&rig, &digest).expect("update");
    arca_api::conforms(&(verb.result)(), &result).unwrap();
    assert_eq!(result["updated"], true);
    assert_eq!(result["digest"], digest);
    assert_eq!(result["restarted"], true);
    assert_eq!(
        &rig.fake.state_actions(PROJECT, "p1")[actions..],
        ["restart"]
    );
    assert!(rig.fake.rebuilds(PROJECT, "p1").is_empty());
    let after = instance(&rig, "p1");
    assert_eq!(after["status"], "Running");
    assert_eq!(after["devices"], before["devices"]);
    assert_eq!(
        after["config"]["volatile.uuid"],
        before["config"]["volatile.uuid"]
    );
    let status = rig.call("service_status", json!({"name":"p1"})).unwrap();
    assert_eq!(status["update"]["pin"], digest);
    assert_eq!(status["update"]["state"], "differs");
    assert_eq!(status["settings"], vm_settings_file(&rig));
    assert_eq!(status["settings"]["group"], 9);
    assert_eq!(
        entry(&rig, "service-p1").config["vm"]["settings"]["pin"],
        digest
    );
    let writes = rig.fake.writes().len();
    assert_eq!(vm_pin_update(&rig, &digest).unwrap()["updated"], false);
    assert_eq!(rig.fake.writes().len(), writes);
}

#[test]
fn vm_pin_update_rejects_malformed_digest_without_writing() {
    let rig = pin_update_rig(true, true);
    let writes = rig.fake.writes().len();
    let record = entry(&rig, "service-p1").config;
    for digest in [
        DIGEST.to_string(),
        "registry.example/runner:latest".into(),
        "registry.example/runner@sha256:1234".into(),
        format!("registry.example/@{DIGEST}"),
        format!("registry.example//runner@{DIGEST}"),
    ] {
        assert!(
            matches!(vm_pin_update(&rig, &digest), Err(CallError::Invalid(message)) if message.contains("<registry>/<name>@sha256:")),
            "{digest}"
        );
    }
    assert_eq!(rig.fake.writes().len(), writes);
    assert_eq!(entry(&rig, "service-p1").config, record);
    assert!(!rig.dir.join("service-updates.jsonl").exists());
}

/// Astra round 6 #5: a VM whose guest says it is ready reads `Ready` after each restart. The pin's health window takes
/// it as running: the update goes through with no rollback, and a rollback's own health window takes it too.
#[test]
fn vm_pin_update_takes_a_ready_vm_as_running_in_both_health_windows() {
    let rig = pin_update_rig(true, true);
    rig.fake.ready_after_start(PROJECT, "p1");
    let actions = rig.fake.state_actions(PROJECT, "p1").len();
    let digest = format!("registry.example/runner@sha256:{}", "2".repeat(64));
    let result = vm_pin_update(&rig, &digest).expect("a Ready VM is healthy");
    assert_eq!(result["updated"], true);
    assert_eq!(result["restarted"], true);
    assert_eq!(
        &rig.fake.state_actions(PROJECT, "p1")[actions..],
        ["restart"]
    );
    assert_eq!(instance(&rig, "p1")["status"], "Ready");
    assert!(!arca::boot_unsettled::unsettled(
        &rig.cfg,
        &arca_kernel::desired::EntryId("service-p1".into())
    ));

    // The next pin's boot exits during its health window: the rollback restarts it on the old settings, where it reads
    // `Ready` again, and that is a confirmed rollback.
    let record = entry(&rig, "service-p1").config;
    let old = vm_settings_file(&rig);
    let actions = rig.fake.state_actions(PROJECT, "p1").len();
    rig.fake.exit_after_next_start(PROJECT, "p1", 2, "exited");
    let next = format!("registry.example/runner@sha256:{}", "3".repeat(64));
    let error = vm_pin_update(&rig, &next).unwrap_err();
    let (code, message) = error.refusal().expect("update refusal");
    assert_eq!(code, "rolled_back", "{message}");
    assert_eq!(entry(&rig, "service-p1").config, record);
    assert_eq!(vm_settings_file(&rig), old);
    assert_eq!(instance(&rig, "p1")["status"], "Ready");
    assert_eq!(
        &rig.fake.state_actions(PROJECT, "p1")[actions..],
        ["restart", "start", "restart"]
    );
    let rows = vm_pin_journal(&rig.dir.join("service-updates.jsonl"));
    assert!(
        rows.iter()
            .any(|row| row["step"] == "restore health" && row["ok"] == true),
        "{rows:?}"
    );
    // Round 11: no rollback takes the boot mark off, for a VM as for a container.
    assert!(arca::boot_unsettled::unsettled(
        &rig.cfg,
        &arca_kernel::desired::EntryId("service-p1".into())
    ));
}

#[test]
fn vm_pin_update_rolls_back_a_vm_that_stops_during_health_check() {
    let rig = pin_update_rig(true, true);
    let record = entry(&rig, "service-p1").config;
    let old = guest_settings(&rig, "p1");
    let actions = rig.fake.state_actions(PROJECT, "p1").len();
    rig.fake.exit_after_next_start(PROJECT, "p1", 2, "exited");

    let digest = format!("registry.example/runner@sha256:{}", "2".repeat(64));
    let error = vm_pin_update(&rig, &digest).unwrap_err();
    let (code, message) = error.refusal().expect("update refusal");
    assert_eq!(code, "rolled_back");
    assert!(
        message.contains("health check") && message.contains("rolled back"),
        "{message}"
    );
    assert_eq!(entry(&rig, "service-p1").config, record);
    assert_eq!(vm_settings_file(&rig), old);
    assert_eq!(instance(&rig, "p1")["status"], "Running");
    assert_eq!(
        &rig.fake.state_actions(PROJECT, "p1")[actions..],
        ["restart", "start", "restart"]
    );
    assert!(rig.fake.rebuilds(PROJECT, "p1").is_empty());
    let rows = vm_pin_journal(&rig.dir.join("service-updates.jsonl"));
    assert!(rows.iter().any(|row| row["step"] == "health"
        && row["ok"] == false
        && row["detail"]["why"] == "health check: the VM did not stay running"));
    assert!(
        rows.iter()
            .all(|row| row["step"] != "record" && row["step"] != "restore record")
    );
    assert!(
        rows.iter()
            .any(|row| row["step"] == "restore health" && row["ok"] == true)
    );
    assert_eq!(rows.last().unwrap()["step"], "end");
    assert_eq!(rows.last().unwrap()["detail"]["rolledBack"], true);
}

#[test]
fn vm_pin_update_keeps_a_previously_used_stopped_vm_stopped() {
    let rig = pin_update_rig(false, true);
    rig.fake
        .set_last_used(PROJECT, "p1", "2020-01-01T00:00:00Z");
    let actions = rig.fake.state_actions(PROJECT, "p1").len();
    let digest = format!("registry.example/runner@sha256:{}", "2".repeat(64));
    let result = vm_pin_update(&rig, &digest).unwrap();
    assert_eq!(result["restarted"], false);
    assert_eq!(vm_settings_file(&rig)["pin"], digest);
    assert_eq!(instance(&rig, "p1")["status"], "Stopped");
    assert_eq!(
        &rig.fake.state_actions(PROJECT, "p1")[actions..],
        ["start", "stop"]
    );
}

#[test]
fn vm_pin_update_preserves_the_refusal_for_a_vm_without_a_pin() {
    let rig = pin_update_rig(true, false);
    let writes = rig.fake.writes().len();
    let error = vm_pin_update(&rig, DIGEST).unwrap_err();
    assert!(
        error
            .refusal()
            .unwrap()
            .1
            .contains("only a container service")
    );
    assert_eq!(rig.fake.writes().len(), writes);
}

#[test]
fn vm_pin_update_updates_the_first_boot_seed_without_starting() {
    let rig = pin_update_rig(false, true);
    rig.fake
        .set_last_used(PROJECT, "p1", "0001-01-01T00:00:00Z");
    let digest = format!("registry.example/runner@sha256:{}", "2".repeat(64));
    let actions = rig.fake.state_actions(PROJECT, "p1");
    assert_eq!(vm_pin_update(&rig, &digest).unwrap()["restarted"], false);
    assert_eq!(rig.fake.state_actions(PROJECT, "p1"), actions);
    assert!(rig.fake.service_files().is_empty());
    assert_eq!(guest_settings(&rig, "p1")["pin"], digest);
    assert_eq!(
        rig.call("service_status", json!({"name":"p1"})).unwrap()["update"]["pin"],
        digest
    );
}
