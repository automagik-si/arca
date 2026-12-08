//! Provisional creates: a deploy inside a tenant may be rolled back by the token that opened it, until it is confirmed or
//! 15 minutes old. And the front rule, which follows the node's front service and each deploy's state.
use super::*;

const WINDOW: u64 = 15 * 60 * 1000;
const TOOLS: [&str; 5] = [
    "service_create",
    "service_connect",
    "deploy_confirm",
    "deploy_rollback",
    "tenant_usage",
];

fn by(rig: &Rig, token: &str, verb: &str, args: Value) -> Result<Value, CallError> {
    rig.call_token(token, verb, args, &TOOLS)
}

/// The usual policy with room for six instances in a tenant.
fn roomy() -> Value {
    let mut policy = policy();
    policy["defaultCaps"]["instances"] = json!(6);
    policy["defaultCaps"]["containers"] = json!(6);
    policy["defaultCaps"]["cpu"] = json!(16);
    policy
}

fn ingress(rig: &Rig, tenant: &str, name: &str) -> Vec<Value> {
    rig.get(&format!(
        "/1.0/network-acls/arcak-t-{tenant}-svc-{name}?project=default"
    ))
    .unwrap_or_else(|| panic!("the ACL of {name}"))["ingress"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn instance(rig: &Rig, tenant: &str, name: &str) -> Option<Value> {
    rig.get(&format!(
        "/1.0/instances/{name}-{tenant}?project=arcak-t-{tenant}"
    ))
}

fn usage(rig: &Rig, tenant: &str) -> Vec<Value> {
    rig.call("tenant_usage", json!({ "id": tenant })).unwrap()["instances"]
        .as_array()
        .cloned()
        .unwrap()
}

/// Tenant A with an ordinary service `old`, a deploy `d1` of a database service, a service and a link (token `cloud`), and a
/// deploy `d2` of one service (token `other`).
fn deployed() -> Rig {
    let rig = two_tenants(roomy());
    rig.call(
        "service_create",
        json!({ "name": "old", "template": "app", "tenant": A }),
    )
    .expect("an ordinary service");
    by(
        &rig,
        "cloud",
        "service_create",
        json!({ "name": "db", "template": "app", "tenant": A, "deploy": "d1" }),
    )
    .expect("a database service in the deploy");
    by(
        &rig,
        "cloud",
        "service_create",
        json!({ "name": "web", "template": "app", "tenant": A, "deploy": "d1" }),
    )
    .expect("a service in the deploy");
    by(
        &rig,
        "cloud",
        "service_connect",
        json!({ "from": "old", "to": "web", "tenant": A }),
    )
    .expect("a link the deploy needs");
    by(
        &rig,
        "other",
        "service_create",
        json!({ "name": "side", "template": "app", "tenant": A, "deploy": "d2" }),
    )
    .expect("another deploy");
    rig
}

#[test]
fn a_rollback_inside_the_window_removes_exactly_the_deploys_own_things() {
    let rig = deployed();
    // The deploy is recorded on each entry, and journaled with the token that made it.
    assert_eq!(
        rig.entry("t-aaaaaaaa-service-web")["tenant"]["deploy"],
        "d1"
    );
    assert_eq!(rig.entry("t-aaaaaaaa-service-db")["tenant"]["deploy"], "d1");
    assert!(
        rig.entry("t-aaaaaaaa-service-old")["tenant"]
            .get("deploy")
            .is_none()
    );
    let journal = fs::read_to_string(rig.dir.join("tenant-deploys.jsonl")).unwrap();
    let rows: Vec<Value> = journal
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        rows.len(),
        3,
        "one line for each create that named a deploy"
    );
    assert_eq!(rows[0]["kind"], "create");
    assert_eq!(rows[0]["token_id"], "cloud");
    assert_eq!(rows[0]["tenant"], A);
    assert_eq!(rows[0]["deploy"], "d1");
    assert_eq!(rows[0]["entry"], "t-aaaaaaaa-service-db");
    // The database runs: a rollback takes a started instance too.
    assert_eq!(
        instance(&rig, A, "db").expect("the database")["status"],
        "Running"
    );
    // Usage flags what is provisional, so nothing is billed for a deploy that is rolled back.
    let flagged: Vec<(String, Value, Value)> = usage(&rig, A)
        .iter()
        .map(|row| {
            (
                row["service"].as_str().unwrap().to_string(),
                row["provisional"].clone(),
                row["deploy"].clone(),
            )
        })
        .collect();
    assert_eq!(
        flagged,
        [
            ("db".to_string(), json!(true), json!("d1")),
            ("old".to_string(), Value::Null, Value::Null),
            ("side".to_string(), json!(true), json!("d2")),
            ("web".to_string(), json!(true), json!("d1")),
        ]
    );
    // Another token may neither roll it back nor confirm it nor add to it.
    let before = rig.fake().writes().len();
    for (verb, args) in [
        ("deploy_rollback", json!({ "tenant": A, "deploy": "d1" })),
        ("deploy_confirm", json!({ "tenant": A, "deploy": "d1" })),
        (
            "service_create",
            json!({ "name": "more", "template": "app", "tenant": A, "deploy": "d1" }),
        ),
    ] {
        let (code, message) = refusal(by(&rig, "other", verb, args));
        assert_eq!(code, "refused", "{verb}");
        let words = if verb == "service_create" {
            "only the caller that opened a deploy adds to it"
        } else {
            "only the token that opened"
        };
        assert!(message.contains(words), "{verb}: {message}");
    }
    // A deploy is one tenant's: the same id in B, or an id nobody opened, is not found.
    for args in [
        json!({ "tenant": B, "deploy": "d1" }),
        json!({ "tenant": A, "deploy": "nothing" }),
    ] {
        let (code, _) = refusal(by(&rig, "cloud", "deploy_rollback", args));
        assert_eq!(code, "not_found");
    }
    assert_eq!(
        rig.fake().writes().len(),
        before,
        "no refusal wrote anything"
    );
    // Its own token rolls it back, with no approval.
    let mark = rig.fake().requests().len();
    let rolled = by(
        &rig,
        "cloud",
        "deploy_rollback",
        json!({ "tenant": A, "deploy": "d1" }),
    )
    .expect("the rollback");
    assert_eq!(rolled["rolledBack"], true);
    let mut removed: Vec<&str> = rolled["removed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    removed.sort_unstable();
    assert_eq!(removed, ["db", "web"]);
    // Exactly the deploy's things are gone: instances, ACLs, records and secrets.
    assert!(instance(&rig, A, "db").is_none() && instance(&rig, A, "web").is_none());
    for name in ["arcak-t-aaaaaaaa-svc-db", "arcak-t-aaaaaaaa-svc-web"] {
        assert!(
            rig.get(&format!("/1.0/network-acls/{name}?project=default"))
                .is_none(),
            "{name}"
        );
    }
    let ids: Vec<String> = rig.entries().into_iter().map(|entry| entry.id.0).collect();
    assert!(
        !ids.iter()
            .any(|id| id.ends_with("-web") || id.ends_with("-db")),
        "{ids:?}"
    );
    // Everything else of the tenant stands: the ordinary service, the other deploy, the tenant.
    assert!(instance(&rig, A, "old").is_some() && instance(&rig, A, "side").is_some());
    assert!(ids.iter().any(|id| id == "t-aaaaaaaa-service-side"));
    // The link the deploy needed went with it: the ordinary service no longer names the removed one.
    assert_eq!(rig.entry("t-aaaaaaaa-service-old")["links"], json!([]));
    // The order: each instance is deleted and read back absent before its ACL, and nothing was refused.
    let requests = &rig.fake().requests()[mark..];
    for (name, acl) in [("web", "svc-web"), ("db", "svc-db")] {
        let path = format!("/1.0/instances/{name}-aaaaaaaa?project=arcak-t-aaaaaaaa");
        let acl = format!("/1.0/network-acls/arcak-t-aaaaaaaa-{acl}?project=default");
        let deleted = requests
            .iter()
            .position(|r| r.method == "DELETE" && r.path == path)
            .expect("instance delete");
        let rules = requests
            .iter()
            .position(|r| r.method == "DELETE" && r.path == acl)
            .expect("ACL delete");
        assert!(deleted < rules);
        assert!(
            requests[deleted..rules]
                .iter()
                .any(|r| r.method == "GET" && r.path == path && r.status == 404)
        );
    }
    assert!(
        requests
            .iter()
            .filter(|r| r.method == "DELETE")
            .all(|r| r.status < 400)
    );
    // It is journaled as a rollback of that deploy, by that token; and it is done once.
    let journal = fs::read_to_string(rig.dir.join("tenant-deploys.jsonl")).unwrap();
    let last: Value = serde_json::from_str(journal.lines().last().unwrap()).unwrap();
    assert_eq!(last["kind"], "rollback");
    assert_eq!(last["deploy"], "d1");
    assert_eq!(last["token_id"], "cloud");
    assert_eq!(last["ok"], true);
    let (_, message) = refusal(by(
        &rig,
        "cloud",
        "deploy_rollback",
        json!({ "tenant": A, "deploy": "d1" }),
    ));
    assert!(message.contains("it was rolled back"), "{message}");
    let (_, message) = refusal(by(
        &rig,
        "cloud",
        "service_create",
        json!({ "name": "late", "template": "app", "tenant": A, "deploy": "d1" }),
    ));
    assert!(message.contains("deploy d1 is closed"), "{message}");
}

#[test]
fn after_a_confirm_a_rollback_is_refused_and_the_services_are_ordinary() {
    let rig = deployed();
    assert_eq!(
        by(
            &rig,
            "cloud",
            "deploy_confirm",
            json!({ "tenant": A, "deploy": "d1" })
        )
        .expect("the confirm"),
        json!({ "confirmed": true, "deploy": "d1" })
    );
    let (code, message) = refusal(by(
        &rig,
        "cloud",
        "deploy_rollback",
        json!({ "tenant": A, "deploy": "d1" }),
    ));
    assert_eq!(code, "refused");
    assert_eq!(
        message,
        "roll back deploy d1: it was confirmed, so its services are ordinary now and a removal needs the owner's approval"
    );
    assert!(instance(&rig, A, "db").is_some() && instance(&rig, A, "web").is_some());
    // Usage no longer flags them; the other deploy is still provisional.
    let flagged: Vec<String> = usage(&rig, A)
        .iter()
        .filter(|row| row["provisional"] == json!(true))
        .map(|row| row["service"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(flagged, ["side"]);
    // A removal needs the owner now, as for every service: a direct call is refused, an approved one runs.
    let (code, _) = refusal(rig.call(
        "service_remove",
        json!({ "name": "web", "tenant": A, "approval": "x" }),
    ));
    assert_eq!(code, "owner_approval");
    rig.approved("service_remove", json!({ "name": "web", "tenant": A }))
        .expect("the approved removal");
    // A confirm is said again without harm, and nothing is added to a confirmed deploy.
    by(
        &rig,
        "cloud",
        "deploy_confirm",
        json!({ "tenant": A, "deploy": "d1" }),
    )
    .expect("again");
    let (_, message) = refusal(by(
        &rig,
        "cloud",
        "service_create",
        json!({ "name": "late", "template": "app", "tenant": A, "deploy": "d1" }),
    ));
    assert!(message.contains("deploy d1 is closed"), "{message}");
}

#[test]
fn the_fifteen_minutes_run_from_the_journal_and_a_restart_does_not_reset_them() {
    let rig = deployed();
    // One second before the end, after a restart, the other deploy can still be rolled back.
    rig.clock.store(NOW + WINDOW - 1_000, Ordering::SeqCst);
    let rig = rig.restart();
    by(
        &rig,
        "other",
        "deploy_rollback",
        json!({ "tenant": A, "deploy": "d2" }),
    )
    .expect("a rollback inside the window, after a restart");
    assert!(instance(&rig, A, "side").is_none());
    // At fifteen minutes the first deploy is ordinary, restart or not.
    rig.clock.store(NOW + WINDOW, Ordering::SeqCst);
    let rig = rig.restart();
    let refused = "roll back deploy d1: its 15 minutes passed at 2026-10-30T12:15:00.000Z, so its services are ordinary now and a removal needs the owner's approval";
    let (code, message) = refusal(by(
        &rig,
        "cloud",
        "deploy_rollback",
        json!({ "tenant": A, "deploy": "d1" }),
    ));
    assert_eq!((code.as_str(), message.as_str()), ("refused", refused));
    assert!(instance(&rig, A, "db").is_some() && instance(&rig, A, "web").is_some());
    assert!(
        usage(&rig, A)
            .iter()
            .all(|row| row.get("provisional").is_none())
    );
    let (_, message) = refusal(by(
        &rig,
        "cloud",
        "deploy_confirm",
        json!({ "tenant": A, "deploy": "d1" }),
    ));
    assert!(
        message.starts_with("confirm deploy d1: its 15 minutes passed"),
        "{message}"
    );
}

#[test]
fn a_deploy_is_for_a_create_inside_a_tenant_only() {
    let rig = two_tenants(policy());
    for (verb, args) in [
        (
            "service_create",
            json!({ "name": "web", "template": "app", "deploy": "d1" }),
        ),
        (
            "service_connect",
            json!({ "from": "a", "to": "b", "deploy": "d1" }),
        ),
        // A link is not part of a deploy by itself: the field is refused inside a tenant too.
        (
            "service_connect",
            json!({ "from": "a", "to": "b", "tenant": A, "deploy": "d1" }),
        ),
    ] {
        assert!(
            matches!(by(&rig, "cloud", verb, args), Err(CallError::Invalid(_))),
            "{verb}"
        );
    }
    assert!(matches!(
        by(
            &rig,
            "cloud",
            "service_create",
            json!({ "name": "web", "template": "app", "tenant": A, "deploy": "Not An Id" })
        ),
        Err(CallError::Invalid(_))
    ));
    assert!(
        !rig.dir.join("tenant-deploys.jsonl").exists(),
        "nothing was journaled"
    );
    assert!(
        rig.entries()
            .iter()
            .all(|entry| entry.plugin.0 != "arca.service")
    );
}

#[test]
fn the_front_reaches_only_ordinary_services_and_follows_a_front_that_is_made_again() {
    let mut fronted = policy();
    fronted["front"] = json!("edge");
    let rig = two_tenants(fronted);
    let create = |name: &str| {
        rig.call("service_create", json!({ "name": name, "template": "app" }))
            .unwrap_or_else(|error| panic!("{name}: {error:?}"))["ipv4"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let front_rule = |name: &str| -> Option<String> {
        ingress(&rig, A, name)
            .iter()
            .find(|rule| rule["description"] == "the node's front service to the declared ports")
            .map(|rule| rule["source"].as_str().unwrap().to_string())
    };
    let first = create("edge");
    rig.call(
        "service_create",
        json!({ "name": "old", "template": "app", "tenant": A }),
    )
    .unwrap();
    by(
        &rig,
        "cloud",
        "service_create",
        json!({ "name": "web", "template": "app", "tenant": A, "deploy": "d1" }),
    )
    .unwrap();
    // The front reaches the ordinary service, and not the provisional one: a pass changes nothing while it is provisional.
    assert_eq!(front_rule("old"), Some(format!("{first}/32")));
    assert_eq!(front_rule("web"), None);
    assert_eq!(
        arca::handlers::sync_front(&rig.kernel, &rig_config(&rig), rig.now()).unwrap(),
        0
    );
    assert_eq!(front_rule("web"), None);
    // Confirmed, it is ordinary, and the front reaches its declared ports.
    by(
        &rig,
        "cloud",
        "deploy_confirm",
        json!({ "tenant": A, "deploy": "d1" }),
    )
    .unwrap();
    assert_eq!(front_rule("web"), Some(format!("{first}/32")));
    assert_eq!(ingress(&rig, A, "web")[0]["destination_port"], "8080,9090");
    // A deploy nobody confirms becomes ordinary after 15 minutes, and the next pass opens it to the front.
    by(
        &rig,
        "cloud",
        "service_create",
        json!({ "name": "slow", "template": "app", "tenant": A, "deploy": "d2" }),
    )
    .unwrap();
    assert_eq!(front_rule("slow"), None);
    rig.clock.store(NOW + WINDOW, Ordering::SeqCst);
    assert_eq!(
        arca::handlers::sync_front(&rig.kernel, &rig_config(&rig), rig.now()).unwrap(),
        1
    );
    assert_eq!(front_rule("slow"), Some(format!("{first}/32")));
    // The front is removed and made again at another address: every tenant service's ACL follows.
    rig.approved("service_remove", json!({ "name": "edge" }))
        .expect("the front is removed");
    assert_eq!(
        arca::handlers::sync_front(&rig.kernel, &rig_config(&rig), rig.now()).unwrap(),
        3
    );
    for name in ["old", "web", "slow"] {
        assert_eq!(front_rule(name), None, "no front, no rule: {name}");
    }
    let second = create("edge");
    assert_ne!(second, first);
    for name in ["old", "web", "slow"] {
        assert_eq!(
            front_rule(name),
            Some(format!("{second}/32")),
            "{name} follows the new front"
        );
        assert!(
            !serde_json::to_string(&ingress(&rig, A, name))
                .unwrap()
                .contains(&format!("{first}/32"))
        );
    }
    // A pass over a node where nothing changed writes nothing.
    let writes = rig.fake().writes().len();
    assert_eq!(
        arca::handlers::sync_front(&rig.kernel, &rig_config(&rig), rig.now()).unwrap(),
        0
    );
    assert_eq!(rig.fake().writes().len(), writes);
}

#[test]
fn a_workspace_import_keeps_the_front_of_an_expired_unconfirmed_deploy() {
    let mut fronted = policy();
    fronted["front"] = json!("edge");
    let rig = two_tenants(fronted);
    let front = rig
        .call(
            "service_create",
            json!({ "name": "edge", "template": "app" }),
        )
        .unwrap()["ipv4"]
        .clone();
    by(
        &rig,
        "cloud",
        "service_create",
        json!({ "name": "workspace", "template": "vm", "tenant": A, "deploy": "d1" }),
    )
    .unwrap();
    let cfg = rig_config(&rig);
    let now = NOW + WINDOW;
    assert_eq!(
        arca::handlers::sync_front(&rig.kernel, &cfg, now).unwrap(),
        1
    );
    let id = "t-aaaaaaaa-service-workspace";
    let mut record = rig.entry(id);
    assert_eq!(record["tenant"]["front"], front);
    record["backend"] = json!({ "type": "firecracker", "rootfs": "workspace.ext4" });
    let imported = arca::handlers::service_entry(id, "arca.service", record);
    rig.kernel
        .lock()
        .unwrap()
        .propose(vec![arca::desired_store::EntryChange::Put(imported)], now)
        .unwrap();

    assert_eq!(
        arca::handlers::sync_front(&rig.kernel, &cfg, now).unwrap(),
        0
    );
    assert_eq!(rig.entry(id)["tenant"]["front"], front);
}

/// The node config the rig serves with, for a call that takes it.
fn rig_config(rig: &Rig) -> NodeConfig {
    serde_json::from_value(json!({
        "stateDir": rig.dir,
        "incus": {"socket": rig.socket},
        "listen": {"unix": rig.dir.join("arca.sock")},
        "tokens": {"hashDir": rig.dir.join("tokens")},
        "kernel": rig.kernel_config
    }))
    .expect("config")
}

#[test]
fn one_owner_approval_removes_everything_a_confirmed_deploy_created_and_nothing_else() {
    let rig = deployed();
    let propose = |args: Value| {
        rig.call(
            "action_propose",
            json!({ "action": "deploy_remove", "args": args }),
        )
    };
    // A deploy that is still provisional is its own token's to roll back: the proposal is refused, nothing is recorded.
    let (code, message) = refusal(propose(json!({ "tenant": A, "deploy": "d1" })));
    assert_eq!(code, "refused");
    assert_eq!(
        message,
        "remove deploy d1: it is still provisional; the token that opened it rolls it back with deploy_rollback, or confirms it first"
    );
    // An id nobody opened, and the same id in another tenant, are not found.
    for args in [
        json!({ "tenant": A, "deploy": "nothing" }),
        json!({ "tenant": B, "deploy": "d1" }),
    ] {
        let (code, _) = refusal(propose(args));
        assert_eq!(code, "not_found");
    }
    assert!(rig.kernel.lock().unwrap().action_proposals().is_empty());
    by(
        &rig,
        "cloud",
        "deploy_confirm",
        json!({ "tenant": A, "deploy": "d1" }),
    )
    .unwrap();
    // A direct call is not an approval.
    let (code, _) = refusal(rig.call(
        "deploy_remove",
        json!({ "tenant": A, "deploy": "d1", "approval": "0123456789abcdef0123456789abcdef" }),
    ));
    assert_eq!(code, "NotApproved");
    // The proposal's digest covers the tenant and the deploy: another deploy, or another tenant, is another digest.
    let digest = |args: Value| {
        arca::action_proposal::action_args_digest("deploy_remove", &args).expect("a digest")
    };
    let proposed = propose(json!({ "tenant": A, "deploy": "d1" })).expect("the proposal");
    assert_eq!(proposed["args"], json!({ "tenant": A, "deploy": "d1" }));
    // The owner's card names every part of the deploy, with its kind, and the tenant.
    let card: Vec<(&str, &str)> = proposed["details"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["label"].as_str().unwrap(),
                row["value"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(card[0], ("Deploy", "d1"));
    assert_eq!(card[1], ("Parts", "db (container), web (container)"));
    assert_eq!(card[3], ("Tenant", A));
    // The card is the same after a restart: the parts were read when the removal was proposed, and are kept.
    let rig = rig.restart();
    let waiting = rig.kernel.lock().unwrap().action_proposals().to_vec();
    assert_eq!(waiting.len(), 1);
    let kept: Vec<(&str, &str)> = waiting[0]
        .details
        .iter()
        .map(|row| (row.label.as_str(), row.value.as_str()))
        .collect();
    assert_eq!(kept[1], ("Parts", "db (container), web (container)"));
    assert_eq!(kept.len(), 4);
    let propose = |args: Value| {
        rig.call(
            "action_propose",
            json!({ "action": "deploy_remove", "args": args }),
        )
    };
    assert_eq!(
        proposed["argsDigest"],
        json!(digest(json!({ "tenant": A, "deploy": "d1" })))
    );
    assert_ne!(
        digest(json!({ "tenant": A, "deploy": "d1" })),
        digest(json!({ "tenant": A, "deploy": "d2" }))
    );
    assert_ne!(
        digest(json!({ "tenant": A, "deploy": "d1" })),
        digest(json!({ "tenant": B, "deploy": "d1" }))
    );
    // One approval removes every part of the deploy: the database, the service, their ACLs, records and secrets.
    let mark = rig.fake().requests().len();
    let removed = rig
        .approved("deploy_remove", json!({ "tenant": A, "deploy": "d1" }))
        .expect("the approved removal");
    assert_eq!(removed["removed"], true);
    let mut parts: Vec<&str> = removed["parts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    parts.sort_unstable();
    assert_eq!(parts, ["db", "web"]);
    assert!(instance(&rig, A, "db").is_none() && instance(&rig, A, "web").is_none());
    for name in ["arcak-t-aaaaaaaa-svc-db", "arcak-t-aaaaaaaa-svc-web"] {
        assert!(
            rig.get(&format!("/1.0/network-acls/{name}?project=default"))
                .is_none(),
            "{name}"
        );
    }
    let ids: Vec<String> = rig.entries().into_iter().map(|entry| entry.id.0).collect();
    assert!(
        !ids.iter()
            .any(|id| id.ends_with("-web") || id.ends_with("-db")),
        "{ids:?}"
    );
    // Nothing else: the ordinary service, the other deploy and the tenant stand, and every delete named a part.
    assert!(instance(&rig, A, "old").is_some() && instance(&rig, A, "side").is_some());
    assert_eq!(rig.entry("t-aaaaaaaa-service-old")["links"], json!([]));
    let requests = &rig.fake().requests()[mark..];
    for request in requests.iter().filter(|request| request.method == "DELETE") {
        assert!(request.status < 400, "{}", request.path);
        assert!(
            request.path.contains("web") || request.path.contains("db"),
            "{}",
            request.path
        );
    }
    for (name, acl) in [("web", "svc-web"), ("db", "svc-db")] {
        let path = format!("/1.0/instances/{name}-aaaaaaaa?project=arcak-t-aaaaaaaa");
        let acl = format!("/1.0/network-acls/arcak-t-aaaaaaaa-{acl}?project=default");
        let deleted = requests
            .iter()
            .position(|r| r.method == "DELETE" && r.path == path)
            .expect("instance delete");
        let rules = requests
            .iter()
            .position(|r| r.method == "DELETE" && r.path == acl)
            .expect("ACL delete");
        assert!(deleted < rules, "the instance goes before its ACL");
    }
    // It is journaled, and there is nothing left of the deploy to remove again.
    let journal = fs::read_to_string(rig.dir.join("tenant-deploys.jsonl")).unwrap();
    let last: Value = serde_json::from_str(journal.lines().last().unwrap()).unwrap();
    assert_eq!(last["kind"], "remove");
    assert_eq!(last["deploy"], "d1");
    assert_eq!(last["ok"], true);
    let (_, message) = refusal(propose(json!({ "tenant": A, "deploy": "d1" })));
    assert_eq!(
        message,
        "remove deploy d1: nothing of it is left in tenant aaaaaaaa"
    );
}

/// Every regular file under `dir`, with its content: the node's records, its journal, its secret files.
fn files_under(dir: &std::path::Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut files = std::collections::BTreeMap::new();
    let mut left = vec![dir.to_path_buf()];
    while let Some(at) = left.pop() {
        for entry in fs::read_dir(&at)
            .expect("read the state directory")
            .flatten()
        {
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).expect("stat");
            if meta.is_dir() {
                left.push(path);
            } else if meta.is_file() {
                files.insert(path.clone(), fs::read(&path).unwrap_or_default());
            }
        }
    }
    files
}

/// Writes that would all succeed on a node that makes changes: the tenant, the services, the template, the deploy and
/// the approved grant are all real. On the same node set back to watch-only each is refused, and nothing changes.
#[test]
fn on_a_node_set_back_to_watch_only_writes_that_would_succeed_are_refused_and_change_nothing() {
    // Tenant A holds `old`, the deploy d1 (`db`, `web`, opened by the token `cloud`) and a link; tenant B is there too.
    let rig = deployed();
    // A service with a secret that is set: its file is on disk.
    let mut keyed = app_template("keyed");
    keyed["secrets"] = json!(["API_TOKEN"]);
    rig.template("keyed", keyed);
    rig.call(
        "service_create",
        json!({ "name": "keyed", "template": "keyed", "tenant": A }),
    )
    .expect("a service with a secret");
    rig.call(
        "service_secret_set",
        json!({ "name": "keyed", "key": "API_TOKEN", "value": "the-first-value-0123456789", "tenant": A }),
    )
    .expect("the secret is stored");
    // An approval the owner really gave, for removing tenant B, not yet used.
    let remove_b = json!({ "id": B });
    let proposed = rig
        .call(
            "action_propose",
            json!({ "action": "tenant_remove", "args": remove_b }),
        )
        .expect("the proposal");
    let id = proposed["id"].as_str().expect("the proposal's id");
    let digest = proposed["argsDigest"].as_str().expect("its digest");
    let nonce = format!("{:064x}", rig.nonce.fetch_add(1, Ordering::SeqCst) + 1);
    let statement =
        arca::handlers::action_statement("node1", id, "tenant_remove", digest, rig.now(), &nonce)
            .expect("the statement");
    let approval = common::approve_statement(&rig.key, &statement);
    let approved = arca::handlers::approve_action(
        &mut rig.kernel.lock().expect("kernel"),
        &json!({ "plan": id, "approval": approval }),
        rig.now(),
    )
    .expect("the owner's approval");

    // The node as `arca init --watch-only` leaves it: the same records, tenants policy and subnet, no kernel project.
    let mut cfg = (*rig.cfg).clone();
    cfg.kernel.projects.clear();
    let cfg = Arc::new(cfg);
    let time: arca::handlers::Clock = Arc::new(|| NOW);
    let looks: HashMap<&'static str, Arc<dyn ToolHandler>> =
        tenant_handlers(rig.kernel.clone(), time.clone(), cfg.clone())
            .into_iter()
            .chain(service_handlers(rig.kernel.clone(), time, cfg))
            .collect();
    let entries = rig.entries();
    let files = files_under(&rig.dir);
    let writes = rig.fake().writes().len();
    assert!(
        files
            .keys()
            .any(|path| path.to_string_lossy().contains("secrets")),
        "a secret file is there to be kept: {:?}",
        files.keys().collect::<Vec<_>>()
    );

    let sentence = arca_mcp::jsonrpc::ONLY_LOOKS_NOTE;
    let cloud = Caller {
        token_id: "cloud".into(),
        scope: Scope::Doctor,
        tools: Some(TOOLS.iter().map(|tool| tool.to_string()).collect()),
        limits: Default::default(),
    };
    let doctor = Caller {
        token_id: "doctor".into(),
        scope: Scope::Doctor,
        tools: None,
        limits: Default::default(),
    };
    for (verb, args, caller) in [
        (
            "service_secret_set",
            json!({ "name": "keyed", "key": "API_TOKEN", "value": "another-value-9876543210", "tenant": A }),
            &doctor,
        ),
        (
            "service_create",
            json!({ "name": "more", "template": "app", "tenant": A }),
            &doctor,
        ),
        (
            "service_connect",
            json!({ "from": "old", "to": "db", "tenant": A }),
            &cloud,
        ),
        (
            "deploy_confirm",
            json!({ "tenant": A, "deploy": "d1" }),
            &cloud,
        ),
    ] {
        let (code, message) = refusal(looks[verb].call(args, caller));
        assert_eq!(
            (code.as_str(), message.as_str()),
            ("refused", sentence),
            "{verb}"
        );
    }
    // The approved removal, run as the approval page runs it, with the owner's grant.
    let run = |handlers: &HashMap<&'static str, Arc<dyn ToolHandler>>| {
        ActionExecutor::new(
            handlers
                .iter()
                .map(|(verb, handler)| (*verb, Arc::clone(handler))),
        )
        .run(&approved.action, &approved.args, &approved.grant)
    };
    let (code, message) = refusal(run(&looks));
    assert_eq!(
        (code.as_str(), message.as_str()),
        ("refused", sentence),
        "tenant_remove"
    );

    // Nothing changed: every record, every file in the state directory (the secret among them), and Incus.
    assert_eq!(rig.entries(), entries, "no record was saved");
    assert_eq!(
        files_under(&rig.dir),
        files,
        "no file changed, the secret's included"
    );
    assert_eq!(
        rig.fake().writes().len(),
        writes,
        "Incus was not written to"
    );

    // The grant is still there: on the node that makes changes, the same approval removes tenant B, once.
    run(&rig.handlers).expect("the grant was not spent by the refusal");
    assert!(
        !rig.entries()
            .iter()
            .any(|entry| entry.id.0 == format!("tenant-{B}")),
        "tenant B is removed by the approval the refusal left unspent"
    );
}

/// Round 19 (Astra HIGH #2): `deploy_rollback` acquires each tenant service's `power_lock` before `writes` (strictly
/// preserving `power_lock -> writes -> kernel`), so it serializes cleanly with a concurrent boot-only recovery's
/// `/run` emptying and retires the removed service's boot and pending records.
#[test]
fn a_deploy_rollback_serializes_with_boot_recovery_under_power_lock() {
    use std::os::unix::fs::PermissionsExt;

    let rig = two_tenants(roomy());
    rig.fake()
        .set_image_run(&["/run/lock/", "/run/lock/.keep", "/run/motd"]);
    let mut tmpl: Value = serde_json::from_str(
        &fs::read_to_string(rig.dir.join("templates/app.json")).expect("app template"),
    )
    .expect("json");
    tmpl["runTmpfs"] = json!(false);
    fs::write(rig.dir.join("templates/app.json"), tmpl.to_string()).expect("written");
    by(
        &rig,
        "cloud",
        "service_create",
        json!({ "name": "web", "template": "app", "tenant": A, "deploy": "d1", "start": false }),
    )
    .expect("created web in deploy d1");
    let entry_id = format!("t-{A}-service-web");
    let inst_name = format!("web-{A}");
    let project = format!("arcak-t-{A}");
    // Flip the record to runTmpfs=true with files still on disk and boot unsettled so recovery empties /run.
    {
        let mut kernel = rig.kernel.lock().expect("kernel");
        let mut entry = kernel
            .entries()
            .iter()
            .find(|entry| entry.id.0 == entry_id)
            .cloned()
            .expect("web entry");
        entry.config["runTmpfs"] = json!(true);
        entry.digest = arca_kernel::canon::Digest::of(
            arca_kernel::canon::canonical_json(&entry.config)
                .expect("canonical")
                .as_bytes(),
        );
        kernel
            .propose(vec![arca::desired_store::EntryChange::Put(entry)], NOW)
            .expect("saved");
    }
    let boot_path = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    fs::write(
        &boot_path,
        json!({ "version": 1, "entries": { &entry_id: true }, "unlisted": false }).to_string(),
    )
    .expect("boot mark");
    fs::set_permissions(&boot_path, fs::Permissions::from_mode(0o600)).expect("0600");

    let rig = Arc::new(rig);
    // Slow recovery's /files read so recovery holds power_lock while emptying /run.
    rig.fake().slow_reads(
        &format!("/1.0/instances/{inst_name}/files"),
        1,
        std::time::Duration::from_millis(1600),
    );
    let journal_path = rig.dir.join("service-updates.jsonl");
    let retry = {
        let rig = Arc::clone(&rig);
        std::thread::spawn(move || {
            rig.call(
                "service_update",
                json!({ "name": "web", "tenant": A, "digest": DIGEST }),
            )
        })
    };
    // Wait until recovery's begin line is journaled (recovery now holds power_lock and is inside empty_run).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let begun = fs::read_to_string(&journal_path).ok().is_some_and(|text| {
            text.lines().any(|line| {
                serde_json::from_str::<Value>(line)
                    .is_ok_and(|row| row["step"] == "begin" && row["detail"]["recovery"] == true)
            })
        });
        if begun {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "recovery did not begin in time"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    // Call deploy_rollback while recovery holds power_lock: it MUST block until recovery finishes empty_run!
    let t0 = std::time::Instant::now();
    let rolled = by(
        &rig,
        "cloud",
        "deploy_rollback",
        json!({ "tenant": A, "deploy": "d1" }),
    )
    .expect("deploy_rollback succeeds after power_lock releases");
    let waited = t0.elapsed();
    let retry_res = retry.join().expect("retry thread");
    assert!(
        waited >= std::time::Duration::from_millis(900),
        "deploy_rollback must serialize behind recovery's power_lock instead of racing empty_run (waited {waited:?}, retry={retry_res:?}, rolled={rolled})"
    );
    assert!(
        retry_res.is_ok(),
        "recovery completed its /run emptying cleanly before rollback deleted the instance: {retry_res:?}"
    );
    assert!(
        instance(&rig, A, "web").is_none(),
        "deploy_rollback deleted web after recovery released power_lock"
    );
    assert!(
        !rig.fake().run_in_memory(&project, &inst_name),
        "deleted instance has no lingering state"
    );
}

/// Round 20 (Astra #5c): partial tenant teardown where service `alpha` is deleted and service `beta` fails MUST still
/// retire `alpha`'s `InFlight` pending state (and boot mark) BEFORE returning `Err(partial removal)`, so recreating
/// `alpha` does not permanently wedge `Stop`!
#[test]
fn partial_tenant_teardown_retires_already_removed_service_pending_state() {
    use std::os::unix::fs::PermissionsExt;

    let rig = two_tenants(roomy());
    by(
        &rig,
        "cloud",
        "service_create",
        json!({ "name": "alpha", "template": "app", "tenant": A, "start": false }),
    )
    .expect("created alpha");
    by(
        &rig,
        "cloud",
        "service_create",
        json!({ "name": "beta", "template": "app", "tenant": A, "start": false }),
    )
    .expect("created beta");

    let alpha_entry = format!("t-{A}-service-alpha");
    let beta_entry = format!("t-{A}-service-beta");
    let beta_inst = format!("beta-{A}");

    // Seed InFlight pending entries (and boot marks) for BOTH alpha and beta.
    let pending_path = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);
    fs::write(
        &pending_path,
        json!({
            "version": 2,
            "entries": {
                &alpha_entry: { "kind": "inFlight" },
                &beta_entry: { "kind": "inFlight" }
            },
            "unlisted": false
        })
        .to_string(),
    )
    .expect("inFlight entries");
    fs::set_permissions(&pending_path, fs::Permissions::from_mode(0o600)).expect("0600");
    let boot_path = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    fs::write(
        &boot_path,
        json!({
            "version": 1,
            "entries": { &alpha_entry: true, &beta_entry: true },
            "unlisted": false
        })
        .to_string(),
    )
    .expect("boot marks");
    fs::set_permissions(&boot_path, fs::Permissions::from_mode(0o600)).expect("0600");

    // Block deletion of beta ONLY so tenant_remove deletes alpha cleanly and fails on beta (partial removal).
    rig.fake().set_reject_delete(&beta_inst);
    let partial_err = rig
        .approved("tenant_remove", json!({ "id": A }))
        .expect_err("tenant_remove must report partial removal when beta fails");
    assert!(
        format!("{partial_err:?}").contains("partial removal"),
        "{partial_err:?}"
    );
    assert!(
        instance(&rig, A, "alpha").is_none(),
        "alpha was deleted during partial teardown"
    );
    assert!(
        instance(&rig, A, "beta").is_some(),
        "beta remained during partial teardown"
    );

    // Alpha's InFlight entry MUST have been retired to Unacknowledged (and its boot mark cleared) despite beta's error!
    let pending_json: Value =
        serde_json::from_str(&fs::read_to_string(&pending_path).expect("read pending"))
            .expect("json");
    assert_eq!(
        pending_json["entries"][&alpha_entry]["kind"], "unacknowledged",
        "partial teardown must retire already-removed alpha's InFlight entry: {pending_json}"
    );
    assert_eq!(
        pending_json["entries"][&beta_entry]["kind"], "inFlight",
        "unremoved beta keeps its InFlight entry: {pending_json}"
    );
    assert!(
        !arca::boot_unsettled::unsettled(&rig.cfg, &arca_kernel::desired::EntryId(alpha_entry)),
        "already-removed alpha's boot mark must be retired"
    );

    // Recreate alpha in tenant A and verify Stop (through workspace-wired InstanceLifecycle, as `arca serve` wires it)
    // enforces the post-removal settle window and succeeds after it (NOT permanently wedged)!
    by(
        &rig,
        "cloud",
        "service_create",
        json!({ "name": "alpha", "template": "app", "tenant": A, "start": false }),
    )
    .expect("recreated alpha");
    let project = format!("arcak-t-{A}");
    let alpha_inst = format!("alpha-{A}");
    let owner = arca::lifecycle::InstanceLifecycle::new(
        rig.cfg.incus.socket.clone(),
        ProjectFamily::new(
            rig.cfg
                .kernel
                .projects
                .iter()
                .map(String::as_str)
                .chain(std::iter::once(project.as_str())),
            rig.cfg.kernel.droidd_projects.iter().map(String::as_str),
        )
        .expect("family"),
        {
            let kernel = Arc::clone(&rig.kernel);
            move || {
                kernel
                    .lock()
                    .map_err(|_| "poisoned".to_string())?
                    .retained_entries()
                    .map_err(|error| error.to_string())
            }
        },
        &rig.dir,
    )
    .with_workspace(Arc::clone(&rig.cfg), Arc::clone(&rig.kernel));
    let stopped = owner
        .run(
            arca_incus::StateAction::Stop,
            &project,
            &alpha_inst,
            "cloud",
            None,
            NOW + arca::boot_unsettled::UNACKED_SETTLE_MS + 1_000,
        )
        .expect("recreated alpha must NOT be wedged by its removed predecessor's InFlight entry");
    assert_eq!(stopped["changed"], false, "{stopped}");
}

/// Round 20 (Astra #2b): direct `service_remove` captures the logical incarnation and expected kernel UUID at
/// selection, acquires `power_lock` -> `writes`, and re-verifies BOTH before spending approval or deleting. If the
/// selected service A is removed and replaced by B under the same name before `service_remove` acquires `power_lock` +
/// `writes`, `service_remove` refuses and leaves replacement B 100% alive and intact!
#[test]
fn queued_direct_service_remove_refuses_when_replaced_before_power_lock() {
    let rig = Arc::new(two_tenants(roomy()));
    by(
        &rig,
        "cloud",
        "service_create",
        json!({ "name": "web", "template": "app", "tenant": A, "deploy": "d1" }),
    )
    .expect("created A");
    let project = format!("arcak-t-{A}");
    let inst_name = format!("web-{A}");
    let entry_id = arca_kernel::desired::EntryId(format!("t-{A}-service-web"));
    let uuid_a = instance(&rig, A, "web").expect("A live")["config"]["volatile.uuid"]
        .as_str()
        .expect("uuid A")
        .to_string();

    // Prepare an approved `service_remove` grant for `web` in tenant A (as the approval page executes it).
    let proposed = rig
        .call(
            "action_propose",
            json!({ "action": "service_remove", "args": { "name": "web", "tenant": A } }),
        )
        .expect("proposed");
    let prop_id = proposed["id"].as_str().expect("id");
    let digest = proposed["argsDigest"].as_str().expect("digest");
    let nonce = format!("{:064x}", rig.nonce.fetch_add(1, Ordering::SeqCst) + 1);
    let statement = arca::handlers::action_statement(
        "node1",
        prop_id,
        "service_remove",
        digest,
        rig.now(),
        &nonce,
    )
    .expect("statement");
    let approval = common::approve_statement(&rig.key, &statement);
    let approved = arca::handlers::approve_action(
        &mut rig.kernel.lock().expect("kernel"),
        &json!({ "plan": prop_id, "approval": approval }),
        rig.now(),
    )
    .expect("approved");

    // Hold `power_lock` on `t-A-service-web` via a workspace-wired `InstanceLifecycle` Start on running service A.
    let owner = arca::lifecycle::InstanceLifecycle::new(
        rig.cfg.incus.socket.clone(),
        ProjectFamily::new(
            rig.cfg
                .kernel
                .projects
                .iter()
                .map(String::as_str)
                .chain(std::iter::once(project.as_str())),
            rig.cfg.kernel.droidd_projects.iter().map(String::as_str),
        )
        .expect("family"),
        {
            let kernel = Arc::clone(&rig.kernel);
            move || {
                kernel
                    .lock()
                    .map_err(|_| "poisoned".to_string())?
                    .retained_entries()
                    .map_err(|error| error.to_string())
            }
        },
        &rig.dir,
    )
    .with_workspace(Arc::clone(&rig.cfg), Arc::clone(&rig.kernel));
    rig.fake().slow_reads(
        &format!("/1.0/instances/{inst_name}"),
        1,
        std::time::Duration::from_millis(2000),
    );
    let holder = {
        let project = project.clone();
        let inst_name = inst_name.clone();
        std::thread::spawn(move || {
            owner.run(
                arca_incus::StateAction::Start,
                &project,
                &inst_name,
                "cloud",
                None,
                NOW,
            )
        })
    };
    std::thread::sleep(std::time::Duration::from_millis(150));

    // Launch direct `service_remove`: it reads the service list, selects incarnation A (canonical_id_A, uuid_a), and
    // blocks waiting for `power_lock`.
    let remover = {
        let rig = Arc::clone(&rig);
        let action = approved.action.clone();
        let args = approved.args.clone();
        let grant = approved.grant.clone();
        std::thread::spawn(move || {
            ActionExecutor::new(
                rig.handlers
                    .iter()
                    .map(|(verb, handler)| (*verb, Arc::clone(handler))),
            )
            .run(&action, &args, &grant)
        })
    };
    std::thread::sleep(std::time::Duration::from_millis(250));

    // While `service_remove` is queued on `power_lock`, remove incarnation A and create replacement B under the same
    // name `web` (simulating deploy_rollback + service_create).
    {
        let mut kernel = rig.kernel.lock().expect("kernel");
        let spent = kernel.spend_service_removal_authorized(&entry_id);
        let removed = kernel.remove_service_spent(spent, NOW).expect("removed A");
        assert!(removed.run.is_ok());
    }
    rig.clock.store(NOW + 5_000, Ordering::SeqCst);
    by(
        &rig,
        "cloud",
        "service_create",
        json!({ "name": "web", "template": "app", "tenant": A, "deploy": "d2" }),
    )
    .expect("created replacement B");
    let uuid_b = instance(&rig, A, "web").expect("B live")["config"]["volatile.uuid"]
        .as_str()
        .expect("uuid B")
        .to_string();
    assert_ne!(uuid_a, uuid_b, "replacement B has a distinct UUID");

    // Release `power_lock` and let queued `service_remove` proceed. (`holder`'s delayed GET may land during the
    // removal/recreation window under heavy parallel load, which is fine — its only role is holding `power_lock`.)
    let _ = holder.join().expect("holder");
    let remove_err = remover.join().expect("remover").expect_err(
        "queued service_remove MUST refuse when selected incarnation A was replaced by B",
    );
    assert!(
        format!("{remove_err:?}").contains("replaced"),
        "expected replaced refusal, got: {remove_err:?}"
    );

    // Replacement B MUST remain 100% alive and intact in both Incus AND the kernel!
    let live_b = instance(&rig, A, "web").expect("replacement B must still exist in Incus");
    assert_eq!(
        live_b["config"]["volatile.uuid"].as_str(),
        Some(uuid_b.as_str()),
        "replacement B's Incus instance must be untouched"
    );
    assert_eq!(
        rig.kernel
            .lock()
            .expect("kernel")
            .service_uuid(&entry_id, &inst_name)
            .as_deref(),
        Some(uuid_b.as_str()),
        "replacement B's kernel binding must be untouched"
    );
}

/// Round 21 (Astra #5c, Fix 4b): during tenant removal, if instance deletion succeeds and ACL deletion fails
/// (partial removal: every instance is removed, ACL remains), the removed service's legacy unbound `InFlight`
/// pending marker MUST be retired (both immediately once its instance is verified absent AND across an ACL-only
/// retry where `inside` is already empty), never surviving as `inFlight` after `removed=true`!
#[test]
fn tenant_removal_retires_legacy_unbound_in_flight_marker_across_acl_only_retry() {
    let rig = two_tenants(roomy());
    by(
        &rig,
        "cloud",
        "service_create",
        json!({ "name": "alpha", "template": "app", "tenant": A, "start": false }),
    )
    .expect("created alpha");

    let alpha_entry = format!("t-{A}-service-alpha");
    let alpha_acl = format!("arcak-t-{A}-svc-alpha");
    let pending_path = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);
    let legacy_in_flight = json!({
        "version": 2,
        "entries": { &alpha_entry: { "kind": "inFlight" } },
        "unlisted": false
    });
    fs::write(&pending_path, legacy_in_flight.to_string()).expect("legacy inFlight");
    fs::set_permissions(&pending_path, fs::Permissions::from_mode(0o600)).expect("0600");

    // Block ONLY ACL deletion so instance deletion succeeds while ACL deletion fails!
    rig.fake().set_reject_delete(&alpha_acl);
    let first = rig
        .approved("tenant_remove", json!({ "id": A }))
        .expect_err("first tenant_remove must report partial removal when ACL delete fails");
    assert!(
        format!("{first:?}").contains("every instance is removed; a firewall rule set"),
        "{first:?}"
    );
    assert!(
        instance(&rig, A, "alpha").is_none(),
        "alpha instance was deleted during first attempt"
    );
    let after_first: Value =
        serde_json::from_str(&fs::read_to_string(&pending_path).expect("read pending"))
            .expect("json");
    assert_ne!(
        after_first["entries"][&alpha_entry]["kind"], "inFlight",
        "verified-absent instance must immediately retire legacy inFlight on partial teardown: {after_first}"
    );

    // Also re-seed the legacy unbound InFlight marker right before the ACL-only retry (when `inside` is ALREADY
    // empty!) to prove the ACL-only retry path itself also retires leftover markers for the removed tenant!
    fs::write(&pending_path, legacy_in_flight.to_string()).expect("re-seed legacy inFlight");
    fs::set_permissions(&pending_path, fs::Permissions::from_mode(0o600)).expect("0600");
    rig.fake().clear_reject_delete();
    let final_res = rig
        .approved("tenant_remove", json!({ "id": A }))
        .expect("ACL-only retry must succeed once ACL recovers");
    assert_eq!(final_res["removed"], true, "{final_res}");
    let after_retry: Value =
        serde_json::from_str(&fs::read_to_string(&pending_path).expect("read pending"))
            .expect("json");
    assert_ne!(
        after_retry["entries"][&alpha_entry]["kind"], "inFlight",
        "ACL-only retry must NOT leave legacy unbound inFlight surviving on disk: {after_retry}"
    );
    assert_eq!(
        after_retry["entries"][&alpha_entry]["kind"], "unacknowledged",
        "retired marker must be unacknowledged so an empty listing settles it after 30 s: {after_retry}"
    );
}

/// Round 21 (Astra #2b, Fix 5a): when a queued direct `service_remove` with a one-shot executable card grant is
/// blocked on `power_lock` while the selected service A is replaced by B under the same name, `service_remove`
/// MUST refuse before consuming the one-shot grant — leaving replacement B intact AND leaving the original one-shot
/// grant unspent!
#[test]
fn replaced_service_preserves_unspent_removal_grant() {
    let rig = Arc::new(two_tenants(roomy()));
    by(
        &rig,
        "cloud",
        "service_create",
        json!({ "name": "web", "template": "app", "tenant": A, "deploy": "d1" }),
    )
    .expect("created A");
    let project = format!("arcak-t-{A}");
    let inst_name = format!("web-{A}");
    let entry_id = arca_kernel::desired::EntryId(format!("t-{A}-service-web"));
    let uuid_a = instance(&rig, A, "web").expect("A live")["config"]["volatile.uuid"]
        .as_str()
        .expect("uuid A")
        .to_string();

    let proposed = rig
        .call(
            "action_propose",
            json!({ "action": "service_remove", "args": { "name": "web", "tenant": A } }),
        )
        .expect("proposed");
    let prop_id = proposed["id"].as_str().expect("id");
    let digest = proposed["argsDigest"].as_str().expect("digest");
    let nonce = format!("{:064x}", rig.nonce.fetch_add(1, Ordering::SeqCst) + 1);
    let statement = arca::handlers::action_statement(
        "node1",
        prop_id,
        "service_remove",
        digest,
        rig.now(),
        &nonce,
    )
    .expect("statement");
    let approval = common::approve_statement(&rig.key, &statement);
    let approved = arca::handlers::approve_action(
        &mut rig.kernel.lock().expect("kernel"),
        &json!({ "plan": prop_id, "approval": approval }),
        rig.now(),
    )
    .expect("approved");
    assert!(
        rig.kernel
            .lock()
            .expect("kernel")
            .action_grant_id(&approved.grant)
            .is_some(),
        "one-shot grant must exist before execution"
    );

    // Hold `power_lock` via a slow owner Start on running service A.
    let owner = arca::lifecycle::InstanceLifecycle::new(
        rig.cfg.incus.socket.clone(),
        ProjectFamily::new(
            rig.cfg
                .kernel
                .projects
                .iter()
                .map(String::as_str)
                .chain(std::iter::once(project.as_str())),
            rig.cfg.kernel.droidd_projects.iter().map(String::as_str),
        )
        .expect("family"),
        {
            let kernel = Arc::clone(&rig.kernel);
            move || {
                kernel
                    .lock()
                    .map_err(|_| "poisoned".to_string())?
                    .retained_entries()
                    .map_err(|error| error.to_string())
            }
        },
        &rig.dir,
    )
    .with_workspace(Arc::clone(&rig.cfg), Arc::clone(&rig.kernel));
    rig.fake().slow_reads(
        &format!("/1.0/instances/{inst_name}"),
        1,
        std::time::Duration::from_millis(2000),
    );
    let holder = {
        let project = project.clone();
        let inst_name = inst_name.clone();
        std::thread::spawn(move || {
            owner.run(
                arca_incus::StateAction::Start,
                &project,
                &inst_name,
                "cloud",
                None,
                NOW,
            )
        })
    };
    std::thread::sleep(std::time::Duration::from_millis(150));

    let remover = {
        let rig = Arc::clone(&rig);
        let action = approved.action.clone();
        let args = approved.args.clone();
        let grant = approved.grant.clone();
        std::thread::spawn(move || {
            ActionExecutor::new(
                rig.handlers
                    .iter()
                    .map(|(verb, handler)| (*verb, Arc::clone(handler))),
            )
            .run(&action, &args, &grant)
        })
    };
    std::thread::sleep(std::time::Duration::from_millis(250));

    // Replace service A with B while `service_remove` is queued on `power_lock`.
    {
        let mut kernel = rig.kernel.lock().expect("kernel");
        let spent = kernel.spend_service_removal_authorized(&entry_id);
        let removed = kernel.remove_service_spent(spent, NOW).expect("removed A");
        assert!(removed.run.is_ok());
    }
    rig.clock.store(NOW + 5_000, Ordering::SeqCst);
    by(
        &rig,
        "cloud",
        "service_create",
        json!({ "name": "web", "template": "app", "tenant": A, "deploy": "d2" }),
    )
    .expect("created replacement B");
    let uuid_b = instance(&rig, A, "web").expect("B live")["config"]["volatile.uuid"]
        .as_str()
        .expect("uuid B")
        .to_string();
    assert_ne!(uuid_a, uuid_b);

    let _ = holder.join().expect("holder");
    let remove_err = remover
        .join()
        .expect("remover")
        .expect_err("queued service_remove MUST refuse when selected incarnation A was replaced");
    assert!(
        format!("{remove_err:?}").contains("replaced"),
        "{remove_err:?}"
    );

    // Replacement B MUST remain intact AND the one-shot grant MUST still be unspent!
    assert_eq!(
        instance(&rig, A, "web").expect("B live")["config"]["volatile.uuid"].as_str(),
        Some(uuid_b.as_str()),
        "replacement B must be untouched"
    );
    assert!(
        rig.kernel
            .lock()
            .expect("kernel")
            .action_grant_id(&approved.grant)
            .is_some(),
        "the one-shot grant MUST NOT be spent before incarnation verification refuses replacement"
    );
}

/// Round 22 (Astra HIGH #5c, Fix 4a): an ACL-only tenant-removal retry with a trusted v1 pending file expressing
/// implicit indefinite `InFlight` (`{"entries":{},"unlisted":true,"version":1}`) MUST preserve the exact removed
/// service ID across retries and durably retire its effective pending state (never leaving it inheriting `InFlight`).
#[test]
fn tenant_removal_acl_only_retry_retires_implicit_v1_unlisted_inflight() {
    let rig = two_tenants(roomy());
    by(
        &rig,
        "cloud",
        "service_create",
        json!({ "name": "alpha", "template": "app", "tenant": A, "start": false }),
    )
    .expect("created alpha");

    let alpha_entry = format!("t-{A}-service-alpha");
    let alpha_acl = format!("arcak-t-{A}-svc-alpha");
    let pending_path = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);

    // Block ACL deletion on the first attempt so `alpha` is deleted from desired state & Incus while ACL remains.
    rig.fake().set_reject_delete(&alpha_acl);
    let first = rig
        .approved("tenant_remove", json!({ "id": A }))
        .expect_err("first tenant_remove must report partial removal when ACL delete fails");
    assert!(
        format!("{first:?}").contains("every instance is removed; a firewall rule set"),
        "{first:?}"
    );
    assert!(instance(&rig, A, "alpha").is_none());

    // Now seed a trusted v1 pending file with `unlisted: true` and empty `entries` (implicit indefinite InFlight!).
    let v1_unlisted = json!({
        "entries": {},
        "unlisted": true,
        "version": 1
    });
    fs::write(&pending_path, v1_unlisted.to_string()).expect("write v1 unlisted pending");
    fs::set_permissions(&pending_path, fs::Permissions::from_mode(0o600)).expect("0600");

    // ACL recovers -> retry tenant_remove (`inside` is already empty!).
    rig.fake().clear_reject_delete();
    let final_res = rig
        .approved("tenant_remove", json!({ "id": A }))
        .expect("ACL-only retry must succeed");
    assert_eq!(final_res["removed"], true, "{final_res}");

    let after: Value =
        serde_json::from_str(&fs::read_to_string(&pending_path).expect("read pending"))
            .expect("json");
    assert_eq!(
        after["unlisted"], true,
        "other tenants' unlisted=true default must be preserved: {after}"
    );
    assert_eq!(
        after["entries"][&alpha_entry]["kind"], "unacknowledged",
        "removed service must have an explicit retired (unacknowledged) entry, not inherit InFlight: {after}"
    );
}

/// Round 22 (Astra HIGH #5c, Fix 4b): when `service-op-pending.json` is temporarily untrusted/unreadable during an
/// ACL-only tenant-removal retry, `tenant_remove` MUST fail and retain retryable cleanup (NOT return `removed=true`).
/// Once permissions are restored, the retry succeeds and durably retires the explicit unbound `InFlight` marker.
#[test]
fn tenant_removal_acl_only_retry_refuses_while_pending_file_untrusted_and_retires_on_recovery() {
    let rig = two_tenants(roomy());
    by(
        &rig,
        "cloud",
        "service_create",
        json!({ "name": "alpha", "template": "app", "tenant": A, "start": false }),
    )
    .expect("created alpha");

    let alpha_entry = format!("t-{A}-service-alpha");
    let alpha_acl = format!("arcak-t-{A}-svc-alpha");
    let pending_path = rig.dir.join(arca::boot_unsettled::OP_PENDING_FILE);

    // Block ACL deletion on the first attempt so `alpha` is deleted while its ACL remains.
    rig.fake().set_reject_delete(&alpha_acl);
    rig.approved("tenant_remove", json!({ "id": A }))
        .expect_err("first tenant_remove hits ACL failure");
    assert!(instance(&rig, A, "alpha").is_none());

    // Seed explicit unbound InFlight AND make the file untrusted (`0644`) while ACL recovers.
    let explicit_in_flight = json!({
        "entries": { &alpha_entry: { "kind": "inFlight" } },
        "unlisted": false,
        "version": 2
    });
    fs::write(&pending_path, explicit_in_flight.to_string()).expect("write pending");
    fs::set_permissions(&pending_path, fs::Permissions::from_mode(0o644)).expect("untrusted 0644");
    rig.fake().clear_reject_delete();

    // Second attempt MUST refuse (NOT silently swallow the error and return removed=true!).
    let blocked = rig
        .approved("tenant_remove", json!({ "id": A }))
        .expect_err("tenant_remove must refuse while pending-operation record is untrusted");
    assert!(
        format!("{blocked:?}").contains("pending-operation record"),
        "{blocked:?}"
    );

    // Restore permissions to 0600 -> third attempt succeeds AND durably retires the marker!
    fs::set_permissions(&pending_path, fs::Permissions::from_mode(0o600)).expect("restore 0600");
    let final_res = rig
        .approved("tenant_remove", json!({ "id": A }))
        .expect("retry after restoring pending file permissions must succeed");
    assert_eq!(final_res["removed"], true, "{final_res}");

    let after: Value =
        serde_json::from_str(&fs::read_to_string(&pending_path).expect("read pending"))
            .expect("json");
    assert_eq!(
        after["entries"][&alpha_entry]["kind"], "unacknowledged",
        "explicit unbound InFlight must be durably retired before removed=true: {after}"
    );
}

/// Round 22 (Astra HIGH #5c, Fix 5): for a valid boot file with `unlisted=true`, tenant removal MUST settle each
/// removed service with an explicit `false` exception (NEVER wiping it in the prefix sweep) and clear its `resume`
/// binding while keeping `unlisted=true` for other tenants.
#[test]
fn tenant_removal_preserves_settled_exception_and_clears_resume_in_unlisted_boot_file() {
    let rig = two_tenants(roomy());
    by(
        &rig,
        "cloud",
        "service_create",
        json!({ "name": "alpha", "template": "app", "tenant": A, "start": false }),
    )
    .expect("created alpha");

    let alpha_entry = format!("t-{A}-service-alpha");
    let other_entry = format!("t-{B}-service-other");
    let boot_path = rig.dir.join(arca::boot_unsettled::BOOT_UNSETTLED_FILE);
    let boot_doc = json!({
        "entries": {},
        "unlisted": true,
        "version": 1,
        "resume": { &alpha_entry: "00000000-0000-4000-8000-000000000001" }
    });
    fs::write(&boot_path, boot_doc.to_string()).expect("write unlisted boot file");
    fs::set_permissions(&boot_path, fs::Permissions::from_mode(0o600)).expect("0600");

    let res = rig
        .approved("tenant_remove", json!({ "id": A }))
        .expect("tenant removal succeeds");
    assert_eq!(res["removed"], true, "{res}");

    assert!(
        !arca::boot_unsettled::unsettled(
            &rig.cfg,
            &arca_kernel::desired::EntryId(alpha_entry.clone()),
        ),
        "removed service effective boot state must be settled (false)"
    );
    assert!(
        arca::boot_unsettled::unsettled(&rig.cfg, &arca_kernel::desired::EntryId(other_entry)),
        "other tenant's unlisted service must still inherit unsettled=true"
    );
    let after: Value =
        serde_json::from_str(&fs::read_to_string(&boot_path).expect("read boot file"))
            .expect("json");
    assert_eq!(
        after["entries"][&alpha_entry], false,
        "explicit settled false exception must be preserved when unlisted=true: {after}"
    );
    assert!(
        after.get("resume").is_none() || after["resume"].get(&alpha_entry).is_none(),
        "resume binding for removed service must be cleared: {after}"
    );
}

/// Round 23 (Observation 8): `clear_tenant_teardown`'s `Result` MUST NOT be discarded — if clearing
/// `tenant-teardown.json` fails (e.g. `state_dir` is read-only when removing the ledger entry),
/// `tenant_remove` MUST fail with a retryable partial-removal refusal rather than returning
/// `removed=true` with a stale ledger entry, and retrying after storage recovers MUST succeed and
/// remove the ledger entry.
#[test]
fn tenant_removal_surfaces_clear_teardown_failure_and_clears_ledger_on_retry() {
    let rig = two_tenants(roomy());
    let teardown_path = rig.dir.join(arca::boot_unsettled::TENANT_TEARDOWN_FILE);
    let alpha_entry = format!("t-{A}-service-alpha");

    // Seed a trusted teardown ledger entry for tenant A (as left by an earlier partial removal whose
    // service instances and ACLs are already gone).
    fs::write(
        &teardown_path,
        json!({
            "version": 1,
            "tenants": { A: [&alpha_entry] }
        })
        .to_string(),
    )
    .expect("write teardown ledger");
    fs::set_permissions(&teardown_path, fs::Permissions::from_mode(0o600)).expect("0600");

    // Propose and approve `tenant_remove` while `state_dir` is writable, then make `state_dir`
    // read-only (`0500`) right before executing the approved grant so reading `tenant-teardown.json`
    // succeeds, boot/pending retirement has nothing to write, and unlinking `tenant-teardown.json`
    // in `clear_tenant_teardown` fails.
    let proposed = rig
        .call(
            "action_propose",
            json!({ "action": "tenant_remove", "args": { "id": A } }),
        )
        .expect("propose tenant_remove");
    let id = proposed["id"].as_str().expect("proposal id");
    let digest = proposed["argsDigest"].as_str().expect("digest");
    let nonce = format!("{:064x}", 0x2308u64);
    let statement =
        arca::handlers::action_statement("node1", id, "tenant_remove", digest, rig.now(), &nonce)
            .expect("statement");
    let approval = common::approve_statement(&rig.key, &statement);
    let approved = arca::handlers::approve_action(
        &mut rig.kernel.lock().expect("kernel"),
        &json!({ "plan": id, "approval": approval }),
        rig.now(),
    )
    .expect("approve tenant_remove");

    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o500)).expect("0500");
    let blocked = ActionExecutor::new(
        rig.handlers
            .iter()
            .map(|(verb, handler)| (*verb, std::sync::Arc::clone(handler))),
    )
    .run(&approved.action, &approved.args, &approved.grant);
    fs::set_permissions(&rig.dir, fs::Permissions::from_mode(0o700)).expect("restore 0700");

    let err = blocked.expect_err("clear_tenant_teardown failure must NOT return removed=true");
    assert!(
        matches!(&err, CallError::Refused { message, .. }
            if message.contains("tenant teardown record could not be cleared")),
        "expected retryable teardown-clear refusal, got: {err:?}"
    );
    assert!(
        teardown_path.exists(),
        "stale teardown ledger entry remains until retry clears it"
    );

    // Once permissions recover, retrying `tenant_remove` succeeds cleanly and removes the ledger file.
    let final_res = rig
        .approved("tenant_remove", json!({ "id": A }))
        .expect("retry after permissions restore must succeed");
    assert_eq!(final_res["removed"], true, "{final_res}");
    assert!(
        !teardown_path.exists(),
        "teardown ledger must be durably cleared once retry succeeds"
    );
}
