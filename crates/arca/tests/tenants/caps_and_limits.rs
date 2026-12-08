use super::*;
use arca_kernel::desired::{SignedDocument, sign_document};

fn propose(rig: &Rig, action: &str, args: Value) -> Result<Value, CallError> {
    rig.call("action_propose", json!({ "action": action, "args": args }))
}

fn caps(rig: &Rig, id: &str) -> Value {
    rig.call("tenant_status", json!({ "id": id })).unwrap()["caps"].clone()
}

fn signed_record(rig: &Rig, id: &str) -> Value {
    let state: Value =
        serde_json::from_slice(&fs::read(rig.dir.join(arca::desired_store::STATE_FILE)).unwrap())
            .unwrap();
    let signed: SignedDocument = serde_json::from_value(state["current"].clone()).unwrap();
    let key = NodeKey::load_or_create(&rig.dir.join("node.key")).unwrap();
    assert_eq!(sign_document(signed.document.clone(), &key), signed);
    signed
        .document
        .entries
        .into_iter()
        .find(|entry| entry.id.0 == id)
        .unwrap()
        .config
}

fn create_stopped(rig: &Rig, name: &str, template: &str) {
    rig.call(
        "service_create",
        json!({
            "name": name, "template": template, "tenant": A, "start": false
        }),
    )
    .unwrap();
}

fn template_limits(rig: &Rig, cpu: &str, memory: &str) {
    let mut template = app_template("app");
    template["limits"] = json!({ "cpu": cpu, "memory": memory });
    rig.template("app", template);
}

fn reconfigure() -> Value {
    json!({ "name": "web", "tenant": A })
}

fn web(rig: &Rig) -> Value {
    rig.get(&format!("/1.0/instances/web-{A}?project={}", project(A)))
        .unwrap()
}

#[test]
fn approved_tenant_caps_change_updates_the_signed_record_project_and_inventory() {
    let rig = two_tenants(policy());
    let path = format!("/1.0/projects/{}", project(A));
    let project_before = rig.get(&path).unwrap();
    let args = json!({ "id": A, "caps": {
        "instances": 5, "containers": 3, "virtualMachines": 0, "cpu": 12,
        "memory": "24GiB", "disk": "120GiB"
    }});
    for grant in [None, Some("forged")] {
        let mut direct = args.clone();
        if let Some(grant) = grant {
            direct["approval"] = json!(grant);
        }
        assert_eq!(
            refusal(rig.call("tenant_caps_set", direct)).0,
            "NotApproved"
        );
    }

    let mut misleading = args.clone();
    misleading["previous"] = json!("0".repeat(64));
    misleading["changes"] = json!({ "cpu": { "from": 12, "to": 8 } });
    let proposal = propose(&rig, "tenant_caps_set", misleading).unwrap();
    assert_ne!(proposal["args"]["previous"], "0".repeat(64));
    let details = proposal["details"].as_array().unwrap();
    let summary = proposal["summary"].as_str().unwrap();
    for (label, diff) in [
        ("Instances", "4 -> 5"),
        ("Containers", "4 -> 3"),
        ("Virtual machines", "1 -> 0"),
        ("CPUs", "8 -> 12"),
        ("Memory", "16GiB -> 24GiB"),
        ("Disk", "100GiB -> 120GiB"),
    ] {
        assert!(summary.contains(&format!("{label}: {diff}")), "{summary}");
        assert!(
            details.contains(&json!({ "label": label, "value": diff })),
            "{details:?}"
        );
    }
    assert_eq!(caps(&rig, A)["cpu"], 8);
    let applied = rig.approve_proposed("tenant_caps_set", &proposal).unwrap();
    assert_eq!(applied["id"], A);
    assert_eq!(applied["caps"], args["caps"]);
    assert_eq!(
        signed_record(&rig, &format!("tenant-{A}"))["caps"],
        args["caps"]
    );
    assert_eq!(caps(&rig, A), args["caps"]);
    assert_eq!(caps(&rig, B)["cpu"], 8);
    assert_eq!(
        rig.call("tenant_list", json!({})).unwrap()["tenants"][0]["caps"],
        args["caps"]
    );
    let mut want_config = project_before["config"].clone();
    for (key, value) in [
        ("limits.instances", "5"),
        ("limits.containers", "3"),
        ("limits.virtual-machines", "0"),
        ("limits.cpu", "12"),
        ("limits.memory", "24GiB"),
        ("limits.disk", "120GiB"),
    ] {
        want_config[key] = json!(value);
    }
    assert_eq!(rig.get(&path).unwrap()["config"], want_config);
}

#[test]
fn rejected_tenant_project_write_restores_the_previous_caps() {
    let rig = two_tenants(policy());
    let tenant_project = project(A);
    let path = format!("/1.0/projects/{tenant_project}");
    let id = format!("tenant-{A}");
    let proposal = propose(
        &rig,
        "tenant_caps_set",
        json!({ "id": A, "caps": { "virtualMachines": 0 } }),
    )
    .unwrap();

    // A VM created directly in Incus after proposal makes the project refuse the lower cap.
    rig.fake().add_instance(json!({
        "name": "manual-vm", "project": tenant_project, "type": "virtual-machine"
    }));
    let desired_before = signed_record(&rig, &id);
    let inventory_before = rig.call("tenant_list", json!({})).unwrap();
    let config_before = rig.get(&path).unwrap()["config"].clone();
    let writes_before = rig.fake().writes().len();

    let (code, message) = refusal(rig.approve_proposed("tenant_caps_set", &proposal));
    assert_eq!(code, "refused");
    assert!(
        message.contains("The previous caps were restored."),
        "{message}"
    );
    assert!(rig.fake().writes()[writes_before..].iter().any(|write| {
        write.method == "PUT"
            && write.path.split('?').next() == Some(path.as_str())
            && write.status == 400
    }));
    assert_eq!(signed_record(&rig, &id), desired_before);
    assert_eq!(
        rig.call("tenant_list", json!({})).unwrap(),
        inventory_before
    );
    assert_eq!(rig.get(&path).unwrap()["config"], config_before);
}

#[test]
fn tenant_caps_reject_invalid_unchanged_and_unaffordable_values_before_writing() {
    let rig = two_tenants(policy());
    template_limits(&rig, "4", "8GiB");
    create_stopped(&rig, "web", "app");
    let writes = rig.fake().writes().len();
    for invalid in [
        json!({}),
        json!({ "cpu": 8 }),
        json!({ "cpu": -1 }),
        json!({ "extra": 1 }),
        json!({ "memory": "large" }),
        json!({ "disk": "9999999999999999999999999999999EiB" }),
        json!({ "instances": 1, "containers": 2 }),
    ] {
        assert!(
            matches!(
                propose(&rig, "tenant_caps_set", json!({ "id": A, "caps": invalid })),
                Err(CallError::Invalid(_)),
            ),
            "{invalid}"
        );
    }
    for (patch, scope, limit, words) in [
        (json!({ "cpu": 3 }), "tenant", "cpu", "holds 4"),
        (
            json!({ "memory": "7GiB" }),
            "tenant",
            "memory",
            "requested cap",
        ),
        (
            json!({ "disk": "15GiB" }),
            "tenant",
            "disk",
            "requested cap",
        ),
        (
            json!({ "containers": 0 }),
            "tenant",
            "containers",
            "holds 1",
        ),
        (json!({ "cpu": 57 }), "node", "cpu", "with this tenant"),
        (
            json!({ "instances": 9 }),
            "node",
            "addresses",
            "address block",
        ),
    ] {
        let (code, message, fields) = listed(propose(
            &rig,
            "tenant_caps_set",
            json!({
                "id": A, "caps": patch
            }),
        ));
        assert_eq!(code, "capacity");
        assert_eq!(fields["scope"], scope);
        assert_eq!(fields["limit"], limit);
        assert!(message.contains(words), "{message}");
    }
    assert_eq!(rig.fake().writes().len(), writes);
}

#[test]
fn waiting_tenant_caps_cards_recheck_the_record_held_use_and_node_capacity() {
    let rig = two_tenants(policy());
    let propose_caps =
        |caps| propose(&rig, "tenant_caps_set", json!({ "id": A, "caps": caps })).unwrap();
    let stale = propose_caps(json!({ "memory": "24GiB" }));
    rig.call(
        "tenant_label_set",
        json!({ "id": A, "label": "Example tenant" }),
    )
    .unwrap();
    let writes = rig.fake().writes().len();
    let (_, message) = refusal(rig.approve_proposed("tenant_caps_set", &stale));
    assert!(
        message.contains("changed since the owner's card"),
        "{message}"
    );
    assert_eq!(rig.fake().writes().len(), writes);

    let lower = propose_caps(json!({ "cpu": 3 }));
    template_limits(&rig, "4", "8GiB");
    create_stopped(&rig, "web", "app");
    let (code, _, fields) = listed(rig.approve_proposed("tenant_caps_set", &lower));
    assert_eq!((code.as_str(), &fields["have"]), ("capacity", &json!(4)));

    let raise = propose_caps(json!({ "cpu": 56 }));
    rig.approved("tenant_caps_set", json!({ "id": B, "caps": {"cpu": 9} }))
        .unwrap();
    let (code, _, fields) = listed(rig.approve_proposed("tenant_caps_set", &raise));
    assert_eq!(code, "capacity");
    assert_eq!(
        fields,
        json!({ "scope": "node", "limit": "cpu", "have": 9, "want": 56, "max": 64 })
    );
    assert_eq!(caps(&rig, A)["cpu"], 8);
}

#[test]
fn reconfigure_updates_the_template_limits_and_counts_the_replacement_once() {
    let rig = two_tenants(policy());
    template_limits(&rig, "2", "4GiB");
    for name in ["web", "peer"] {
        create_stopped(&rig, name, "app");
    }
    template_limits(&rig, "6", "12GiB");
    let proposed = propose(&rig, "service_reconfigure", reconfigure()).unwrap();
    assert_eq!(
        proposed["args"]["changes"],
        json!({ "limits": {
            "cpu": { "from": "2", "to": "6" }, "memory": { "from": "4GiB", "to": "12GiB" }
        }})
    );
    for (label, diff) in [("CPUs", "2 -> 6"), ("Memory", "4GiB -> 12GiB")] {
        assert!(
            proposed["summary"]
                .as_str()
                .unwrap()
                .contains(&format!("{label}: {diff}"))
        );
        assert!(proposed["details"].as_array().unwrap().contains(&json!({
            "label": label, "value": diff
        })));
    }
    let applied = rig
        .approve_proposed("service_reconfigure", &proposed)
        .unwrap();
    assert_eq!(applied["changes"], proposed["args"]["changes"]);
    assert_eq!(applied["readBack"]["matches"], true);
    assert_eq!(applied["restarted"], false);
    assert_eq!(web(&rig)["config"]["limits.cpu"], "6");
    assert_eq!(web(&rig)["config"]["limits.memory"], "12GiB");
    assert_eq!(
        signed_record(&rig, &format!("t-{A}-service-web"))["limits"],
        json!({ "cpu": "6", "memory": "12GiB" })
    );
    let usage = rig.call("tenant_usage", json!({ "id": A })).unwrap();
    assert_eq!(usage["instances"][1]["service"], "web");
    assert_eq!(usage["instances"][1]["limitsCpu"], "6");
    assert_eq!(usage["instances"][1]["limitsMemory"], "12GiB");
    let unchanged = propose(&rig, "service_reconfigure", reconfigure()).unwrap();
    assert_eq!(unchanged["args"]["changes"], json!({}));
    let writes = rig.fake().writes().len();
    let (_, no_change) = refusal(rig.approve_proposed("service_reconfigure", &unchanged));
    assert_eq!(rig.fake().writes().len(), writes);
    assert!(
        no_change.contains("already is what its template says"),
        "{no_change}"
    );

    let mut policy = app_template("app");
    policy["limits"] = json!({ "cpu": "6", "memory": "13GiB" });
    rig.template("app", policy);
    let (code, _, fields) = listed(propose(&rig, "service_reconfigure", reconfigure()));
    assert_eq!(code, "capacity");
    assert_eq!(fields["limit"], "memory");
    assert_eq!(
        listed(propose(
            &rig,
            "tenant_caps_set",
            json!({
                "id": A, "caps": { "cpu": 7 }
            })
        ))
        .2["have"],
        8
    );

    rig.template("app", app_template("app"));
    let lowered = rig.approved("service_reconfigure", reconfigure()).unwrap();
    assert_eq!(
        lowered["changes"]["limits"]["memory"],
        json!({ "from": "12GiB", "to": null })
    );
    assert_eq!(lowered["readBack"]["matches"], true);
    let instance = web(&rig);
    assert!(instance["config"].get("limits.cpu").is_none());
    assert!(instance["config"].get("limits.memory").is_none());
    assert_eq!(instance["expanded_config"]["limits.cpu"], "2");
    assert_eq!(instance["expanded_config"]["limits.memory"], "2GiB");
    assert!(signed_record(&rig, &format!("t-{A}-service-web"))["limits"].is_null());
    assert_eq!(
        rig.call("tenant_status", json!({ "id": A })).unwrap()["use"]["cpu"],
        4
    );
}

#[test]
fn a_waiting_reconfigure_rechecks_capacity_and_a_rejected_write_restores_the_old_limits() {
    let rig = two_tenants(policy());
    create_stopped(&rig, "web", "app");
    template_limits(&rig, "7", "10GiB");
    let proposed = propose(&rig, "service_reconfigure", reconfigure()).unwrap();
    assert_eq!(
        proposed["args"]["changes"]["limits"]["cpu"]["from"],
        Value::Null
    );
    assert!(
        proposed["summary"]
            .as_str()
            .unwrap()
            .contains("CPUs: default -> 7")
    );
    rig.template("peer", app_template("peer"));
    create_stopped(&rig, "peer", "peer");
    let writes = rig.fake().writes().len();
    let (code, _, fields) = listed(rig.approve_proposed("service_reconfigure", &proposed));
    assert_eq!(code, "capacity");
    assert_eq!(
        fields,
        json!({ "scope": "tenant", "limit": "cpu", "have": 2, "want": 7, "max": 8 })
    );
    assert_eq!(rig.fake().writes().len(), writes);

    template_limits(&rig, "6", "10GiB");
    rig.fake()
        .set_reject_patch(&format!("/1.0/instances/web-{A}"));
    let (_, reason) = refusal(rig.approved("service_reconfigure", reconfigure()));
    assert!(reason.contains("record is as it was"), "{reason}");
    assert!(web(&rig)["config"].get("limits.cpu").is_none());
    assert!(signed_record(&rig, &format!("t-{A}-service-web"))["limits"].is_null());
}

#[test]
fn reconfigure_data_volume_grow_enforces_tenant_disk_cap() {
    let rig = two_tenants(policy());
    let mut tpl = app_template("app");
    tpl["data"] = json!({ "path": "/data", "size": "10GiB" });
    rig.template("app", tpl.clone());
    // Default tenant disk cap is 100GiB; container root is 16GiB + 10GiB data = 26GiB.
    create_stopped(&rig, "web", "app");

    // Growing to 50GiB (16 + 50 = 66GiB <= 100GiB) fits and applies hot without restart.
    tpl["data"]["size"] = json!("50GiB");
    rig.template("app", tpl.clone());
    let proposed = propose(&rig, "service_reconfigure", reconfigure()).unwrap();
    assert_eq!(
        proposed["args"]["changes"],
        json!({ "dataSize": { "from": "10GiB", "to": "50GiB" } })
    );
    let done = rig
        .approve_proposed("service_reconfigure", &proposed)
        .unwrap();
    assert_eq!(done["reconfigured"], true);
    assert_eq!(done["restarted"], false);
    assert_eq!(done["readBack"]["matches"], true);
    assert_eq!(
        signed_record(&rig, &format!("t-{A}-service-web"))["data"]["size"],
        json!("50GiB")
    );

    // Growing to 90GiB (16 + 90 = 106GiB > 100GiB) is refused at proposal time with tenant disk cap.
    tpl["data"]["size"] = json!("90GiB");
    rig.template("app", tpl.clone());
    let (code, _, fields) = listed(propose(&rig, "service_reconfigure", reconfigure()));
    assert_eq!(code, "capacity");
    assert_eq!(fields["scope"], "tenant");
    assert_eq!(fields["limit"], "disk");

    // Re-checked under the write gate when another service consumes disk after proposal.
    tpl["data"]["size"] = json!("75GiB");
    rig.template("app", tpl);
    let waiting = propose(&rig, "service_reconfigure", reconfigure()).unwrap();
    rig.template("peer", app_template("peer"));
    create_stopped(&rig, "peer", "peer");
    let writes = rig.fake().writes().len();
    let (code, _, fields) = listed(rig.approve_proposed("service_reconfigure", &waiting));
    assert_eq!(code, "capacity");
    assert_eq!(fields["scope"], "tenant");
    assert_eq!(fields["limit"], "disk");
    assert_eq!(rig.fake().writes().len(), writes);
}
