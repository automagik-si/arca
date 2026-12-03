use super::*;

#[test]
fn create_shows_the_label_in_the_card_and_tenant_reads_when_present() {
    let rig = Rig::new(Some(policy()));
    let label = "Demo <Workspace> & Co";
    let args = json!({"id": A, "label": label});
    let proposed = rig
        .call(
            "action_propose",
            json!({"action": "tenant_create", "args": args}),
        )
        .unwrap();
    assert_eq!(proposed["args"], args);
    assert!(
        proposed["details"]
            .as_array()
            .unwrap()
            .contains(&json!({"label": "Label", "value": label}))
    );
    let created = rig.approved("tenant_create", args).unwrap();
    assert_eq!(created["id"], A);
    assert_eq!(created["label"], label);
    let unlabeled = rig.create_tenant(json!({"id": B})).unwrap();
    assert_eq!(unlabeled["id"], B);
    assert!(unlabeled.get("label").is_none());

    let list = rig.call("tenant_list", json!({})).unwrap();
    assert_eq!(list["tenants"][0]["id"], A);
    assert_eq!(list["tenants"][0]["label"], label);
    assert_eq!(list["tenants"][1]["id"], B);
    assert!(list["tenants"][1].get("label").is_none());
    assert_eq!(
        rig.call("tenant_status", json!({"id": A})).unwrap()["label"],
        label
    );
    assert!(
        rig.call("tenant_status", json!({"id": B}))
            .unwrap()
            .get("label")
            .is_none()
    );
}

#[test]
fn relabel_persists_set_update_and_clear_without_touching_incus() {
    let rig = two_tenants(policy());
    rig.call(
        "service_create",
        json!({"tenant": A, "name": "web", "template": "app"}),
    )
    .unwrap();
    let entry_id = arca_kernel::ownership::tenant_entry(A);
    let original = rig.entry(&entry_id);
    let status = || rig.call("tenant_status", json!({"id": A})).unwrap();
    assert!(status().get("label").is_none());
    assert_eq!(status()["instances"], 1);

    for label in ["First Workspace", "Second Workspace", "Second Workspace"] {
        let before = rig.fake().requests().len();
        let updated = rig
            .call("tenant_label_set", json!({"id": A, "label": label}))
            .unwrap();
        assert_eq!(rig.fake().requests().len(), before);
        assert_eq!(updated["id"], A);
        assert_eq!(updated["label"], label);
        assert_eq!(updated["block"], original["block"]);
        assert_eq!(status()["label"], label);
    }

    // A later desired-state write still reconciles against the new document sequence.
    rig.create_tenant(json!({"id": "abcdefgh"})).unwrap();
    let rig = rig.restart();
    assert_eq!(rig.entry(&entry_id)["label"], "Second Workspace");
    let before = rig.fake().requests().len();
    let cleared = rig
        .call("tenant_label_set", json!({"id": A, "label": null}))
        .unwrap();
    assert_eq!(rig.fake().requests().len(), before);
    assert_eq!(cleared["id"], A);
    assert!(cleared.get("label").is_none());
    let rig = rig.restart();
    assert_eq!(rig.entry(&entry_id), original);
    let status = rig.call("tenant_status", json!({"id": A})).unwrap();
    assert!(status.get("label").is_none());
    assert_eq!(status["instances"], 1);
}

#[test]
fn invalid_labels_leave_no_tenant_or_proposal_and_do_not_change_labels() {
    let rig = Rig::new(Some(policy()));
    let invalid = json!({"id": A, "label": "line 1\nline 2"});
    assert!(matches!(
        rig.create_tenant(invalid.clone()),
        Err(CallError::Invalid(_))
    ));
    assert!(matches!(
        rig.call(
            "action_propose",
            json!({"action": "tenant_create", "args": invalid})
        ),
        Err(CallError::Invalid(_))
    ));
    assert!(rig.kernel.lock().unwrap().action_proposals().is_empty());
    rig.create_tenant(json!({"id": A, "label": "Demo"}))
        .unwrap();
    for args in [invalid, json!({"id": A}), json!({"id": A, "label": false})] {
        assert!(matches!(
            rig.call("tenant_label_set", args),
            Err(CallError::Invalid(_))
        ));
    }
    assert_eq!(
        rig.call("tenant_status", json!({"id": A})).unwrap()["label"],
        "Demo"
    );
}
