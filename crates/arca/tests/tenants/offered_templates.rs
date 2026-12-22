//! A tenant can create from what the owner put in the templates directory, and from nothing Arca put there by itself.
use super::*;

/// What a tenant is told of `args`, by the create itself and by the proposal of one.
fn refusals(rig: &Rig, args: &Value) -> [String; 2] {
    let propose = json!({"action": "service_create", "args": args});
    [
        rig.call("service_create", args.clone()),
        rig.call("action_propose", propose),
    ]
    .map(|answer| format!("{:?}", answer.expect_err("a tenant's create")))
}

#[test]
fn an_update_of_a_node_with_tenants_gives_them_nothing_to_create_from() {
    let rig = two_tenants(policy());
    let templates = rig.dir.join("templates");
    fs::remove_dir_all(&templates).unwrap();
    arca::cmd_templates::offer(&rig.config()).unwrap();
    assert!(!templates.exists());
    let args = json!({"tenant": A, "name": "bus", "template": "nats"});
    for refusal in refusals(&rig, &args) {
        assert!(refusal.contains("no template nats"), "{refusal}");
    }
}

#[test]
fn a_node_that_adds_tenants_later_does_not_open_what_arca_put_there_before() {
    let rig = two_tenants(policy());
    let templates = rig.dir.join("templates");
    fs::remove_dir_all(&templates).unwrap();
    let mut before = rig.config();
    before.kernel.tenants = None;
    arca::cmd_templates::offer(&before).unwrap().unwrap();
    // The next start, now with tenants, and the updater, which installs what the release ships.
    arca::cmd_templates::offer(&rig.config()).unwrap();
    arca::cmd_templates::install_into(&templates, false).unwrap();
    rig.template("app", app_template("app"));
    for template in [
        "nats",
        "tailscale",
        "cloudflare-tunnel",
        "workspace-vm",
        "app",
    ] {
        let args = json!({"tenant": A, "name": "one", "template": template});
        for refusal in refusals(&rig, &args) {
            assert!(
                refusal.contains(".offered-by-arca"),
                "{template}: {refusal}"
            );
        }
    }
    assert!(
        rig.entries()
            .iter()
            .all(|entry| entry.plugin.0 != "arca.service")
    );
    // The owner's own service needs no such choice.
    let own = json!({"action": "service_create", "args": {"name": "bus", "template": "nats"}});
    rig.call("action_propose", own).unwrap();
    // The owner makes the directory his own, and it is as if he had filled it.
    fs::remove_file(templates.join(".offered-by-arca")).unwrap();
    let args = json!({"tenant": A, "name": "bus", "template": "nats"});
    rig.call("service_create", args).unwrap();
}
