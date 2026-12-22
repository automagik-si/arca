//! The verb table, the OpenRPC document and the released 0.1.0 schema. Each expected schema below is written out by hand from
//! the table, so a typo in the constructors fails here.

use arca_api::openrpc::{check_document, check_released_document, openrpc};
use arca_api::verbs::{KERNEL_FILLED, KERNEL_FILLS_IN, kernel_filled};
use arca_api::{API_VERSION, Scope, VerbClass, conforms, may_call, verb, verbs};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const CURRENT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../schema/arca.openrpc.json"
);
const RELEASED: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../schema/released/0.1.0.openrpc.json"
);
/// The SHA-256 of the released 0.1.0 file, byte for byte. A change to the file is a new release, not an edit.
const RELEASED_SHA256: &str = "2afb4621ced2dd06cd744b2c883671ba2e76dca52deee54162cf8f4779221ca7";

#[test]
fn group_status_is_a_linked_viewer_read_and_membership_writes_are_proposable() {
    let read = verb("group_status").unwrap();
    assert!(may_call(Scope::Viewer, read));
    assert!(read.takes_node());
    let local = json!({"name": "web", "local": true, "tenant": "abcdefgh"});
    assert!(conforms(&(read.params)(), &local).is_ok());
    for name in ["group_create", "group_remove"] {
        let write = verb(name).unwrap();
        assert!(write.writes);
        assert_eq!(write.min_scope, Scope::Doctor);
        assert!(!write.takes_node());
        assert!(
            openrpc()["methods"]
                .as_array()
                .unwrap()
                .iter()
                .any(|method| method["name"] == name)
        );
    }
    let args = json!({"node": "node-b", "action": "group_remove", "args": {"name": "web"}});
    assert!(conforms(&(verb("action_propose").unwrap().params)(), &args).is_ok());
}

#[test]
fn replica_signals_is_a_local_viewer_read_that_takes_only_filters() {
    let read = verb("replica_signals").unwrap();
    assert!(may_call(Scope::Viewer, read));
    assert!(read.read_only_hint());
    assert!(!read.writes && !read.destructive);
    // Its rows are the answering node's own host readings: a linked node answers for its own replicas.
    assert!(read.takes_node());
    let params = (read.params)();
    assert_eq!(params["additionalProperties"], false);
    for ok in [
        json!({}),
        json!({"service": "web"}),
        json!({"group": "web", "tenant": "abcdefgh"}),
        json!({"service": "web", "group": "web", "tenant": "abcdefgh"}),
    ] {
        assert!(conforms(&params, &ok).is_ok(), "{ok}");
    }
    // No guest, engine or caller figure can be handed in: every metric name is an unknown field.
    for metric in [
        "kv_cache_usage_pct",
        "prefix_cache_hit_ratio",
        "cgroup_memory_psi_some_avg10",
        "replica_rss_watermark_ratio",
        "cgroup_cpu_throttled_ratio",
        "replica_drain_state",
        "signals",
        "vramBytes",
        "ttftMs",
    ] {
        let args = json!({ metric: 1 });
        assert!(conforms(&params, &args).is_err(), "{metric}");
    }
    for bad in [
        json!({"service": "Web"}),
        json!({"group": ""}),
        json!({"tenant": "tenant-1"}),
        json!({"service": 1}),
    ] {
        assert!(conforms(&params, &bad).is_err(), "{bad}");
    }
    // The result never carries a KV or prefix-cache value: both are null by schema.
    let result = (read.result)();
    let row = json!({
        "replica": "web", "service": "web", "project": "arcak-svc", "backend": "container",
        "source": "node_cross_checked", "measuredAt": "2026-01-01T00:00:00.000Z",
        "signals": {
            "cgroup_memory_psi_some_avg10": {"status": "present", "value": 1.5, "source": "node_cross_checked", "measuredAt": "2026-01-01T00:00:00.000Z"},
            "replica_rss_watermark_ratio": {"status": "missing", "value": null, "source": "node_cross_checked", "measuredAt": "2026-01-01T00:00:00.000Z", "reason": "unbounded_memory_max"},
            "cgroup_cpu_throttled_ratio": {"status": "present", "value": 0.0, "source": "node_cross_checked", "measuredAt": "2026-01-01T00:00:00.000Z"},
            "kv_cache_usage_pct": {"status": "not_applicable", "value": null, "source": "node_cross_checked", "measuredAt": "2026-01-01T00:00:00.000Z", "reason": "not_kv_capable"},
            "prefix_cache_hit_ratio": {"status": "missing", "value": null, "source": "node_cross_checked", "measuredAt": "2026-01-01T00:00:00.000Z", "reason": "no_trusted_source"},
            "replica_drain_state": {"status": "missing", "value": null, "source": "node_cross_checked", "measuredAt": "2026-01-01T00:00:00.000Z", "reason": "no_trusted_source"}
        }
    });
    let answer = json!({"maxAgeSeconds": 15, "replicas": [row.clone()]});
    assert!(conforms(&result, &answer).is_ok());
    for (signal, value) in [
        ("kv_cache_usage_pct", json!(42.0)),
        ("prefix_cache_hit_ratio", json!(0.9)),
    ] {
        let mut forged = answer.clone();
        forged["replicas"][0]["signals"][signal]["value"] = value;
        assert!(conforms(&result, &forged).is_err(), "{signal}");
    }
    let mut present_prefix = answer.clone();
    present_prefix["replicas"][0]["signals"]["prefix_cache_hit_ratio"]["status"] = json!("present");
    assert!(conforms(&result, &present_prefix).is_err());
    let mut guest = answer.clone();
    guest["replicas"][0]["source"] = json!("guest_self_reported");
    assert!(conforms(&result, &guest).is_err());
    // Each reading is exactly one shape: present with a value and no reason, or without a value and with its reason.
    let at = "2026-01-01T00:00:00.000Z";
    let with = |signal: &str, reading: Value| {
        let mut changed = answer.clone();
        changed["replicas"][0]["signals"][signal] = reading;
        conforms(&result, &changed)
    };
    for (signal, reading) in [
        // Present without a value, or with a reason.
        (
            "cgroup_memory_psi_some_avg10",
            json!({"status": "present", "value": null, "source": "node_cross_checked", "measuredAt": at}),
        ),
        (
            "cgroup_memory_psi_some_avg10",
            json!({"status": "present", "value": 1.0, "source": "node_cross_checked", "measuredAt": at, "reason": "stale"}),
        ),
        // Missing with a value, or without its reason.
        (
            "replica_rss_watermark_ratio",
            json!({"status": "missing", "value": 0.5, "source": "node_cross_checked", "measuredAt": at, "reason": "stale"}),
        ),
        (
            "replica_rss_watermark_ratio",
            json!({"status": "missing", "value": null, "source": "node_cross_checked", "measuredAt": at}),
        ),
        // A measured signal is never not applicable, and not_kv_capable is no measured signal's reason.
        (
            "cgroup_cpu_throttled_ratio",
            json!({"status": "missing", "value": null, "source": "node_cross_checked", "measuredAt": at, "reason": "not_kv_capable"}),
        ),
        // Not applicable without its reason, or with another.
        (
            "kv_cache_usage_pct",
            json!({"status": "not_applicable", "value": null, "source": "node_cross_checked", "measuredAt": at}),
        ),
        (
            "kv_cache_usage_pct",
            json!({"status": "not_applicable", "value": null, "source": "node_cross_checked", "measuredAt": at, "reason": "stale"}),
        ),
        (
            "kv_cache_usage_pct",
            json!({"status": "missing", "value": null, "source": "node_cross_checked", "measuredAt": at, "reason": "not_kv_capable"}),
        ),
        // The drain state is not served in this slice: its source is the kernel's drain record.
        (
            "replica_drain_state",
            json!({"status": "present", "value": "serving", "source": "node_cross_checked", "measuredAt": at}),
        ),
    ] {
        assert!(
            with(signal, reading.clone()).is_err(),
            "{signal}: {reading}"
        );
    }
    for (signal, reading) in [
        (
            "kv_cache_usage_pct",
            json!({"status": "missing", "value": null, "source": "node_cross_checked", "measuredAt": at, "reason": "stale"}),
        ),
        // A stopped replica's KV verdict, as its cgroup signals say.
        (
            "kv_cache_usage_pct",
            json!({"status": "missing", "value": null, "source": "node_cross_checked", "measuredAt": at, "reason": "not_running"}),
        ),
        (
            "kv_cache_usage_pct",
            json!({"status": "missing", "value": null, "source": "node_cross_checked", "measuredAt": at, "reason": "no_trusted_source"}),
        ),
        (
            "replica_drain_state",
            json!({"status": "missing", "value": null, "source": "node_cross_checked", "measuredAt": at, "reason": "stale"}),
        ),
        (
            "cgroup_cpu_throttled_ratio",
            json!({"status": "missing", "value": null, "source": "node_cross_checked", "measuredAt": at, "reason": "unreadable"}),
        ),
    ] {
        assert!(with(signal, reading.clone()).is_ok(), "{signal}: {reading}");
    }
}

#[test]
fn edge_tailnet_configuration_schema_checks_names_and_clear_values() {
    let configure = verb("edge_tailnet_configure").unwrap();
    let params = (configure.params)();
    for args in [json!({"nodeName":"edge-1"}), json!({"clear":true})] {
        assert!(conforms(&params, &args).is_ok(), "{args}");
    }
    for args in [
        json!({"clear":false}),
        json!({"nodeName":"edge\n{}"}),
        json!({"nodeName":"-edge"}),
        json!({"nodeName":"edge", "authKey":"example"}),
    ] {
        assert!(conforms(&params, &args).is_err(), "{args}");
    }
    for tailnet in [json!({"nodeName":"edge-1"}), Value::Null] {
        assert!(
            conforms(
                &(configure.result)(),
                &json!({
                    "edge":{"name":"edge", "address":"192.0.2.10:443"},
                    "tailnet":tailnet, "applied":true, "reloaded":false
                })
            )
            .is_ok()
        );
    }
}

fn pretty(doc: &Value) -> String {
    let mut text = serde_json::to_string_pretty(doc).expect("the document serializes");
    text.push('\n');
    text
}

fn names() -> Vec<&'static str> {
    verbs().iter().map(|v| v.name).collect()
}

#[test]
fn the_table_holds_the_initial_plan_alerts_postgres_and_ontology_verbs_in_order() {
    assert_eq!(
        names(),
        [
            "arca_status",
            "node_metrics",
            "watch_report",
            "token_list",
            "journal_list",
            "plan_list",
            "action_propose",
            "plan_decline",
            "plan_renew",
            "approval_submit",
            "action_approve",
            "peer_keys_sync",
            "alerts_list",
            "postgres_create",
            "postgres_list",
            "postgres_link",
            "postgres_unlink",
            "postgres_delete",
            "ontology_query",
            "service_create",
            "service_list",
            "service_status",
            "group_status",
            "replica_signals",
            "group_update",
            "group_create",
            "group_remove",
            "service_app_control",
            "service_logs",
            "service_remove",
            "service_update",
            "service_reconfigure",
            "service_import",
            "service_rebind",
            "service_release",
            "service_connect",
            "service_disconnect",
            "service_labels_set",
            "service_secret_set",
            "service_publish",
            "service_unpublish",
            "external_add",
            "external_remove",
            "omni_instance_create",
            "omni_pair",
            "omni_status",
            "owner_approval_request",
            "owner_approval_status",
            "owner_approval_list",
            "owner_approval_begin",
            "owner_approval_approve",
            "owner_approval_deny",
            "owner_approval_pending",
            "enroll_confirm",
            "gpu_attach",
            "gpu_detach",
            "storage_list",
            "storage_add",
            "snapshot_create",
            "snapshot_list",
            "snapshot_delete",
            "instance_start",
            "instance_stop",
            "instance_restart",
            "workspace_import",
            "tenant_create",
            "pool_set",
            "pool_status",
            "cx_open",
            "cx_close",
            "tenant_caps_set",
            "tenant_label_set",
            "tenant_list",
            "tenant_status",
            "tenant_usage",
            "tenant_remove",
            "tenant_image_import",
            "deploy_confirm",
            "deploy_rollback",
            "deploy_remove",
            "function_create",
            "function_remove",
            "function_secret_set",
            "function_list",
            "function_run",
            "function_runs",
            "registry_secret_set",
            "registry_list",
            "registry_secret_remove",
            "tailscale_oauth_set",
            "tailscale_oauth_status",
            "tailscale_oauth_remove",
            "tailscale_key_mint",
            "host_network_restore",
            "instance_move_preflight",
            "instance_move_plan",
            "instance_move",
            "instance_move_status",
            "instance_move_finish",
            "github_oauth_app_set",
            "github_connect",
            "github_connect_status",
            "github_bindings",
            "github_audit",
            "github_runner_mint",
            "github_mint_job",
            "github_disconnect",
            "github_link",
            "os_update",
            "os_update_apply",
            "reach_connect",
            "reach_disconnect",
            "reach_list",
            "edge_tailnet_configure",
            "route_add",
            "route_remove",
            "route_list",
            "edge_cloudflare_configure",
            "ingress_setup",
            "ingress_status",
            "ingress_sync",
            "instance_import",
            "instance_import_undo",
            "support_report",
            "support_report_status",
            "support_reports",
            "support_report_ack",
            "provider_list",
            "provider_quote",
            "provider_observe",
            "absorb_discover",
            "absorb_plan",
            "absorb_status",
        ]
    );
    assert_eq!(API_VERSION, "0.1.0");
}

#[test]
fn each_verb_has_its_table_row_for_class_scope_and_writes() {
    let rows = [
        ("arca_status", VerbClass::L, Scope::Viewer, false, false),
        ("node_metrics", VerbClass::L, Scope::Viewer, false, false),
        ("watch_report", VerbClass::L, Scope::Viewer, false, false),
        ("token_list", VerbClass::L, Scope::Operator, false, false),
        ("plan_list", VerbClass::L, Scope::Viewer, false, false),
        ("action_propose", VerbClass::L, Scope::Viewer, false, false),
        ("plan_decline", VerbClass::L, Scope::Doctor, true, false),
        ("plan_renew", VerbClass::L, Scope::Operator, true, false),
        ("approval_submit", VerbClass::L, Scope::Doctor, true, true),
        ("action_approve", VerbClass::L, Scope::Doctor, true, true),
        ("peer_keys_sync", VerbClass::L, Scope::Doctor, true, false),
        ("alerts_list", VerbClass::L, Scope::Viewer, false, false),
        ("postgres_create", VerbClass::L, Scope::Doctor, true, false),
        ("postgres_list", VerbClass::L, Scope::Viewer, false, false),
        ("postgres_link", VerbClass::L, Scope::Doctor, true, false),
        ("postgres_unlink", VerbClass::L, Scope::Doctor, true, false),
        ("postgres_delete", VerbClass::L, Scope::Doctor, true, true),
        ("ontology_query", VerbClass::L, Scope::Viewer, false, false),
        ("service_create", VerbClass::L, Scope::Doctor, true, false),
        (
            "service_labels_set",
            VerbClass::L,
            Scope::Doctor,
            true,
            false,
        ),
        ("service_list", VerbClass::L, Scope::Viewer, false, false),
        ("service_status", VerbClass::L, Scope::Viewer, false, false),
        ("group_status", VerbClass::L, Scope::Viewer, false, false),
        ("replica_signals", VerbClass::L, Scope::Viewer, false, false),
        ("group_update", VerbClass::L, Scope::Doctor, true, false),
        ("group_create", VerbClass::L, Scope::Doctor, true, false),
        ("group_remove", VerbClass::L, Scope::Doctor, true, false),
        (
            "service_app_control",
            VerbClass::L,
            Scope::Admin,
            true,
            false,
        ),
        ("service_logs", VerbClass::L, Scope::Viewer, false, false),
        ("service_remove", VerbClass::L, Scope::Doctor, true, true),
        ("service_update", VerbClass::L, Scope::Doctor, true, true),
        (
            "service_reconfigure",
            VerbClass::L,
            Scope::Doctor,
            true,
            true,
        ),
        ("service_import", VerbClass::L, Scope::Doctor, true, true),
        ("service_rebind", VerbClass::L, Scope::Doctor, true, true),
        ("service_release", VerbClass::L, Scope::Doctor, true, true),
        ("gpu_attach", VerbClass::L, Scope::Doctor, true, false),
        ("gpu_detach", VerbClass::L, Scope::Doctor, true, true),
        ("storage_list", VerbClass::L, Scope::Viewer, false, false),
        ("storage_add", VerbClass::L, Scope::Doctor, true, true),
        ("snapshot_create", VerbClass::L, Scope::Doctor, true, false),
        ("snapshot_list", VerbClass::L, Scope::Viewer, false, false),
        ("snapshot_delete", VerbClass::L, Scope::Doctor, true, true),
        ("instance_start", VerbClass::L, Scope::Doctor, true, false),
        ("instance_stop", VerbClass::L, Scope::Doctor, true, true),
        ("instance_restart", VerbClass::L, Scope::Doctor, true, true),
        ("workspace_import", VerbClass::L, Scope::Admin, true, true),
        (
            "owner_approval_begin",
            VerbClass::L,
            Scope::Doctor,
            true,
            false,
        ),
        (
            "owner_approval_approve",
            VerbClass::L,
            Scope::Doctor,
            true,
            false,
        ),
        (
            "owner_approval_deny",
            VerbClass::L,
            Scope::Doctor,
            true,
            false,
        ),
        ("enroll_confirm", VerbClass::L, Scope::Doctor, true, false),
        ("tenant_create", VerbClass::L, Scope::Doctor, true, false),
        ("tenant_caps_set", VerbClass::L, Scope::Doctor, true, false),
        ("tenant_label_set", VerbClass::L, Scope::Doctor, true, false),
        ("tenant_list", VerbClass::L, Scope::Viewer, false, false),
        ("tenant_status", VerbClass::L, Scope::Viewer, false, false),
        ("tenant_usage", VerbClass::L, Scope::Viewer, false, false),
        ("tenant_remove", VerbClass::L, Scope::Doctor, true, true),
        (
            "tenant_image_import",
            VerbClass::L,
            Scope::Doctor,
            true,
            false,
        ),
        ("deploy_confirm", VerbClass::L, Scope::Doctor, true, false),
        ("deploy_rollback", VerbClass::L, Scope::Doctor, true, true),
        ("deploy_remove", VerbClass::L, Scope::Doctor, true, true),
        ("function_create", VerbClass::L, Scope::Doctor, true, false),
        ("function_remove", VerbClass::L, Scope::Doctor, true, true),
        (
            "function_secret_set",
            VerbClass::L,
            Scope::Doctor,
            true,
            false,
        ),
        ("function_list", VerbClass::L, Scope::Viewer, false, false),
        ("function_run", VerbClass::L, Scope::Doctor, true, false),
        ("function_runs", VerbClass::L, Scope::Viewer, false, false),
        (
            "registry_secret_set",
            VerbClass::L,
            Scope::Doctor,
            true,
            false,
        ),
        ("registry_list", VerbClass::L, Scope::Viewer, false, false),
        (
            "registry_secret_remove",
            VerbClass::L,
            Scope::Doctor,
            true,
            false,
        ),
        (
            "tailscale_oauth_set",
            VerbClass::L,
            Scope::Doctor,
            true,
            false,
        ),
        (
            "tailscale_oauth_status",
            VerbClass::L,
            Scope::Viewer,
            false,
            false,
        ),
        (
            "tailscale_oauth_remove",
            VerbClass::L,
            Scope::Doctor,
            true,
            false,
        ),
        (
            "tailscale_key_mint",
            VerbClass::L,
            Scope::Doctor,
            true,
            false,
        ),
        (
            "host_network_restore",
            VerbClass::L,
            Scope::Doctor,
            true,
            false,
        ),
        (
            "instance_move_preflight",
            VerbClass::L,
            Scope::Viewer,
            false,
            false,
        ),
        (
            "instance_move_plan",
            VerbClass::L,
            Scope::Viewer,
            false,
            false,
        ),
        ("instance_move", VerbClass::L, Scope::Doctor, true, true),
        (
            "instance_move_status",
            VerbClass::L,
            Scope::Viewer,
            false,
            false,
        ),
        (
            "instance_move_finish",
            VerbClass::L,
            Scope::Doctor,
            true,
            true,
        ),
        (
            "github_oauth_app_set",
            VerbClass::L,
            Scope::Doctor,
            true,
            false,
        ),
        ("github_connect", VerbClass::L, Scope::Operator, true, false),
        (
            "github_connect_status",
            VerbClass::L,
            Scope::Viewer,
            false,
            false,
        ),
        ("github_bindings", VerbClass::L, Scope::Viewer, false, false),
        ("github_audit", VerbClass::L, Scope::Viewer, false, false),
        (
            "github_runner_mint",
            VerbClass::L,
            Scope::Operator,
            true,
            false,
        ),
        (
            "github_mint_job",
            VerbClass::L,
            Scope::Operator,
            true,
            false,
        ),
        (
            "github_disconnect",
            VerbClass::L,
            Scope::Operator,
            true,
            true,
        ),
        ("github_link", VerbClass::L, Scope::Doctor, true, true),
        ("os_update_apply", VerbClass::L, Scope::Doctor, true, true),
        (
            "edge_tailnet_configure",
            VerbClass::L,
            Scope::Doctor,
            true,
            false,
        ),
        ("route_add", VerbClass::L, Scope::Doctor, true, false),
        ("route_remove", VerbClass::L, Scope::Doctor, true, false),
        ("route_list", VerbClass::L, Scope::Viewer, false, false),
        (
            "edge_cloudflare_configure",
            VerbClass::L,
            Scope::Doctor,
            true,
            false,
        ),
        ("ingress_setup", VerbClass::L, Scope::Doctor, true, false),
        ("ingress_sync", VerbClass::L, Scope::Doctor, true, false),
        ("ingress_status", VerbClass::L, Scope::Viewer, false, false),
        ("instance_import", VerbClass::L, Scope::Doctor, true, false),
        (
            "instance_import_undo",
            VerbClass::L,
            Scope::Doctor,
            true,
            true,
        ),
        ("support_report", VerbClass::L, Scope::Viewer, false, false),
        (
            "support_report_status",
            VerbClass::L,
            Scope::Viewer,
            false,
            false,
        ),
        ("support_reports", VerbClass::L, Scope::Viewer, false, false),
        (
            "support_report_ack",
            VerbClass::L,
            Scope::Viewer,
            false,
            false,
        ),
        ("provider_list", VerbClass::L, Scope::Operator, false, false),
        (
            "provider_quote",
            VerbClass::L,
            Scope::Operator,
            false,
            false,
        ),
        (
            "provider_observe",
            VerbClass::L,
            Scope::Operator,
            false,
            false,
        ),
        (
            "absorb_discover",
            VerbClass::L,
            Scope::Operator,
            false,
            false,
        ),
        ("absorb_plan", VerbClass::L, Scope::Operator, false, false),
        ("absorb_status", VerbClass::L, Scope::Viewer, false, false),
    ];
    for (name, class, scope, writes, destructive) in rows {
        let v = verb(name).expect("the verb is in the table");
        assert_eq!(v.class, class, "{name} class");
        assert_eq!(v.min_scope, scope, "{name} minimum scope");
        assert_eq!(v.writes, writes, "{name} writes");
        assert_eq!(v.destructive, destructive, "{name} destructive");
    }
}

#[test]
fn ontology_query_schemas_equal_its_table_row() {
    let v = verb("ontology_query").expect("present");
    assert_eq!(
        own_params(v),
        closed_with(json!({"id": {"type": "string", "maxLength": 128}}), &["id"])
    );
    let nullable_enum =
        |values: &[&str]| json!({"anyOf": [{"type": "string", "enum": values}, {"type": "null"}]});
    let edge = open(
        json!({
            "id": {"type": "string"},
            "to": {"type": "string", "enum": ["arca", "droidd", "dsh", "omni", "arca-id", "automagik", "weunfold", "herdr"]},
            "contract": {"type": "string", "enum": ["mcp", "api", "file", "token", "socket"]},
            "status": {"type": "string", "enum": ["live", "planned", "deferred"]}
        }),
        &["id", "to", "contract", "status"],
    );
    assert_eq!(
        (v.result)(),
        open(
            json!({
                "id": {"type": "string", "maxLength": 128},
                "kind": nullable_enum(&["tool", "incus-project", "incus-mark", "data", "unit", "token-file", "passkey-name"]),
                "owner": nullable_enum(&["arca"]),
                "status": nullable_enum(&["live", "planned", "deferred"]),
                "edges": {"type": "array", "items": edge},
                "neverOwns": {"type": "boolean"}
            }),
            &["id", "kind", "owner", "status", "edges", "neverOwns"]
        )
    );
}

#[test]
fn ontology_query_nullable_enums_accept_null_and_reject_unknown_values() {
    let schema = (verb("ontology_query").expect("present").result)();
    let unknown = json!({"id": "unknown", "kind": null, "owner": null, "status": null, "edges": [], "neverOwns": false});
    assert_eq!(conforms(&schema, &unknown), Ok(()));
    for key in ["kind", "owner", "status"] {
        let mut invalid = unknown.clone();
        invalid[key] = json!("invalid");
        assert!(conforms(&schema, &invalid).is_err(), "{key}");
    }
    for key in ["id", "kind", "owner", "status", "edges", "neverOwns"] {
        let mut missing = unknown.clone();
        missing.as_object_mut().expect("object").remove(key);
        assert!(conforms(&schema, &missing).is_err(), "{key} required");
    }
}

#[test]
fn plan_verb_schemas_equal_their_table_rows() {
    let kinds = [
        "project", "instance", "network", "acl", "profile", "volume", "zone", "forward", "bucket",
    ];
    let obj = open(
        json!({
            "kind": { "type": "string", "enum": kinds },
            "project": { "type": "string" },
            "name": { "type": "string" },
            "uuid": { "type": ["string", "null"] },
        }),
        &["kind", "project", "name", "uuid"],
    );
    let plan = open(
        json!({
            "plan": hex64(),
            "entry": { "type": "string" },
            "createdAt": { "type": "integer" },
            "expiresAt": { "type": "integer" },
            "objects": { "type": "array", "items": obj.clone() },
            "paramsDigest": hex64(),
            "statement": { "type": "string" },
        }),
        &[
            "plan",
            "entry",
            "createdAt",
            "expiresAt",
            "objects",
            "paramsDigest",
            "statement",
        ],
    );

    let action_names: &[&str] = &[
        "reach_connect",
        "reach_disconnect",
        "group_create",
        "group_remove",
        "service_create",
        "service_remove",
        "service_update",
        "service_reconfigure",
        "service_import",
        "service_rebind",
        "service_release",
        "service_publish",
        "service_unpublish",
        "service_connect",
        "service_disconnect",
        "postgres_create",
        "gpu_attach",
        "gpu_detach",
        "storage_add",
        "snapshot_create",
        "snapshot_delete",
        "instance_start",
        "instance_stop",
        "instance_restart",
        "tenant_create",
        "tenant_caps_set",
        "pool_set",
        "tenant_remove",
        "tenant_image_import",
        "deploy_remove",
        "function_create",
        "function_remove",
        "host_network_restore",
        "instance_move",
        "instance_move_finish",
        "route_add",
        "route_remove",
        "ingress_setup",
        "instance_import",
        "instance_import_undo",
        "github_link",
        "os_update_apply",
    ];
    let action_proposal = open(
        json!({
            "kind": { "const": "action", "type": "string" },
            "id": {
                "type": "string",
                "minLength": 16,
                "maxLength": 16,
                "pattern": "^act-[0-9a-f]{12}$",
            },
            "action": { "type": "string", "enum": action_names },
            "summary": { "type": "string" },
            "details": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "label": { "type": "string" },
                        "value": { "type": "string" },
                    },
                    "required": ["label", "value"],
                },
            },
            "args": { "type": "object" },
            "argsDigest": hex64(),
            "createdAt": { "type": "integer" },
            "expiresAt": { "type": "integer" },
            "statement": { "type": "string" },
            "host": { "type": "string" },
            "heldForSession": { "type": "boolean" },
            "approvedIn": { "type": "string" },
            "approvedBy": { "type": "string" },
            "approval": { "type": "object" },
            "declinedIn": { "type": "string" },
        }),
        &[
            "kind",
            "id",
            "action",
            "summary",
            "details",
            "args",
            "argsDigest",
            "createdAt",
            "expiresAt",
        ],
    );
    let plan_ref = json!({
        "type": "string",
        "minLength": 16,
        "maxLength": 68,
        "pattern": "^(?:[0-9a-f]{64}|act-[0-9a-f]{12})$",
    });

    let list = verb("plan_list").expect("present");
    assert_eq!(own_params(list), closed(json!({})));
    assert_eq!(
        (list.result)(),
        open(
            json!({ "plans": { "type": "array", "items": { "anyOf": [plan, action_proposal.clone()] } } }),
            &["plans"]
        )
    );

    let propose = verb("action_propose").expect("present");
    assert_eq!(
        own_params(propose),
        closed_with(
            json!({
                "action": { "type": "string", "enum": action_names },
                // One branch per action, each pinned by the issue 113 test below.
                "args": (propose.params)()["properties"]["args"].clone(),
            }),
            &["action", "args"]
        )
    );
    // The proposal, and what the owner does next: the page, how many passkeys are trusted, and the step in words.
    let mut answer = (propose.result)();
    for (field, kind) in [
        ("approvalUrl", "string"),
        ("passkeysTrusted", "integer"),
        ("nextStep", "string"),
    ] {
        let property = answer["properties"]
            .as_object_mut()
            .and_then(|properties| properties.remove(field))
            .unwrap_or_else(|| panic!("action_propose answers {field}"));
        assert_eq!(property["type"], json!(kind), "{field}");
        assert!(property["description"].is_string(), "{field} is described");
    }
    let mut proposal_answer = action_proposal.clone();
    if let Some(required) = proposal_answer["required"].as_array_mut() {
        required.extend([json!("passkeysTrusted"), json!("nextStep")]);
    }
    assert_eq!(answer, proposal_answer);

    let decline = verb("plan_decline").expect("present");
    assert_eq!(
        (decline.params)(),
        closed_with(json!({ "plan": plan_ref.clone() }), &["plan"])
    );
    assert_eq!(
        (decline.result)(),
        open(
            json!({
                "plan": plan_ref.clone(),
                "retained": { "type": "array", "items": obj.clone() },
            }),
            &["plan", "retained"]
        )
    );

    // plan_renew takes nothing and answers with each plan it made again and each lapsed plan it did not, with why.
    let renew = verb("plan_renew").expect("present");
    assert_eq!((renew.params)(), closed_with(json!({}), &[]));
    assert_eq!(
        (renew.result)(),
        open(
            json!({
                "renewed": { "type": "array", "items": open(
                    json!({
                        "plan": hex64(),
                        "entry": { "type": "string" },
                        "objects": { "type": "array", "items": obj.clone() },
                        "createdAt": { "type": "integer" },
                        "expiresAt": { "type": "integer" },
                    }),
                    &["plan", "entry", "objects", "createdAt", "expiresAt"]
                ) },
                "notRenewed": { "type": "array", "items": open(
                    json!({
                        "plan": hex64(),
                        "entry": { "type": "string" },
                        "why": { "type": "string" },
                    }),
                    &["plan", "entry", "why"]
                ) },
            }),
            &["renewed", "notRenewed"]
        )
    );
    assert!(!may_call(Scope::Viewer, renew));
    assert!(!may_call(Scope::Doctor, renew));
    assert!(may_call(Scope::Operator, renew));

    let submit = verb("approval_submit").expect("present");
    assert_eq!(
        (submit.params)(),
        closed_with(
            json!({
                "plan": hex64(),
                "approval": { "type": "string", "maxLength": 16384 },
                "confirm": confirm(),
            }),
            &["plan", "approval"]
        )
    );
    assert_eq!(
        (submit.result)(),
        open(
            json!({
                "plan": hex64(),
                "deleted": { "type": "array", "items": obj.clone() },
                "drift": { "type": "array", "items": obj },
                "partial": { "type": "boolean" },
            }),
            &["plan", "deleted", "drift", "partial"]
        )
    );
}

#[test]
fn action_approve_takes_an_action_id_and_an_approval_and_names_what_ran() {
    let v = verb("action_approve").expect("present");
    let id = json!({ "type": "string", "minLength": 16, "maxLength": 16, "pattern": "^act-[0-9a-f]{12}$" });
    assert_eq!(
        (v.params)(),
        closed_with(
            json!({
                "plan": id.clone(),
                "approval": { "type": "string", "maxLength": 16384 },
                "confirm": confirm(),
            }),
            &["plan", "approval"]
        )
    );
    let result = (v.result)();
    assert_eq!(
        result["required"],
        json!(["plan", "id", "action", "result"])
    );
    assert_eq!(result["properties"]["plan"], id);
    assert_eq!(result["properties"]["result"], json!({ "type": "object" }));
    assert!(arca_api::conforms(
        &result,
        &json!({ "plan": "act-0123456789ab", "id": "act-0123456789ab", "action": "service_create", "result": {} })
    )
    .is_ok());
}

#[test]
fn peer_keys_sync_takes_lines_and_an_optional_signed_statement_and_never_echoes_a_line() {
    let v = verb("peer_keys_sync").expect("present");
    assert_eq!(
        (v.params)(),
        closed_with(
            json!({
                "from": { "type": "string", "maxLength": 253, "pattern": "^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$" },
                "lines": { "type": "array", "items": { "type": "string", "maxLength": 2048 }, "maxItems": 64 },
                "statement": { "type": "string", "maxLength": 4096 },
                "approval": { "type": "string", "maxLength": 8192 },
            }),
            &["lines"]
        )
    );
    let result = (v.result)();
    assert_eq!(result["required"], json!(["status", "keys"]));
    assert!(result["properties"].get("lines").is_none());
    assert!(
        arca_api::conforms(
            &result,
            &json!({ "status": "needs_approval", "keys": 2, "statement": "{}" })
        )
        .is_ok()
    );
}

#[test]
fn arca_status_schemas_equal_its_table_row() {
    let v = verb("arca_status").expect("present");
    assert_eq!(own_params(v), closed(json!({})));
    assert_eq!(
        (v.result)(),
        open(
            json!({
                "version": { "type": "string" },
                "node": hex64(),
                "mode": { "type": "string", "enum": ["watch-only", "kernel"] },
                "uptimeS": { "type": "integer", "minimum": 0 },
                "incusReachable": { "type": "boolean" },
                "appliedSeq": { "type": ["integer", "null"] },
                "metricsSource": { "type": "string", "enum": ["local", "remote"] },
                "metricsSourceReason": { "type": "string" },
                "approval": {
                    "type": "object",
                    "properties": {
                        "linkedHosts": { "type": "array", "items": { "type": "string" } },
                        "trustedKeyFiles": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "index": { "type": "integer", "minimum": 0 },
                                    "name": { "type": "string" },
                                    "keys": { "type": "integer", "minimum": 0 },
                                    "reason": { "type": ["string", "null"] },
                                },
                                "required": ["index", "name", "keys", "reason"],
                            },
                        },
                        "peerKeys": {
                            "type": "object",
                            "properties": {
                                "from": { "type": "string" },
                                "keys": { "type": "integer", "minimum": 0 },
                                "since": { "type": ["string", "null"] },
                                "reason": { "type": "string" },
                            },
                            "required": ["from", "keys", "since", "reason"],
                        },
                        "peerKeySources": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "from": { "type": "string" },
                                    "keys": { "type": "integer", "minimum": 0 },
                                    "since": { "type": ["string", "null"] },
                                    "reason": { "type": "string" },
                                },
                                "required": ["from", "keys", "since", "reason"],
                            },
                        },
                    },
                    "required": ["linkedHosts", "trustedKeyFiles"],
                },
                "loopback": {
                    "type": "object",
                    "properties": {
                        "addr": { "type": "string" },
                        "open": { "type": "boolean" },
                        "reason": { "type": ["string", "null"] },
                        "page": {
                            "type": "object",
                            "properties": {
                                "open": { "type": "boolean" },
                                "reason": { "type": ["string", "null"] },
                            },
                            "required": ["open", "reason"],
                        },
                    },
                    "required": ["addr", "open", "reason"],
                },
                "approvalPage": {
                    "type": "object",
                    "properties": {
                        "url": { "type": "string" },
                        "open": { "type": "boolean" },
                        "reason": { "type": ["string", "null"] },
                        "passkeys": { "type": ["integer", "null"], "minimum": 0 },
                    },
                    "required": ["url", "open", "reason", "passkeys"],
                },
                "update": {
                    "type": "object",
                    "properties": {
                        "automatic": { "type": "boolean" },
                        "channel": { "type": "string", "enum": ["stable", "prerelease"] },
                        "window": { "type": ["string", "null"] },
                        "current": { "type": "string" },
                        "available": { "type": ["string", "null"] },
                        "lastCheckAt": { "type": ["integer", "null"] },
                        "lastResult": { "type": ["string", "null"] },
                        "lastReason": { "type": ["string", "null"] },
                        "lastUpdateAt": { "type": ["integer", "null"] },
                        "failed": { "type": "boolean" },
                    },
                    "required": [
                        "automatic", "channel", "window", "current", "available", "lastCheckAt",
                        "lastResult", "lastReason", "lastUpdateAt", "failed"
                    ],
                }
            }),
            &[
                "version",
                "node",
                "mode",
                "uptimeS",
                "incusReachable",
                "appliedSeq",
                "metricsSource",
                "metricsSourceReason"
            ]
        )
    );
}

#[test]
fn alerts_list_takes_no_argument_and_requires_every_key_of_its_result_and_events() {
    let v = verb("alerts_list").expect("present");
    assert_eq!(own_params(v), closed(json!({})));
    let result = (v.result)();
    let event = &result["properties"]["resolvedRecent"]["items"];
    let firing = &result["properties"]["firing"]["items"];
    let fields = [
        "schema",
        "seq",
        "alertId",
        "node",
        "rule",
        "severity",
        "state",
        "labels",
        "value",
        "threshold",
        "startedAt",
        "resolvedAt",
        "at",
    ];
    assert_eq!(event["required"], json!(fields), "reason is optional");
    assert_eq!(
        event["properties"]["reason"]["enum"],
        json!(["cleared", "rule-disabled", "subject-gone", "no data"])
    );
    assert_eq!(
        event["properties"]["labels"],
        json!({ "type": "object", "properties": {} })
    );
    assert_eq!(
        firing["required"].as_array().map(Vec::len),
        Some(fields.len() + 1)
    );
    assert_eq!(
        firing["properties"]["unknown"],
        json!({ "type": "boolean" })
    );
    assert_eq!(
        result["required"],
        json!([
            "firing",
            "unknown",
            "disabled",
            "resolvedRecent",
            "sampleAgeMs",
            "watchAgeMs",
            "commitMs",
            "storeError",
            "storeReset",
            "storeBytes",
            "healthLine"
        ])
    );
    for key in ["sampleAgeMs", "watchAgeMs", "commitMs"] {
        assert_eq!(
            result["properties"][key],
            json!({ "type": ["integer", "null"] }),
            "{key}"
        );
    }
    assert_eq!(
        result["properties"]["storeError"]["type"],
        json!(["object", "null"])
    );
}

#[test]
fn node_metrics_params_and_result_equal_its_table_row() {
    let v = verb("node_metrics").expect("present");
    assert_eq!(
        own_params(v),
        closed_with(
            json!({ "minutes": { "type": "integer", "minimum": 1, "maximum": 60 } }),
            &[]
        )
    );
    let got = (v.result)();
    assert_eq!(
        got,
        open(
            json!({
                "at": { "type": "integer" },
                "minutes": { "type": "integer" },
                "latest": nullable_object(host_sample()),
                "mean": nullable_object(host_sample()),
                "node": { "type": "string" }
            }),
            &["at", "minutes", "latest", "mean"]
        )
    );
}

#[test]
fn node_metrics_result_has_no_renter_gate_at_any_depth() {
    let v = verb("node_metrics").expect("present");
    assert!(!mentions_key(&(v.result)(), "renterGate"));
}

#[test]
fn watch_report_schemas_equal_its_table_row() {
    let v = verb("watch_report").expect("present");
    assert_eq!(own_params(v), closed(json!({})));
    let instance = json!({
        "type": "object",
        "properties": {
            "name": { "type": "string" },
            "kind": { "type": "string", "enum": ["container", "virtual-machine"] },
            "status": { "type": "string" },
            "owner": {
                "type": "object",
                "properties": {
                    "class": {
                        "type": "string",
                        "enum": ["droidd", "foreign", "kernel", "retained", "contested"]
                    },
                    "entry": { "type": "string" },
                    "plugin": { "type": "string" },
                    "plan": hex64()
                },
                "required": ["class"]
            },
            "privileged": { "type": "boolean" },
            "identity": { "type": "boolean" },
            "configHash": hex64(),
            "serviceMark": {
                "type":"object", "additionalProperties":false,
                "properties": {"entry":{"type":"string"},"why":{"type":"string","enum":["serviceNameMismatch"]}},
                "required":["entry","why"]
            }
        },
        "required": ["name", "kind", "status", "owner", "privileged", "identity", "configHash"]
    });
    let project = json!({
        "type": "object",
        "properties": {
            "project": { "type": "string" },
            "instances": { "type": "array", "items": instance }
        },
        "required": ["project", "instances"]
    });
    let drift = json!({
        "type": "object",
        "properties": {
            "kind": { "type": "string", "enum": ["markedWithoutEntry", "entryWithoutObject"] },
            "entry": { "type": "string" },
            "project": { "type": "string" },
            "name": { "type": "string" }
        },
        "required": ["kind", "entry"]
    });
    assert_eq!(
        (v.result)(),
        open(
            json!({
                "at": { "type": "integer" },
                "ageMs": { "type": "integer" },
                "projects": { "type": "array", "items": project },
                "drift": { "type": "array", "items": drift }
            }),
            &["at", "projects", "drift"]
        )
    );
}

#[test]
fn token_list_schemas_equal_its_table_row() {
    let v = verb("token_list").expect("present");
    assert_eq!(own_params(v), closed(json!({})));
    assert_eq!(
        (v.result)(),
        open(
            json!({
                "tokens": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": { "type": "string" },
                            "scope": { "type": "string", "enum": ["viewer", "doctor", "operator"] },
                            "tools": { "type": "array", "items": { "type": "string" } },
                            "admin": { "type": "boolean" },
                            "stored": { "type": "boolean" },
                            "console": { "type": "boolean" }
                        },
                        "required": ["id", "scope"]
                    }
                }
            }),
            &["tokens"]
        )
    );
}

#[test]
fn a_viewer_is_refused_every_write_verb_and_token_list() {
    for v in verbs() {
        if v.writes || v.name == "token_list" {
            assert!(
                !may_call(Scope::Viewer, v),
                "a viewer may not call {}",
                v.name
            );
        }
    }
}

#[test]
fn a_doctor_is_refused_token_list_and_an_admin_may_call_all() {
    assert!(!may_call(
        Scope::Doctor,
        verb("token_list").expect("present")
    ));
    for v in verbs() {
        assert_eq!(
            may_call(Scope::Operator, v),
            v.min_scope <= Scope::Operator,
            "operator access to {}",
            v.name
        );
        assert!(may_call(Scope::Admin, v), "an admin may call {}", v.name);
        if v.min_scope <= Scope::Doctor {
            assert!(may_call(Scope::Doctor, v), "a doctor may call {}", v.name);
        }
    }
}

#[test]
fn every_writes_verb_needs_doctor_or_more() {
    for v in verbs() {
        if v.writes {
            assert!(
                v.min_scope >= Scope::Doctor,
                "{} writes at viewer scope",
                v.name
            );
        }
    }
}

#[test]
fn an_unknown_verb_is_not_in_the_table() {
    assert!(verb("arca_nope").is_none());
    assert!(verb("").is_none());
}

#[test]
fn the_document_passes_its_check_and_every_method_is_classed() {
    let doc = openrpc();
    assert_eq!(check_document(&doc), Ok(()));
    let methods = doc["methods"].as_array().expect("methods");
    assert_eq!(methods.len(), verbs().len());
    for m in methods {
        assert!(m["x-arca-class"].is_string(), "every method has a class");
        assert!(m["x-arca-scope"].is_string(), "every method has a scope");
        assert!(
            m["x-arca-writes"].is_boolean(),
            "every method has a writes flag"
        );
        let v = verbs()
            .iter()
            .find(|v| m["name"] == v.name)
            .expect("every method is a verb");
        assert_eq!(
            m["x-arca-writes"],
            json!(v.writes),
            "{}: writes is the table's",
            v.name
        );
        assert_eq!(
            m["x-arca-read-only-hint"],
            json!(v.read_only_hint()),
            "{}: the hint is the served one",
            v.name
        );
        assert_eq!(
            m["x-arca-additional-properties"],
            json!(true),
            "every params object is closed"
        );
    }
}

#[test]
fn a_document_with_an_unclassed_method_fails_the_check() {
    let mut doc = openrpc();
    doc["methods"][1]
        .as_object_mut()
        .expect("a method is an object")
        .remove("x-arca-class");
    assert!(
        check_document(&doc).is_err(),
        "a verb without a class is refused"
    );
}

#[test]
fn a_document_with_an_illegal_class_fails_the_check() {
    let mut doc = openrpc();
    doc["methods"][0]["x-arca-class"] = json!("X");
    assert!(check_document(&doc).is_err());
}

#[test]
fn a_method_whose_params_object_is_open_fails_the_check() {
    // The flag records that the params object is closed, so `true` is the only legal value. A bool of `false` is
    // a bool too, so a bare type check would let an open params object through.
    for open in [json!(false), json!("true"), json!(1)] {
        let mut doc = openrpc();
        doc["methods"][0]["x-arca-additional-properties"] = open.clone();
        assert!(
            check_document(&doc).is_err(),
            "x-arca-additional-properties {open} is refused"
        );
    }
}

#[test]
fn route_inventory_summaries_show_the_configured_edges_and_counts() {
    let summary = verb("route_list").unwrap().summary_text;
    let edge = json!({"name":"arca-router","address":"127.0.0.1:8088","ipv4":"127.0.0.1"});
    let link = json!({"tenant":"aaaaaaaa"});
    let node = json!({"hostname":"node.example.com"});
    for (value, expected) in [
        (
            json!({"edge":edge,"routes":[]}),
            "0 route(s) on the edge arca-router",
        ),
        (
            json!({"edge":edge,"routes":[],"linkRoutes":0}),
            "0 route(s) on arca-link, 0 on the edge arca-router",
        ),
        (
            json!({"edge":null,"routes":[],"linkRoutes":0}),
            "0 route(s) on arca-link",
        ),
        (
            json!({"edge":null,"routes":[link,link],"linkRoutes":2}),
            "2 route(s) on arca-link",
        ),
        (
            json!({"edge":edge,"routes":[node]}),
            "1 route(s) on the edge arca-router",
        ),
        (
            json!({"edge":edge,"routes":[link,node,node],"linkRoutes":1}),
            "1 route(s) on arca-link, 2 on the edge arca-router",
        ),
    ] {
        assert_eq!(summary(&value), expected);
    }
}

#[test]
fn the_document_is_the_generated_schema_file() {
    let text = pretty(&openrpc());
    if std::env::var_os("ARCA_UPDATE_SCHEMA").is_some() {
        std::fs::write(CURRENT, &text).expect("the current schema file is writable");
    }
    let on_disk = std::fs::read_to_string(CURRENT).expect("the schema file exists");
    assert_eq!(
        on_disk, text,
        "schema/arca.openrpc.json is stale: run ARCA_UPDATE_SCHEMA=1 cargo test -p arca-api"
    );
}

#[test]
fn the_released_0_1_0_document_holds_exactly_the_four_initial_verbs() {
    let bytes = std::fs::read(RELEASED).expect("the released schema exists");
    let hex: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        hex, RELEASED_SHA256,
        "the released 0.1.0 file is byte-pinned"
    );
    let doc: Value = serde_json::from_slice(&bytes).expect("the released schema is JSON");
    assert_eq!(check_released_document(&doc), Ok(()));
    assert_eq!(doc["info"]["version"], json!("0.1.0"));
    let released: Vec<&str> = doc["methods"]
        .as_array()
        .expect("methods")
        .iter()
        .filter_map(|m| m["name"].as_str())
        .collect();
    assert_eq!(released, names()[..4]);
}

#[test]
fn an_arguments_object_is_checked_against_the_params_schema() {
    let params = (verb("node_metrics").expect("present").params)();
    assert!(conforms(&params, &json!({})).is_ok(), "minutes is optional");
    assert!(conforms(&params, &json!({ "minutes": 60 })).is_ok());
    assert!(conforms(&params, &json!({ "minutes": 61 })).is_err());
    assert!(conforms(&params, &json!({ "minutes": 0 })).is_err());
    assert!(conforms(&params, &json!({ "minutes": 5, "extra": true })).is_err());
}

#[test]
fn a_result_object_is_open_to_a_field_it_does_not_name() {
    let result = (verb("arca_status").expect("present").result)();
    let value = json!({
        "version": "0.1.0",
        "node": "a".repeat(64),
        "mode": "kernel",
        "uptimeS": 12,
        "incusReachable": false,
        "appliedSeq": null,
        "metricsSource": "local",
        "metricsSourceReason": "the test names the local mode",
        "addedLater": 1
    });
    assert!(conforms(&result, &value).is_ok(), "a result stays open");
}

#[test]
fn a_host_sample_with_nulls_conforms_to_the_result_schema() {
    let result = (verb("node_metrics").expect("present").result)();
    let sample = json!({
        "at": 1,
        "cpu": { "usedPct": null, "cores": 8, "coresKnown": true, "reason": null },
        "load": { "one": 0.5, "five": null, "fifteen": 0.1, "reason": null },
        "memory": { "totalBytes": 1, "availableBytes": null, "usedBytes": null, "swapTotalBytes": 0, "swapFreeBytes": null, "reason": null },
        "psi": { "memorySomeAvg10": 0.0, "memoryFullAvg10": null, "cpuSomeAvg10": 1.5 },
        "cpuTempC": null,
        "gpuBusyPct": null,
        "gpu": { "reason": null, "skipped": null, "cards": [] },
        "pools": [{ "name": "p", "usedBytes": null, "totalBytes": 9, "freeBytes": null }],
        "network": null,
        "projects": [{ "project": "p", "total": 2, "running": 1 }],
        "instancesNotRead": [{ "project": "p", "name": "vm1", "why": "Incus did not answer within 2 seconds" }]
    });
    let value = json!({ "at": 1, "minutes": 1, "latest": sample, "mean": null });
    assert!(conforms(&result, &value).is_ok());
}

#[test]
fn a_host_sample_with_a_missing_key_fails_the_result_schema() {
    let result = (verb("node_metrics").expect("present").result)();
    let value = json!({ "at": 1, "minutes": 1, "latest": null });
    assert!(conforms(&result, &value).is_err(), "mean is required");
}

#[test]
fn class_and_scope_spell_the_document_values() {
    assert_eq!(VerbClass::L.as_str(), "L");
    assert_eq!(Scope::Doctor.as_str(), "doctor");
    assert_eq!(
        serde_json::to_value(Scope::Operator).expect("serializes"),
        json!("operator")
    );
    assert_eq!(
        serde_json::to_value(VerbClass::Q).expect("serializes"),
        json!("Q")
    );
}

// Expected-schema helpers. They build the same shape the table row names: a closed params object or an open result object.

/// A verb's params without the optional `node` every read takes: the verb's own fields, as its golden row has them.
/// `node` is checked on its own (`node_is_an_optional_argument_of_every_read_and_of_action_propose_only`).
fn own_params(v: &arca_api::Verb) -> Value {
    let mut params = (v.params)();
    if let Some(properties) = params["properties"].as_object_mut() {
        properties.remove(arca_api::verbs::NODE);
    }
    params
}

fn closed(props: Value) -> Value {
    closed_with(props, &[])
}

fn closed_with(props: Value, required: &[&str]) -> Value {
    let mut obj = json!({ "type": "object", "properties": props, "additionalProperties": false });
    if !required.is_empty() {
        obj["required"] = json!(required);
    }
    obj
}

fn open(props: Value, required: &[&str]) -> Value {
    json!({ "type": "object", "properties": props, "required": required })
}

/// The optional `confirm` every destructive verb's params carry.
fn confirm() -> Value {
    json!({
        "description": "Optional. Absent or true: the call runs as without it. False: the call is refused, nothing changes and no approval is spent. It is never part of what an approval binds.",
        "type": "boolean"
    })
}

fn hex64() -> Value {
    json!({ "type": "string", "minLength": 64, "maxLength": 64 })
}

/// `T|null` for an object: the object schema with `null` added to its types.
fn nullable_object(mut schema: Value) -> Value {
    schema["type"] = json!(["object", "null"]);
    schema
}

fn gpu_section() -> Value {
    let telemetry = {
        let mut schema = open(
            json!({
                "utilizationPct": { "type": ["number", "null"] },
                "memoryUsedBytes": { "type": ["integer", "null"] },
                "memoryTotalBytes": { "type": ["integer", "null"] },
                "powerDrawW": { "type": ["number", "null"] },
                "powerLimitW": { "type": ["number", "null"] },
                "temperatureC": { "type": ["number", "null"] },
                "smClockMhz": { "type": ["integer", "null"] },
                "eventReasons": { "type": ["string", "null"] },
            }),
            &[
                "utilizationPct",
                "memoryUsedBytes",
                "memoryTotalBytes",
                "powerDrawW",
                "powerLimitW",
                "temperatureC",
                "smClockMhz",
                "eventReasons",
            ],
        );
        schema["type"] = json!(["object", "null"]);
        schema
    };
    let owner = open(
        json!({
            "kind": { "type": "string", "enum": ["instance", "container", "host"] },
            "project": { "type": "string" },
            "name": { "type": "string" },
            "container": { "type": "string" },
        }),
        &["kind"],
    );
    let card = open(
        json!({
            "pci": { "type": "string" },
            "uuid": { "type": ["string", "null"] },
            "vendor": { "type": "string" },
            "product": { "type": "string" },
            "driver": { "type": ["string", "null"] },
            "driverVersion": { "type": ["string", "null"] },
            "numaNode": { "type": "integer" },
            "vramTotalBytes": { "type": ["integer", "null"] },
            "use": { "type": "string", "enum": ["driver-bound", "vfio-pci", "no-driver"] },
            "telemetry": telemetry,
            "reason": { "type": ["string", "null"] },
            "processes": {
                "type": "array",
                "items": open(
                    json!({
                        "pci": { "type": "string" },
                        "pid": { "type": "integer" },
                        "vramBytes": { "type": ["integer", "null"] },
                        "owner": owner,
                    }),
                    &["pci", "pid", "vramBytes", "owner"],
                ),
            },
            "processReason": { "type": ["string", "null"] },
        }),
        &[
            "pci",
            "uuid",
            "vendor",
            "product",
            "driver",
            "driverVersion",
            "numaNode",
            "vramTotalBytes",
            "use",
            "telemetry",
            "reason",
            "processes",
            "processReason",
        ],
    );
    open(
        json!({
            "reason": { "type": ["string", "null"] },
            "skipped": { "type": ["string", "null"] },
            "cards": { "type": "array", "items": card },
        }),
        &["reason", "skipped", "cards"],
    )
}

/// The power block: every source with a figure or a reason, the measured sum and what it leaves out.
fn power() -> Value {
    let sum = || json!({ "type": ["number", "null"] });
    let text = || json!({ "type": ["string", "null"] });
    let mut schema = open(
        json!({
            "cpu": open(
                json!({
                    "powerW": sum(),
                    "reason": text(),
                    "added": { "type": "boolean" },
                    "packages": {
                        "type": "array",
                        "items": open(
                            json!({
                                "zone": { "type": "string" },
                                "name": { "type": "string" },
                                "powerW": sum(),
                                "reason": text()
                            }),
                            &["zone", "name", "powerW", "reason"]
                        )
                    }
                }),
                &["powerW", "reason", "added", "packages"]
            ),
            "gpu": open(
                json!({
                    "powerW": sum(),
                    "reason": text(),
                    "cards": {
                        "type": "array",
                        "items": open(
                            json!({
                                "pci": text(),
                                "card": text(),
                                "source": { "type": "string", "enum": ["nvidia-smi", "hwmon"] },
                                "basis": text(),
                                "powerW": sum(),
                                "reason": text()
                            }),
                            &["pci", "card", "source", "basis", "powerW", "reason"]
                        )
                    }
                }),
                &["powerW", "reason", "cards"]
            ),
            "chip": open(
                json!({
                    "powerW": sum(),
                    "reason": text(),
                    "added": { "type": "boolean" },
                    "sensors": {
                        "type": "array",
                        "items": open(
                            json!({
                                "pci": text(),
                                "card": text(),
                                "label": text(),
                                "wholeChip": { "type": "boolean" },
                                "basis": { "type": "string" },
                                "powerW": sum(),
                                "reason": text()
                            }),
                            &["pci", "card", "label", "wholeChip", "basis", "powerW", "reason"]
                        )
                    }
                }),
                &["powerW", "reason", "added", "sensors"]
            ),
            "measuredPowerW": sum(),
            "notAdded": { "type": "array", "items": { "type": "string" } },
            "notIncluded": { "type": "array", "items": { "type": "string" } }
        }),
        &[
            "cpu",
            "gpu",
            "chip",
            "measuredPowerW",
            "notAdded",
            "notIncluded",
        ],
    );
    schema["description"] = json!(
        "measuredPowerW holds each part once: every discrete GPU's own figure, and either the whole-chip sensors (which hold the CPU packages) or else the CPU packages. A sensor that may or may not include the CPU is never added. notAdded names what was measured and left out because it overlaps; notIncluded names what the sum does not hold. It is not the machine's power at the wall."
    );
    schema
}

fn host_sample() -> Value {
    json!({
        "type": "object",
        "properties": {
            "at": { "type": "integer" },
            "cpu": open(
                json!({
                    "usedPct": { "type": ["number", "null"] },
                    "cores": { "type": "integer" },
                    "coresKnown": { "type": "boolean" },
                    "reason": { "type": ["string", "null"] },
                    "threads": { "type": ["integer", "null"] },
                    "physicalCores": { "type": ["integer", "null"] },
                    "busyThreads": { "type": ["number", "null"] }
                }),
                &["usedPct", "cores", "coresKnown", "reason"]
            ),
            "load": open(
                json!({
                    "one": { "type": ["number", "null"] },
                    "five": { "type": ["number", "null"] },
                    "fifteen": { "type": ["number", "null"] },
                    "reason": { "type": ["string", "null"] }
                }),
                &["one", "five", "fifteen", "reason"]
            ),
            "memory": open(
                json!({
                    "totalBytes": { "type": ["integer", "null"] },
                    "availableBytes": { "type": ["integer", "null"] },
                    "usedBytes": { "type": ["integer", "null"] },
                    "swapTotalBytes": { "type": ["integer", "null"] },
                    "swapFreeBytes": { "type": ["integer", "null"] },
                    "reason": { "type": ["string", "null"] }
                }),
                &["totalBytes", "availableBytes", "usedBytes", "swapTotalBytes", "swapFreeBytes", "reason"]
            ),
            "psi": open(
                json!({
                    "memorySomeAvg10": { "type": ["number", "null"] },
                    "memoryFullAvg10": { "type": ["number", "null"] },
                    "cpuSomeAvg10": { "type": ["number", "null"] }
                }),
                &["memorySomeAvg10", "memoryFullAvg10", "cpuSomeAvg10"]
            ),
            "cpuTempC": { "type": ["number", "null"] },
            "gpuBusyPct": { "type": ["number", "null"] },
            "gpu": gpu_section(),
            "pools": {
                "type": "array",
                "items": open(
                    json!({
                        "name": { "type": "string" },
                        "usedBytes": { "type": ["integer", "null"] },
                        "totalBytes": { "type": ["integer", "null"] },
                        "freeBytes": { "type": ["integer", "null"] }
                    }),
                    &["name", "usedBytes", "totalBytes", "freeBytes"]
                )
            },
            "network": {
                "type": ["object", "null"],
                "properties": {
                    "rxBytesPerSec": { "type": "number" },
                    "txBytesPerSec": { "type": "number" }
                },
                "required": ["rxBytesPerSec", "txBytesPerSec"]
            },
            "projects": {
                "type": "array",
                "items": open(
                    json!({
                        "project": { "type": "string" },
                        "total": { "type": "integer" },
                        "running": { "type": "integer" }
                    }),
                    &["project", "total", "running"]
                )
            },
            "instancesNotRead": {
                "type": "array",
                "items": open(
                    json!({
                        "project": { "type": "string", "maxLength": 64 },
                        "name": { "type": "string", "maxLength": 64 },
                        "why": {
                            "type": "string",
                            "enum": [
                                "Incus did not answer within 2 seconds",
                                "Incus answered with an error",
                                "Incus answered without the CPU or the memory figure",
                                "the tick's time for state reads was spent"
                            ]
                        }
                    }),
                    &["project", "name", "why"]
                ),
                "description": "The running instances whose CPU and memory this sample's tick did not read, and why; in the mean, the newest sample's. Each tick reads every running instance's own live state, one after another, 2 seconds each and 4 seconds for all; the ones asked longest ago go first, so each is read within a few ticks. An instance named here is still counted, with its CPU and memory left out of that tick's export. Empty when every one was read, or when the instance list itself could not be read."
            },
            "power": power(),
            "instanceCpu": open(
                json!({
                    "instances": {
                        "type": "array",
                        "items": open(
                            json!({
                                "project": { "type": "string" },
                                "name": { "type": "string" },
                                "busyThreads": { "type": ["number", "null"] },
                                "reason": { "type": ["string", "null"] }
                            }),
                            &["project", "name", "busyThreads", "reason"]
                        )
                    },
                    "omitted": { "type": "integer" },
                    "omittedBusyThreads": { "type": "number" },
                    "reason": { "type": ["string", "null"] }
                }),
                &["instances", "omitted", "omittedBusyThreads", "reason"]
            )
        },
        "required": [
            "at", "cpu", "load", "memory", "psi", "cpuTempC", "gpuBusyPct", "gpu", "pools", "network", "projects",
            "instancesNotRead"
        ]
    })
}

/// Whether `key` appears as an object key anywhere in `v`.
fn mentions_key(v: &Value, key: &str) -> bool {
    match v {
        Value::Object(map) => map.contains_key(key) || map.values().any(|x| mentions_key(x, key)),
        Value::Array(items) => items.iter().any(|x| mentions_key(x, key)),
        _ => false,
    }
}

#[test]
fn viewer_cannot_call_postgres_write_verbs() {
    for verb in verbs().iter().filter(|v| v.name.starts_with("postgres_")) {
        assert_eq!(may_call(Scope::Viewer, verb), !verb.writes);
        assert!(may_call(Scope::Doctor, verb));
    }
}

#[test]
fn postgres_delete_accepts_a_waiting_plan_or_a_settled_removal() {
    let schema = (verb("postgres_delete").unwrap().result)();
    assert_eq!(schema["required"], json!(["plan", "removed"]));
    assert_eq!(
        schema["properties"]["plan"]["type"],
        json!(["object", "null"])
    );
    assert!(conforms(&schema, &json!({"plan":null,"removed":true})).is_ok());
    assert!(conforms(&schema, &json!({"plan":null})).is_err());
    assert!(conforms(&schema, &json!({"plan":null,"removed":"true"})).is_err());
}

#[test]
fn service_wiring_schemas_equal_the_frozen_contract() {
    let rows: Value = serde_json::from_str(include_str!("fixtures/service-wiring.json")).unwrap();
    for row in rows.as_array().unwrap() {
        let v = verb(row["name"].as_str().unwrap()).unwrap();
        assert_eq!((v.params)(), row["inputSchema"]);
        assert_eq!((v.result)(), row["outputSchema"]);
    }
}

#[test]
fn service_observation_schemas_admit_nullable_identity_times_limits_and_volume_and_stay_closed() {
    for name in ["service_status", "service_list"] {
        let result = (verb(name).unwrap().result)();
        let row = if name == "service_list" {
            &result["properties"]["services"]["items"]
        } else {
            &result
        };
        assert_eq!(row["additionalProperties"], false);
        for key in ["id", "uuid", "createdAt", "startedAt", "limits", "data"] {
            let field = &row["properties"][key];
            assert!(field.is_object(), "{name}: {key}");
            assert!(conforms(field, &Value::Null).is_ok(), "{name}: {key}");
        }
        assert_eq!(row["properties"]["limits"]["additionalProperties"], false);
        assert!(conforms(&row["properties"]["limits"], &json!({"cpu": "2", "memory": "1GiB", "diskRead": "10MiB", "diskWrite": "5MiB", "ingress": "20Mbit", "egress": "10Mbit"})).is_ok());
        for hotplug in [true, false] {
            assert!(
                conforms(
                    &row["properties"]["limits"],
                    &json!({"cpu":"2", "memory":"4GiB", "memoryHotplug":hotplug})
                )
                .is_ok()
            );
        }
        for invalid in [json!(null), json!("false"), json!(0)] {
            assert!(
                conforms(
                    &row["properties"]["limits"],
                    &json!({"cpu":"2", "memory":"4GiB", "memoryHotplug":invalid})
                )
                .is_err()
            );
        }
        assert_eq!(row["properties"]["data"]["additionalProperties"], false);
        assert!(conforms(&row["properties"]["id"], &json!("svc_bad")).is_err());
        assert!(
            conforms(
                &row["properties"]["data"],
                &json!({"volume": "box-data", "path": "/data"})
            )
            .is_err()
        );
    }
}

#[test]
fn service_observation_schemas_equal_the_frozen_contract() {
    let rows: Value =
        serde_json::from_str(include_str!("fixtures/service-observations.json")).unwrap();
    for name in ["service_status", "service_list"] {
        assert_eq!((verb(name).unwrap().result)(), rows[name], "{name}");
    }
}

#[test]
fn status_observations_do_not_expand_create_or_import_rows() {
    for name in ["service_create", "service_import"] {
        let result = (verb(name).unwrap().result)();
        let row = if name == "service_import" {
            &result["properties"]["service"]
        } else {
            &result
        };
        for key in [
            "id",
            "uuid",
            "createdAt",
            "startedAt",
            "limits",
            "data",
            "labels",
        ] {
            assert!(row["properties"].get(key).is_none(), "{name}: {key}");
        }
    }
}

/// A schema as the parity check compares it: annotations dropped, an open `additionalProperties` dropped, and `required`
/// sorted, since its order never changes a schema.
fn parity_shape(schema: &Value) -> Value {
    match schema {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (key, sub) in map {
                if ["description", "title", "examples"].contains(&key.as_str())
                    || (key == "additionalProperties" && sub == &Value::Bool(true))
                {
                    continue;
                }
                let mut sub = parity_shape(sub);
                if key == "required"
                    && let Some(list) = sub.as_array_mut()
                {
                    list.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
                }
                out.insert(key.clone(), sub);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(parity_shape).collect()),
        other => other.clone(),
    }
}

#[test]
fn omni_schemas_equal_the_golden_and_every_omni_verb_is_untrusted() {
    let rows: Value = serde_json::from_str(include_str!("fixtures/omni.json")).unwrap();
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for row in rows {
        let v = verb(row["name"].as_str().unwrap()).unwrap();
        assert_eq!(
            parity_shape(&own_params(v)),
            parity_shape(&row["inputSchema"]),
            "{}",
            v.name
        );
        assert_eq!(
            parity_shape(&(v.result)()),
            parity_shape(&row["outputSchema"]),
            "{}",
            v.name
        );
        assert!(v.untrusted, "{} is untrusted", v.name);
        assert!(!v.destructive, "{}", v.name);
        assert_eq!(v.min_scope, Scope::Doctor, "{}", v.name);
        assert_eq!(v.read_only_hint(), v.name == "omni_status", "{}", v.name);
    }
}

#[test]
fn owner_approval_schemas_equal_the_golden_with_list_untrusted_and_status_not_read_only() {
    let rows: Value = serde_json::from_str(include_str!("fixtures/owner-approval.json")).unwrap();
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for row in rows {
        let v = verb(row["name"].as_str().unwrap()).unwrap();
        // Arca's own action beside the golden's three: `enroll`, spent with `enroll_confirm`.
        let mut params = (v.params)();
        if v.name == "owner_approval_request" {
            let actions = params["properties"]["action"]["enum"]
                .as_array_mut()
                .unwrap();
            assert_eq!(actions.pop(), Some(json!("enroll")));
        }
        assert_eq!(
            parity_shape(&params),
            parity_shape(&row["inputSchema"]),
            "{}",
            v.name
        );
        assert_eq!(
            parity_shape(&(v.result)()),
            parity_shape(&row["outputSchema"]),
            "{}",
            v.name
        );
        assert!(!v.destructive, "{}", v.name);
        // The golden's flags: only the list is readOnly and untrusted.
        assert_eq!(
            v.read_only_hint(),
            v.name == "owner_approval_list",
            "{}",
            v.name
        );
        assert_eq!(v.untrusted, v.name == "owner_approval_list", "{}", v.name);
    }
    // The request and the status are a doctor's at least (the status hands out an approval); the list is a viewer read.
    assert_eq!(
        verb("owner_approval_request").unwrap().min_scope,
        Scope::Doctor
    );
    assert_eq!(
        verb("owner_approval_status").unwrap().min_scope,
        Scope::Doctor
    );
    assert_eq!(
        verb("owner_approval_list").unwrap().min_scope,
        Scope::Viewer
    );
}

#[test]
fn every_destructive_verb_takes_an_optional_boolean_confirm_and_no_other_verb_does() {
    let destructive: Vec<&str> = verbs()
        .iter()
        .filter(|v| v.destructive)
        .map(|v| v.name)
        .collect();
    assert_eq!(
        destructive,
        [
            "approval_submit",
            "action_approve",
            "postgres_delete",
            "service_remove",
            "service_update",
            "service_reconfigure",
            "service_import",
            "service_rebind",
            "service_release",
            "gpu_detach",
            "storage_add",
            "snapshot_delete",
            "instance_stop",
            "instance_restart",
            "workspace_import",
            "tenant_remove",
            "deploy_rollback",
            "deploy_remove",
            "function_remove",
            "instance_move",
            "instance_move_finish",
            "github_disconnect",
            "github_link",
            "os_update_apply",
            "reach_disconnect",
            "instance_import_undo",
        ]
    );
    for v in verbs() {
        let params = (v.params)();
        if !v.destructive {
            assert!(params["properties"].get("confirm").is_none(), "{}", v.name);
            continue;
        }
        assert_eq!(params["properties"]["confirm"], confirm(), "{}", v.name);
        assert!(
            !params["required"]
                .as_array()
                .is_some_and(|required| required.contains(&json!("confirm"))),
            "{}: confirm is optional",
            v.name
        );
        assert!(
            conforms(&params["properties"]["confirm"], &json!(true)).is_ok()
                && conforms(&params["properties"]["confirm"], &json!(false)).is_ok()
        );
        for wrong in [json!("yes"), json!(1), json!(null)] {
            assert!(
                conforms(&params["properties"]["confirm"], &wrong).is_err(),
                "{}: confirm {wrong} is refused",
                v.name
            );
        }
    }
}

#[test]
fn take_confirm_drops_true_refuses_false_and_leaves_other_verbs_alone() {
    use arca_api::verbs::take_confirm;
    let remove = verb("service_remove").expect("present");
    let mut absent = json!({ "name": "pg", "approval": "x" });
    assert_eq!(take_confirm(remove, &mut absent), Ok(()));
    assert_eq!(absent, json!({ "name": "pg", "approval": "x" }));
    let mut yes = json!({ "name": "pg", "approval": "x", "confirm": true });
    assert_eq!(take_confirm(remove, &mut yes), Ok(()));
    assert_eq!(
        yes,
        json!({ "name": "pg", "approval": "x" }),
        "confirm is gone"
    );
    let mut no = json!({ "name": "pg", "approval": "x", "confirm": false });
    assert_eq!(
        take_confirm(remove, &mut no),
        Err("confirm is false: nothing was removed and no approval was spent".to_string())
    );
    let pg = verb("postgres_delete").expect("present");
    assert_eq!(
        take_confirm(pg, &mut json!({ "name": "orders", "confirm": false })),
        Err("confirm is false: nothing was deleted".to_string()),
        "postgres_delete takes no approval, so it names none"
    );
    let create = verb("service_create").expect("present");
    let mut other = json!({ "name": "pg", "template": "pg", "confirm": false });
    assert_eq!(take_confirm(create, &mut other), Ok(()));
    assert_eq!(
        other["confirm"],
        json!(false),
        "a verb that is not destructive is untouched"
    );
}

/// droidd's golden row for `service_remove` (droid `packages/droidd/test/fixtures/arca-moved-tools.json`, source droid dev
/// 91f5a95): `confirm` is an optional boolean.
#[test]
fn service_remove_params_equal_droidds_golden_row() {
    let golden = json!({
        "additionalProperties": false,
        "properties": {
            "approval": { "maxLength": 16384, "minLength": 1, "type": "string" },
            "confirm": { "type": "boolean" },
            "name": { "pattern": "^[a-z](?:[a-z0-9-]{0,38}[a-z0-9])?$", "type": "string" },
            // Arca's own addition since the tools moved: the optional tenant.
            "tenant": { "pattern": "^[a-z2-7]{8}$", "type": "string" }
        },
        "required": ["approval", "name"],
        "type": "object"
    });
    let v = verb("service_remove").expect("present");
    assert_eq!(parity_shape(&(v.params)()), golden);
    assert!(v.destructive);
}

/// An assistant chooses a tool by its description, so none is a bare label and none is a page: at least
/// [`SHORTEST_SUMMARY`] characters, at most [`LONGEST_SUMMARY`].
const SHORTEST_SUMMARY: usize = 60;
const LONGEST_SUMMARY: usize = 700;

#[test]
fn every_verb_description_says_what_the_verb_does_in_60_to_700_characters() {
    for verb in arca_api::verbs() {
        let length = verb.summary.chars().count();
        assert!(
            (SHORTEST_SUMMARY..=LONGEST_SUMMARY).contains(&length),
            "{}: its description is {length} characters, outside {SHORTEST_SUMMARY} to {LONGEST_SUMMARY}: {}",
            verb.name,
            verb.summary
        );
    }
}

#[test]
fn the_postgres_descriptions_say_what_each_verb_returns() {
    let summary = |name: &str| verb(name).expect("present").summary;
    for (name, words) in [
        (
            "postgres_create",
            vec!["digest-pinned", "postgres_list", "postgres_link"],
        ),
        (
            "postgres_list",
            vec!["name", "status", "address", "port", "empty list"],
        ),
        ("postgres_link", vec!["DATABASE_URL", "never the URL"]),
        ("postgres_unlink", vec!["variables removed", "data stay"]),
        (
            "postgres_delete",
            vec!["at once", "removed: false", "delete plan"],
        ),
    ] {
        for word in words {
            assert!(
                summary(name).contains(word),
                "{name}: its description names {word}: {}",
                summary(name)
            );
        }
    }
}

/// The text a client shows of a read is the answer itself, not only a count: a client that does not show the
/// structured content to its model still gets each instance, each service and the node's state. Every value is
/// synthetic.
#[test]
fn the_text_of_a_watch_report_a_service_list_and_a_status_carries_the_answer() {
    let summary = |name: &str, value: Value| (verb(name).expect(name).summary_text)(&value);
    let report = json!({ "at": 1, "projects": [
        { "project": "default", "instances": [
            { "name": "web", "kind": "container", "status": "Running" },
            { "name": "db", "kind": "virtual-machine", "status": "Stopped" },
        ] },
        { "project": "empty", "instances": [] },
    ] });
    assert_eq!(
        summary("watch_report", report),
        "2 instance(s) in 2 project(s)\n- web in default: container, Running\n- db in default: virtual-machine, Stopped"
    );
    assert_eq!(
        summary(
            "service_list",
            json!({ "services": [
            { "name": "nats", "template": "nats", "state": "running", "ipv4": "192.0.2.20" },
            // A machine on a host bridge: its address is in no record, only in the live state.
            { "name": "wiki", "template": "automagik-workspace", "state": "running", "ipv4": "", "ipv4In": "state" },
            // An instance the node holds no record of.
            { "name": "stray", "template": "", "state": "unknown", "ipv4": "" },
        ] })
        ),
        "3 service(s)\n- nats (nats): running at 192.0.2.20\n- wiki (automagik-workspace): running, address in its live state (service_status reads it)\n- stray (no template): unknown, no address"
    );
    assert_eq!(
        summary("service_list", json!({ "services": [] })),
        "0 service(s)"
    );
    assert_eq!(
        summary(
            "arca_status",
            json!({ "version": "0.15.0", "mode": "watch-only", "incusReachable": true, "uptimeS": 3_725 })
        ),
        "arca 0.15.0 (watch-only mode)\nIncus answers; up 1 h 2 min"
    );
    assert_eq!(
        summary(
            "arca_status",
            json!({ "version": "0.15.0", "mode": "kernel", "incusReachable": false, "uptimeS": 42 })
        ),
        "arca 0.15.0 (kernel mode)\nIncus does not answer; up 42 s"
    );
    // A long list names the first fifty and counts the rest; the structured answer keeps them all.
    let many: Vec<Value> = (0..53)
        .map(|n| json!({ "name": format!("i{n}"), "kind": "container", "status": "Running" }))
        .collect();
    let text = summary(
        "watch_report",
        json!({ "at": 1, "projects": [{ "project": "p", "instances": many }] }),
    );
    assert_eq!(text.lines().count(), 1 + 50 + 1, "{text}");
    assert!(
        text.starts_with("53 instance(s) in 1 project(s)\n- i0 in p: container, Running\n"),
        "{text}"
    );
    assert!(
        text.ends_with("\n- i49 in p: container, Running\n- and 3 more"),
        "{text}"
    );
}

/// `action_propose` describes each action's `args`: one branch per action, titled with its name, holding the fields
/// for the approval card and an example that the branch takes. Direct-only inputs are exercised
/// against the verb's own schema. Issue 113.
#[test]
fn action_propose_describes_the_args_of_every_action_with_an_example_it_takes() {
    let params = (verb("action_propose").expect("the verb").params)();
    let actions: Vec<&str> = params["properties"]["action"]["enum"]
        .as_array()
        .expect("the actions")
        .iter()
        .map(|action| action.as_str().expect("a name"))
        .collect();
    assert_eq!(actions.len(), 42);
    let args = &params["properties"]["args"];
    assert_eq!(args["type"], json!("object"));
    assert_eq!(args["x-arca-by"], json!("action"));
    let branches = args["anyOf"].as_array().expect("one branch per action");
    let titles: Vec<&str> = branches
        .iter()
        .map(|branch| branch["title"].as_str().expect("a title"))
        .collect();
    assert_eq!(titles, actions, "one branch per action, in the same order");
    for (action, branch) in actions.iter().zip(branches) {
        let mut own = (verb(action).expect("a verb").params)();
        if let Some(required) = own["required"].as_array_mut() {
            required.retain(|field| field != "approval");
        }
        let fields = own["properties"].as_object_mut().expect("properties");
        fields.remove("approval");
        if *action == "service_rebind" {
            fields.remove("binding");
        }
        if *action == "service_update" {
            fields.remove("updateNow");
        }
        if matches!(*action, "route_add" | "route_remove") {
            assert!(fields.remove("tenant").is_some(), "{action}");
            let mut direct = branch["examples"][0].clone();
            direct["tenant"] = json!("aaaaaaaa");
            assert_eq!(
                conforms(&(verb(action).expect("a verb").params)(), &direct),
                Ok(())
            );
            assert!(conforms(branch, &direct).is_err());
        }
        for field in kernel_filled(action) {
            let said = fields[*field]["description"]
                .as_str()
                .map(|said| format!("{said} "))
                .unwrap_or_default();
            fields.insert(
                (*field).to_string(),
                json!({ "description": format!("{said}{KERNEL_FILLS_IN}") }),
            );
        }
        assert_eq!(branch["properties"], own["properties"], "{action}");
        assert_eq!(branch["required"], own["required"], "{action}");
        assert_eq!(branch["additionalProperties"], json!(false), "{action}");
        let example = &branch["examples"][0];
        for field in kernel_filled(action) {
            assert!(
                example.get(*field).is_none(),
                "{action}: the example holds {field}, which the kernel fills in"
            );
        }
        let description = branch["description"].as_str().expect("a description");
        assert!(
            description.starts_with(&format!("The args of {action}: "))
                && description.ends_with(&format!("Example: {example}")),
            "{action}: {description}"
        );
        // The example is one the branch, and the whole call, take.
        assert_eq!(conforms(branch, example), Ok(()), "{action}");
        assert_eq!(
            conforms(&params, &json!({ "action": action, "args": example })),
            Ok(()),
            "{action}"
        );
    }
}

#[test]
fn a_firecracker_release_check_is_a_direct_service_update() {
    let args = json!({"name": "workspace", "updateNow": true});
    let update = verb("service_update").unwrap();
    let params = (update.params)();
    assert_eq!(conforms(&params, &args), Ok(()));
    assert!(conforms(&params, &json!({"name": "workspace", "updateNow": false})).is_err());
    let reply = json!({
        "service": "workspace", "updated": false, "scheduled": true, "message": "Release check queued."
    });
    assert_eq!(conforms(&(update.result)(), &reply), Ok(()));
    assert_eq!(
        (update.summary_text)(&reply),
        "Workspace release check queued."
    );
    let proposal = (verb("action_propose").unwrap().params)();
    assert!(
        conforms(
            &proposal,
            &json!({"action": "service_update", "args": args})
        )
        .is_err()
    );
}

/// The door holds `args` to the branch its `action` names, so a refusal is in that branch's own words; an action that
/// is not one is refused by its own list, with the nearest name.
#[test]
fn action_propose_args_are_refused_in_the_words_of_the_actions_own_branch() {
    let params = (verb("action_propose").expect("the verb").params)();
    let refused = |call: Value| conforms(&params, &call).expect_err("refused");
    assert_eq!(
        refused(json!({ "action": "function_create", "args": {} })),
        "/args: missing required field name"
    );
    assert_eq!(
        refused(json!({ "action": "function_create", "args": { "name": "relay", "imgae": "x" } })),
        "/args: missing required field image"
    );
    assert_eq!(
        refused(json!({ "action": "tenant_remove", "args": { "id": "abcdefgh", "nmae": 1 } })),
        "/args: unknown field 'nmae'; it takes: confirm, id"
    );
    assert_eq!(
        refused(json!({ "action": "service_publish", "args": { "name": "dash", "reach": 7 } })),
        "/args/reach: expected string"
    );
    // Fields another action takes are not this one's.
    assert_eq!(
        refused(json!({ "action": "tenant_remove", "args": { "name": "nats" } })),
        "/args: missing required field id"
    );
    assert!(
        refused(json!({ "action": "postgres_creat", "args": { "name": "orders" } }))
            .ends_with("; did you mean postgres_create?")
    );
}

/// No tool's input schema has `anyOf`, `oneOf` or `allOf` at its top level: a client that sends the schema to a
/// model's API is refused for one there, so each union stays inside a field.
#[test]
fn no_input_schema_has_a_union_at_its_top_level() {
    for v in verbs() {
        let params = (v.params)();
        for union in ["anyOf", "oneOf", "allOf"] {
            assert!(
                params.get(union).is_none(),
                "{} has {union} at its top",
                v.name
            );
        }
        assert_eq!(params["type"], json!("object"), "{}", v.name);
    }
}

/// A field the kernel fills in when the proposal is made takes any value at the door, as it did before `args` was held
/// to a branch: the kernel removes or replaces it before the action's own check runs. Each one is sent with a value
/// its verb's own rule refuses, and the call conforms. Review M1 of PR 136.
#[test]
fn a_field_the_kernel_fills_in_is_taken_at_the_door_with_any_value() {
    let params = (verb("action_propose").expect("the verb").params)();
    let branches = params["properties"]["args"]["anyOf"]
        .as_array()
        .expect("one branch per action");
    let off_rule = json!({ "off": "rule" });
    for (action, fields) in KERNEL_FILLED {
        let own = (verb(action).expect("a verb").params)();
        let branch = branches
            .iter()
            .find(|branch| branch["title"] == json!(action))
            .expect("a branch");
        for field in fields {
            let rule = &own["properties"][*field];
            assert!(rule.is_object(), "{action} takes {field}");
            let off_rule = if conforms(rule, &off_rule).is_ok() {
                json!(7)
            } else {
                off_rule.clone()
            };
            assert!(
                conforms(rule, &off_rule).is_err(),
                "{action}/{field}: off its rule"
            );
            let said = branch["properties"][*field]["description"]
                .as_str()
                .unwrap_or_default();
            assert!(said.ends_with(KERNEL_FILLS_IN), "{action}/{field}: {said}");
            let mut args = branch["examples"][0].clone();
            args[*field] = off_rule.clone();
            assert_eq!(
                conforms(&params, &json!({ "action": action, "args": args })),
                Ok(()),
                "{action}/{field}"
            );
        }
    }
    // A snapshot_list row's kind, copied into a delete.
    let row = json!({ "name": "shop--web--20261030T1200", "pool": "usb1", "kind": "container" });
    assert_eq!(
        conforms(
            &params,
            &json!({ "action": "snapshot_delete", "args": row })
        ),
        Ok(())
    );
}

/// `node` names a linked node: every read the door serves takes it, and `action_propose`, always optional. The only reads
/// without it are the `owner_approval_*` ones, whose rows are the calling token's own, and the `support_*` ones, whose
/// reports stay on the receiving node, and the offline mock reads. No write verb takes it.
#[test]
fn node_is_an_optional_argument_of_every_read_and_of_action_propose_only() {
    use arca_api::verbs::NODE;
    for v in verbs() {
        let params = (v.params)();
        assert_eq!(
            params["properties"].get(NODE).is_some(),
            v.takes_node(),
            "{}",
            v.name
        );
        let required = params["required"].as_array().cloned().unwrap_or_default();
        assert!(!required.contains(&json!(NODE)), "{}", v.name);
        if v.takes_node() {
            assert!(!v.writes, "{} writes", v.name);
            assert_eq!(params["properties"][NODE]["type"], json!("string"));
        } else {
            assert!(
                v.writes
                    || v.name.starts_with("owner_approval_")
                    || v.name.starts_with("support_report")
                    || arca_api::verbs::PROVIDER_READS.contains(&v.name),
                "the read {} takes no node",
                v.name
            );
        }
    }
    // A relayed answer names its node in `linkedNode`: no result may have that field, so a relayed answer keeps every
    // field the node wrote and fits the tool's own schema.
    for v in verbs() {
        assert!(
            !mentions_key(&(v.result)(), arca_api::verbs::LINKED_NODE),
            "{} has a result field named linkedNode",
            v.name
        );
    }
    assert!(verb("action_propose").expect("present").takes_node());
    assert!(verb("watch_report").expect("present").takes_node());
    assert!(verb("route_list").expect("present").takes_node());
    assert!(verb("reach_list").expect("present").takes_node());
}

/// The support verbs: a viewer files a report and reads its state and the feed; only an operator, or a token whose list
/// names it, marks one picked up. The params are closed and capped as the handler caps them; the feed's text is untrusted.
#[test]
fn support_verbs_have_their_schemas_scopes_and_marks() {
    let report = verb("support_report").expect("present");
    let params = (report.params)();
    assert_eq!(params["required"], json!(["title", "body"]));
    assert_eq!(params["additionalProperties"], json!(false));
    assert_eq!(params["properties"]["title"]["maxLength"], json!(200));
    assert_eq!(params["properties"]["title"]["minLength"], json!(1));
    assert_eq!(params["properties"]["body"]["maxLength"], json!(16_384));
    assert_eq!(
        params["properties"]["severity"]["enum"],
        json!(["low", "medium", "high", "urgent"])
    );
    assert!(conforms(&params, &json!({ "title": "t", "body": "b", "extra": 1 })).is_err());
    assert!(conforms(&params, &json!({ "title": "x".repeat(201), "body": "b" })).is_err());
    assert_eq!(
        conforms(&params, &json!({ "title": "t", "body": "b" })),
        Ok(())
    );
    // A report records something durable, so it is not advertised read-only; neither is an ack. The two reads are.
    assert!(!report.read_only_hint());
    assert!(
        !verb("support_report_ack")
            .expect("present")
            .read_only_hint()
    );
    assert!(
        verb("support_report_status")
            .expect("present")
            .read_only_hint()
    );
    assert!(verb("support_reports").expect("present").read_only_hint());
    // Only the feed carries a caller's words.
    for (name, untrusted) in [
        ("support_report", false),
        ("support_report_status", false),
        ("support_reports", true),
        ("support_report_ack", false),
    ] {
        assert_eq!(verb(name).expect("present").untrusted, untrusted, "{name}");
    }
    let record =
        &(verb("support_reports").expect("present").result)()["properties"]["reports"]["items"];
    assert_eq!(
        record["required"],
        json!([
            "schema",
            "id",
            "at",
            "node",
            "tokenId",
            "scope",
            "state",
            "pickedUpAt",
            "untrusted",
            "report"
        ])
    );
}

/// `support_reports` and `support_report_ack` are the verbs a token reaches only as an operator or by naming them: a viewer
/// or a doctor with no list, or with a list that leaves the verb out, is refused; a viewer whose list names it is admitted.
#[test]
fn the_support_feed_and_ack_need_an_operator_or_a_list_that_names_them() {
    use arca_api::may_call_listed;
    use arca_api::verbs::NAMED_ONLY;
    assert_eq!(
        NAMED_ONLY,
        ["support_reports", "support_report_ack", "github_link"]
    );
    let list = |tools: &[&str]| {
        tools
            .iter()
            .map(|tool| tool.to_string())
            .collect::<Vec<_>>()
    };
    for name in NAMED_ONLY {
        let v = verb(name).expect("present");
        let other = NAMED_ONLY.iter().find(|n| **n != name).expect("the other");
        assert!(!may_call_listed(Scope::Viewer, None, v), "{name}");
        assert!(!may_call_listed(Scope::Doctor, None, v), "{name}");
        assert!(may_call_listed(Scope::Operator, None, v), "{name}");
        assert!(may_call_listed(Scope::Admin, None, v), "{name}");
        assert!(
            may_call_listed(v.min_scope, Some(&list(&[name])), v),
            "{name}"
        );
        assert!(
            v.min_scope > Scope::Viewer || may_call_listed(Scope::Viewer, Some(&list(&[name])), v),
            "{name}"
        );
        assert!(
            may_call_listed(Scope::Doctor, Some(&list(&["service_list", name])), v),
            "{name}"
        );
        assert!(
            !may_call_listed(Scope::Viewer, Some(&list(&[other])), v),
            "{name}"
        );
        assert!(
            !may_call_listed(Scope::Operator, Some(&list(&[other])), v),
            "{name}"
        );
    }
    // Every other verb is as before: the scope order and the list.
    let narrow = list(&["service_list"]);
    for v in verbs().iter().filter(|v| !NAMED_ONLY.contains(&v.name)) {
        for scope in [Scope::Viewer, Scope::Doctor, Scope::Operator, Scope::Admin] {
            assert_eq!(
                may_call_listed(scope, None, v),
                may_call(scope, v),
                "{}",
                v.name
            );
            assert_eq!(
                may_call_listed(scope, Some(&narrow), v),
                may_call(scope, v) && v.name == "service_list",
                "{}",
                v.name
            );
        }
    }
}

#[test]
fn journal_binding_fixture_has_a_closed_bounded_schema_and_keeps_legacy_results() {
    let schema = (verb("journal_list").unwrap().result)();
    let fixture: Value = serde_json::from_str(include_str!("fixtures/journal-list.json")).unwrap();
    conforms(&schema, &fixture).unwrap();
    let mut old_client = schema.clone();
    let properties = old_client["properties"].as_object_mut().unwrap();
    properties.remove("bindings");
    properties.remove("bindingsTruncated");
    conforms(&old_client, &fixture).expect("old clients ignore the new top-level keys");
    conforms(&schema, &json!({"records":[]})).unwrap();
    assert_eq!(schema["properties"]["bindings"]["maxItems"], 100);
    for pointer in [
        "/bindings/0",
        "/bindings/0/from",
        "/bindings/0/to/instance",
        "/bindings/0/from/data_volume",
    ] {
        let mut invalid = fixture.clone();
        invalid.pointer_mut(pointer).unwrap()["unexpected"] = json!("private");
        assert!(
            conforms(&schema, &invalid).is_err(),
            "{pointer} must be closed"
        );
    }
    let mut invalid = fixture.clone();
    invalid["bindings"][0]["kind"] = json!("effect");
    assert!(conforms(&schema, &invalid).is_err());
    invalid = fixture.clone();
    invalid["bindings"][0]["from"]["instance"]["kind"] = json!("volume");
    assert!(conforms(&schema, &invalid).is_err());
    invalid = fixture.clone();
    invalid["bindings"][0]["to"]["data_volume"]
        .as_object_mut()
        .unwrap()
        .remove("parent");
    assert!(conforms(&schema, &invalid).is_err());
    invalid = fixture.clone();
    invalid["bindings"] = json!(vec![fixture["bindings"][0].clone(); 101]);
    assert!(conforms(&schema, &invalid).is_err());
    let mut no_volume = fixture;
    no_volume["bindings"][0]["from"]["data_volume"] = Value::Null;
    no_volume["bindings"][0]["to"]["data_volume"] = Value::Null;
    no_volume["bindings"][0]["afterEffect"] = Value::Null;
    conforms(&schema, &no_volume).unwrap();
}

#[test]
fn a_rebind_proposal_accepts_only_the_callers_name() {
    let schema = (verb("action_propose").unwrap().params)();
    let branch = schema["properties"]["args"]["anyOf"]
        .as_array()
        .unwrap()
        .iter()
        .find(|branch| branch["title"] == "service_rebind")
        .unwrap();
    assert!(branch["properties"].get("binding").is_none());
    assert!(conforms(branch, &json!({"name":"sample","binding":{}})).is_err());
}

#[test]
fn reach_verbs_and_their_proposals_stay_outside_service_limited_tokens() {
    use arca_api::limits::{ServiceLimit, check};
    let limited = ServiceLimit::parse("node-ts,edge").expect("two named services");
    for (name, args) in [
        (
            "reach_connect",
            json!({"kind":"tailscale","name":"node-ts"}),
        ),
        ("reach_disconnect", json!({"name":"node-ts"})),
        ("reach_list", json!({})),
        (
            "action_propose",
            json!({"action":"reach_connect","args":{"kind":"tailscale","name":"node-ts"}}),
        ),
        (
            "action_propose",
            json!({"action":"reach_disconnect","args":{"name":"node-ts"}}),
        ),
    ] {
        assert!(
            check(verb(name).expect("registered verb"), &limited, &args).is_err(),
            "{name} reaches the node beyond a token's named services"
        );
    }
}

#[test]
fn service_label_reads_are_untrusted() {
    for name in ["service_list", "service_status"] {
        assert!(verb(name).expect("service read").untrusted, "{name}");
    }
}

#[test]
fn service_labels_are_a_doctor_write_with_closed_contracts() {
    let v = verb("service_labels_set").expect("labels verb");
    assert_eq!(v.min_scope, Scope::Doctor);
    assert!(v.writes);
    assert!(!v.destructive);
    let params = (v.params)();
    assert_eq!(params["additionalProperties"], false);
    assert!(
        conforms(
            &params,
            &json!({"name":"box", "labels":{"empty":"", "gone":null}})
        )
        .is_ok()
    );
    assert!(conforms(&params, &json!({"name":"box", "labels":{"bad":true}})).is_err());
    let result = (v.result)();
    assert_eq!(result["additionalProperties"], false);
    assert!(conforms(&result, &json!({"labels":{"empty":""}, "code":"confirmed"})).is_ok());
    assert!(conforms(&result, &json!({"labels":{}, "code":"not_applied"})).is_err());
    assert!(conforms(&result, &json!({"labels":{"bad":null}, "code":"confirmed"})).is_err());
    assert!(
        conforms(
            &result,
            &json!({"labels":{}, "code":"confirmed", "extra":true})
        )
        .is_err()
    );
    for name in ["service_status", "service_list"] {
        let schema = (verb(name).unwrap().result)();
        let row = if name == "service_list" {
            &schema["properties"]["services"]["items"]
        } else {
            &schema
        };
        assert!(
            row["required"]
                .as_array()
                .unwrap()
                .contains(&json!("labels"))
        );
        assert!(conforms(&row["properties"]["labels"], &json!({"hold":"true"})).is_ok());
    }
}

#[test]
fn tenant_image_import_exposes_closed_success_and_refusal_outcomes() {
    let schema = (verb("tenant_image_import").unwrap().result)();
    for kind in ["imported", "completed", "alreadyPresent"] {
        let reply = json!({ "tenant": "abcdefgh", "project": "arcak-t-abcdefgh",
            "fingerprint": "a".repeat(64), "alias": "app", "kind": kind,
            "imageWrite": kind == "imported", "aliasWrite": kind != "alreadyPresent" });
        conforms(&schema, &reply).expect("closed success");
        let mut bad = reply.clone();
        bad["kind"] = json!("other");
        assert!(conforms(&schema, &bad).is_err());
    }
    let refusals = &schema["x-arca-refusal-data"];
    for code in [
        "StaleCard",
        "AliasTaken",
        "SourceMissing",
        "PartialImport",
        "ImportFailed",
    ] {
        let data = json!({ "refusal": code, "imageState": "present", "aliasState": "absent",
            "imageWrite": true, "aliasWrite": false, "fingerprint": "a".repeat(64),
            "properties": { "extra": "from default" }, "proposeAgain": true });
        conforms(refusals, &data).expect("closed refusal");
        let mut bad = data.clone();
        bad["refusal"] = json!("PropertiesDiffer");
        assert!(
            conforms(refusals, &bad).is_err(),
            "different properties are an explicit card, not a blind refusal"
        );
        let mut bad = data.clone();
        bad["imageState"] = json!("other");
        assert!(conforms(refusals, &bad).is_err());
    }
    conforms(refusals, &json!({ "refusal": "NotApproved" })).unwrap();
}

#[test]
fn reach_disconnect_has_a_closed_result_and_doctor_scope() {
    let v = verb("reach_disconnect").unwrap();
    assert_eq!(v.min_scope, Scope::Doctor);
    assert!(v.destructive && v.writes);
    let schema = (v.result)();
    assert_eq!(
        conforms(&schema, &json!({"removed":true,"edge":null})),
        Ok(())
    );
    assert!(
        conforms(
            &schema,
            &json!({"removed":true,"edge":null,"signInUrl":"private"})
        )
        .is_err()
    );
    assert!(conforms(&schema, &json!({"removed":true})).is_err());
    assert!(
        (v.summary_text)(&json!({"removed":true,"edge":null})).contains("Tailscale's admin page")
    );
}

#[test]
fn the_frozen_wiring_contract_covers_exactly_its_named_verbs() {
    use std::collections::BTreeSet;
    let rows: Value = serde_json::from_str(include_str!("fixtures/service-wiring.json")).unwrap();
    let actual: BTreeSet<_> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["name"].as_str().unwrap())
        .collect();
    let expected: BTreeSet<_> = [
        "service_connect",
        "service_disconnect",
        "service_publish",
        "service_secret_set",
        "service_unpublish",
        "service_rebind",
        "reach_connect",
        "reach_list",
        "reach_disconnect",
    ]
    .into_iter()
    .collect();
    let missing: Vec<_> = expected.difference(&actual).copied().collect();
    let extra: Vec<_> = actual.difference(&expected).copied().collect();
    assert_eq!(
        actual,
        expected,
        "missing frozen wiring row: {}; unexpected frozen wiring row: {}",
        missing.join(", "),
        extra.join(", ")
    );
}

#[test]
fn ingress_setup_and_its_proposal_take_only_non_secret_settings() {
    let setup = (verb("ingress_setup").unwrap().params)();
    let proposal = (verb("action_propose").unwrap().params)();
    let check = |args: Value, valid| {
        assert_eq!(arca_api::conforms(&setup, &args).is_ok(), valid, "{args}");
        let proposed = json!({"action":"ingress_setup", "args":args});
        assert_eq!(
            arca_api::conforms(&proposal, &proposed).is_ok(),
            valid,
            "{proposed}"
        );
    };
    check(json!({}), true);
    check(
        json!({"edge_name":"front", "tailnet":{"hostname":"edge"}, "cloudflare":{
            "account_id":"a".repeat(32), "tunnel_id":"01234567-89ab-cdef-0123-456789abcdef"
        }}),
        true,
    );
    check(
        json!({"tailnet":{"hostname":"edge","token":"synthetic"}}),
        false,
    );
    check(
        json!({"cloudflare":{
            "account_id":"a".repeat(32), "tunnel_id":"01234567-89ab-cdef-0123-456789abcdef",
            "internal_port":443
        }}),
        false,
    );
    check(
        json!({"cloudflare":{
            "account_id":"a".repeat(32), "tunnel_id":"01234567-89ab-cdef-0123-456789abcdef",
            "token":"synthetic"
        }}),
        false,
    );
    check(json!({"secrets":{}}), false);
}

#[test]
fn offline_reads_cannot_relay_propose_or_reach_beyond_a_service_limit() {
    use arca_api::limits::{ServiceLimit, check};
    let limit = ServiceLimit::parse("web").unwrap();
    let proposal = (verb("action_propose").unwrap().params)();
    for name in arca_api::verbs::PROVIDER_READS {
        let read = verb(name).unwrap();
        let args = json!({"mock": true});
        assert!(read.read_only_hint() && !read.takes_node());
        assert!(arca_api::tenant::offered(read));
        assert!(conforms(&(read.params)(), &args).is_ok());
        assert!(check(read, &limit, &args).is_err());
        assert!(conforms(&proposal, &json!({"action":name, "args":args})).is_err());
        for invalid in [
            json!({"mock":true,"node":"other"}),
            json!({"mock":true,"action":"ensure"}),
            json!({"mock":false}),
        ] {
            assert!(conforms(&(read.params)(), &invalid).is_err());
        }
    }
}

#[test]
fn os_update_enriched_result_and_os_update_apply_proposal_schema() {
    let read = verb("os_update").expect("os_update");
    assert!(read.takes_node());
    let enriched = json!({
        "known": true,
        "asOf": 1_793_527_200_000u64,
        "version": "202611010000",
        "channel": "stable",
        "checkFrequency": "6h",
        "automatic": true,
        "lastCheckAt": 1_793_527_200_000u64,
        "lastSuccessAt": 1_793_527_200_000u64,
        "lastUpdatedVersion": null,
        "lastUpdatedAt": null,
        "needsReboot": true,
        "pendingVersion": "202611080000",
        "previousVersion": "202610150000",
        "goodVersion": "202610150000",
        "lastResult": "baking",
        "lastReason": "waiting for the bake time",
        "lastErrorKind": null,
        "trust": null,
        "availableVersion": "202611080000",
        "updateAvailable": true,
        "releaseOld": true,
        "needsOwner": false,
        "failedVersions": ["202611050000"],
        "bake": {
            "version": "202611010000",
            "previous": "202610150000",
            "started": "2026-11-01T09:50:00Z",
            "boots": 1,
            "passes": 3,
            "strikes": 0,
            "rollback": false,
            "lastFailure": "incus"
        }
    });
    conforms(&(read.result)(), &enriched).expect("enriched os_update conforms");
    let summary = (read.summary_text)(&enriched);
    assert!(summary.contains("202611010000"));
    assert!(summary.contains("pending 202611080000"));
    assert!(summary.contains("baking 202611010000"));
    assert!(summary.contains("more than 90 days old"));

    let apply = verb("os_update_apply").expect("os_update_apply");
    assert!(apply.writes && apply.destructive && !apply.takes_node());
    assert_eq!(apply.min_scope, Scope::Doctor);
    assert_eq!(
        kernel_filled("os_update_apply"),
        &["currentVersion", "targetVersion", "targetDigest"]
    );

    let propose = (verb("action_propose").expect("action_propose").params)();
    for ok in [
        json!({ "action": "os_update_apply", "args": { "step": "stage" } }),
        json!({ "action": "os_update_apply", "args": { "step": "reboot" }, "node": "node-b" }),
        json!({ "action": "os_update_apply", "args": { "step": "rollback" } }),
        json!({ "action": "os_update_apply", "args": { "step": "retry", "version": "202611050000" } }),
        json!({ "action": "os_update_apply", "args": { "step": "follow", "channel": "testing" } }),
    ] {
        conforms(&propose, &ok).unwrap_or_else(|why| panic!("{ok}: {why}"));
    }
    for bad in [
        json!({ "action": "os_update_apply", "args": {} }),
        json!({ "action": "os_update_apply", "args": { "step": "invalid" } }),
        json!({ "action": "os_update_apply", "args": { "step": "retry", "version": "bad version" } }),
        json!({ "action": "os_update_apply", "args": { "step": "follow", "channel": "nightly" } }),
    ] {
        assert!(conforms(&propose, &bad).is_err(), "{bad}");
    }
}
