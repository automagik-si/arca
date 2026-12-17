//! End-to-end tests for `os_update_apply` proposal validation, passkey-card policy, drift re-verification, direct-call
//! refusal, and approved `stage`, `retry`, `reboot`, and `rollback` flows against fake `incus-osd`.

use crate::common;

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arca::action_proposal::ActionKind;
use arca::config::NodeConfig;
use arca::handlers::{
    ActionExecutor, ActionSlot, Clock, OsUpdateHandler, OsUpdatePublished,
    plan_handlers_with_os_update,
};
use arca::kernel::Kernel;
use arca_api::{Scope, conforms, verb};
use arca_incus::os_update::{SYSTEM_REBOOT_PATH, UPDATE_CHECK_PATH, UPDATE_RETRY_PATH};
use arca_incus::{FakeIncus, FakeState, OsUpdateCall};
use arca_kernel::canon::Digest;
use arca_kernel::identity::NodeKey;
use arca_mcp::{CallError, Caller, ToolHandler};
use arca_providers::incus::{Family, IncusProvider};
use arca_reconcile::PluginSet;
use common::{HOST, Scratch, SkKey, approve_statement, verifier_for};
use serde_json::{Value, json};

const NOW: u64 = 1_793_527_200_000;
static SEQ: AtomicU64 = AtomicU64::new(0);

struct Rig {
    dir: PathBuf,
    _scratch: Scratch,
    fake: FakeIncus,
    kernel: Arc<Mutex<Kernel>>,
    key: SkKey,
    published: OsUpdatePublished,
    os_update_handler: OsUpdateHandler,
    handlers: HashMap<&'static str, Arc<dyn ToolHandler>>,
    executor: ActionExecutor,
    nonce: AtomicU64,
}

impl Rig {
    fn new() -> Rig {
        let dir = std::env::temp_dir().join(format!(
            "arca-osupdate-rig-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir(&dir).expect("scratch");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("0700");
        let fake = FakeIncus::start(
            &dir,
            FakeState {
                server: json!({}),
                projects: vec![],
                instances: vec![],
                networks: vec![],
                pools: vec![],
            },
        )
        .expect("fake");
        let cfg: NodeConfig = serde_json::from_value(json!({
            "stateDir": dir,
            "incus": {"socket": fake.socket()},
            "listen": {"unix": dir.join("arca.sock")},
            "tokens": {"hashDir": dir.join("tokens")},
            "kernel": {"projects": ["arcak-svc"], "droiddProjects": ["other"]},
        }))
        .expect("config");
        let cfg = Arc::new(cfg);
        let scratch = Scratch::new("osupdate-owner");
        let key = SkKey::from_seed(11);
        let plugins = PluginSet::new();
        let provider_socket = fake.socket().to_path_buf();
        let secrets = dir.join("secrets");
        let kernel = Arc::new(Mutex::new(
            Kernel::open(
                &dir,
                NodeKey::load_or_create(&dir.join("node.key")).expect("key"),
                plugins,
                verifier_for(&scratch, &[&key], "osupdate"),
                HOST.into(),
                None,
                move |retained| {
                    Ok(Box::new(
                        IncusProvider::new(
                            provider_socket,
                            Family {
                                projects: vec!["arcak-svc".into()],
                                scratch: false,
                                droidd_projects: vec!["other".into()],
                                reserved_cidrs: vec![],
                            },
                            secrets,
                            retained,
                        )
                        .expect("provider"),
                    ))
                },
                NOW,
            )
            .expect("kernel"),
        ));
        let published = OsUpdatePublished::default();
        let os_update_handler = OsUpdateHandler {
            published: published.clone(),
        };
        let clock: Clock = Arc::new(|| NOW);
        let handlers: HashMap<&'static str, Arc<dyn ToolHandler>> = plan_handlers_with_os_update(
            Arc::clone(&kernel),
            clock,
            None,
            None,
            None,
            None,
            ActionSlot::default(),
            Some(cfg),
            Arc::new(arca::image_version::VersionLookup::ghcr()),
            Some(published.clone()),
        )
        .into_iter()
        .collect();
        let executor = ActionExecutor::new(
            handlers
                .iter()
                .map(|(verb, handler)| (*verb, Arc::clone(handler))),
        );
        Rig {
            dir,
            _scratch: scratch,
            fake,
            kernel,
            key,
            published,
            os_update_handler,
            handlers,
            executor,
            nonce: AtomicU64::new(0),
        }
    }

    fn call_as(&self, scope: Scope, name: &str, args: Value) -> Result<Value, CallError> {
        let result = self.handlers[name].call(
            args,
            &Caller {
                token_id: "doctor-1".to_string(),
                scope,
                tools: None,
                limits: Default::default(),
            },
        );
        if let Ok(value) = &result {
            conforms(&(verb(name).expect("in the table").result)(), value).unwrap_or_else(|why| {
                panic!("{name} result does not meet its schema: {why}\n{value}")
            });
        }
        result
    }

    fn propose(&self, args: Value) -> Result<Value, CallError> {
        self.call_as(
            Scope::Viewer,
            "action_propose",
            json!({ "action": "os_update_apply", "args": args }),
        )
    }

    fn approve(&self, proposal: &Value) -> Result<Value, CallError> {
        let id = proposal["id"].as_str().expect("an id").to_string();
        let nonce = self.nonce.fetch_add(1, Ordering::SeqCst);
        let statement = arca::handlers::action_statement(
            HOST,
            &id,
            "os_update_apply",
            proposal["argsDigest"].as_str().expect("a digest"),
            NOW,
            &Digest::of(format!("{id}{nonce}").as_bytes()).to_hex()[..32],
        )
        .expect("the statement");
        let args = json!({ "plan": id, "approval": approve_statement(&self.key, &statement) });
        let result = arca::handlers::run_approved_action(&self.kernel, &self.executor, &args, NOW)?;
        let out = result["result"].clone();
        conforms(&(verb("os_update_apply").expect("verb").result)(), &out)
            .unwrap_or_else(|why| panic!("os_update_apply result schema mismatch: {why}\n{out}"));
        Ok(out)
    }

    fn read_cached_os_update(&self) -> Value {
        let out = self
            .os_update_handler
            .call(
                json!({}),
                &Caller {
                    token_id: "viewer-1".to_string(),
                    scope: Scope::Viewer,
                    tools: None,
                    limits: Default::default(),
                },
            )
            .expect("os_update read");
        conforms(&(verb("os_update").expect("verb").result)(), &out)
            .unwrap_or_else(|why| panic!("os_update schema mismatch: {why}\n{out}"));
        out
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn refusal_code(result: Result<Value, CallError>) -> String {
    match result {
        Err(CallError::Refused { code, .. }) => code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn os_update_doc(
    current: &str,
    previous: Option<&str>,
    pending: Option<&str>,
    needs_reboot: bool,
    failed_versions: Value,
) -> Value {
    let mut health = json!({
        "current_version": current,
        "good_version": current,
        "last_result": "ok",
    });
    if let Some(prev) = previous {
        health["previous_version"] = json!(prev);
    }
    if let Some(pend) = pending {
        health["pending_version"] = json!(pend);
    }
    if failed_versions.is_object() {
        health["failed_versions"] = failed_versions;
    }
    json!({
        "config": { "channel": "stable", "check_frequency": "6h" },
        "state": {
            "last_check": "2026-11-01T10:00:00Z",
            "status": "OS update check completed",
            "needs_reboot": needs_reboot,
            "available_version": "202611080000",
            "update_available": true,
            "health": health,
        }
    })
}

#[test]
fn os_update_proposal_validation_and_refusal_matrix() {
    let rig = Rig::new();

    // Non-Arca-OS node (404 from /os/1.0/system/update) fails closed on every step.
    for args in [
        json!({ "step": "stage" }),
        json!({ "step": "reboot" }),
        json!({ "step": "rollback" }),
        json!({ "step": "retry", "version": "202611050000" }),
    ] {
        assert_eq!(
            refusal_code(rig.propose(args)),
            "OsUpdateUnavailable",
            "404 must refuse"
        );
    }

    // Arca OS node with no staged update, no previous version, and one failed version.
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        None,
        None,
        false,
        json!({ "202611050000": "health check failed" }),
    ));

    // reboot refused when needsReboot is false / pendingVersion missing.
    assert_eq!(
        refusal_code(rig.propose(json!({ "step": "reboot" }))),
        "OsUpdatePreconditionFailed"
    );
    // rollback refused when previousVersion is absent.
    assert_eq!(
        refusal_code(rig.propose(json!({ "step": "rollback" }))),
        "OsUpdatePreconditionFailed"
    );
    // retry refused when version is not in failedVersions.
    assert_eq!(
        refusal_code(rig.propose(json!({ "step": "retry", "version": "202611999999" }))),
        "OsUpdatePreconditionFailed"
    );
    // retry without version is Invalid; non-retry with version is Invalid.
    assert!(matches!(
        rig.propose(json!({ "step": "retry" })),
        Err(CallError::Invalid(_))
    ));
    assert!(matches!(
        rig.propose(json!({ "step": "stage", "version": "202611050000" })),
        Err(CallError::Invalid(_))
    ));

    // Caller-supplied bogus kernel-filled fields are stripped and replaced with live values.
    let staged = rig
        .propose(json!({
            "step": "stage",
            "currentVersion": "spoofed-ver",
            "targetVersion": "spoofed-target",
        }))
        .expect("stage proposal");
    assert_eq!(staged["args"]["currentVersion"], json!("202611010000"));
    assert!(staged["args"].get("targetVersion").is_none());
    assert!(!ActionKind::OsUpdateApply.erases(&staged["args"]));

    // Direct call without an active ActionGrant is refused before touching incus-osd.
    assert!(matches!(
        rig.call_as(
            Scope::Viewer,
            "os_update_apply",
            json!({ "step": "stage", "currentVersion": "202611010000", "approval": "fake" })
        ),
        Err(CallError::Forbidden { .. })
    ));
    assert_eq!(
        refusal_code(rig.call_as(
            Scope::Doctor,
            "os_update_apply",
            json!({ "step": "stage", "currentVersion": "202611010000", "approval": "not-a-grant" })
        )),
        "NotApproved"
    );
    assert!(rig.fake.os_update_calls().is_empty());
}

#[test]
fn os_update_approved_stage_and_retry_execute_and_refresh_published_cache() {
    let rig = Rig::new();
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        None,
        false,
        json!({ "202611050000": "health check failed" }),
    ));
    rig.fake.set_os_update_after_check(os_update_doc(
        "202611010000",
        Some("202610150000"),
        Some("202611080000"),
        true,
        json!({ "202611050000": "health check failed" }),
    ));

    assert!(rig.published.current().is_none());

    // 1) Approved stage -> POST :check {"os_only": true}, cache refreshed with pendingVersion.
    let stage_prop = rig
        .propose(json!({ "step": "stage" }))
        .expect("stage proposed");
    let stage_out = rig.approve(&stage_prop).expect("stage approved");
    assert_eq!(stage_out["step"], json!("stage"));
    assert_eq!(stage_out["currentVersion"], json!("202611010000"));
    assert_eq!(stage_out["targetVersion"], json!("202611080000"));
    assert_eq!(stage_out["rebootInitiated"], json!(false));
    assert_eq!(stage_out["nextBootVersion"], Value::Null);
    assert_eq!(stage_out["state"]["needsReboot"], json!(true));
    assert_eq!(stage_out["state"]["pendingVersion"], json!("202611080000"));

    // Published os_update cache was refreshed immediately without waiting for the 5-min sampler.
    let cached = rig.read_cached_os_update();
    assert_eq!(cached["known"], json!(true));
    assert_eq!(cached["pendingVersion"], json!("202611080000"));
    assert_eq!(cached["needsReboot"], json!(true));

    // 2) Approved retry -> POST :retry {"version": "202611050000"}, cache refreshed with failedVersions cleared.
    let retry_prop = rig
        .propose(json!({ "step": "retry", "version": "202611050000" }))
        .expect("retry proposed");
    assert_eq!(retry_prop["args"]["targetVersion"], json!("202611050000"));
    assert!(!ActionKind::OsUpdateApply.erases(&retry_prop["args"]));
    let retry_out = rig.approve(&retry_prop).expect("retry approved");
    assert_eq!(retry_out["step"], json!("retry"));
    assert_eq!(retry_out["targetVersion"], json!("202611050000"));
    assert_eq!(retry_out["rebootInitiated"], json!(false));
    assert_eq!(retry_out["state"]["failedVersions"], Value::Null);

    let cached_after_retry = rig.read_cached_os_update();
    assert_eq!(cached_after_retry["failedVersions"], Value::Null);

    assert_eq!(
        rig.fake.os_update_calls(),
        vec![
            OsUpdateCall {
                endpoint: UPDATE_CHECK_PATH.to_string(),
                body: json!({ "os_only": true }),
            },
            OsUpdateCall {
                endpoint: UPDATE_RETRY_PATH.to_string(),
                body: json!({ "version": "202611050000" }),
            },
        ]
    );
}

#[test]
fn os_update_approved_reboot_and_rollback_require_passkey_card_and_send_boot_slot() {
    let rig = Rig::new();
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        Some("202611080000"),
        true,
        json!({}),
    ));

    // Reboot into staged pendingVersion -> next_boot_version = "newest", erases() = true.
    let reboot_prop = rig
        .propose(json!({ "step": "reboot" }))
        .expect("reboot proposed");
    assert_eq!(reboot_prop["args"]["currentVersion"], json!("202611010000"));
    assert_eq!(reboot_prop["args"]["targetVersion"], json!("202611080000"));
    assert!(ActionKind::OsUpdateApply.erases(&reboot_prop["args"]));
    let reboot_out = rig.approve(&reboot_prop).expect("reboot approved");
    assert_eq!(reboot_out["step"], json!("reboot"));
    assert_eq!(reboot_out["currentVersion"], json!("202611010000"));
    assert_eq!(reboot_out["targetVersion"], json!("202611080000"));
    assert_eq!(reboot_out["nextBootVersion"], json!("newest"));
    assert_eq!(reboot_out["rebootInitiated"], json!(true));

    // Rollback into previousVersion -> next_boot_version = "oldest", erases() = true.
    let rollback_prop = rig
        .propose(json!({ "step": "rollback" }))
        .expect("rollback proposed");
    assert_eq!(
        rollback_prop["args"]["currentVersion"],
        json!("202611010000")
    );
    assert_eq!(
        rollback_prop["args"]["targetVersion"],
        json!("202610150000")
    );
    assert!(ActionKind::OsUpdateApply.erases(&rollback_prop["args"]));
    let rollback_out = rig.approve(&rollback_prop).expect("rollback approved");
    assert_eq!(rollback_out["step"], json!("rollback"));
    assert_eq!(rollback_out["targetVersion"], json!("202610150000"));
    assert_eq!(rollback_out["nextBootVersion"], json!("oldest"));
    assert_eq!(rollback_out["rebootInitiated"], json!(true));

    assert_eq!(
        rig.fake.os_update_calls(),
        vec![
            OsUpdateCall {
                endpoint: SYSTEM_REBOOT_PATH.to_string(),
                body: json!({ "next_boot_version": "newest" }),
            },
            OsUpdateCall {
                endpoint: SYSTEM_REBOOT_PATH.to_string(),
                body: json!({ "next_boot_version": "oldest" }),
            },
        ]
    );
}

#[test]
fn os_update_drift_between_propose_and_approve_refuses_without_issuing_post() {
    let rig = Rig::new();
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        Some("202611080000"),
        true,
        json!({ "202611050000": "health check failed" }),
    ));

    let reboot_prop = rig.propose(json!({ "step": "reboot" })).expect("reboot");
    let rollback_prop = rig
        .propose(json!({ "step": "rollback" }))
        .expect("rollback");
    let retry_prop = rig
        .propose(json!({ "step": "retry", "version": "202611050000" }))
        .expect("retry");
    let stage_prop = rig.propose(json!({ "step": "stage" })).expect("stage");

    // 1) Pending version changes -> reboot drifts.
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        Some("202611090000"),
        true,
        json!({ "202611050000": "health check failed" }),
    ));
    assert_eq!(refusal_code(rig.approve(&reboot_prop)), "OsUpdateDrifted");

    // 2) Previous version changes -> rollback drifts.
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610010000"),
        Some("202611080000"),
        true,
        json!({ "202611050000": "health check failed" }),
    ));
    assert_eq!(refusal_code(rig.approve(&rollback_prop)), "OsUpdateDrifted");

    // 3) Failed version cleared externally -> retry drifts.
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        Some("202611080000"),
        true,
        json!({}),
    ));
    assert_eq!(refusal_code(rig.approve(&retry_prop)), "OsUpdateDrifted");

    // 4) Running OS version changed -> stage drifts.
    rig.fake.set_os_update(os_update_doc(
        "202611080000",
        Some("202611010000"),
        None,
        false,
        json!({}),
    ));
    assert_eq!(refusal_code(rig.approve(&stage_prop)), "OsUpdateDrifted");

    assert!(
        rig.fake.os_update_calls().is_empty(),
        "drifted approvals must never issue POSTs"
    );
}

#[test]
fn os_update_post_failure_reports_os_update_failed() {
    let rig = Rig::new();
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        Some("202611080000"),
        true,
        json!({}),
    ));
    rig.fake.fail_os_system_reboot(500, "boot entry locked");

    let prop = rig.propose(json!({ "step": "reboot" })).expect("reboot");
    assert_eq!(refusal_code(rig.approve(&prop)), "OsUpdateFailed");
    assert_eq!(rig.fake.os_update_calls().len(), 1);
}
