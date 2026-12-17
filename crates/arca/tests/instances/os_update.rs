//! End-to-end tests for `os_update_apply` proposal validation, passkey-only enforcement (SSH rejected), boot-target
//! guarantees, malformed-response fail-closed checks, drift re-verification, cache history & monotonicity, and
//! approved `stage`, `retry`, `reboot`, and `rollback` flows against fake `incus-osd`.

use crate::common;
use crate::webauthn::{Assert, SoftPasskey, passkey_approval};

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
use arca_metrics::OsUpdate;
use arca_providers::incus::{Family, IncusProvider};
use arca_reconcile::PluginSet;
use common::{HOST, NAMESPACE, Scratch, SkKey, approve_statement, verifier_with_passkeys};
use serde_json::{Value, json};

const NOW: u64 = 1_793_527_200_000;
static SEQ: AtomicU64 = AtomicU64::new(0);

struct Rig {
    dir: PathBuf,
    _scratch: Scratch,
    fake: FakeIncus,
    kernel: Arc<Mutex<Kernel>>,
    ssh_key: SkKey,
    passkey: SoftPasskey,
    published: OsUpdatePublished,
    os_update_handler: OsUpdateHandler,
    handlers: HashMap<&'static str, Arc<dyn ToolHandler>>,
    executor: ActionExecutor,
    now_ms: Arc<AtomicU64>,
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
        let ssh_key = SkKey::from_seed(11);
        let passkey = SoftPasskey::from_seed(17);
        let passkeys_file = format!("{}\n", passkey.line(NAMESPACE));
        let plugins = PluginSet::new();
        let provider_socket = fake.socket().to_path_buf();
        let secrets = dir.join("secrets");
        let kernel = Arc::new(Mutex::new(
            Kernel::open(
                &dir,
                NodeKey::load_or_create(&dir.join("node.key")).expect("key"),
                plugins,
                verifier_with_passkeys(&scratch, &[&ssh_key], &passkeys_file, "osupdate"),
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
        let now_ms = Arc::new(AtomicU64::new(NOW));
        let clock_ref = Arc::clone(&now_ms);
        let clock: Clock = Arc::new(move || clock_ref.load(Ordering::SeqCst));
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
            ssh_key,
            passkey,
            published,
            os_update_handler,
            handlers,
            executor,
            now_ms,
            nonce: AtomicU64::new(0),
        }
    }

    fn now(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }

    fn set_now(&self, ts: u64) {
        self.now_ms.store(ts, Ordering::SeqCst);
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

    fn statement_for(&self, proposal: &Value) -> (String, String) {
        let id = proposal["id"].as_str().expect("an id").to_string();
        let nonce = self.nonce.fetch_add(1, Ordering::SeqCst);
        let statement = arca::handlers::action_statement(
            HOST,
            &id,
            "os_update_apply",
            proposal["argsDigest"].as_str().expect("a digest"),
            self.now(),
            &Digest::of(format!("{id}{nonce}").as_bytes()).to_hex()[..32],
        )
        .expect("the statement");
        (id, statement)
    }

    /// Approves with a real passkey assertion (WebAuthn ES256).
    fn approve_passkey(&self, proposal: &Value) -> Result<Value, CallError> {
        let (id, statement) = self.statement_for(proposal);
        let proof = self
            .passkey
            .assert(&Assert::over(NAMESPACE, statement.as_bytes()));
        let approval = passkey_approval(&statement, &proof);
        let args = json!({ "plan": id, "approval": approval });
        let result =
            arca::handlers::run_approved_action(&self.kernel, &self.executor, &args, self.now())?;
        let out = result["result"].clone();
        conforms(&(verb("os_update_apply").expect("verb").result)(), &out)
            .unwrap_or_else(|why| panic!("os_update_apply result schema mismatch: {why}\n{out}"));
        Ok(out)
    }

    /// Attempts to approve with an SSH-only signature (must be rejected for passkey-only `os_update_apply`).
    fn approve_ssh(&self, proposal: &Value) -> Result<Value, CallError> {
        let (id, statement) = self.statement_for(proposal);
        let args = json!({ "plan": id, "approval": approve_statement(&self.ssh_key, &statement) });
        arca::handlers::run_approved_action(&self.kernel, &self.executor, &args, self.now())
            .map(|answer| answer["result"].clone())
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
fn os_update_proposal_validation_boot_target_safety_and_malformed_fail_closed() {
    let rig = Rig::new();

    // 1) Non-Arca-OS node (404) fails closed on every step.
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

    // 2) Malformed / empty update document `{}` or `{"state":{}}` fails closed even with `/os/1.0` present.
    rig.fake.set_os_document(json!({
        "environment": { "os_name": "Arca OS", "os_version": "202611010000" }
    }));
    for malformed in [json!({}), json!({ "state": {} }), json!({ "config": {} })] {
        rig.fake.set_os_update(malformed);
        assert_eq!(
            refusal_code(rig.propose(json!({ "step": "stage" }))),
            "OsUpdateUnavailable",
            "empty/malformed update doc must fail closed"
        );
    }

    // 3) Arca OS node with no staged update, no previous version, and one failed version.
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        None,
        None,
        false,
        json!({ "202611050000": "address 192.0.2.55 is missing" }),
    ));
    assert_eq!(
        refusal_code(rig.propose(json!({ "step": "reboot" }))),
        "OsUpdatePreconditionFailed"
    );
    assert_eq!(
        refusal_code(rig.propose(json!({ "step": "rollback" }))),
        "OsUpdatePreconditionFailed"
    );
    assert_eq!(
        refusal_code(rig.propose(json!({ "step": "retry", "version": "202611999999" }))),
        "OsUpdatePreconditionFailed"
    );
    assert!(matches!(
        rig.propose(json!({ "step": "retry" })),
        Err(CallError::Invalid(_))
    ));
    assert!(matches!(
        rig.propose(json!({ "step": "stage", "version": "202611050000" })),
        Err(CallError::Invalid(_))
    ));

    // 4) Staged update in inactive slot blocks both `stage` and `rollback` (cannot guarantee previousVersion).
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        Some("202611080000"),
        true,
        json!({}),
    ));
    assert_eq!(
        refusal_code(rig.propose(json!({ "step": "stage" }))),
        "OsUpdatePreconditionFailed"
    );
    assert_eq!(
        refusal_code(rig.propose(json!({ "step": "rollback" }))),
        "OsUpdatePreconditionFailed"
    );

    // 5) pendingVersion == currentVersion or previousVersion == currentVersion are refused.
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202611010000"),
        Some("202611010000"),
        true,
        json!({}),
    ));
    assert_eq!(
        refusal_code(rig.propose(json!({ "step": "reboot" }))),
        "OsUpdatePreconditionFailed"
    );
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202611010000"),
        None,
        false,
        json!({}),
    ));
    assert_eq!(
        refusal_code(rig.propose(json!({ "step": "rollback" }))),
        "OsUpdatePreconditionFailed"
    );

    // 6) Caller-supplied bogus kernel-filled fields are stripped and replaced with live values.
    let staged = rig
        .propose(json!({
            "step": "stage",
            "currentVersion": "spoofed-ver",
            "targetVersion": "spoofed-target",
        }))
        .expect("stage proposal");
    assert_eq!(staged["args"]["currentVersion"], json!("202611010000"));
    assert!(staged["args"].get("targetVersion").is_none());
    assert!(ActionKind::OsUpdateApply.erases(&staged["args"]));
    assert!(ActionKind::OsUpdateApply.needs_passkey(&staged["args"]));

    // 7) Direct call without an active ActionGrant is refused before touching incus-osd.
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
fn os_update_ssh_only_approval_is_rejected_for_all_steps_and_passkey_succeeds() {
    let rig = Rig::new();
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        None,
        false,
        json!({ "202611050000": "instance secret-proj/secret-vm is not running" }),
    ));

    // Stage: SSH rejected, passkey succeeds.
    let stage_prop = rig.propose(json!({ "step": "stage" })).expect("stage");
    assert!(ActionKind::OsUpdateApply.needs_passkey(&stage_prop["args"]));
    assert!(ActionKind::OsUpdateApply.erases(&stage_prop["args"]));
    assert!(
        rig.approve_ssh(&stage_prop).is_err(),
        "SSH-only approval must be rejected for stage"
    );
    assert!(rig.fake.os_update_calls().is_empty());

    // Retry: SSH rejected.
    let retry_prop = rig
        .propose(json!({ "step": "retry", "version": "202611050000" }))
        .expect("retry");
    assert!(ActionKind::OsUpdateApply.needs_passkey(&retry_prop["args"]));
    assert!(ActionKind::OsUpdateApply.erases(&retry_prop["args"]));
    assert!(
        rig.approve_ssh(&retry_prop).is_err(),
        "SSH-only approval must be rejected for retry"
    );

    // Rollback: SSH rejected.
    let rollback_prop = rig
        .propose(json!({ "step": "rollback" }))
        .expect("rollback");
    assert!(ActionKind::OsUpdateApply.needs_passkey(&rollback_prop["args"]));
    assert!(ActionKind::OsUpdateApply.erases(&rollback_prop["args"]));
    assert!(
        rig.approve_ssh(&rollback_prop).is_err(),
        "SSH-only approval must be rejected for rollback"
    );

    // Reboot: SSH rejected, passkey succeeds.
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        Some("202611080000"),
        true,
        json!({}),
    ));
    let reboot_prop = rig.propose(json!({ "step": "reboot" })).expect("reboot");
    assert!(ActionKind::OsUpdateApply.needs_passkey(&reboot_prop["args"]));
    assert!(ActionKind::OsUpdateApply.erases(&reboot_prop["args"]));
    assert!(
        rig.approve_ssh(&reboot_prop).is_err(),
        "SSH-only approval must be rejected for reboot"
    );
    assert!(
        rig.fake.os_update_calls().is_empty(),
        "no POST may run on SSH-only approval"
    );

    let reboot_out = rig
        .approve_passkey(&reboot_prop)
        .expect("passkey approval succeeds");
    assert_eq!(reboot_out["step"], json!("reboot"));
    assert_eq!(reboot_out["nextBootVersion"], json!("newest"));
    assert_eq!(reboot_out["rebootInitiated"], json!(true));
    assert_eq!(
        rig.fake.os_update_calls(),
        vec![OsUpdateCall {
            endpoint: SYSTEM_REBOOT_PATH.to_string(),
            body: json!({ "next_boot_version": "newest" }),
        }]
    );
}

#[test]
fn os_update_approved_stage_and_retry_preserve_cache_history_and_prevent_stale_regression() {
    let rig = Rig::new();
    // Seed published cache with an earlier sampler reading carrying historical timestamps.
    let mut earlier = OsUpdate::unknown(NOW - 60_000);
    earlier.known = true;
    earlier.version = Some("202611010000".to_string());
    earlier.last_success_at = Some(NOW - 60_000);
    earlier.last_updated_version = Some("202611010000".to_string());
    earlier.last_updated_at = Some(NOW - 3_600_000);
    rig.published.publish(earlier.clone());

    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        None,
        false,
        json!({ "202611050000": "address 192.0.2.55 is missing" }),
    ));
    rig.fake.set_os_update_after_check(os_update_doc(
        "202611010000",
        Some("202610150000"),
        Some("202611080000"),
        true,
        json!({ "202611050000": "address 192.0.2.55 is missing" }),
    ));

    // 1) Approved stage -> POST :check {"os_only": true}, cache refreshed & history preserved.
    let stage_prop = rig
        .propose(json!({ "step": "stage" }))
        .expect("stage proposed");
    let stage_out = rig.approve_passkey(&stage_prop).expect("stage approved");
    assert_eq!(stage_out["step"], json!("stage"));
    assert_eq!(stage_out["currentVersion"], json!("202611010000"));
    assert_eq!(stage_out["targetVersion"], json!("202611080000"));
    assert_eq!(stage_out["rebootInitiated"], json!(false));
    assert_eq!(stage_out["nextBootVersion"], Value::Null);
    assert_eq!(stage_out["state"]["needsReboot"], json!(true));
    assert_eq!(stage_out["state"]["pendingVersion"], json!("202611080000"));
    assert_eq!(
        stage_out["state"]["failedVersions"],
        json!(["202611050000"])
    );
    assert!(
        !serde_json::to_string(&stage_out)
            .unwrap()
            .contains("192.0.2.55"),
        "raw IP must never leak in os_update_apply result"
    );

    // Historical timestamps survived the live refresh.
    let cached = rig.read_cached_os_update();
    assert_eq!(cached["pendingVersion"], json!("202611080000"));
    assert_eq!(cached["lastUpdatedVersion"], json!("202611010000"));
    assert_eq!(cached["lastUpdatedAt"], json!(NOW - 3_600_000));
    assert_eq!(cached["lastSuccessAt"], json!(NOW));

    // A stale 5s sampler tick (older OR equal as_of) must NOT overwrite the fresher live reading.
    rig.published.publish(earlier.clone());
    let mut same_ts_stale = earlier.clone();
    same_ts_stale.as_of = NOW;
    rig.published.publish(same_ts_stale);
    let still_fresh = rig.read_cached_os_update();
    assert_eq!(still_fresh["pendingVersion"], json!("202611080000"));
    assert_eq!(still_fresh["needsReboot"], json!(true));

    // A strictly newer sampler read DOES advance the cache while keeping historical timestamps.
    let mut newer = OsUpdate::unknown(NOW + 300_000);
    newer.known = true;
    newer.version = Some("202611010000".to_string());
    newer.pending_version = Some("202611080000".to_string());
    newer.needs_reboot = Some(true);
    rig.published.publish(newer);
    let advanced = rig.read_cached_os_update();
    assert_eq!(advanced["asOf"], json!(NOW + 300_000));
    assert_eq!(advanced["lastUpdatedVersion"], json!("202611010000"));
    assert_eq!(advanced["lastSuccessAt"], json!(NOW));

    // 2) Approved retry -> POST :retry {"version": "202611050000"}, cache refreshed with failedVersions cleared.
    rig.set_now(NOW + 301_000);
    let retry_prop = rig
        .propose(json!({ "step": "retry", "version": "202611050000" }))
        .expect("retry proposed");
    let retry_out = rig.approve_passkey(&retry_prop).expect("retry approved");
    assert_eq!(retry_out["step"], json!("retry"));
    assert_eq!(retry_out["targetVersion"], json!("202611050000"));
    assert_eq!(retry_out["rebootInitiated"], json!(false));
    assert_eq!(retry_out["state"]["failedVersions"], Value::Null);
    assert_eq!(rig.read_cached_os_update()["failedVersions"], Value::Null);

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
fn os_update_approved_rollback_sends_oldest_when_slot_is_clean() {
    let rig = Rig::new();
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        None,
        false,
        json!({}),
    ));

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
    let rollback_out = rig
        .approve_passkey(&rollback_prop)
        .expect("rollback approved");
    assert_eq!(rollback_out["step"], json!("rollback"));
    assert_eq!(rollback_out["targetVersion"], json!("202610150000"));
    assert_eq!(rollback_out["nextBootVersion"], json!("oldest"));
    assert_eq!(rollback_out["rebootInitiated"], json!(true));
    assert_eq!(
        rig.fake.os_update_calls(),
        vec![OsUpdateCall {
            endpoint: SYSTEM_REBOOT_PATH.to_string(),
            body: json!({ "next_boot_version": "oldest" }),
        }]
    );
}

#[test]
fn os_update_drift_between_propose_and_approve_refuses_without_issuing_post() {
    let rig = Rig::new();
    // Clean slot: propose stage, rollback, and retry.
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        None,
        false,
        json!({ "202611050000": "health check failed" }),
    ));
    let stage_prop = rig.propose(json!({ "step": "stage" })).expect("stage");
    let rollback_prop = rig
        .propose(json!({ "step": "rollback" }))
        .expect("rollback");
    let retry_prop = rig
        .propose(json!({ "step": "retry", "version": "202611050000" }))
        .expect("retry");

    // Staged update lands between propose and approve -> both `stage` AND `rollback` now drift!
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        Some("202611080000"),
        true,
        json!({ "202611050000": "health check failed" }),
    ));
    let reboot_prop = rig.propose(json!({ "step": "reboot" })).expect("reboot");

    assert_eq!(
        refusal_code(rig.approve_passkey(&stage_prop)),
        "OsUpdateDrifted"
    );
    assert_eq!(
        refusal_code(rig.approve_passkey(&rollback_prop)),
        "OsUpdateDrifted"
    );

    // Pending version changes -> reboot drifts.
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        Some("202611090000"),
        true,
        json!({}),
    ));
    assert_eq!(
        refusal_code(rig.approve_passkey(&reboot_prop)),
        "OsUpdateDrifted"
    );
    // Failed version cleared externally -> retry drifts.
    assert_eq!(
        refusal_code(rig.approve_passkey(&retry_prop)),
        "OsUpdateDrifted"
    );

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
    assert_eq!(refusal_code(rig.approve_passkey(&prop)), "OsUpdateFailed");
    assert_eq!(rig.fake.os_update_calls().len(), 1);
}
