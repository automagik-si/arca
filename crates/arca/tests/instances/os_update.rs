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
use arca_incus::{FakeIncus, FakeState, IncusOsUpdate, OsUpdateCall};
use arca_kernel::canon::Digest;
use arca_kernel::identity::NodeKey;
use arca_mcp::{CallError, Caller, ToolHandler};
use arca_metrics::OsUpdate;
use arca_providers::incus::{Family, IncusProvider};
use arca_reconcile::PluginSet;
use common::{HOST, NAMESPACE, Scratch, SkKey, approve_statement, verifier_with_passkeys};
use serde_json::{Value, json};

pub(crate) const NOW: u64 = 1_793_527_200_000;
static SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) struct Rig {
    pub(crate) dir: PathBuf,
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
        Self::with_projects(vec!["arcak-svc"])
    }

    fn with_projects(projects: Vec<&str>) -> Rig {
        Self::build(projects, |_, _, _| None)
    }

    /// A node whose OS brings its own update step. `os2` gets the state directory, the clock and the published cell.
    pub(crate) fn build(
        projects: Vec<&str>,
        os2: impl FnOnce(&std::path::Path, Clock, OsUpdatePublished) -> Option<Arc<dyn IncusOsUpdate>>,
    ) -> Rig {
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
        let cfg = Self::node_config(&dir, fake.socket(), &projects);
        let scratch = Scratch::new("osupdate-owner");
        let ssh_key = SkKey::from_seed(11);
        let passkey = SoftPasskey::from_seed(17);
        let passkeys_file = format!("{}\n", passkey.line(NAMESPACE));
        let plugins = PluginSet::new();
        let provider_socket = fake.socket().to_path_buf();
        let secrets = dir.join("secrets");
        let provider_projects: Vec<String> = projects.iter().map(|p| (*p).to_string()).collect();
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
                                projects: provider_projects,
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
        let clock_ms = Arc::clone(&now_ms);
        let os2 = os2(
            &dir,
            Arc::new(move || clock_ms.load(Ordering::SeqCst)),
            published.clone(),
        );
        let (handlers, executor) = Self::build_handlers(
            Arc::clone(&kernel),
            Arc::clone(&now_ms),
            cfg,
            published.clone(),
            os2,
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

    fn node_config(
        dir: &std::path::Path,
        socket: &std::path::Path,
        projects: &[&str],
    ) -> Arc<NodeConfig> {
        let cfg: NodeConfig = serde_json::from_value(json!({
            "stateDir": dir,
            "incus": {"socket": socket},
            "listen": {"unix": dir.join("arca.sock")},
            "tokens": {"hashDir": dir.join("tokens")},
            "kernel": {"projects": projects, "droiddProjects": ["other"]},
        }))
        .expect("config");
        Arc::new(cfg)
    }

    fn build_handlers(
        kernel: Arc<Mutex<Kernel>>,
        now_ms: Arc<AtomicU64>,
        cfg: Arc<NodeConfig>,
        published: OsUpdatePublished,
        os2: Option<Arc<dyn IncusOsUpdate>>,
    ) -> (HashMap<&'static str, Arc<dyn ToolHandler>>, ActionExecutor) {
        let clock: Clock = Arc::new(move || now_ms.load(Ordering::SeqCst));
        let handlers: HashMap<&'static str, Arc<dyn ToolHandler>> = plan_handlers_with_os_update(
            kernel,
            clock,
            None,
            None,
            None,
            None,
            ActionSlot::default(),
            Some(cfg),
            Arc::new(arca::image_version::VersionLookup::ghcr()),
            Some(published),
            os2,
        )
        .into_iter()
        .collect();
        let executor = ActionExecutor::new(
            handlers
                .iter()
                .map(|(verb, handler)| (*verb, Arc::clone(handler))),
        );
        (handlers, executor)
    }

    /// Rebuilds the node's tool handlers in watch-only mode (`kernel.projects = []`), keeping the same `Kernel`
    /// (including any retained proposals) and the same `FakeIncus` socket.
    fn switch_to_watch_only(&mut self) {
        let cfg = Self::node_config(&self.dir, self.fake.socket(), &[]);
        let (handlers, executor) = Self::build_handlers(
            Arc::clone(&self.kernel),
            Arc::clone(&self.now_ms),
            cfg,
            self.published.clone(),
            None,
        );
        self.handlers = handlers;
        self.executor = executor;
    }

    pub(crate) fn now(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }

    pub(crate) fn set_now(&self, ts: u64) {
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

    pub(crate) fn propose(&self, args: Value) -> Result<Value, CallError> {
        self.propose_as(Scope::Viewer, args)
    }

    pub(crate) fn propose_as(&self, scope: Scope, args: Value) -> Result<Value, CallError> {
        self.call_as(
            scope,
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
    pub(crate) fn approve_passkey(&self, proposal: &Value) -> Result<Value, CallError> {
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

    pub(crate) fn read_cached_os_update(&self) -> Value {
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

pub(crate) fn refusal_code(result: Result<Value, CallError>) -> String {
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
        "good_version": previous.unwrap_or(current),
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

    // 2) Malformed / empty update document `{}` or wrong-typed slot fields fail closed even with `/os/1.0` present.
    rig.fake.set_os_document(json!({
        "environment": { "os_name": "Arca OS", "os_version": "202611010000" }
    }));
    let mut bad_needs_reboot =
        os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
    bad_needs_reboot["state"]["needs_reboot"] = json!("true");
    let mut bad_pending =
        os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
    bad_pending["state"]["health"]["pending_version"] = json!(123);
    let mut bad_previous =
        os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
    bad_previous["state"]["health"]["previous_version"] = json!(456);
    let mut bad_failed_arr =
        os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
    bad_failed_arr["state"]["health"]["failed_versions"] = json!(["202611050000"]);
    let mut bad_failed_key =
        os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
    bad_failed_key["state"]["health"]["failed_versions"] = json!({ "bad version": "err" });
    let mut bad_bake = os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
    bad_bake["state"]["health"]["bake"] = json!(true);
    let mut bad_health =
        os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
    bad_health["state"]["health"] = json!("ok");
    for malformed in [
        json!({}),
        json!({ "state": {} }),
        json!({ "config": {} }),
        bad_needs_reboot,
        bad_pending,
        bad_previous,
        bad_failed_arr,
        bad_failed_key,
        bad_bake,
        bad_health,
    ] {
        rig.fake.set_os_update(malformed);
        assert_eq!(
            refusal_code(rig.propose(json!({ "step": "stage" }))),
            "OsUpdateUnavailable",
            "empty/malformed/wrong-typed update doc must fail closed"
        );
        assert_eq!(
            refusal_code(rig.propose(json!({ "step": "rollback" }))),
            "OsUpdateUnavailable",
            "empty/malformed/wrong-typed update doc must fail closed for rollback"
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

    // Rollback: SSH rejected (requires clean slot with no failedVersions).
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        None,
        false,
        json!({}),
    ));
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

    let mut before_stage = os_update_doc(
        "202611010000",
        Some("202610150000"),
        None,
        false,
        json!({ "202611050000": "address 192.0.2.55 is missing" }),
    );
    before_stage["state"]["last_check"] = json!("2026-11-01T09:59:00Z");
    before_stage["state"]["health"]["last_result"] =
        json!("Needs you: instance secret-proj/secret-vm is not running on 192.0.2.55");
    before_stage["state"]["health"]["last_reason"] =
        json!("3 health checks failed, last: address 192.0.2.55 is missing");
    rig.fake.set_os_update(before_stage);

    let mut after_stage = os_update_doc(
        "202611010000",
        Some("202610150000"),
        Some("202611080000"),
        true,
        json!({ "202611050000": "address 192.0.2.55 is missing" }),
    );
    // Advance last_check to 10:00:00Z (= NOW) so the asynchronous check is confirmed settled.
    after_stage["state"]["last_check"] = json!("2026-11-01T10:00:00Z");
    after_stage["state"]["health"]["last_result"] =
        json!("Needs you: instance secret-proj/secret-vm is not running on 192.0.2.55");
    after_stage["state"]["health"]["last_reason"] =
        json!("3 health checks failed, last: address 192.0.2.55 is missing");
    rig.fake.set_os_update_after_check(after_stage);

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
    assert_eq!(stage_out["state"]["lastResult"], json!("needs_owner"));
    assert_eq!(stage_out["state"]["lastReason"], json!("network"));
    let stage_text = serde_json::to_string(&stage_out).unwrap();
    assert!(
        !stage_text.contains("192.0.2.55") && !stage_text.contains("secret-proj/secret-vm"),
        "raw IP or instance name must never leak in os_update_apply result: {stage_text}"
    );

    // Historical timestamps survived the live refresh.
    let cached = rig.read_cached_os_update();
    assert_eq!(cached["pendingVersion"], json!("202611080000"));
    assert_eq!(cached["lastUpdatedVersion"], json!("202611010000"));
    assert_eq!(cached["lastUpdatedAt"], json!(NOW - 3_600_000));
    assert_eq!(cached["lastSuccessAt"], json!(NOW));
    let cached_text = serde_json::to_string(&cached).unwrap();
    assert!(
        !cached_text.contains("192.0.2.55") && !cached_text.contains("secret-proj/secret-vm"),
        "raw IP or instance name must never leak in cached os_update: {cached_text}"
    );

    // Stale sampler ticks (known OR unknown, older OR equal as_of) must NOT overwrite the fresher live reading.
    rig.published.publish(earlier.clone());
    let mut same_ts_stale = earlier.clone();
    same_ts_stale.as_of = NOW;
    rig.published.publish(same_ts_stale);
    rig.published.publish(OsUpdate::unknown(NOW - 1));
    rig.published.publish(OsUpdate::unknown(NOW));
    let still_fresh = rig.read_cached_os_update();
    assert_eq!(still_fresh["known"], json!(true));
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
    // Clean slot: propose stage and rollback.
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        None,
        false,
        json!({}),
    ));
    let stage_prop = rig.propose(json!({ "step": "stage" })).expect("stage");
    let rollback_prop = rig
        .propose(json!({ "step": "rollback" }))
        .expect("rollback");

    // Failed version present: propose retry.
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        None,
        false,
        json!({ "202611050000": "health check failed" }),
    ));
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
fn os_update_post_failure_reports_os_update_failed_and_redacts_daemon_body() {
    let rig = Rig::new();
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        Some("202611080000"),
        true,
        json!({}),
    ));
    rig.fake.fail_os_system_reboot(
        500,
        "boot entry locked on 192.0.2.55 for instance secret-proj/secret-vm",
    );

    let prop = rig.propose(json!({ "step": "reboot" })).expect("reboot");
    let err = rig.approve_passkey(&prop).expect_err("reboot must fail");
    match err {
        CallError::Refused { code, message } => {
            assert_eq!(code, "OsUpdateFailed");
            assert!(
                message.contains("HTTP 500"),
                "expected safe HTTP status in message: {message}"
            );
            assert!(
                !message.contains("192.0.2.55")
                    && !message.contains("secret-proj/secret-vm")
                    && !message.contains("boot entry locked"),
                "raw daemon error text must never leak: {message}"
            );
        }
        other => panic!("expected OsUpdateFailed refusal, got {other:?}"),
    }
    assert_eq!(rig.fake.os_update_calls().len(), 1);
}

#[test]
fn os_update_watch_only_mode_refuses_proposals_and_retained_approvals_with_zero_posts() {
    let mut rig = Rig::new();
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        None,
        false,
        json!({}),
    ));

    // Propose while changes are enabled, retaining the proposal in the kernel.
    let retained_stage = rig.propose(json!({ "step": "stage" })).expect("stage");
    let retained_rollback = rig
        .propose(json!({ "step": "rollback" }))
        .expect("rollback");

    // Switch the node into watch-only mode (`kernel.projects = []`).
    rig.switch_to_watch_only();

    // New proposals are refused with ONLY_LOOKS_NOTE.
    for args in [json!({ "step": "stage" }), json!({ "step": "rollback" })] {
        match rig.propose(args) {
            Err(CallError::Refused { message, .. }) => {
                assert!(
                    message.contains(arca_mcp::jsonrpc::ONLY_LOOKS_NOTE),
                    "expected watch-only refusal, got: {message}"
                );
            }
            other => panic!("expected watch-only refusal, got {other:?}"),
        }
    }

    // Approving & executing the retained proposals with a real passkey is ALSO refused with zero POSTs.
    for retained in [&retained_stage, &retained_rollback] {
        match rig.approve_passkey(retained) {
            Err(CallError::Refused { message, .. }) => {
                assert!(
                    message.contains(arca_mcp::jsonrpc::ONLY_LOOKS_NOTE),
                    "expected watch-only refusal for retained proposal, got: {message}"
                );
            }
            other => panic!("expected watch-only refusal for retained proposal, got {other:?}"),
        }
    }
    assert!(
        rig.fake.os_update_calls().is_empty(),
        "watch-only mode must issue zero OTA POSTs"
    );
}

#[test]
fn os_update_async_check_in_flight_blocks_rollback_and_overlapping_stage_until_settled() {
    let rig = Rig::new();
    // Do NOT configure `after_check`: fake `:check` returns HTTP 200 immediately without advancing `last_check`,
    // modeling real asynchronous `incus-osd` check queueing.
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        None,
        false,
        json!({}),
    ));

    let stage_prop = rig.propose(json!({ "step": "stage" })).expect("stage");
    let pre_rollback_prop = rig
        .propose(json!({ "step": "rollback" }))
        .expect("rollback proposed before stage");

    // Approve stage: POST :check returns 200 immediately, last_check has NOT advanced yet.
    rig.approve_passkey(&stage_prop).expect("stage accepted");
    assert_eq!(rig.fake.os_update_calls().len(), 1);

    // Follow-up rollback proposal, overlapping stage proposal, AND pre-approved rollback execution are ALL refused!
    assert_eq!(
        refusal_code(rig.propose(json!({ "step": "rollback" }))),
        "OsUpdateInProgress"
    );
    assert_eq!(
        refusal_code(rig.propose(json!({ "step": "stage" }))),
        "OsUpdateInProgress"
    );
    assert_eq!(
        refusal_code(rig.approve_passkey(&pre_rollback_prop)),
        "OsUpdateInProgress"
    );
    assert_eq!(
        rig.fake.os_update_calls().len(),
        1,
        "no :reboot POST may run while async :check is in flight"
    );

    // Active, missing, blank, or unrecognized `state.status` all fail closed even after `last_check` advances
    // (because `incus-osd` advances `last_check` when a check starts, before it finishes).
    for unsettled_status in [
        None,
        Some(""),
        Some("   "),
        Some("Checking for OS updates"),
        Some("Unrecognized transitional status"),
    ] {
        let mut unsettled =
            os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
        unsettled["state"]["last_check"] = json!("2026-11-01T10:05:00Z");
        match unsettled_status {
            Some(s) => {
                unsettled["state"]["status"] = json!(s);
            }
            None => {
                unsettled["state"].as_object_mut().unwrap().remove("status");
            }
        }
        rig.fake.set_os_update(unsettled);
        assert_eq!(
            refusal_code(rig.propose(json!({ "step": "rollback" }))),
            "OsUpdateInProgress",
            "unsettled status {unsettled_status:?} must not clear in-flight check"
        );
    }

    // Once `last_check` strictly advances AND `status` is a recognized terminal/idle status, rollback is allowed.
    let mut settled = os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
    settled["state"]["last_check"] = json!("2026-11-01T10:05:00Z");
    settled["state"]["status"] = json!("OS update check completed");
    rig.fake.set_os_update(settled);

    let clean_rollback = rig
        .propose(json!({ "step": "rollback" }))
        .expect("rollback after settlement");
    let out = rig
        .approve_passkey(&clean_rollback)
        .expect("rollback succeeds once settled");
    assert_eq!(out["nextBootVersion"], json!("oldest"));
}

#[test]
fn os_update_ambiguous_post_error_retains_in_flight_block_against_rollback() {
    // 1) Uncertain delivery (500) on POST :check retains the in-flight reservation so rollback stays refused
    //    until incus-osd advances last_check into a settled status.
    let rig = Rig::new();
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        None,
        false,
        json!({}),
    ));
    rig.fake
        .fail_os_update_check(500, "timeout after queueing check on 192.0.2.55");

    let stage_prop = rig.propose(json!({ "step": "stage" })).expect("stage");
    let rollback_prop = rig
        .propose(json!({ "step": "rollback" }))
        .expect("rollback proposed before failed stage");

    assert_eq!(
        refusal_code(rig.approve_passkey(&stage_prop)),
        "OsUpdateFailed"
    );
    // Subsequent rollback proposal AND retained rollback approval are blocked by the retained flight!
    assert_eq!(
        refusal_code(rig.propose(json!({ "step": "rollback" }))),
        "OsUpdateInProgress"
    );
    assert_eq!(
        refusal_code(rig.approve_passkey(&rollback_prop)),
        "OsUpdateInProgress"
    );
    assert_eq!(
        rig.fake.os_update_calls().len(),
        1,
        "no :reboot POST may run after ambiguous :check failure"
    );

    // Once incus-osd advances last_check with a settled status, rollback unblocks.
    let mut settled = os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
    settled["state"]["last_check"] = json!("2026-11-01T10:05:00Z");
    rig.fake.set_os_update(settled);
    assert!(rig.propose(json!({ "step": "rollback" })).is_ok());

    // 2) Deterministic pre-queue refusal (400) clears the flight reservation so the node is not wedged.
    let rig400 = Rig::new();
    rig400.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        None,
        false,
        json!({}),
    ));
    rig400.fake.fail_os_update_check(400, "invalid request");
    let stage400 = rig400.propose(json!({ "step": "stage" })).expect("stage");
    assert_eq!(
        refusal_code(rig400.approve_passkey(&stage400)),
        "OsUpdateFailed"
    );
    assert!(
        rig400.propose(json!({ "step": "rollback" })).is_ok(),
        "deterministic 4xx should clear flight reservation"
    );
}

#[test]
fn os_update_rollback_refuses_ambiguous_or_failed_staged_boot_slots() {
    let rig = Rig::new();

    // 1) Failed-staged-boot scenario: `previousVersion` is still populated, but `failedVersions` is non-empty
    //    (failed version C may occupy the inactive slot, causing `oldest` to skip C and boot running version B).
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        None,
        false,
        json!({ "202611080000": "health check failed" }),
    ));
    assert_eq!(
        refusal_code(rig.propose(json!({ "step": "rollback" }))),
        "OsUpdatePreconditionFailed"
    );

    // 2) Active or post-rollback `bake` present -> refused.
    let mut baking = os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
    baking["state"]["health"]["bake"] = json!({
        "version": "202611010000",
        "previous": "202610150000",
        "rollback": true,
        "boots": 1,
        "passes": 1,
        "strikes": 0,
    });
    rig.fake.set_os_update(baking);
    assert_eq!(
        refusal_code(rig.propose(json!({ "step": "rollback" }))),
        "OsUpdatePreconditionFailed"
    );

    // 2b) Non-null empty or malformed `health.bake` (`{}` or `{"started": "invalid"}`) must fail closed
    //     rather than disappearing into `None` and permitting rollback.
    for bad_bake in [
        json!({}),
        json!({ "started": "invalid" }),
        json!({ "unknown": 1 }),
    ] {
        let mut doc = os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
        doc["state"]["health"]["bake"] = bad_bake;
        rig.fake.set_os_update(doc);
        assert_eq!(
            refusal_code(rig.propose(json!({ "step": "rollback" }))),
            "OsUpdateUnavailable"
        );
    }

    // 3) `goodVersion` present and differs from `previousVersion` (e.g. `goodVersion == current` after B blessed or
    //    after a failed C boot rolled back to B while `previousVersion` still records A) -> refused.
    let mut good_differs =
        os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
    good_differs["state"]["health"]["good_version"] = json!("202611010000");
    rig.fake.set_os_update(good_differs);
    assert_eq!(
        refusal_code(rig.propose(json!({ "step": "rollback" }))),
        "OsUpdatePreconditionFailed"
    );

    // 3b) Non-plain / canary `good_version` fails closed without echoing canary text.
    let mut canary_good =
        os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
    canary_good["state"]["health"]["good_version"] =
        json!("202610150000 on 192.0.2.55 secret-proj/secret-vm");
    rig.fake.set_os_update(canary_good);
    match rig.propose(json!({ "step": "rollback" })) {
        Err(CallError::Refused { code, message }) => {
            assert_eq!(code, "OsUpdateUnavailable");
            assert!(
                !message.contains("192.0.2.55") && !message.contains("secret-proj/secret-vm"),
                "canary text in good_version must never leak: {message}"
            );
        }
        other => panic!("expected OsUpdateUnavailable refusal, got {other:?}"),
    }

    // 4) `last_result` reports `rolled_back` -> refused even without `good_version`.
    let mut rolled_back =
        os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
    rolled_back["state"]["health"]
        .as_object_mut()
        .unwrap()
        .remove("good_version");
    rolled_back["state"]["health"]["last_result"] =
        json!("Rolled back to 202611010000; it is healthy");
    rig.fake.set_os_update(rolled_back);
    assert_eq!(
        refusal_code(rig.propose(json!({ "step": "rollback" }))),
        "OsUpdatePreconditionFailed"
    );

    // 5) Drift to failedVersions between propose and approve also refuses without POSTing.
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        None,
        false,
        json!({}),
    ));
    let prop = rig
        .propose(json!({ "step": "rollback" }))
        .expect("clean rollback proposed");
    rig.fake.set_os_update(os_update_doc(
        "202611010000",
        Some("202610150000"),
        None,
        false,
        json!({ "202611080000": "boot marked bad" }),
    ));
    assert_eq!(refusal_code(rig.approve_passkey(&prop)), "OsUpdateDrifted");
    assert!(rig.fake.os_update_calls().is_empty());
}

#[test]
fn os_update_reboot_disclosure_copy_covers_immediate_and_restart_window_reboots() {
    let stage_args = json!({ "step": "stage", "currentVersion": "202611010000" });
    let retry_args = json!({
        "step": "retry",
        "version": "202611050000",
        "currentVersion": "202611010000",
        "targetVersion": "202611050000",
    });

    for (label, args) in [("stage", &stage_args), ("retry", &retry_args)] {
        let details = ActionKind::OsUpdateApply.details(args);
        let effect = details
            .iter()
            .find(|d| d.label == "Effect")
            .map(|d| d.value.as_str())
            .expect("Effect row");
        assert!(
            effect.contains("restart window")
                && effect.contains("without a separate reboot approval"),
            "{label} Effect must disclose restart-window and automatic reboots: {effect}"
        );
        assert!(
            !effect.contains("waits for a separate reboot approval"),
            "{label} Effect must never promise waiting for a separate reboot approval: {effect}"
        );
        let undo = arca::os_update::undo_words_for(args);
        assert!(
            undo.contains("restart window"),
            "{label} undo_words_for must disclose restart-window reboots: {undo}"
        );
        assert!(
            !undo.contains("nothing changes until a separate reboot is approved"),
            "{label} undo_words_for must never promise no reboot without separate approval: {undo}"
        );
    }

    let generic_undo = ActionKind::OsUpdateApply.undo_words();
    assert!(
        generic_undo.contains("restart window"),
        "generic ActionKind::OsUpdateApply.undo_words must disclose restart-window reboots: {generic_undo}"
    );
}

#[test]
fn os_update_records_post_time_clock_and_allows_never_checked_zero_time_sentinel() {
    use arca::os_update::{OsUpdateApply, OsUpdateFlight, enrich_proposal};
    use arca_incus::{IncusError, IncusOsUpdate, NextBootVersion};

    struct AdvancingClockClient {
        doc: Mutex<Value>,
        clock: Arc<AtomicU64>,
        advance_on_first_get_ms: AtomicU64,
    }

    impl IncusOsUpdate for AdvancingClockClient {
        fn get_os(&self) -> Result<Value, IncusError> {
            Err(IncusError::Status {
                code: 404,
                message: "not found".to_string(),
            })
        }

        fn get_update(&self) -> Result<Value, IncusError> {
            let delta = self.advance_on_first_get_ms.swap(0, Ordering::SeqCst);
            if delta > 0 {
                // Advance clock AFTER `OsUpdateApply::call`'s initial `now = (self.clock)()` and during the
                // pre-POST live GET, BEFORE `self.in_flight.record(pre_check_at, (self.clock)())`.
                self.clock.fetch_add(delta, Ordering::SeqCst);
            }
            Ok(self.doc.lock().unwrap().clone())
        }

        fn check_os_only(&self) -> Result<(), IncusError> {
            Ok(())
        }

        fn retry_version(&self, _version: &str) -> Result<(), IncusError> {
            Ok(())
        }

        fn reboot(&self, _next: NextBootVersion) -> Result<(), IncusError> {
            Ok(())
        }
    }

    let rig = Rig::new();
    // Never-checked node emitting Go's exact zero-time sentinel `0001-01-01T00:00:00Z`.
    let mut never_checked =
        os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
    never_checked["state"]["last_check"] = json!("0001-01-01T00:00:00Z");
    never_checked["state"]["status"] = json!("Automatic updates are off");
    rig.fake.set_os_update(never_checked.clone());

    // Propose initial manual `stage` through the real `action_propose` handler on the zero-time sentinel.
    let prop = rig
        .propose(json!({ "step": "stage" }))
        .expect("never-checked node may propose stage");
    assert_eq!(prop["args"]["currentVersion"], json!("202611010000"));

    // Now execute `OsUpdateApply` against `AdvancingClockClient` where the clock starts at T0 = 10:00:00Z (NOW)
    // and advances by +10s to T1 = 10:00:10Z between the pre-POST live GET and the POST `record()` call.
    let clock_ms = Arc::new(AtomicU64::new(NOW));
    let clock_ref = Arc::clone(&clock_ms);
    let clock: Clock = Arc::new(move || clock_ref.load(Ordering::SeqCst));
    let flight = OsUpdateFlight::default();
    let client = Arc::new(AdvancingClockClient {
        doc: Mutex::new(never_checked),
        clock: Arc::clone(&clock_ms),
        advance_on_first_get_ms: AtomicU64::new(10_000),
    });
    let apply_handler: Arc<dyn ToolHandler> = Arc::new(OsUpdateApply {
        kernel: Arc::clone(&rig.kernel),
        clock,
        client: Some(client.clone()),
        published: Some(rig.published.clone()),
        apply_lock: Arc::new(Mutex::new(())),
        in_flight: flight.clone(),
        watch_only: false,
    });
    let executor = ActionExecutor::new([("os_update_apply", apply_handler)]);

    let (id, statement) = rig.statement_for(&prop);
    let proof = rig
        .passkey
        .assert(&Assert::over(NAMESPACE, statement.as_bytes()));
    let approval = passkey_approval(&statement, &proof);
    arca::handlers::run_approved_action(
        &rig.kernel,
        &executor,
        &json!({ "plan": id, "approval": approval }),
        NOW,
    )
    .expect("approved stage runs with advancing clock");

    // An unrelated check completing at T0 + 5s (10:00:05Z — AFTER the pre-POST GET start T0, but BEFORE
    // POST-time `requested_at_ms` T1 = 10:00:10Z) MUST NOT clear the newly recorded flight.
    let mut mid_interval =
        os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
    mid_interval["state"]["last_check"] = json!("2026-11-01T10:00:05Z");
    *client.doc.lock().unwrap() = mid_interval;
    assert_eq!(
        refusal_code(enrich_proposal(
            client.as_ref(),
            &json!({ "step": "rollback" }),
            NOW + 12_000,
            &flight
        )),
        "OsUpdateInProgress",
        "check completing between pre-POST GET (T0) and POST record() (T1) must NOT clear flight"
    );

    // Once incus-osd reports a settled check at T1 (10:00:10Z >= requested_at_ms), the flight clears.
    let mut at_post_time =
        os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
    at_post_time["state"]["last_check"] = json!("2026-11-01T10:00:10Z");
    *client.doc.lock().unwrap() = at_post_time;
    enrich_proposal(
        client.as_ref(),
        &json!({ "step": "rollback" }),
        NOW + 15_000,
        &flight,
    )
    .expect("check at >= POST-time requested_at_ms clears flight");
}

#[test]
fn os_update_existing_baseline_enforces_post_time_clock_and_rejects_intermediate_fullcheck_statuses()
 {
    use arca::os_update::{OsUpdateApply, OsUpdateFlight, enrich_proposal};
    use arca_incus::{IncusError, IncusOsUpdate, NextBootVersion};

    struct AdvancingClockClient {
        doc: Mutex<Value>,
        clock: Arc<AtomicU64>,
        advance_on_first_get_ms: AtomicU64,
    }

    impl IncusOsUpdate for AdvancingClockClient {
        fn get_os(&self) -> Result<Value, IncusError> {
            Err(IncusError::Status {
                code: 404,
                message: "not found".to_string(),
            })
        }

        fn get_update(&self) -> Result<Value, IncusError> {
            let delta = self.advance_on_first_get_ms.swap(0, Ordering::SeqCst);
            if delta > 0 {
                self.clock.fetch_add(delta, Ordering::SeqCst);
            }
            Ok(self.doc.lock().unwrap().clone())
        }

        fn check_os_only(&self) -> Result<(), IncusError> {
            Ok(())
        }

        fn retry_version(&self, _version: &str) -> Result<(), IncusError> {
            Ok(())
        }

        fn reboot(&self, _next: NextBootVersion) -> Result<(), IncusError> {
            Ok(())
        }
    }

    let rig = Rig::new();
    // Existing baseline `pre_check_at = Some(2026-11-01T09:59:00Z)` (NOW - 60s).
    let mut existing = os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
    existing["state"]["last_check"] = json!("2026-11-01T09:59:00Z");
    rig.fake.set_os_update(existing.clone());

    let prop = rig
        .propose(json!({ "step": "stage" }))
        .expect("stage proposed with existing baseline");

    // Pre-POST GET begins at T0 = 10:00:00Z (NOW); clock advances +10s to T1 = 10:00:10Z before POST record().
    let clock_ms = Arc::new(AtomicU64::new(NOW));
    let clock_ref = Arc::clone(&clock_ms);
    let clock: Clock = Arc::new(move || clock_ref.load(Ordering::SeqCst));
    let flight = OsUpdateFlight::default();
    let client = Arc::new(AdvancingClockClient {
        doc: Mutex::new(existing),
        clock: Arc::clone(&clock_ms),
        advance_on_first_get_ms: AtomicU64::new(10_000),
    });
    let apply_handler: Arc<dyn ToolHandler> = Arc::new(OsUpdateApply {
        kernel: Arc::clone(&rig.kernel),
        clock,
        client: Some(client.clone()),
        published: Some(rig.published.clone()),
        apply_lock: Arc::new(Mutex::new(())),
        in_flight: flight.clone(),
        watch_only: false,
    });
    let executor = ActionExecutor::new([("os_update_apply", apply_handler)]);

    let (id, statement) = rig.statement_for(&prop);
    let proof = rig
        .passkey
        .assert(&Assert::over(NAMESPACE, statement.as_bytes()));
    let approval = passkey_approval(&statement, &proof);
    arca::handlers::run_approved_action(
        &rig.kernel,
        &executor,
        &json!({ "plan": id, "approval": approval }),
        NOW,
    )
    .expect("approved stage runs");

    // 1) An unrelated check completing at 10:00:05Z (> 09:59:00Z baseline, but < T1 = 10:00:10Z POST time)
    //    MUST NOT clear the flight even though `pre_check_at` was `Some`.
    let mut unrelated = os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
    unrelated["state"]["last_check"] = json!("2026-11-01T10:00:05Z");
    *client.doc.lock().unwrap() = unrelated;
    assert_eq!(
        refusal_code(enrich_proposal(
            client.as_ref(),
            &json!({ "step": "rollback" }),
            NOW + 12_000,
            &flight
        )),
        "OsUpdateInProgress",
        "unrelated check at 10:00:05Z (< POST-time 10:00:10Z) must NOT clear flight"
    );

    // 2) Intermediate fullCheck statuses AND scheduler-only idle statuses (which the periodic scheduler can
    //    write concurrently while a manual download is running) MUST NOT clear the active flight.
    for non_completing in [
        "Secure Boot update check completed",
        "Application update check completed",
        "Update server key is not trusted by this system",
        "Failed to check for update for application 'incus'",
        "Failed to reload application 'incus'",
        "Failed to load application",
        "Failed to reload application",
        "Failed to start application",
        "Automatic updates are off",
        "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 3h0m0s",
    ] {
        let mut mid_check =
            os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
        mid_check["state"]["last_check"] = json!("2026-11-01T10:00:11Z");
        mid_check["state"]["status"] = json!(non_completing);
        *client.doc.lock().unwrap() = mid_check;
        assert_eq!(
            refusal_code(enrich_proposal(
                client.as_ref(),
                &json!({ "step": "rollback" }),
                NOW + 12_000,
                &flight
            )),
            "OsUpdateInProgress",
            "status {non_completing:?} must NOT clear active manual flight"
        );
    }

    // 3) Once CheckOS completes at >= T1 (10:00:11Z) with "OS update check completed", the flight clears.
    let mut done = os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
    done["state"]["last_check"] = json!("2026-11-01T10:00:11Z");
    done["state"]["status"] = json!("OS update check completed");
    *client.doc.lock().unwrap() = done;
    enrich_proposal(
        client.as_ref(),
        &json!({ "step": "rollback" }),
        NOW + 15_000,
        &flight,
    )
    .expect("OS-terminal completion at >= POST-time clears flight");

    // 4) Once no flight is active, scheduler-only idle statuses admit initiating a new manual `stage`.
    for idle_status in [
        "Automatic updates are off",
        "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 3h0m0s",
    ] {
        let mut idle_doc =
            os_update_doc("202611010000", Some("202610150000"), None, false, json!({}));
        idle_doc["state"]["last_check"] = json!("2026-11-01T10:00:11Z");
        idle_doc["state"]["status"] = json!(idle_status);
        *client.doc.lock().unwrap() = idle_doc;
        enrich_proposal(
            client.as_ref(),
            &json!({ "step": "stage" }),
            NOW + 20_000,
            &flight,
        )
        .unwrap_or_else(|e| {
            panic!("idle status {idle_status:?} must admit stage when no flight is active: {e:?}")
        });
    }
}
