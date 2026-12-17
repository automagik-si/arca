//! Arca OS A/B OTA update orchestration (`os_update_apply`) over incus-osd's Unix socket (`/os/1.0/...`).
//!
//! Proposals read live incus-osd state (never the 5-minute sampler cache), fail closed on non-Arca-OS hosts,
//! malformed responses, or unmet preconditions, and bind the observed `currentVersion` and `targetVersion` into the
//! approval statement digest. Every step requires the owner's passkey (`ArcaAction::OsUpdateApply` is passkey-only).
//! Execution serializes behind an in-process lock, requires an active one-shot passkey-armed `ActionGrant`,
//! re-verifies that live incus-osd state has not drifted since proposal time, executes `:check`, `:retry`, or
//! `:reboot`, and refreshes [`OsUpdatePublished`] on non-reboot steps without losing historical timestamps.

use std::sync::{Arc, Mutex};

use arca_api::Scope;
use arca_incus::{IncusError, IncusOsUpdate, NextBootVersion};
use arca_mcp::{CallError, Caller, ToolHandler};
use arca_metrics::{OsUpdate, UpdateMemory, plain_version, update_state};
use serde_json::{Value, json};

use crate::action_proposal::ActionKind;
use crate::handlers::{Clock, OsUpdatePublished, lock, substrate_absent};
use crate::kernel::Kernel;

fn refused(code: &str, message: impl Into<String>) -> CallError {
    CallError::Refused {
        code: code.to_string(),
        message: message.into(),
    }
}

/// Whether `update` is a recognizable incus-osd `/os/1.0/system/update` document (not an empty `{}` or empty `state`).
fn recognizable_update_document(update: &Value) -> bool {
    let Some(state) = update.get("state").and_then(Value::as_object) else {
        return false;
    };
    state.get("status").is_some_and(Value::is_string)
        || state.get("last_check").is_some_and(Value::is_string)
        || state.get("needs_reboot").is_some_and(Value::is_boolean)
        || state.get("health").is_some_and(Value::is_object)
}

/// Reads live Arca OS update state directly from incus-osd (`/os/1.0/system/update`, falling back to `/os/1.0` when
/// `state.health.current_version` is absent). Fails closed on 404, transport errors, or empty/malformed documents.
pub fn read_live(client: &dyn IncusOsUpdate, at: u64) -> Result<OsUpdate, CallError> {
    let mut memory = UpdateMemory::default();
    read_live_with_memory(client, at, &mut memory)
}

/// Like [`read_live`], preserving and advancing `memory` from the live document's `state.status` and `state.last_check`.
pub fn read_live_with_memory(
    client: &dyn IncusOsUpdate,
    at: u64,
    memory: &mut UpdateMemory,
) -> Result<OsUpdate, CallError> {
    let update = match client.get_update() {
        Ok(doc) => doc,
        Err(IncusError::Status { code: 404, .. }) => {
            return Err(refused(
                "OsUpdateUnavailable",
                "this node does not report Arca OS update state (incus-osd answered 404)",
            ));
        }
        Err(error) => {
            return Err(refused(
                "OsUpdateUnavailable",
                format!("could not read live Arca OS update state: {error}"),
            ));
        }
    };
    if !recognizable_update_document(&update) {
        return Err(refused(
            "OsUpdateUnavailable",
            "incus-osd returned an empty or malformed OS update document",
        ));
    }
    memory.observe_document(&update);
    let has_health_version = update
        .pointer("/state/health/current_version")
        .and_then(Value::as_str)
        .is_some_and(|v| !v.is_empty());
    let os = (!has_health_version)
        .then(|| client.get_os().ok())
        .flatten();
    let state = update_state(&update, os.as_ref(), at, memory);
    if !state.known {
        return Err(refused(
            "OsUpdateUnavailable",
            "incus-osd returned an unreadable OS update document",
        ));
    }
    Ok(state)
}

/// Semantic checks for a prepared `os_update_apply` proposal or approved call (after JSON schema validation).
pub fn prepare_args(args: Value) -> Result<Value, String> {
    let step = args["step"].as_str().unwrap_or_default();
    let Some(current) = args.get("currentVersion").and_then(Value::as_str) else {
        return Err(
            "args/currentVersion: the kernel resolves it when the proposal is made".to_string(),
        );
    };
    match step {
        "stage" => {
            if args.get("version").is_some() {
                return Err("args/version: only retry takes a version".to_string());
            }
            if args.get("targetVersion").is_some() {
                return Err("args/targetVersion: stage binds only currentVersion".to_string());
            }
        }
        "reboot" | "rollback" => {
            if args.get("version").is_some() {
                return Err("args/version: only retry takes a version".to_string());
            }
            let Some(target) = args.get("targetVersion").and_then(Value::as_str) else {
                return Err(
                    "args/targetVersion: the kernel resolves it when the proposal is made"
                        .to_string(),
                );
            };
            if target == current {
                return Err(
                    "args/targetVersion: must differ from currentVersion for reboot or rollback"
                        .to_string(),
                );
            }
        }
        "retry" => {
            let Some(version) = args.get("version").and_then(Value::as_str) else {
                return Err("args/version: retry requires the failed version to clear".to_string());
            };
            let Some(target) = args.get("targetVersion").and_then(Value::as_str) else {
                return Err(
                    "args/targetVersion: the kernel resolves it when the proposal is made"
                        .to_string(),
                );
            };
            if target != version {
                return Err("args/targetVersion: must match version for retry".to_string());
            }
        }
        _ => return Err("args/step: expected stage, reboot, rollback or retry".to_string()),
    }
    Ok(args)
}

/// Whether the inactive slot already holds a staged update waiting for reboot.
fn has_staged_update(state: &OsUpdate) -> bool {
    state.needs_reboot == Some(true) || state.pending_version.is_some()
}

/// Validates preconditions against live incus-osd state and binds `currentVersion` (and `targetVersion` for
/// `reboot`, `rollback`, `retry`) into the proposal arguments. Any caller-supplied kernel-filled fields are stripped first.
pub fn enrich_proposal(
    client: &dyn IncusOsUpdate,
    args: &Value,
    now: u64,
) -> Result<Value, CallError> {
    let mut payload = args.clone();
    let Some(object) = payload.as_object_mut() else {
        return Err(CallError::Invalid("args: expected an object".to_string()));
    };
    object.remove("currentVersion");
    object.remove("targetVersion");

    let step = object
        .get("step")
        .and_then(Value::as_str)
        .ok_or_else(|| CallError::Invalid("args/step: step is required".to_string()))?
        .to_string();
    if !matches!(step.as_str(), "stage" | "reboot" | "rollback" | "retry") {
        return Err(CallError::Invalid(
            "args/step: expected stage, reboot, rollback or retry".to_string(),
        ));
    }
    let retry_version = match step.as_str() {
        "retry" => {
            let version = object
                .get("version")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CallError::Invalid(
                        "args/version: retry requires the failed version to clear".to_string(),
                    )
                })?;
            if plain_version(version).is_none() {
                return Err(CallError::Invalid(
                    "args/version: expected a plain OS version token".to_string(),
                ));
            }
            Some(version.to_string())
        }
        _ => {
            if object.contains_key("version") {
                return Err(CallError::Invalid(
                    "args/version: only retry takes a version".to_string(),
                ));
            }
            None
        }
    };

    let state = read_live(client, now)?;
    let Some(current_version) = state.version.as_deref() else {
        return Err(refused(
            "OsUpdateUnavailable",
            "this node does not report its running Arca OS version",
        ));
    };
    if plain_version(current_version).is_none() {
        return Err(refused(
            "OsUpdateUnavailable",
            "incus-osd reported a non-plain running OS version",
        ));
    }
    object.insert("currentVersion".to_string(), json!(current_version));

    match step.as_str() {
        "stage" => {
            if has_staged_update(&state) {
                return Err(refused(
                    "OsUpdatePreconditionFailed",
                    "cannot propose stage: an OS update is already staged and waiting for reboot",
                ));
            }
        }
        "reboot" => {
            if state.needs_reboot != Some(true) {
                return Err(refused(
                    "OsUpdatePreconditionFailed",
                    "cannot propose reboot: no staged OS update is waiting for reboot (needsReboot is not true)",
                ));
            }
            let Some(pending) = state
                .pending_version
                .as_deref()
                .filter(|v| plain_version(v).is_some())
            else {
                return Err(refused(
                    "OsUpdatePreconditionFailed",
                    "cannot propose reboot: pendingVersion is missing",
                ));
            };
            if pending == current_version {
                return Err(refused(
                    "OsUpdatePreconditionFailed",
                    "cannot propose reboot: pendingVersion matches the currently running OS version",
                ));
            }
            object.insert("targetVersion".to_string(), json!(pending));
        }
        "rollback" => {
            if has_staged_update(&state) {
                return Err(refused(
                    "OsUpdatePreconditionFailed",
                    "cannot propose rollback: an OS update is currently staged in the inactive slot, so rollback cannot guarantee previousVersion",
                ));
            }
            let Some(previous) = state
                .previous_version
                .as_deref()
                .filter(|v| plain_version(v).is_some())
            else {
                return Err(refused(
                    "OsUpdatePreconditionFailed",
                    "cannot propose rollback: this node has no previous OS version to roll back to",
                ));
            };
            if previous == current_version {
                return Err(refused(
                    "OsUpdatePreconditionFailed",
                    "cannot propose rollback: previousVersion matches the currently running OS version",
                ));
            }
            object.insert("targetVersion".to_string(), json!(previous));
        }
        "retry" => {
            let version = retry_version.as_deref().unwrap_or_default();
            let listed = state
                .failed_versions
                .as_ref()
                .is_some_and(|failed| failed.iter().any(|v| v == version));
            if !listed {
                return Err(refused(
                    "OsUpdatePreconditionFailed",
                    format!(
                        "cannot propose retry: version {version} is not listed in this node's failedVersions"
                    ),
                ));
            }
            object.insert("targetVersion".to_string(), json!(version));
        }
        _ => unreachable!(),
    }

    Ok(payload)
}

/// Operator-facing summary sentence for an `os_update_apply` approval card.
pub fn summary(args: &Value) -> String {
    let step = args["step"].as_str().unwrap_or_default();
    let current = args["currentVersion"].as_str().unwrap_or("unknown");
    let target = args["targetVersion"].as_str().unwrap_or("unknown");
    match step {
        "stage" => {
            format!("Check for and stage an Arca OS update on this node (running {current})")
        }
        "reboot" => format!("Reboot this node into staged Arca OS {target} (from {current})"),
        "rollback" => {
            format!(
                "Roll back and reboot this node into previous Arca OS {target} (from {current})"
            )
        }
        "retry" => {
            format!("Clear failed Arca OS {target} and re-check for updates (running {current})")
        }
        _ => "Apply an Arca OS update step on this node".to_string(),
    }
}

/// Operator-facing detail rows for an `os_update_apply` approval card.
pub fn details(args: &Value) -> Vec<(String, String)> {
    let step = args["step"].as_str().unwrap_or_default();
    let current = args["currentVersion"].as_str().unwrap_or("unknown");
    let target = args["targetVersion"].as_str();
    let mut rows = vec![
        ("Step".to_string(), step.to_string()),
        ("Current OS version".to_string(), current.to_string()),
    ];
    match (step, target) {
        ("reboot", Some(ver)) => rows.push(("Staged OS version".to_string(), ver.to_string())),
        ("rollback", Some(ver)) => rows.push(("Rollback OS version".to_string(), ver.to_string())),
        ("retry", Some(ver)) => rows.push(("Retry OS version".to_string(), ver.to_string())),
        _ => {}
    }
    let effect = match step {
        "stage" => {
            "Asks incus-osd to check for an OS-only update, verify its signature, and stage it into the inactive A/B slot. If automatic updates are off and auto_reboot is enabled in incus-osd, incus-osd will reboot immediately after staging; otherwise the node waits for a separate reboot approval."
        }
        "reboot" => {
            "Reboots this node immediately into the staged OS version (next_boot_version: newest). Running instances will stop during the reboot; incus-osd health-bakes the new slot and rolls back automatically if it fails."
        }
        "rollback" => {
            "Reboots this node immediately into the previous OS version (next_boot_version: oldest). Running instances will stop during the reboot."
        }
        "retry" => {
            "Clears the failed marker for this OS version in incus-osd and triggers an update check. If automatic updates are off and auto_reboot is enabled in incus-osd, incus-osd may reboot immediately if an update is installed."
        }
        _ => "Runs an Arca OS update operation through incus-osd.",
    };
    rows.push(("Effect".to_string(), effect.to_string()));
    rows
}

/// Operator-facing undo explanation for an `os_update_apply` approval card.
pub fn undo_words_for(args: &Value) -> &'static str {
    match args["step"].as_str() {
        Some("reboot") => {
            "If the new OS fails its health bake, incus-osd rolls back automatically. Otherwise ask your assistant to propose an OS rollback to boot back into the previous version."
        }
        Some("rollback") => {
            "To return to the newer version after rolling back, ask your assistant to propose an OS update stage and reboot once the host is back."
        }
        Some("retry") => {
            "Clearing the failed marker lets incus-osd check that version again. If incus-osd reboots into a newly installed version and it fails its health bake, incus-osd rolls back automatically."
        }
        _ => {
            "Staging writes into the inactive slot. If incus-osd is configured with auto_updates_off and auto_reboot, it may reboot immediately and health-bake with automatic rollback; otherwise nothing changes until a separate reboot is approved."
        }
    }
}

/// Re-verifies that the live `incus-osd` state has not drifted from the approved proposal arguments.
fn verify_no_drift(step: &str, approved: &Value, live: &OsUpdate) -> Result<(), CallError> {
    let approved_current = approved["currentVersion"].as_str().unwrap_or_default();
    if live.version.as_deref() != Some(approved_current) {
        return Err(refused(
            "OsUpdateDrifted",
            format!(
                "the running OS version changed since this action was proposed (proposed {approved_current}, now {}); propose it again",
                live.version.as_deref().unwrap_or("unknown")
            ),
        ));
    }
    let approved_target = approved["targetVersion"].as_str().unwrap_or_default();
    match step {
        "stage" => {
            if has_staged_update(live) {
                return Err(refused(
                    "OsUpdateDrifted",
                    "an OS update is already staged and waiting for reboot; propose reboot instead",
                ));
            }
            Ok(())
        }
        "reboot" => {
            if live.needs_reboot != Some(true)
                || live.pending_version.as_deref() != Some(approved_target)
                || approved_target == approved_current
            {
                return Err(refused(
                    "OsUpdateDrifted",
                    format!(
                        "the staged OS update changed since this reboot was proposed (proposed pending {approved_target}, now needsReboot={:?}, pendingVersion={:?}); propose it again",
                        live.needs_reboot, live.pending_version
                    ),
                ));
            }
            Ok(())
        }
        "rollback" => {
            if has_staged_update(live) {
                return Err(refused(
                    "OsUpdateDrifted",
                    "an OS update was staged into the inactive slot since this rollback was proposed; rollback can no longer guarantee previousVersion",
                ));
            }
            if live.previous_version.as_deref() != Some(approved_target)
                || approved_target == approved_current
            {
                return Err(refused(
                    "OsUpdateDrifted",
                    format!(
                        "the previous OS version changed since this rollback was proposed (proposed {approved_target}, now {}); propose it again",
                        live.previous_version.as_deref().unwrap_or("none")
                    ),
                ));
            }
            Ok(())
        }
        "retry" => {
            let still_failed = live
                .failed_versions
                .as_ref()
                .is_some_and(|failed| failed.iter().any(|v| v == approved_target));
            if !still_failed {
                return Err(refused(
                    "OsUpdateDrifted",
                    format!(
                        "version {approved_target} is no longer listed in failedVersions; propose again if needed"
                    ),
                ));
            }
            Ok(())
        }
        _ => Err(CallError::Invalid(
            "args/step: expected stage, reboot, rollback or retry".to_string(),
        )),
    }
}

/// `os_update_apply`: executes a passkey-approved Arca OS A/B update step (`stage`, `reboot`, `rollback`, `retry`).
pub struct OsUpdateApply {
    pub kernel: Arc<Mutex<Kernel>>,
    pub clock: Clock,
    pub client: Option<Arc<dyn IncusOsUpdate>>,
    pub published: Option<OsUpdatePublished>,
    /// Serializes live drift verification, grant consumption, and POST so concurrent OTA actions cannot race.
    pub apply_lock: Arc<Mutex<()>>,
}

impl ToolHandler for OsUpdateApply {
    fn call(&self, args: Value, caller: &Caller) -> Result<Value, CallError> {
        let verb = ActionKind::OsUpdateApply.as_str();
        if caller.scope < Scope::Doctor {
            return Err(CallError::Forbidden {
                verb: verb.to_string(),
            });
        }
        let Some(client) = &self.client else {
            return Err(substrate_absent(verb));
        };
        let mut bare = args;
        let grant = bare
            .as_object_mut()
            .and_then(|object| object.remove("approval"))
            .and_then(|value| value.as_str().map(str::to_string))
            .ok_or_else(|| CallError::Invalid("approval is required".to_string()))?;
        let prepared = ActionKind::OsUpdateApply
            .prepare(&bare, None)
            .map_err(CallError::Invalid)?;

        // Serialize concurrent OTA applications so drift check + grant spend + POST cannot interleave.
        let _apply_guard = self.apply_lock.lock().map_err(|_| {
            CallError::Internal("the OS update lock could not be acquired".to_string())
        })?;

        // Check that an active passkey-armed grant matches before touching incus-osd.
        {
            let kernel = lock(&self.kernel)?;
            if !kernel.has_action_grant(verb, &prepared, &grant) {
                return Err(refused(
                    "NotApproved",
                    "this action runs only from an approved proposal: propose it with action_propose, and it runs once the owner approves it with a passkey",
                ));
            }
        }

        let step = prepared["step"].as_str().unwrap_or_default();
        let now = (self.clock)();
        let mut memory = self
            .published
            .as_ref()
            .and_then(OsUpdatePublished::current)
            .map(|prev| UpdateMemory::from_state(&prev))
            .unwrap_or_default();
        // Re-read live incus-osd state and verify no drift before consuming the one-shot grant.
        let live = read_live_with_memory(client.as_ref(), now, &mut memory)?;
        verify_no_drift(step, &prepared, &live)?;

        {
            let mut kernel = lock(&self.kernel)?;
            if !kernel.consume_action_grant(verb, &prepared, &grant) {
                return Err(refused(
                    "NotApproved",
                    "this action runs only from an approved proposal: propose it with action_propose, and it runs once the owner approves it with a passkey",
                ));
            }
        }

        let current_version = prepared["currentVersion"].as_str().map(str::to_string);
        let approved_target = prepared["targetVersion"].as_str().map(str::to_string);

        let post_result = match step {
            "stage" => client.check_os_only(),
            "retry" => client.retry_version(approved_target.as_deref().unwrap_or_default()),
            "reboot" => client.reboot(NextBootVersion::Newest),
            "rollback" => client.reboot(NextBootVersion::Oldest),
            _ => unreachable!(),
        };
        if let Err(error) = post_result {
            return Err(refused(
                "OsUpdateFailed",
                format!(
                    "the approval was used, and incus-osd did not complete {step}: {error}. Propose again once the host is ready"
                ),
            ));
        }

        match step {
            "stage" | "retry" => {
                let refreshed =
                    read_live_with_memory(client.as_ref(), (self.clock)(), &mut memory).ok();
                if let (Some(published), Some(state)) = (&self.published, &refreshed) {
                    published.publish_live(state.clone());
                }
                let final_state = refreshed.unwrap_or(live);
                let target_version = if step == "retry" {
                    approved_target
                } else {
                    final_state
                        .pending_version
                        .clone()
                        .or_else(|| final_state.available_version.clone())
                };
                let message = if step == "stage" {
                    match (&final_state.needs_reboot, &final_state.pending_version) {
                        (Some(true), Some(pending)) => format!(
                            "OS update {pending} is staged and waiting for reboot (running {})",
                            current_version.as_deref().unwrap_or("unknown")
                        ),
                        _ => format!(
                            "OS-only update check triggered on {}",
                            current_version.as_deref().unwrap_or("unknown")
                        ),
                    }
                } else {
                    format!(
                        "Cleared failed OS version {} and triggered update check",
                        target_version.as_deref().unwrap_or("unknown")
                    )
                };
                let state_json = serde_json::to_value(&final_state).map_err(|_| {
                    CallError::Internal("the kernel could not encode OS update state".to_string())
                })?;
                Ok(json!({
                    "step": step,
                    "currentVersion": current_version,
                    "targetVersion": target_version,
                    "nextBootVersion": Value::Null,
                    "rebootInitiated": false,
                    "state": state_json,
                    "message": message,
                }))
            }
            "reboot" | "rollback" => {
                let next_boot = if step == "reboot" { "newest" } else { "oldest" };
                let target_str = approved_target.as_deref().unwrap_or("unknown");
                let current_str = current_version.as_deref().unwrap_or("unknown");
                let message = if step == "reboot" {
                    format!(
                        "Reboot initiated into staged OS {target_str} (from {current_str}, next_boot_version={next_boot})"
                    )
                } else {
                    format!(
                        "Rollback reboot initiated into previous OS {target_str} (from {current_str}, next_boot_version={next_boot})"
                    )
                };
                let state_json = serde_json::to_value(&live).map_err(|_| {
                    CallError::Internal("the kernel could not encode OS update state".to_string())
                })?;
                Ok(json!({
                    "step": step,
                    "currentVersion": current_version,
                    "targetVersion": approved_target,
                    "nextBootVersion": next_boot,
                    "rebootInitiated": true,
                    "state": state_json,
                    "message": message,
                }))
            }
            _ => unreachable!(),
        }
    }
}
