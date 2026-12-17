//! Arca OS A/B OTA update orchestration (`os_update_apply`) over incus-osd's Unix socket (`/os/1.0/...`).
//!
//! Proposals read live incus-osd state (never the 5-minute sampler cache), fail closed on watch-only nodes,
//! non-Arca-OS hosts, malformed/wrong-typed responses, active/in-flight checks, or unmet preconditions, and bind
//! the observed `currentVersion` and `targetVersion` into the approval statement digest. Every step requires the
//! owner's passkey (`ArcaAction::OsUpdateApply` is passkey-only).
//! Execution enforces watch-only refusal, serializes behind an in-process lock, requires an active one-shot
//! passkey-armed `ActionGrant`, re-verifies that no async check is in flight and that live incus-osd state has
//! not drifted since proposal time, executes `:check`, `:retry`, or `:reboot`, and refreshes [`OsUpdatePublished`]
//! on non-reboot steps without losing historical timestamps.

use std::sync::{Arc, Mutex};

use arca_api::Scope;
use arca_incus::{IncusError, IncusOsUpdate, NextBootVersion};
use arca_mcp::{CallError, Caller, ToolHandler};
use arca_metrics::{OsUpdate, UpdateMemory, plain_version, update_state};
use serde_json::{Value, json};

use crate::action_proposal::ActionKind;
use crate::handlers::{Clock, OsUpdatePublished, lock, only_looks, substrate_absent};
use crate::kernel::Kernel;

fn refused(code: &str, message: impl Into<String>) -> CallError {
    CallError::Refused {
        code: code.to_string(),
        message: message.into(),
    }
}

/// Maps an [`IncusError`] to a fixed privacy-safe description without echoing raw daemon error bodies,
/// socket paths, host IPs, or instance names.
fn safe_incus_error(error: &IncusError) -> String {
    match error {
        IncusError::Status { code, .. } => format!("incus-osd answered HTTP {code}"),
        IncusError::Io(_) => "incus-osd socket I/O failed".to_string(),
        IncusError::Decode(_) => "incus-osd returned a malformed response".to_string(),
        IncusError::Timeout => "incus-osd timed out".to_string(),
        IncusError::TooLarge => "incus-osd response exceeded size limit".to_string(),
        IncusError::Refused(_) => "incus-osd request was refused locally".to_string(),
        IncusError::AppliedUnconfirmed(_) | IncusError::CreatedButUnprepared { .. } => {
            "incus-osd did not confirm the request".to_string()
        }
    }
}

#[derive(Debug, Clone)]
struct InFlightCheck {
    pre_check_at: Option<u64>,
}

/// Tracks asynchronous `:check` / `:retry` operations queued in `incus-osd` until completion is confirmed
/// (`lastCheckAt` strictly advances and `state.status` is no longer active/in-progress).
#[derive(Clone, Default)]
pub struct OsUpdateFlight(Arc<Mutex<Option<InFlightCheck>>>);

impl OsUpdateFlight {
    fn record(&self, pre_check_at: Option<u64>) {
        if let Ok(mut guard) = self.0.lock() {
            *guard = Some(InFlightCheck { pre_check_at });
        }
    }

    fn clear_if_settled(&self, raw_status: Option<&str>, live: &OsUpdate) {
        if is_status_in_progress(raw_status) {
            return;
        }
        if let Ok(mut guard) = self.0.lock()
            && let Some(flight) = guard.as_ref()
            && live.last_check_at > flight.pre_check_at
        {
            *guard = None;
        }
    }

    /// Rejects the operation if `incus-osd` reports an active update status or an earlier asynchronous
    /// `:check` / `:retry` has not yet advanced `lastCheckAt` into a settled state.
    fn ensure_idle(&self, raw_status: Option<&str>, live: &OsUpdate) -> Result<(), CallError> {
        if is_status_in_progress(raw_status) {
            return Err(refused(
                "OsUpdateInProgress",
                "an OS update check or apply is currently in progress in incus-osd; wait for it to finish before starting another step",
            ));
        }
        let mut guard = self.0.lock().map_err(|_| {
            CallError::Internal("the OS update flight tracker could not be locked".to_string())
        })?;
        if let Some(flight) = guard.as_ref() {
            if live.last_check_at > flight.pre_check_at {
                *guard = None;
            } else {
                return Err(refused(
                    "OsUpdateInProgress",
                    "a previously triggered OS update check or retry is still in flight in incus-osd; wait for lastCheckAt to advance before starting another step",
                ));
            }
        }
        Ok(())
    }
}

/// Whether raw `state.status` from `incus-osd` indicates an active check/download/apply operation.
fn is_status_in_progress(status: Option<&str>) -> bool {
    let Some(raw) = status else {
        return false;
    };
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.contains("completed") || lower.starts_with("failed") {
        return false;
    }
    lower.starts_with("checking")
        || lower.starts_with("downloading")
        || lower.starts_with("applying")
        || lower.starts_with("updating")
        || lower.starts_with("installing")
        || lower.starts_with("refreshing")
        || lower.starts_with("reloading")
        || lower.contains("in progress")
}

fn optional_bool_field(obj: &serde_json::Map<String, Value>, key: &str) -> bool {
    matches!(
        obj.get(key),
        None | Some(Value::Null) | Some(Value::Bool(_))
    )
}

fn optional_string_field(obj: &serde_json::Map<String, Value>, key: &str) -> bool {
    matches!(
        obj.get(key),
        None | Some(Value::Null) | Some(Value::String(_))
    )
}

fn optional_object_field(obj: &serde_json::Map<String, Value>, key: &str) -> bool {
    matches!(
        obj.get(key),
        None | Some(Value::Null) | Some(Value::Object(_))
    )
}

fn optional_u64_field(obj: &serde_json::Map<String, Value>, key: &str) -> bool {
    match obj.get(key) {
        None | Some(Value::Null) => true,
        Some(Value::Number(n)) => n.as_u64().is_some(),
        Some(_) => false,
    }
}

fn valid_failed_versions_field(obj: &serde_json::Map<String, Value>, key: &str) -> bool {
    match obj.get(key) {
        None | Some(Value::Null) => true,
        Some(Value::Object(map)) => map.iter().all(|(k, v)| {
            plain_version(k).is_some() && matches!(v, Value::String(_) | Value::Null)
        }),
        Some(_) => false,
    }
}

fn valid_bake_field(obj: &serde_json::Map<String, Value>, key: &str) -> bool {
    match obj.get(key) {
        None | Some(Value::Null) => true,
        Some(Value::Object(bake)) => {
            optional_string_field(bake, "version")
                && optional_string_field(bake, "previous")
                && optional_string_field(bake, "started")
                && optional_string_field(bake, "last_failure")
                && optional_bool_field(bake, "rollback")
                && optional_u64_field(bake, "boots")
                && optional_u64_field(bake, "passes")
                && optional_u64_field(bake, "strikes")
        }
        Some(_) => false,
    }
}

/// Strictly validates that `update` is a recognizable incus-osd `/os/1.0/system/update` document and that every
/// safety-relevant slot/health field has its expected JSON type. Any wrong-typed field (e.g. `needs_reboot: "true"`
/// or `pending_version: 123`) fails closed rather than silently parsing as absent.
fn validate_update_document(update: &Value) -> bool {
    let Some(root) = update.as_object() else {
        return false;
    };
    if !optional_object_field(root, "config") {
        return false;
    }
    let Some(state) = root.get("state").and_then(Value::as_object) else {
        return false;
    };
    let recognizable = state.get("status").is_some_and(Value::is_string)
        || state.get("last_check").is_some_and(Value::is_string)
        || state.get("needs_reboot").is_some_and(Value::is_boolean)
        || state.get("health").is_some_and(Value::is_object);
    if !recognizable {
        return false;
    }
    if !(optional_bool_field(state, "needs_reboot")
        && optional_bool_field(state, "update_available")
        && optional_string_field(state, "status")
        && optional_string_field(state, "last_check")
        && optional_string_field(state, "available_version")
        && optional_string_field(state, "last_error_kind")
        && optional_string_field(state, "current_version")
        && optional_string_field(state, "pending_version")
        && optional_string_field(state, "previous_version")
        && optional_string_field(state, "good_version")
        && optional_object_field(state, "health")
        && valid_failed_versions_field(state, "failed_versions")
        && valid_bake_field(state, "bake"))
    {
        return false;
    }
    if let Some(health) = state.get("health").and_then(Value::as_object)
        && !(optional_string_field(health, "current_version")
            && optional_string_field(health, "pending_version")
            && optional_string_field(health, "previous_version")
            && optional_string_field(health, "good_version")
            && optional_string_field(health, "last_result")
            && optional_string_field(health, "last_reason")
            && optional_string_field(health, "needs_owner")
            && valid_failed_versions_field(health, "failed_versions")
            && valid_bake_field(health, "bake"))
    {
        return false;
    }
    true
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
    read_live_internal(client, at, memory).map(|(state, _)| state)
}

/// Internal live read that also returns the raw `state.status` string strictly for in-progress detection (never
/// persisted or returned to callers).
fn read_live_internal(
    client: &dyn IncusOsUpdate,
    at: u64,
    memory: &mut UpdateMemory,
) -> Result<(OsUpdate, Option<String>), CallError> {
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
                format!(
                    "could not read live Arca OS update state: {}",
                    safe_incus_error(&error)
                ),
            ));
        }
    };
    if !validate_update_document(&update) {
        return Err(refused(
            "OsUpdateUnavailable",
            "incus-osd returned an empty or malformed OS update document",
        ));
    }
    let raw_status = update
        .pointer("/state/status")
        .and_then(Value::as_str)
        .map(str::to_string);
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
    Ok((state, raw_status))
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

/// Verifies the fail-closed rollback invariant for `next_boot_version: "oldest"`.
///
/// In `incus-osd`, `previousVersion` is historical and `nextBootID(..., BootIDOldest, "")` skips every version in
/// `failedVersions`, falling back to the running version if no alternate non-failed UKI exists. A staged update or
/// failed staged boot can overwrite the inactive slot while `previousVersion` still names an older release.
/// Therefore `rollback` is only permitted when ALL of the following hold:
/// 1. No update is currently staged (`needsReboot != true` and `pendingVersion` is absent).
/// 2. `failedVersions` is empty (no failed OS image may occupy the alternate slot).
/// 3. No `bake` is present/active/rolled-back and `lastResult` is not `"rolled_back"`.
/// 4. `previousVersion` is present, plain, and differs from `currentVersion`.
/// 5. If `goodVersion` is present, it matches `previousVersion` (confirming `previousVersion` is the blessed
///    alternate slot rather than stale history superseded after a failed newer boot).
fn check_rollback_eligible<'a>(
    state: &'a OsUpdate,
    current_version: &str,
    code: &str,
) -> Result<&'a str, CallError> {
    if has_staged_update(state) {
        return Err(refused(
            code,
            "cannot roll back: an OS update is currently staged in the inactive slot, so rollback cannot guarantee previousVersion",
        ));
    }
    if state
        .failed_versions
        .as_ref()
        .is_some_and(|failed| !failed.is_empty())
    {
        return Err(refused(
            code,
            "cannot roll back: failedVersions is non-empty, so a failed OS image may occupy the inactive slot and oldest boot selection cannot guarantee previousVersion",
        ));
    }
    if state.bake.is_some() {
        return Err(refused(
            code,
            "cannot roll back: an OS health bake is currently active or recording a rollback, so the inactive slot cannot be guaranteed to hold previousVersion",
        ));
    }
    if state.last_result.as_deref() == Some("rolled_back") {
        return Err(refused(
            code,
            "cannot roll back: incus-osd already reports a rolled_back state, so the alternate slot cannot be guaranteed to hold previousVersion",
        ));
    }
    let Some(previous) = state
        .previous_version
        .as_deref()
        .filter(|v| plain_version(v).is_some())
    else {
        return Err(refused(
            code,
            "cannot roll back: this node has no previous OS version to roll back to",
        ));
    };
    if previous == current_version {
        return Err(refused(
            code,
            "cannot roll back: previousVersion matches the currently running OS version",
        ));
    }
    if let Some(good) = state.good_version.as_deref()
        && good != previous
    {
        return Err(refused(
            code,
            format!(
                "cannot roll back: goodVersion ({good}) differs from previousVersion ({previous}), so the inactive slot is not conclusively previousVersion"
            ),
        ));
    }
    Ok(previous)
}

/// Validates preconditions against live incus-osd state and binds `currentVersion` (and `targetVersion` for
/// `reboot`, `rollback`, `retry`) into the proposal arguments. Any caller-supplied kernel-filled fields are stripped first.
pub fn enrich_proposal(
    client: &dyn IncusOsUpdate,
    args: &Value,
    now: u64,
    in_flight: &OsUpdateFlight,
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

    let mut memory = UpdateMemory::default();
    let (state, raw_status) = read_live_internal(client, now, &mut memory)?;
    in_flight.ensure_idle(raw_status.as_deref(), &state)?;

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
            let previous =
                check_rollback_eligible(&state, current_version, "OsUpdatePreconditionFailed")?;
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
            "Asks incus-osd to check for an OS-only update, verify its signature, and stage it into the inactive A/B slot. Depending on the node's incus-osd update policy, incus-osd may reboot automatically immediately after staging (when auto_updates_off and auto_reboot are enabled) or during its configured restart window, without a separate reboot approval."
        }
        "reboot" => {
            "Reboots this node immediately into the staged OS version (next_boot_version: newest). Running instances will stop during the reboot; incus-osd health-bakes the new slot and rolls back automatically if it fails."
        }
        "rollback" => {
            "Reboots this node immediately into the previous OS version (next_boot_version: oldest). Running instances will stop during the reboot."
        }
        "retry" => {
            "Clears the failed marker for this OS version in incus-osd and triggers an update check. Depending on the node's incus-osd update policy, if an update is installed incus-osd may reboot automatically immediately or during its configured restart window, without a separate reboot approval."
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
            "Clearing the failed marker lets incus-osd check that version again. Depending on the node's update policy, incus-osd may reboot automatically immediately or during its configured restart window; if the new OS fails its health bake, incus-osd rolls back automatically."
        }
        _ => {
            "Staging writes into the inactive slot. Depending on the node's update policy, incus-osd may reboot automatically immediately or during its configured restart window; if the new OS fails its health bake, incus-osd rolls back automatically."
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
            let eligible_previous =
                check_rollback_eligible(live, approved_current, "OsUpdateDrifted")?;
            if eligible_previous != approved_target {
                return Err(refused(
                    "OsUpdateDrifted",
                    format!(
                        "the previous OS version changed since this rollback was proposed (proposed {approved_target}, now {eligible_previous}); propose it again"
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
    /// Tracks asynchronous `:check` / `:retry` operations queued in incus-osd until completion is observed.
    pub in_flight: OsUpdateFlight,
    /// True when the node is configured in watch-only mode (`node_only_looks`), refusing all OTA writes even for
    /// retained proposals.
    pub watch_only: bool,
}

impl ToolHandler for OsUpdateApply {
    fn call(&self, args: Value, caller: &Caller) -> Result<Value, CallError> {
        let verb = ActionKind::OsUpdateApply.as_str();
        if caller.scope < Scope::Doctor {
            return Err(CallError::Forbidden {
                verb: verb.to_string(),
            });
        }
        if self.watch_only {
            return Err(only_looks());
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
        // Re-read live incus-osd state, confirm no async check is in flight, and verify no drift before consuming the
        // one-shot grant.
        let (live, raw_status) = read_live_internal(client.as_ref(), now, &mut memory)?;
        self.in_flight.ensure_idle(raw_status.as_deref(), &live)?;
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
        let pre_check_at = live.last_check_at;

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
                    "the approval was used, and incus-osd did not complete {step}: {}. Propose again once the host is ready",
                    safe_incus_error(&error)
                ),
            ));
        }

        match step {
            "stage" | "retry" => {
                // incus-osd queues `:check` and `:retry` asynchronously; record the in-flight operation before
                // refreshing so subsequent `rollback`/`stage` calls are refused until completion is observed.
                self.in_flight.record(pre_check_at);
                let refreshed =
                    read_live_internal(client.as_ref(), (self.clock)(), &mut memory).ok();
                if let Some((state, refresh_status)) = &refreshed {
                    self.in_flight
                        .clear_if_settled(refresh_status.as_deref(), state);
                    if let Some(published) = &self.published {
                        published.publish_live(state.clone());
                    }
                }
                let final_state = refreshed.map(|(state, _)| state).unwrap_or(live);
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
