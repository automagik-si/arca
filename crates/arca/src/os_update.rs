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
use arca_incus::{IncusError, IncusOsUpdate, NamedRelease, NextBootVersion, ReleaseStep};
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
        IncusError::Status { code, .. } => format!("the OS update service answered HTTP {code}"),
        IncusError::Io(_) => "the OS update service could not be reached".to_string(),
        IncusError::Decode(_) => "the OS update service returned a malformed response".to_string(),
        IncusError::Timeout => "the OS update service timed out".to_string(),
        IncusError::TooLarge => {
            "the answer of the OS update service exceeded size limit".to_string()
        }
        IncusError::Refused(_) => {
            "the request to the OS update service was refused locally".to_string()
        }
        IncusError::AppliedUnconfirmed(_) | IncusError::CreatedButUnprepared { .. } => {
            "the OS update service did not confirm the request".to_string()
        }
    }
}

#[derive(Debug, Clone)]
struct InFlightCheck {
    pre_check_at: Option<u64>,
    requested_at_ms: u64,
}

impl InFlightCheck {
    fn is_advanced(&self, observed_check_at: Option<u64>) -> bool {
        let Some(observed) = observed_check_at else {
            return false;
        };
        if observed < self.requested_at_ms {
            return false;
        }
        match self.pre_check_at {
            Some(prev) => observed > prev,
            None => true,
        }
    }
}

/// Tracks asynchronous `:check` / `:retry` operations queued in `incus-osd` until completion is confirmed
/// (`lastCheckAt >= requested_at_ms` AND strictly `> pre_check_at` when a baseline existed, AND
/// `state.status` matches an exact OS-terminal/idle format).
#[derive(Clone, Default)]
pub struct OsUpdateFlight(Arc<Mutex<Option<InFlightCheck>>>);

impl OsUpdateFlight {
    fn record(&self, pre_check_at: Option<u64>, requested_at_ms: u64) {
        if let Ok(mut guard) = self.0.lock() {
            *guard = Some(InFlightCheck {
                pre_check_at,
                requested_at_ms,
            });
        }
    }

    fn clear(&self) {
        if let Ok(mut guard) = self.0.lock() {
            *guard = None;
        }
    }

    fn clear_if_settled(&self, raw_status: Option<&str>, live: &OsUpdate) {
        if !is_flight_completed_status(raw_status) {
            return;
        }
        if let Ok(mut guard) = self.0.lock()
            && let Some(flight) = guard.as_ref()
            && flight.is_advanced(live.last_check_at)
        {
            *guard = None;
        }
    }

    /// Rejects the operation unless:
    /// - When a manual `:check`/`:retry` flight is active: `incus-osd` reports one of the 6 manual-check
    ///   terminal/aborting statuses (`is_flight_completed_status`) AND `lastCheckAt` has advanced past the
    ///   flight's baseline & POST-time floor. Scheduler-only idle statuses (`Automatic updates are off`,
    ///   maintenance-window skip) NEVER clear an active manual flight.
    /// - When no flight is active: `incus-osd` reports an idle-admissible status (`is_status_idle_admissible`).
    fn ensure_idle(&self, raw_status: Option<&str>, live: &OsUpdate) -> Result<(), CallError> {
        let mut guard = self.0.lock().map_err(|_| {
            CallError::Internal("the OS update flight tracker could not be locked".to_string())
        })?;
        if let Some(flight) = guard.as_ref() {
            if is_flight_completed_status(raw_status) && flight.is_advanced(live.last_check_at) {
                *guard = None;
                return Ok(());
            }
            return Err(refused(
                "OsUpdateInProgress",
                "a previously triggered OS update check or retry is still in flight; wait for it to finish before starting another step",
            ));
        }
        if !is_status_idle_admissible(raw_status) {
            return Err(refused(
                "OsUpdateInProgress",
                "the OS is not in a settled OS update state (check may be in progress or status is unrecognized); wait for it to finish before starting another step",
            ));
        }
        Ok(())
    }
}

/// Whether `product` is a valid OS/product name for `<product> has been updated to version <ver>`:
/// either an explicit two-word OS name (`"Arca OS"`, `"Incus OS"`) or a single plain identifier token
/// (`[A-Za-z0-9._-]+`, up to 64 bytes), never arbitrary multi-word prose or punctuation.
fn is_valid_os_product(product: &str) -> bool {
    if matches!(product, "Arca OS" | "Incus OS") {
        return true;
    }
    !product.is_empty()
        && product.len() <= 64
        && product
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn parse_uint_prefix(s: &str) -> Option<(u64, &str)> {
    let digits = s.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    let val = s[..digits].parse::<u64>().ok()?;
    Some((val, &s[digits..]))
}

/// Parses an optional decimal fraction of up to `max_digits` ASCII digits, returning the scaled value
/// in units of `10^(-max_digits)` (e.g. for `max_digits = 9`, `.5` -> `500_000_000` nanoseconds).
fn parse_scaled_fraction(s: &str, max_digits: usize) -> Option<(u64, &str)> {
    let Some(after_dot) = s.strip_prefix('.') else {
        return Some((0, s));
    };
    let digits = after_dot.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 || digits > max_digits {
        return None;
    }
    let raw = after_dot[..digits].parse::<u64>().ok()?;
    let scale = 10u64.pow((max_digits - digits) as u32);
    Some((raw.checked_mul(scale)?, &after_dot[digits..]))
}

/// Parses a non-negative Go duration string into nanoseconds (`<= i64::MAX as u64`), accepting only the
/// units and fractional precisions Go's `time.Duration.String()` emits (UTF-8 `µs` U+00B5, never ASCII `us`).
fn parse_go_duration_ns(s: &str) -> Option<u64> {
    const MAX_NS: u128 = i64::MAX as u128;
    const US_NS: u128 = 1_000;
    const MS_NS: u128 = 1_000_000;
    const S_NS: u128 = 1_000_000_000;
    const M_NS: u128 = 60 * S_NS;
    const H_NS: u128 = 60 * M_NS;

    if s.is_empty() || s.len() > 64 {
        return None;
    }
    let (first, rest) = parse_uint_prefix(s)?;
    let total: u128 = if let Some(after_h) = rest.strip_prefix('h') {
        let (mins, after_m_digits) = parse_uint_prefix(after_h)?;
        let after_m = after_m_digits.strip_prefix('m')?;
        let (secs, after_s_digits) = parse_uint_prefix(after_m)?;
        let (frac_ns, unit) = parse_scaled_fraction(after_s_digits, 9)?;
        if mins >= 60 || secs >= 60 || unit != "s" {
            return None;
        }
        (first as u128)
            .checked_mul(H_NS)?
            .checked_add((mins as u128).checked_mul(M_NS)?)?
            .checked_add((secs as u128).checked_mul(S_NS)?)?
            .checked_add(frac_ns as u128)?
    } else if let Some(after_m) = rest.strip_prefix('m')
        && !after_m.starts_with('s')
    {
        let (secs, after_s_digits) = parse_uint_prefix(after_m)?;
        let (frac_ns, unit) = parse_scaled_fraction(after_s_digits, 9)?;
        if secs >= 60 || unit != "s" {
            return None;
        }
        (first as u128)
            .checked_mul(M_NS)?
            .checked_add((secs as u128).checked_mul(S_NS)?)?
            .checked_add(frac_ns as u128)?
    } else if rest == "ns" {
        first as u128
    } else {
        let after_dot = rest.strip_prefix('.');
        let frac_len = after_dot
            .map(|d| d.bytes().take_while(u8::is_ascii_digit).count())
            .unwrap_or(0);
        let unit = match after_dot {
            Some(d) if frac_len > 0 => &d[frac_len..],
            Some(_) => return None,
            None => rest,
        };
        let (unit_ns, max_frac_digits) = match unit {
            "µs" => (US_NS, 3),
            "ms" => (MS_NS, 6),
            "s" => (S_NS, 9),
            _ => return None,
        };
        let (frac_ns, trailing) = parse_scaled_fraction(rest, max_frac_digits)?;
        if trailing != unit {
            return None;
        }
        (first as u128)
            .checked_mul(unit_ns)?
            .checked_add(frac_ns as u128)?
    };
    if total > MAX_NS {
        return None;
    }
    Some(total as u64)
}

/// Formats `int_part` and `frac` (of fixed width `prec` digits) with trailing fractional zeros trimmed,
/// matching Go's `fmtFrac` in `time.Duration.String()`.
fn format_go_decimal(int_part: u64, frac: u64, prec: usize) -> String {
    if frac == 0 {
        return int_part.to_string();
    }
    let frac_str = format!("{frac:0prec$}");
    let trimmed = frac_str.trim_end_matches('0');
    format!("{int_part}.{trimmed}")
}

/// Formats a non-negative nanosecond duration identically to Go stdlib's `time.Duration.String()`.
fn format_go_duration(ns: u64) -> String {
    const US: u64 = 1_000;
    const MS: u64 = 1_000_000;
    const S: u64 = 1_000_000_000;
    const M: u64 = 60 * S;
    const H: u64 = 60 * M;

    if ns == 0 {
        "0s".to_string()
    } else if ns < US {
        format!("{ns}ns")
    } else if ns < MS {
        format!("{}µs", format_go_decimal(ns / US, ns % US, 3))
    } else if ns < S {
        format!("{}ms", format_go_decimal(ns / MS, ns % MS, 6))
    } else if ns < M {
        format!("{}s", format_go_decimal(ns / S, ns % S, 9))
    } else if ns < H {
        let mins = ns / M;
        let rem = ns % M;
        format!("{mins}m{}s", format_go_decimal(rem / S, rem % S, 9))
    } else {
        let hours = ns / H;
        let rem_h = ns % H;
        let mins = rem_h / M;
        let rem_m = rem_h % M;
        format!(
            "{hours}h{mins}m{}s",
            format_go_decimal(rem_m / S, rem_m % S, 9)
        )
    }
}

/// Whether `s` is strictly identical to Go stdlib's canonical `time.Duration.String()` output for a
/// non-negative duration (`<= i64::MAX` ns).
fn is_go_duration(s: &str) -> bool {
    parse_go_duration_ns(s).is_some_and(|ns| format_go_duration(ns) == s)
}

fn has_active_status_wording(lower: &str) -> bool {
    [
        "in progress",
        "checking",
        "downloading",
        "applying",
        "installing",
        "retrying",
        "pending",
        "retry",
    ]
    .iter()
    .any(|word| lower.contains(word))
}

/// Explicit allow-list of the 6 strictly unambiguous manual-check terminal or `fullCheck`-aborting
/// `state.status` formats emitted by `incus-osd` when `POST :check` / `POST :retry` finishes.
/// Scheduler-only idle statuses (`Automatic updates are off`, maintenance-window skip) are intentionally
/// excluded here because the periodic scheduler can write them concurrently while a manual download runs.
fn is_flight_completed_status(status: Option<&str>) -> bool {
    let Some(raw) = status else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if has_active_status_wording(&lower) {
        return false;
    }
    if matches!(
        lower.as_str(),
        "os update check completed"
            | "failed to check for os updates"
            | "failed to check for secure boot key updates"
            | "failed to refresh system extensions"
            | "failed to clear provider cache"
    ) {
        return true;
    }
    if let Some((product, ver)) = trimmed.split_once(" has been updated to version ") {
        return is_valid_os_product(product) && plain_version(ver).is_some();
    }
    false
}

/// Explicit allow-list of statuses that admit a new OTA action when NO manual flight is active:
/// the 6 manual-check terminal/aborting statuses PLUS the 2 scheduler-only idle statuses
/// (`Automatic updates are off`, maintenance-window skip with canonical Go duration).
fn is_status_idle_admissible(status: Option<&str>) -> bool {
    if is_flight_completed_status(status) {
        return true;
    }
    let Some(raw) = status else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if has_active_status_wording(&lower) {
        return false;
    }
    if lower == "automatic updates are off" {
        return true;
    }
    if let Some(dur) = trimmed.strip_prefix(
        "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in ",
    ) && is_go_duration(dur)
    {
        return true;
    }
    false
}

/// Whether an [`IncusError`] is a deterministic pre-queue refusal (4xx HTTP status or local refusal) proving
/// `incus-osd` did not queue the asynchronous check/retry. Uncertain delivery errors (timeout, I/O, decode, 5xx)
/// return `false` so the in-flight reservation stays armed.
fn is_deterministic_not_queued(error: &IncusError) -> bool {
    matches!(
        error,
        IncusError::Status { code, .. } if (400..500).contains(code)
    ) || matches!(error, IncusError::Refused(_))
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

fn optional_plain_version_field(obj: &serde_json::Map<String, Value>, key: &str) -> bool {
    match obj.get(key) {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.is_empty() || plain_version(s).is_some(),
        Some(_) => false,
    }
}

fn optional_rfc3339_field(obj: &serde_json::Map<String, Value>, key: &str) -> bool {
    match obj.get(key) {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => arca_metrics::rfc3339_ms(s).is_some(),
        Some(_) => false,
    }
}

/// Whether `s` is Go's zero `time.Time` RFC 3339 sentinel emitted by `incus-osd` before its first update check.
fn is_go_zero_time_sentinel(s: &str) -> bool {
    matches!(
        s,
        "0001-01-01T00:00:00Z"
            | "0001-01-01t00:00:00z"
            | "0001-01-01T00:00:00+00:00"
            | "0001-01-01T00:00:00-00:00"
    )
}

/// Validates `state.last_check`: accepts absent/null, Go's exact zero-time never-checked sentinel (normalized
/// to `last_check_at: None` by `arca_metrics::osd`), or a valid RFC 3339 timestamp >= 1970.
fn optional_last_check_field(obj: &serde_json::Map<String, Value>, key: &str) -> bool {
    match obj.get(key) {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => {
            is_go_zero_time_sentinel(s) || arca_metrics::rfc3339_ms(s).is_some()
        }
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
            !bake.is_empty()
                && optional_plain_version_field(bake, "version")
                && optional_plain_version_field(bake, "previous")
                && optional_rfc3339_field(bake, "started")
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
/// safety-relevant slot/health field has its expected JSON type. Any wrong-typed field (e.g. `needs_reboot: "true"`,
/// `pending_version: 123`, or empty/malformed `health.bake`) fails closed rather than silently parsing as absent.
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
        && optional_last_check_field(state, "last_check")
        && optional_plain_version_field(state, "available_version")
        && optional_string_field(state, "last_error_kind")
        && optional_plain_version_field(state, "current_version")
        && optional_plain_version_field(state, "pending_version")
        && optional_plain_version_field(state, "previous_version")
        && optional_plain_version_field(state, "good_version")
        && optional_object_field(state, "health")
        && valid_failed_versions_field(state, "failed_versions")
        && valid_bake_field(state, "bake"))
    {
        return false;
    }
    if let Some(health) = state.get("health").and_then(Value::as_object)
        && !(optional_plain_version_field(health, "current_version")
            && optional_plain_version_field(health, "pending_version")
            && optional_plain_version_field(health, "previous_version")
            && optional_plain_version_field(health, "good_version")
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
    read_live_internal(client, at, memory, false).map(|read| read.state)
}

/// The state in an update document that was just read.
pub(crate) fn read_document(update: &Value, at: u64) -> Result<OsUpdate, CallError> {
    live_of(update, || None, at, &mut UpdateMemory::default()).map(|read| read.state)
}

struct LiveRead {
    state: OsUpdate,
    raw_status: Option<String>,
    raw_bake_present: bool,
}

/// Internal live read that also returns the raw `state.status` string (for allow-listed settlement checks) and
/// whether a non-null `bake` object was present in the raw document (never persisted or returned to callers). Only the
/// `owner` is told what the OS itself says of its trouble.
fn read_live_internal(
    client: &dyn IncusOsUpdate,
    at: u64,
    memory: &mut UpdateMemory,
    owner: bool,
) -> Result<LiveRead, CallError> {
    let update = match client.get_update() {
        Ok(doc) => doc,
        Err(IncusError::Status { code: 404, .. }) => {
            return Err(refused(
                "OsUpdateUnavailable",
                "this node does not report Arca OS update state (the OS update service answered 404)",
            ));
        }
        Err(error) => {
            return Err(refused(
                "OsUpdateUnavailable",
                format!(
                    "could not read live Arca OS update state: {}",
                    client
                        .trouble()
                        .map_or_else(|| safe_incus_error(&error), |trouble| trouble.told(owner))
                ),
            ));
        }
    };
    live_of(&update, || client.get_os().ok(), at, memory)
}

/// What an update document says, with the OS environment document of `get_os` where it names no running version.
fn live_of(
    update: &Value,
    get_os: impl FnOnce() -> Option<Value>,
    at: u64,
    memory: &mut UpdateMemory,
) -> Result<LiveRead, CallError> {
    if !validate_update_document(update) {
        return Err(refused(
            "OsUpdateUnavailable",
            "the OS update service returned an empty or malformed OS update document",
        ));
    }
    let raw_status = update
        .pointer("/state/status")
        .and_then(Value::as_str)
        .map(str::to_string);
    let raw_bake_present = update
        .pointer("/state/health/bake")
        .is_some_and(|v| !v.is_null())
        || update.pointer("/state/bake").is_some_and(|v| !v.is_null());
    memory.observe_document(update);
    let has_health_version = update
        .pointer("/state/health/current_version")
        .and_then(Value::as_str)
        .is_some_and(|v| !v.is_empty());
    let os = (!has_health_version).then(get_os).flatten();
    let state = update_state(update, os.as_ref(), at, memory);
    if !state.known {
        return Err(refused(
            "OsUpdateUnavailable",
            "the OS update service returned an unreadable OS update document",
        ));
    }
    if raw_bake_present && state.bake.is_none() {
        return Err(refused(
            "OsUpdateUnavailable",
            "the OS update service returned an empty or malformed OS bake object",
        ));
    }
    Ok(LiveRead {
        state,
        raw_status,
        raw_bake_present,
    })
}

/// The step the owner approves for one named release. A rollback goes back to what is already installed.
fn release_step(step: &str) -> Option<ReleaseStep> {
    match step {
        "stage" => Some(ReleaseStep::Stage),
        "retry" => Some(ReleaseStep::Retry),
        "reboot" => Some(ReleaseStep::Reboot),
        _ => None,
    }
}

/// The release the owner read on the card, from arguments [`enrich_proposal`] filled in.
fn approved_release(args: &Value) -> Option<NamedRelease> {
    Some(NamedRelease {
        version: args["targetVersion"].as_str()?.into(),
        digest: args["targetDigest"].as_str()?.into(),
    })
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
            if args.get("targetVersion").is_some() != args.get("targetDigest").is_some() {
                return Err(
                    "args/targetVersion: stage binds a version only together with its digest"
                        .to_string(),
                );
            }
        }
        "follow" => {
            if args.get("version").is_some() || args.get("targetVersion").is_some() {
                return Err("args/version: follow takes a source or a channel".to_string());
            }
            if args.get("source").is_none() && args.get("channel").is_none() {
                return Err("args/source: follow requires a source or a channel".to_string());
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
        _ => {
            return Err("args/step: expected stage, reboot, rollback, retry or follow".to_string());
        }
    }
    if step != "follow" && (args.get("source").is_some() || args.get("channel").is_some()) {
        return Err("args/source: only follow takes a source or a channel".to_string());
    }
    if release_step(step).is_none() && args.get("targetDigest").is_some() {
        return Err(format!("args/targetDigest: {step} names no release"));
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
///
/// An OS that names its releases (`by_name`) reports `previousVersion` only while the inactive slot holds exactly that
/// version, so what failed there earlier does not matter.
fn check_rollback_eligible<'a>(
    state: &'a OsUpdate,
    raw_bake_present: bool,
    current_version: &str,
    code: &str,
    by_name: bool,
) -> Result<&'a str, CallError> {
    if has_staged_update(state) {
        return Err(refused(
            code,
            "cannot roll back: an OS update is currently staged in the inactive slot, so rollback cannot guarantee previousVersion",
        ));
    }
    if !by_name
        && state
            .failed_versions
            .as_ref()
            .is_some_and(|failed| !failed.is_empty())
    {
        return Err(refused(
            code,
            "cannot roll back: failedVersions is non-empty, so a failed OS image may occupy the inactive slot and oldest boot selection cannot guarantee previousVersion",
        ));
    }
    if raw_bake_present || state.bake.is_some() {
        return Err(refused(
            code,
            "cannot roll back: an OS health bake is currently active or recording a rollback, so the inactive slot cannot be guaranteed to hold previousVersion",
        ));
    }
    if !by_name && state.last_result.as_deref() == Some("rolled_back") {
        return Err(refused(
            code,
            "cannot roll back: the OS already reports a rolled_back state, so the alternate slot cannot be guaranteed to hold previousVersion",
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
            "cannot roll back: goodVersion differs from previousVersion, so the inactive slot is not conclusively previousVersion",
        ));
    }
    Ok(previous)
}

/// [`enrich_proposal_of`] for a caller who is not known to be the owner.
pub fn enrich_proposal(
    client: &dyn IncusOsUpdate,
    args: &Value,
    now: u64,
    in_flight: &OsUpdateFlight,
) -> Result<Value, CallError> {
    enrich_proposal_of(client, args, now, in_flight, false)
}

/// Validates preconditions against live incus-osd state and binds `currentVersion` (and `targetVersion` for
/// `reboot`, `rollback`, `retry`) into the proposal arguments. Any caller-supplied kernel-filled fields are stripped first.
/// Only the `owner` is told what the OS itself says when it refuses.
pub(crate) fn enrich_proposal_of(
    client: &dyn IncusOsUpdate,
    args: &Value,
    now: u64,
    in_flight: &OsUpdateFlight,
    owner: bool,
) -> Result<Value, CallError> {
    let mut payload = args.clone();
    let Some(object) = payload.as_object_mut() else {
        return Err(CallError::Invalid("args: expected an object".to_string()));
    };
    object.remove("currentVersion");
    object.remove("targetVersion");
    object.remove("targetDigest");

    let step = object
        .get("step")
        .and_then(Value::as_str)
        .ok_or_else(|| CallError::Invalid("args/step: step is required".to_string()))?
        .to_string();
    if !matches!(
        step.as_str(),
        "stage" | "reboot" | "rollback" | "retry" | "follow"
    ) {
        return Err(CallError::Invalid(
            "args/step: expected stage, reboot, rollback, retry or follow".to_string(),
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
    let LiveRead {
        state,
        raw_status,
        raw_bake_present,
    } = read_live_internal(client, now, &mut memory, owner)?;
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
            "the OS reported a non-plain running OS version",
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
            let previous = check_rollback_eligible(
                &state,
                raw_bake_present,
                current_version,
                "OsUpdatePreconditionFailed",
                client.release(ReleaseStep::Reboot, None).is_some(),
            )?;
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
        "follow" => {
            if client.release(ReleaseStep::Reboot, None).is_none() {
                return Err(refused(
                    "OsUpdatePreconditionFailed",
                    "cannot propose follow: this node's OS configures its own update source",
                ));
            }
        }
        _ => unreachable!(),
    }
    // Where the OS names its releases, the owner approves one of them and reads which.
    if let Some(release) =
        release_step(&step).and_then(|step| client.release(step, retry_version.as_deref()))
    {
        let release = release.map_err(|trouble| {
            refused(
                "OsUpdatePreconditionFailed",
                format!("cannot propose {step}: {}", trouble.told(owner)),
            )
        })?;
        object.insert("targetVersion".to_string(), json!(release.version));
        object.insert("targetDigest".to_string(), json!(release.digest));
    }

    Ok(payload)
}

/// Operator-facing summary sentence for an `os_update_apply` approval card.
pub fn summary(args: &Value) -> String {
    let step = args["step"].as_str().unwrap_or_default();
    let current = args["currentVersion"].as_str().unwrap_or("unknown");
    let target = args["targetVersion"].as_str().unwrap_or("unknown");
    if approved_release(args).is_some() && step != "reboot" {
        let again = if step == "retry" {
            ", which failed on it before"
        } else {
            ""
        };
        return format!("Stage Arca OS {target} on this node (running {current}){again}");
    }
    match step {
        "follow" => "Take Arca OS updates of this node from another place".to_string(),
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
    let named = approved_release(args);
    let mut rows = vec![
        ("Step".to_string(), step.to_string()),
        ("Current OS version".to_string(), current.to_string()),
    ];
    match (step, target) {
        ("stage", Some(ver)) => rows.push(("New OS version".to_string(), ver.to_string())),
        ("reboot", Some(ver)) => rows.push(("Staged OS version".to_string(), ver.to_string())),
        ("rollback", Some(ver)) => rows.push(("Rollback OS version".to_string(), ver.to_string())),
        ("retry", Some(ver)) => rows.push(("Retry OS version".to_string(), ver.to_string())),
        _ => {}
    }
    if let Some(release) = &named {
        rows.push((
            "Release digest (SHA-256)".to_string(),
            release.digest.clone(),
        ));
        rows.extend(named_effects(step));
        return rows;
    }
    for (label, key) in [("New source", "source"), ("New channel", "channel")] {
        if let Some(value) = args[key].as_str() {
            rows.push((label.to_string(), value.to_string()));
        }
    }
    let effect = match step {
        "follow" => {
            "This node looks for Arca OS releases there from now on. It still installs only a release signed by a key in its own image, and each one only after your approval. Nothing is installed now."
        }
        "stage" => {
            "Asks the OS to check for an OS-only update, verify its signature, and stage it into the inactive A/B slot. Depending on the node's OS update policy, the OS may reboot automatically immediately after staging (when auto_updates_off and auto_reboot are enabled) or during its configured restart window, without a separate reboot approval."
        }
        "reboot" => {
            "Reboots this node immediately into the staged OS version (next_boot_version: newest). Running instances will stop during the reboot; the OS health-bakes the new slot and rolls back automatically if it fails."
        }
        "rollback" => {
            "Reboots this node immediately into the previous OS version. Every VM, microVM and container on it stops at each restart. If the previous version does not start healthy, the node can restart several more times before it returns to the running one."
        }
        "retry" => {
            "Clears the failed marker for this OS version and triggers an update check. Depending on the node's OS update policy, if an update is installed the OS may reboot automatically immediately or during its configured restart window, without a separate reboot approval."
        }
        _ => "Runs an Arca OS update operation.",
    };
    rows.push(("Effect".to_string(), effect.to_string()));
    rows
}

/// What a step with a named release does, in rows short enough for the card.
fn named_effects(step: &str) -> Vec<(String, String)> {
    let row = |label: &str, text: &str| (label.to_string(), text.to_string());
    if step != "reboot" {
        return vec![row(
            "Effect",
            "Downloads exactly this release, checks its signature and digests, and writes it to the inactive slot. Nothing restarts. The version does not start before you approve the restart, not even when the machine restarts for another reason.",
        )];
    }
    vec![
        row(
            "Effect",
            "Restarts this node now into exactly this version. Every microVM, VM and container on it stops at each restart.",
        ),
        row(
            "If it fails",
            "The version has three tries. It is kept only if Arca answers and the network and Arca Link work as they do now. Otherwise the running version starts again: four restarts in all, which can take an hour.",
        ),
        row(
            "Before you approve",
            "Keep the machines this node is linked to switched on. If none of them connects, the new version counts as failed.",
        ),
    ]
}

/// Operator-facing undo explanation for an `os_update_apply` approval card.
pub fn undo_words_for(args: &Value) -> &'static str {
    let named = approved_release(args).is_some();
    match args["step"].as_str() {
        Some("stage" | "retry") if named => {
            "Nothing changes until you approve the restart. Another release can take the place of this one before that."
        }
        Some("reboot") if named => {
            "If the new version fails its trial, the running one starts again by itself. Once it is confirmed, ask your assistant to propose an OS rollback to return to the version that runs now."
        }
        Some("follow") => {
            "Ask your assistant to propose the earlier source and channel. Installed versions do not change."
        }
        Some("reboot") => {
            "If the new OS fails its health bake, the OS rolls back automatically. Otherwise ask your assistant to propose an OS rollback to boot back into the previous version."
        }
        Some("rollback") => {
            "To return to the newer version after rolling back, ask your assistant to propose an OS update stage and reboot once the host is back."
        }
        Some("retry") => {
            "Clearing the failed marker lets the OS check that version again. Depending on the node's update policy, the OS may reboot automatically immediately or during its configured restart window; if the new OS fails its health bake, the OS rolls back automatically."
        }
        _ => {
            "Staging writes into the inactive slot. Depending on the node's update policy, the OS may reboot automatically immediately or during its configured restart window; if the new OS fails its health bake, the OS rolls back automatically."
        }
    }
}

/// Re-verifies that the live `incus-osd` state has not drifted from the approved proposal arguments.
fn verify_no_drift(
    step: &str,
    approved: &Value,
    live: &OsUpdate,
    raw_bake_present: bool,
    by_name: bool,
) -> Result<(), CallError> {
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
            let eligible_previous = check_rollback_eligible(
                live,
                raw_bake_present,
                approved_current,
                "OsUpdateDrifted",
                by_name,
            )?;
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
        "follow" => Ok(()),
        _ => Err(CallError::Invalid(
            "args/step: expected stage, reboot, rollback, retry or follow".to_string(),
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
        let LiveRead {
            state: live,
            raw_status,
            raw_bake_present,
        } = read_live_internal(client.as_ref(), now, &mut memory, true)?;
        self.in_flight.ensure_idle(raw_status.as_deref(), &live)?;
        // Without a name in the approval, an OS that names its releases runs nothing.
        let staged = client.release(ReleaseStep::Reboot, None);
        let by_name = staged.is_some();
        verify_no_drift(step, &prepared, &live, raw_bake_present, by_name)?;
        let release = approved_release(&prepared);
        if by_name && release_step(step).is_some() && release.is_none() {
            return Err(refused(
                "OsUpdateDrifted",
                "this approval names no release; propose it again",
            ));
        }
        if step == "reboot"
            && let Some(staged) = &staged
            && staged.as_ref().ok() != release.as_ref()
        {
            return Err(refused(
                "OsUpdateDrifted",
                "the staged release is not the approved one; propose it again",
            ));
        }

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
        let is_async_check = matches!(step, "stage" | "retry" | "follow");
        if is_async_check {
            // Reserve the in-flight slot using the clock reading immediately BEFORE issuing the POST
            // (after the live GET and grant consumption) so an unrelated check completing in that interval
            // cannot clear the newly recorded flight.
            self.in_flight.record(pre_check_at, (self.clock)());
        }

        let post_result = match step {
            "follow" => client.follow(prepared["source"].as_str(), prepared["channel"].as_str()),
            _ if let (Some(step), Some(release)) = (release_step(step), &release) => {
                client.apply(step, release)
            }
            "stage" => client.check_os_only(),
            "retry" => client.retry_version(approved_target.as_deref().unwrap_or_default()),
            "reboot" => client.reboot(NextBootVersion::Newest),
            "rollback" => client.reboot(NextBootVersion::Oldest),
            _ => unreachable!(),
        };
        if let Err(error) = post_result {
            if is_async_check && is_deterministic_not_queued(&error) {
                self.in_flight.clear();
            }
            let words = match &error {
                // The update step of Arca OS 2 answers in fixed sentences that say what to do.
                IncusError::Refused(words) if by_name => words.clone(),
                error => safe_incus_error(error),
            };
            return Err(refused(
                "OsUpdateFailed",
                format!(
                    "the approval was used, and the OS did not complete {step}: {words}. Propose again once the host is ready"
                ),
            ));
        }

        match step {
            "stage" | "retry" | "follow" => {
                let refreshed =
                    read_live_internal(client.as_ref(), (self.clock)(), &mut memory, true).ok();
                if let Some(read) = &refreshed {
                    self.in_flight
                        .clear_if_settled(read.raw_status.as_deref(), &read.state);
                    if let Some(published) = &self.published {
                        published.publish_live(read.state.clone());
                    }
                }
                let final_state = refreshed.map(|read| read.state).unwrap_or(live);
                let target_version = if approved_target.is_some() {
                    approved_target
                } else {
                    final_state
                        .pending_version
                        .clone()
                        .or_else(|| final_state.available_version.clone())
                };
                let message = if step == "follow" {
                    "This node now takes Arca OS releases from the approved place and is looking there"
                        .to_string()
                } else if let Some(release) = &release {
                    format!(
                        "Arca OS {} is being downloaded and staged. Read os_update until pendingVersion names it",
                        release.version
                    )
                } else if step == "stage" {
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

#[cfg(test)]
mod tests {
    use super::*;

    struct MockOsUpdate {
        doc: Mutex<Value>,
        check_result: Mutex<Result<(), IncusError>>,
    }

    impl IncusOsUpdate for MockOsUpdate {
        fn get_os(&self) -> Result<Value, IncusError> {
            Err(IncusError::Status {
                code: 404,
                message: "not found".to_string(),
            })
        }

        fn get_update(&self) -> Result<Value, IncusError> {
            Ok(self.doc.lock().unwrap().clone())
        }

        fn check_os_only(&self) -> Result<(), IncusError> {
            self.check_result.lock().unwrap().clone()
        }

        fn retry_version(&self, _version: &str) -> Result<(), IncusError> {
            Ok(())
        }

        fn reboot(&self, _next: NextBootVersion) -> Result<(), IncusError> {
            Ok(())
        }
    }

    fn clean_doc(status: Option<&str>, last_check: &str) -> Value {
        let mut state = json!({
            "last_check": last_check,
            "needs_reboot": false,
            "health": {
                "current_version": "202611010000",
                "previous_version": "202610150000",
                "good_version": "202610150000",
                "last_result": "ok",
            },
        });
        if let Some(s) = status {
            state["status"] = json!(s);
        }
        json!({
            "config": { "channel": "stable" },
            "state": state,
        })
    }

    #[test]
    fn settled_status_allow_list_fails_closed_on_missing_blank_and_unknown() {
        let flight = OsUpdateFlight::default();
        flight.record(Some(1_793_527_200_000), 1_793_527_200_000);

        // Even when last_check_at strictly advances (which incus-osd does when a check starts!),
        // missing, blank, active, nonterminal-trailing, or unrecognized status MUST NOT clear flight.
        let mut advanced = OsUpdate::unknown(1_793_527_500_000);
        advanced.known = true;
        advanced.last_check_at = Some(1_793_527_500_000);

        for unsettled in [
            None,
            Some(""),
            Some("   "),
            Some("Checking for OS updates"),
            Some("Downloading update"),
            Some("Some unrecognized status"),
            Some("Failed to check for OS updates, retry in progress"),
            Some("OS has been updated to version 202612170001, retry in progress"),
            Some("OS has been updated to version 202612170001, applying apps in progress"),
            Some("Failed to check for OS updates, waiting"),
            Some("Installing update: OS has been updated to version 202612170001"),
            Some("Installing update OS has been updated to version 202612170001"),
            Some("Custom prose: OS has been updated to version 202612170001"),
            // Intermediate fullCheck statuses emitted BEFORE CheckOS completes must NOT clear flight.
            Some("Secure Boot update check completed"),
            Some("Application update check completed"),
            Some("Update server key is not trusted by this system"),
            Some("Failed to check for update for application 'incus'"),
            Some("Failed to reload application 'incus'"),
            Some("Failed to load application"),
            Some("Failed to reload application"),
            Some("Failed to start application"),
            Some(
                "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 3h0m0s; installing update",
            ),
            Some(
                "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 3h0m0s installing",
            ),
            Some(
                "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 3h0m0s, installing",
            ),
            Some(
                "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 3h0m0s1h",
            ),
            Some(
                "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 1s2s",
            ),
            Some(
                "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 1.5h2m",
            ),
            Some(
                "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 1ms2ns",
            ),
            Some(
                "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 3h60m0s",
            ),
            Some(
                "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 1.5m0s",
            ),
            Some(
                "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 60s",
            ),
            Some(
                "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 1000ms",
            ),
            Some(
                "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 0.5s",
            ),
            Some(
                "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 12.5us",
            ),
        ] {
            flight.clear_if_settled(unsettled, &advanced);
            assert!(
                matches!(
                    flight.ensure_idle(unsettled, &advanced),
                    Err(CallError::Refused { code, .. }) if code == "OsUpdateInProgress"
                ),
                "unsettled status {unsettled:?} must fail closed"
            );
        }

        // Verify canonical Go time.Duration.String() round-trip positive & negative cases directly.
        for valid_dur in [
            "0s",
            "500ns",
            "12.5µs",
            "500ms",
            "12.5s",
            "45m0s",
            "3h0m0s",
            "24h15m30.5s",
            "2562047h47m16.854775807s",
        ] {
            assert!(
                is_go_duration(valid_dur),
                "canonical Go duration {valid_dur:?} must be accepted"
            );
        }
        for bad_dur in [
            "",
            "0ns",
            "00s",
            "01m0s",
            "0h0m0s",
            "60s",
            "60m0s",
            "1000ns",
            "1000µs",
            "1000ms",
            "0.5s",
            "1.50s",
            "1.0000000001s",
            "12.5us",
            "3h0m0s1h",
            "1s2s",
            "1.5h2m",
            "1ms2ns",
            "3h60m0s",
            "3h0m60s",
            "1.5m0s",
            "1.5ns",
            "3h",
            "45m",
            "2562047h47m16.854775808s",
            "3h0m0s; installing update",
        ] {
            assert!(
                !is_go_duration(bad_dur),
                "non-canonical/invalid Go duration {bad_dur:?} must be rejected"
            );
        }

        // Scheduler-only idle statuses admit new proposals when NO flight is active,
        // but NEVER clear an active manual flight even after last_check_at advances.
        let idle_flight = OsUpdateFlight::default();
        for scheduler_idle in [
            "Automatic updates are off",
            "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 3h0m0s",
            "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 45m0s",
            "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 12.5s",
            "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 0s",
            "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 500ns",
            "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 12.5µs",
            "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 500ms",
            "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 24h15m30.5s",
            "Skipping update check outside of maintenance window(s), will check at the beginning of the next maintenance window in 2562047h47m16.854775807s",
        ] {
            assert!(
                idle_flight
                    .ensure_idle(Some(scheduler_idle), &advanced)
                    .is_ok(),
                "scheduler idle status {scheduler_idle:?} should admit when no flight is active"
            );
            flight.record(Some(1_793_527_200_000), 1_793_527_200_000);
            flight.clear_if_settled(Some(scheduler_idle), &advanced);
            assert!(
                matches!(
                    flight.ensure_idle(Some(scheduler_idle), &advanced),
                    Err(CallError::Refused { code, .. }) if code == "OsUpdateInProgress"
                ),
                "scheduler idle status {scheduler_idle:?} must NOT clear an active manual flight"
            );
        }

        // Only the 6 unambiguous manual-check terminal / fullCheck-aborting statuses clear an active flight.
        for completed in [
            "OS update check completed",
            "Failed to check for OS updates",
            "Failed to check for Secure Boot key updates",
            "Failed to refresh system extensions",
            "Failed to clear provider cache",
            "Arca OS has been updated to version 202611080000",
            "IncusOS has been updated to version 202611080000",
            "OS has been updated to version 202612170001",
        ] {
            flight.record(Some(1_793_527_200_000), 1_793_527_200_000);
            assert!(
                flight.ensure_idle(Some(completed), &advanced).is_ok(),
                "manual-check terminal status {completed:?} with newer last_check_at should clear flight"
            );
        }

        // Even when `pre_check_at` is `Some(prev)`, `observed` MUST ALSO be `>= requested_at_ms`.
        flight.record(Some(1_793_527_140_000), 1_793_527_210_000);
        let mut mid = OsUpdate::unknown(1_793_527_212_000);
        mid.known = true;
        mid.last_check_at = Some(1_793_527_205_000); // > prev (09:59:00Z), but < requested_at_ms (10:00:10Z)
        flight.clear_if_settled(Some("OS update check completed"), &mid);
        assert!(
            matches!(
                flight.ensure_idle(Some("OS update check completed"), &mid),
                Err(CallError::Refused { code, .. }) if code == "OsUpdateInProgress"
            ),
            "check between Some(prev) and requested_at_ms must NOT clear flight"
        );
        mid.last_check_at = Some(1_793_527_210_000);
        assert!(
            flight
                .ensure_idle(Some("OS update check completed"), &mid)
                .is_ok(),
            "check at >= requested_at_ms and > Some(prev) should clear flight"
        );
    }

    #[test]
    fn missing_or_malformed_last_check_cannot_settle_prematurely() {
        // 1) Malformed non-null `state.last_check` fails closed in `validate_update_document`.
        for bad_ts in ["", "not-a-timestamp", "2026-99-99", "2026-13-01T00:00:00Z"] {
            let doc = clean_doc(Some("OS update check completed"), bad_ts);
            assert!(
                !validate_update_document(&doc),
                "malformed last_check {bad_ts:?} must fail closed"
            );
        }

        // 1b) Go's exact zero-time never-checked sentinel (`0001-01-01T00:00:00Z`) passes validation
        //     and normalizes to `last_check_at: None`, allowing initial manual `stage`.
        for sentinel in ["0001-01-01T00:00:00Z", "0001-01-01T00:00:00+00:00"] {
            let doc = clean_doc(Some("Automatic updates are off"), sentinel);
            assert!(
                validate_update_document(&doc),
                "Go zero-time sentinel {sentinel} must be accepted for never-checked nodes"
            );
            let mock = MockOsUpdate {
                doc: Mutex::new(doc),
                check_result: Mutex::new(Ok(())),
            };
            let flight = OsUpdateFlight::default();
            let live = read_live(&mock, 1_793_527_200_000).expect("sentinel reads live");
            assert_eq!(live.last_check_at, None);
            let enriched = enrich_proposal(
                &mock,
                &json!({ "step": "stage" }),
                1_793_527_200_000,
                &flight,
            )
            .expect("never-checked node may propose initial manual stage");
            assert_eq!(enriched["currentVersion"], json!("202611010000"));
        }

        let mut absent_ts = clean_doc(Some("OS update check completed"), "2026-11-01T10:00:00Z");
        absent_ts["state"]
            .as_object_mut()
            .unwrap()
            .remove("last_check");
        assert!(
            validate_update_document(&absent_ts),
            "absent last_check with valid status/health is structurally valid"
        );

        // 2) With `pre_check_at: None` (absent baseline / zero-time sentinel), a stale settled snapshot whose
        //    `last_check_at` is older than `requested_at_ms` MUST NOT clear the flight.
        let requested_at = 1_793_527_200_000;
        let flight = OsUpdateFlight::default();
        flight.record(None, requested_at);

        let mut stale = OsUpdate::unknown(requested_at);
        stale.known = true;
        stale.last_check_at = Some(requested_at - 60_000);
        flight.clear_if_settled(Some("OS update check completed"), &stale);
        assert!(
            matches!(
                flight.ensure_idle(Some("OS update check completed"), &stale),
                Err(CallError::Refused { code, .. }) if code == "OsUpdateInProgress"
            ),
            "stale last_check < requested_at_ms must NOT clear flight when baseline was None"
        );

        // A settled snapshot with `last_check_at >= requested_at_ms` DOES clear the flight.
        let mut fresh = OsUpdate::unknown(requested_at);
        fresh.known = true;
        fresh.last_check_at = Some(requested_at);
        assert!(
            flight
                .ensure_idle(Some("OS update check completed"), &fresh)
                .is_ok(),
            "last_check >= requested_at_ms with settled status should clear flight"
        );
    }

    #[test]
    fn ambiguous_post_errors_retain_flight_while_4xx_clears() {
        for ambiguous in [
            IncusError::Timeout,
            IncusError::Io("connection reset".to_string()),
            IncusError::Decode("truncated".to_string()),
            IncusError::TooLarge,
            IncusError::Status {
                code: 500,
                message: "internal".to_string(),
            },
            IncusError::Status {
                code: 503,
                message: "unavailable".to_string(),
            },
        ] {
            assert!(
                !is_deterministic_not_queued(&ambiguous),
                "{ambiguous:?} must retain in-flight reservation"
            );
        }
        for deterministic in [
            IncusError::Status {
                code: 400,
                message: "bad request".to_string(),
            },
            IncusError::Status {
                code: 404,
                message: "not found".to_string(),
            },
            IncusError::Refused("local".to_string()),
        ] {
            assert!(
                is_deterministic_not_queued(&deterministic),
                "{deterministic:?} should clear pre-queue reservation"
            );
        }
    }

    #[test]
    fn non_null_bake_with_empty_or_invalid_fields_fails_closed() {
        for bad_bake in [
            json!({}),
            json!({ "started": "invalid" }),
            json!({ "version": "bad version with spaces" }),
            json!({ "unknown_key": 1 }),
        ] {
            let mut doc = clean_doc(Some("OS update check completed"), "2026-11-01T10:00:00Z");
            doc["state"]["health"]["bake"] = bad_bake.clone();
            let mock = MockOsUpdate {
                doc: Mutex::new(doc),
                check_result: Mutex::new(Ok(())),
            };
            let flight = OsUpdateFlight::default();
            let err = enrich_proposal(
                &mock,
                &json!({ "step": "rollback" }),
                1_793_527_200_000,
                &flight,
            )
            .expect_err("non-null malformed bake must fail closed");
            assert!(
                matches!(err, CallError::Refused { ref code, .. } if code == "OsUpdateUnavailable"),
                "bad bake {bad_bake} must return OsUpdateUnavailable, got {err:?}"
            );
        }

        // Defense in depth: even if state.bake is None, raw_bake_present=true refuses rollback.
        let mut state = OsUpdate::unknown(1_793_527_200_000);
        state.known = true;
        state.version = Some("202611010000".to_string());
        state.previous_version = Some("202610150000".to_string());
        state.good_version = Some("202610150000".to_string());
        let err = check_rollback_eligible(
            &state,
            true,
            "202611010000",
            "OsUpdatePreconditionFailed",
            false,
        )
        .expect_err("raw_bake_present must refuse rollback");
        assert!(matches!(
            err,
            CallError::Refused { code, .. } if code == "OsUpdatePreconditionFailed"
        ));
    }
}
