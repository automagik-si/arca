//! `service_update`: a running service made from an image by digest, or from a local image pinned by fingerprint,
//! moves to another image in one call. Before any write, an unreadable list of instance snapshots or any existing
//! instance snapshot blocks the update.
//!
//! The steps, each journalled in [`SERVICE_UPDATES_FILE`] (an append-only file of JSON lines in the state directory,
//! one `begin` line before the first Incus write, one line per step and one `end` line; no line holds a secret):
//!
//! 1. the instance is stopped, when it runs;
//! 2. its root is rebuilt from the new digest, or, for a local image, from the project's own copy of the new
//!    fingerprint. Incus keeps the config, the devices (the data volume among them), the uuid, the secrets and the
//!    firewall rules; only the root is the new image's;
//! 3. it is started;
//! 4. the health check, within a timeout: try the template's TCP port or HTTP path when set. Otherwise use the
//!    service's existing proxy or droidd check where applicable, or check that the instance stays running;
//! 5. the new digest is recorded in the service's desired state, so a restart keeps it.
//!
//! A service whose template declares a data volume that its instance has not keeps its data on the root, which the
//! rebuild replaces: it is refused before anything is written, unless the call states `eraseData`, which only an
//! approved proposal may (see [`ServiceHandler::call_update`]).
//!
//! With `withTemplate`, which only an approved proposal may state, the same run also makes the service what its
//! CURRENT template says, as `service_reconfigure` would (environment, links' values, declared secrets, ports,
//! `rawLxc`, no-new-privileges, entrypoint): the difference is worked out when the proposal is made and recorded in
//! it as `changes`, so the card shows it and the approval binds it; the run works it out again and changes nothing
//! unless it is still that difference. The record is written after the rebuild, while the instance is stopped, so the
//! node writes its config before the one start: one interruption for the image and the settings. A failure after that
//! write puts the old record back too, before the old version is started.
//!
//! Rollback rebuilds the root from the old image and starts the old version when it was running. The answer names the
//! error and says "rolled back" when that succeeds. Writes the new version made to the data volume stay there.
use super::service_reconfigure::{self, Doing, Ready, Written};
use super::*;
use crate::boot_unsettled::Mark;
use crate::service::{PortHealth, ServiceConfig};
use arca_incus::{
    ChangeFailure, IncusError, InstanceState, RebuildFailure, StateAction, StateChanger,
};
use arca_kernel::desired::Entry;
use std::cell::{Cell, RefCell};
use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// The update journal's file name in the state directory.
pub const SERVICE_UPDATES_FILE: &str = "service-updates.jsonl";
/// A journal past this size is set aside as `<name>.1`, replacing the one set aside before, and a new one is begun.
const MAX_JOURNAL_BYTES: u64 = 8 * 1024 * 1024;
/// How long health has to come, when the call states no timeout.
pub const DEFAULT_HEALTH_SECONDS: u64 = 120;
/// The longest timeout a call may state.
pub const MAX_HEALTH_SECONDS: u64 = 900;
/// One TCP attempt of the health check gives up after this long.
const CONNECT_WAIT: Duration = Duration::from_secs(2);
/// How long Incus may take over one step, a registry pull included: what a create allows for its fetch.
pub const STEP_DEADLINE: Duration = Duration::from_secs(600);
/// A service the node cannot reach has to stay running this long (at most the call's timeout).
const STAY_RUNNING_SECONDS: u64 = 10;
/// The old version, started again after a rollback, is given this long to answer.
pub const OLD_ANSWERS_SECONDS: u64 = 30;

/// One attempt of the health check: whether `address` answers on `port` now, within the time left.
/// `forwarded` is true when the address is the node's own side of a proxy: the proxy takes the connection before it dials
/// the service, so an answer is a connection that is not closed at once.
pub type Probe = Arc<dyn Fn(&str, u16, bool, Option<&str>, Duration) -> bool + Send + Sync>;

/// What a node's `service_update` does at its edges: how a port is tried and how long is waited between two tries.
#[derive(Clone)]
pub struct UpdateOptions {
    pub probe: Probe,
    pub pace: Duration,
}

impl Default for UpdateOptions {
    fn default() -> Self {
        Self {
            probe: Arc::new(probe_port),
            pace: Duration::from_secs(1),
        }
    }
}

fn probe_port(
    address: &str,
    port: u16,
    forwarded: bool,
    http_path: Option<&str>,
    remaining: Duration,
) -> bool {
    let Ok(ip) = address.parse() else {
        return false;
    };
    let deadline = Instant::now() + remaining.min(CONNECT_WAIT);
    let socket = SocketAddr::new(ip, port);
    let Ok(mut stream) = TcpStream::connect_timeout(&socket, remaining.min(CONNECT_WAIT)) else {
        return false;
    };
    if let Some(path) = http_path {
        return http_answers(&mut stream, socket, path, deadline).unwrap_or(false);
    }
    if !forwarded {
        return true;
    }
    // The proxy closes the connection if its target does not answer. A service waiting for the client leaves it open.
    let wait = deadline.saturating_duration_since(Instant::now());
    let settle = Duration::from_millis(500);
    if stream.set_read_timeout(Some(wait.min(settle))).is_err() {
        return false;
    }
    match stream.read(&mut [0; 1]) {
        Ok(read) => read > 0,
        Err(error) => {
            wait >= settle
                && matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                )
        }
    }
}

/// Check a service's declared port once, using the same local endpoint as an image update.
pub(crate) fn declared_health_answers(
    config: &ServiceConfig,
    probe: &Probe,
    timeout: Duration,
) -> Option<bool> {
    let declared = config.health.as_ref()?;
    let Reach::Port {
        address,
        port,
        forwarded,
        http_path,
    } = Reach::of(config, Some(declared))
    else {
        return None;
    };
    Some(probe(address, port, forwarded, http_path, timeout))
}

/// Read only the HTTP status. A successful response is 2xx, and redirects are never followed.
fn http_answers(
    stream: &mut TcpStream,
    socket: SocketAddr,
    path: &str,
    deadline: Instant,
) -> std::io::Result<bool> {
    let request = format!("GET {path} HTTP/1.1\r\nHost: {socket}\r\nConnection: close\r\n\r\n");
    let mut request = request.as_bytes();
    while !request.is_empty() {
        stream.set_write_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        let written = stream.write(request)?;
        if written == 0 {
            return Ok(false);
        }
        request = &request[written..];
    }
    let mut status = [0; 1024];
    let mut used = 0;
    while used < status.len() {
        stream.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        let read = stream.read(&mut status[used..])?;
        if read == 0 {
            break;
        }
        if let Some(newline) = status[used..used + read]
            .iter()
            .position(|byte| *byte == b'\n')
        {
            let end = used + newline;
            return Ok(end >= 13
                && status[end - 1] == b'\r'
                && matches!(&status[..9], b"HTTP/1.0 " | b"HTTP/1.1 ")
                && status[9] == b'2'
                && status[10..12].iter().all(u8::is_ascii_digit)
                && matches!(status[12], b' ' | b'\r'));
        }
        used += read;
    }
    Ok(false)
}

/// Why a rollback sent no start: the owner stopped the service while its health was checked ([`owner_since`]).
const OWNER_STOPPED: &str = "its owner stopped it while its health was checked";

/// Why a rebuild sent nothing: the owner stopped the service after the update began, before its stop.
const OWNER_STOPPED_FIRST: &str = "its owner stopped it after the update began";

/// Why a call that found its service replaced under the power lock, before its first mark or write, did nothing.
const REPLACED_SINCE: &str = "it was removed or made again under its name since the call began, so the service there now is not the one it was asked for";

/// The services being updated now, so one service is never moved by two calls at once.
fn updating() -> &'static Mutex<BTreeSet<String>> {
    static SET: std::sync::OnceLock<Mutex<BTreeSet<String>>> = std::sync::OnceLock::new();
    SET.get_or_init(|| Mutex::new(BTreeSet::new()))
}

/// One lock per service ([`claim_key`]): every power change of a container service's instance is made under it. An
/// owner's start, stop or restart ([`crate::lifecycle`]) holds it for the change; a key change holds it from its last
/// read of the instance through its write and its restart, and again for a rollback's decision, put-back and start; a
/// boot-only retry ([`ServiceHandler::restart_to_settle`]) from its read of the instance and of the start it owes
/// through its stop, its `/run` emptying and its start; a reconfigure for its whole change; a rebuild from its stop
/// through its final start; a removal for its removal. An owner's change lands wholly before or after each window.
///
/// The one order, never taken the other way round: an update's or a reconfigure's [`Claim`] (taken without waiting),
/// then this lock, then the node's write gate (`writes`), then the kernel's lock, then the boot record's own gate
/// ([`crate::boot_unsettled`]). Nobody holding the write gate waits for this lock. A Firecracker workspace's readiness
/// wait never holds it: a workspace takes no power lock.
pub(crate) fn power_lock(cfg: &NodeConfig, id: &EntryId) -> Arc<Mutex<()>> {
    static LOCKS: std::sync::OnceLock<Mutex<BTreeMap<String, Arc<Mutex<()>>>>> =
        std::sync::OnceLock::new();
    let mut locks = LOCKS
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    // A lock no caller holds any more is dropped, so the map stays as small as the changes running.
    locks.retain(|_, lock| Arc::strong_count(lock) > 1);
    Arc::clone(locks.entry(claim_key(cfg, id)).or_default())
}

/// An owner's word on a service's power ([`crate::lifecycle`]): a stop, or a start or restart that ended well.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnerPower {
    Stop,
    Start,
}

/// The owner's power words on each service, counted under its [`power_lock`] since this process began, with the latest
/// one: a forward start, a rollback or a recovery that finds the count moved since the call began honours that latest
/// word (a stop starts nothing; a start is started again). One key per service that was ever started or stopped by its
/// owner: a key is never dropped while a call may hold a count of it, and a removed service's key is reused by one made
/// again under its name, whose words a call of the old one never reads (each checks its incarnation first).
fn owner_power_map() -> &'static Mutex<BTreeMap<String, (u64, OwnerPower)>> {
    static WORDS: std::sync::OnceLock<Mutex<BTreeMap<String, (u64, OwnerPower)>>> =
        std::sync::OnceLock::new();
    WORDS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// How many power words the service's owner gave so far ([`owner_acted`]): what a call reads when it begins.
pub(crate) fn owner_seq(cfg: &NodeConfig, id: &EntryId) -> u64 {
    owner_power_map()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&claim_key(cfg, id))
        .map_or(0, |(seq, _)| *seq)
}

/// The owner's latest power word on the service since the count `since` ([`owner_seq`]), or `None` when none came.
pub(crate) fn owner_since(cfg: &NodeConfig, id: &EntryId, since: u64) -> Option<OwnerPower> {
    owner_power_map()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&claim_key(cfg, id))
        .filter(|(seq, _)| *seq != since)
        .map(|(_, word)| *word)
}

/// Counts an owner's power word on the service, made under its [`power_lock`]: it is the latest one.
pub(crate) fn owner_acted(cfg: &NodeConfig, id: &EntryId, word: OwnerPower) {
    let mut words = owner_power_map()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let held = words.entry(claim_key(cfg, id)).or_insert((0, word));
    *held = (held.0.wrapping_add(1), word);
}

fn claim_key(cfg: &NodeConfig, id: &EntryId) -> String {
    format!("{}\n{}", cfg.state_dir.display(), id.0)
}

pub(crate) fn is_updating(cfg: &NodeConfig, id: &EntryId) -> bool {
    updating()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(&claim_key(cfg, id))
}

pub(super) struct Claim {
    key: String,
    /// The owner's power-word count ([`owner_seq`]) read before the claim was published, under the claim set's lock:
    /// an owner's stop or start that ends once the claim may be seen is counted after it, so none is taken for the
    /// baseline.
    owner_seq: u64,
}

impl Claim {
    pub(super) fn take(id: &str) -> Option<Claim> {
        let mut set = updating().lock().unwrap_or_else(PoisonError::into_inner);
        if set.contains(id) {
            return None;
        }
        let owner_seq = owner_power_map()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .map_or(0, |(seq, _)| *seq);
        set.insert(id.to_string());
        Some(Claim {
            key: id.to_string(),
            owner_seq,
        })
    }

    /// The owner's power-word count when the claim was taken ([`Claim::take`]).
    pub(super) fn owner_seq(&self) -> u64 {
        self.owner_seq
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        updating()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
    }
}

/// Why [`ServiceHandler::amend_same`] wrote nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NotAmended {
    /// The service under the entry is not the incarnation the change was made on: it was removed, or made again under
    /// its name. Nothing of it is written, started or stopped.
    Replaced,
    /// The write gate, the kernel or the node's apply refused the write.
    Failed,
}

/// Outcome of verifying a bound incarnation against both the kernel and live Incus.
enum BoundCheck {
    Holds,
    Replaced,
    Unreadable(String),
}

/// The service's record under `id` as the kernel holds it now, when it is the incarnation `original` was read from: the
/// same logical id, creation time, project and instance. A service removed and made again under its name has another id
/// and creation time. The ids compared are the canonical ones ([`crate::kernel::Kernel::service_id`]): an older record
/// that names none is given its derived id on its first write, which is the same service, never another incarnation.
pub(super) fn same_incarnation(
    kernel: &crate::kernel::Kernel,
    id: &EntryId,
    original: &ServiceConfig,
) -> Option<ServiceConfig> {
    let logical = kernel.service_id(id, original);
    service_entries(kernel.entries())
        .into_iter()
        .find(|(entry, _)| &entry.id == id)
        .map(|(_, current)| current)
        .filter(|current| {
            kernel.service_id(id, current) == logical
                && current.created == original.created
                && current.project == original.project
                && current.instance == original.instance
        })
}

/// `sha256:` and 64 lower-case hex digits.
pub fn digest_ok(text: &str) -> bool {
    text.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

pub(crate) fn health_seconds(args: &Value) -> Result<u64, CallError> {
    match args.get("timeoutSeconds") {
        None => Ok(DEFAULT_HEALTH_SECONDS),
        Some(value) => value
            .as_u64()
            .filter(|seconds| (1..=MAX_HEALTH_SECONDS).contains(seconds))
            .ok_or_else(|| {
                CallError::Invalid(format!(
                    "timeoutSeconds: expected a whole number from 1 to {MAX_HEALTH_SECONDS}"
                ))
            }),
    }
}

pub(super) fn stays_running(seconds: u64, pace: Duration, running: impl Fn() -> bool) -> bool {
    // Look over a few seconds: one look at the first moment says little.
    let deadline = Instant::now() + Duration::from_secs(seconds.min(STAY_RUNNING_SECONDS));
    loop {
        if !running() {
            return false;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return true;
        }
        thread::sleep(pace.min(remaining));
    }
}

/// `source` with its image replaced by `digest`: `<repository>@sha256:<new>` for an OCI image by digest on a registry,
/// or the three fields of a local image pinned by the new fingerprint. `pinned_alias` is the alias of the image the
/// installed template pins when that template pins the same fingerprint: a local source takes it, since Incus decides
/// by the fingerprint and the alias is only a name kept in the record. `None` when `source` is neither kind.
pub fn source_with(source: &Value, digest: &str, pinned_alias: Option<&str>) -> Option<Value> {
    let fields = source.as_object()?;
    if fields.len() == 5 {
        if source["type"] != "image"
            || source["mode"] != "pull"
            || source["protocol"] != "oci"
            || !source["server"].as_str()?.starts_with("https://")
        {
            return None;
        }
        let (repository, old) = source["alias"].as_str()?.rsplit_once("@sha256:")?;
        if repository.is_empty() || !digest_ok(&format!("sha256:{old}")) {
            return None;
        }
        let mut next = source.clone();
        next["alias"] = json!(format!("{repository}@{digest}"));
        return Some(next);
    }
    if fields.len() != 3 || source["type"] != "image" {
        return None;
    }
    if !source["fingerprint"]
        .as_str()
        .is_some_and(|hex| digest_ok(&format!("sha256:{hex}")))
    {
        return None;
    }
    if !digest_ok(digest) {
        return None;
    }
    let hex = &digest["sha256:".len()..];
    let alias = pinned_alias
        .or_else(|| source["alias"].as_str())
        .filter(|alias| !alias.is_empty())?;
    Some(json!({ "type": "image", "alias": alias, "fingerprint": hex }))
}

/// The template a `service_create` makes its service from when the call names `digest`: the same template at that
/// digest of its own repository, by the very rule an update moves a service by ([`source_with`] over the template's
/// own source, after [`digest_ok`]), so a create can only name another build of the template's image. The digest is
/// passed to Incus untouched: a multi-arch index digest stays the index's, and each node pulls its own architecture.
/// Without `digest`, the template as it is. A digest of any other shape, or one given with a template that is not an
/// OCI image, is an invalid argument.
pub(super) fn template_at(
    template: &crate::service::Template,
    digest: Option<&Value>,
) -> Result<crate::service::Template, CallError> {
    let Some(digest) = digest else {
        return Ok(template.clone());
    };
    if template.kind != "oci" {
        return Err(CallError::Invalid(format!(
            "digest: template {} is not an OCI image by digest, so a create from it names no digest",
            template.name
        )));
    }
    let moved = digest
        .as_str()
        .filter(|digest| digest_ok(digest))
        .and_then(|digest| {
            let source = crate::service::source(template).ok()?;
            source_with(&source, digest, None).map(|_| digest)
        })
        .ok_or_else(|| {
            CallError::Invalid(
                "digest: expected sha256: and 64 lower-case hex digits, the digest of another build of the template's own image"
                    .into(),
            )
        })?;
    let mut at = template.clone();
    at.digest = Some(moved.to_string());
    Ok(at)
}

/// The image (`<registry>/<repository>`) of the OCI service a `service_update` proposal names, for the card's version
/// lookup. `None` for any other service, or a name no service has.
pub(super) fn proposed_image(
    cfg: &NodeConfig,
    entries: &[Entry],
    payload: &Value,
) -> Option<String> {
    let name = payload["name"].as_str()?;
    let scope = tenants::tenant_arg(cfg, payload, entries).ok()?;
    let scoped = tenants::scoped_entries(entries, scope.as_ref());
    let (_, config) = service_entries(&scoped)
        .into_iter()
        .find(|(_, config)| config.name == name)?;
    if config.source["protocol"] != "oci" {
        return None;
    }
    let host = config.source["server"].as_str()?.strip_prefix("https://")?;
    let (repository, _) = config.source["alias"].as_str()?.rsplit_once("@sha256:")?;
    Some(format!("{host}/{repository}"))
}

/// The source an update to `digest` gives the service `config`: the OCI source with its digest replaced, or the local
/// pinned source with the new fingerprint and the installed template's alias when that template pins the same
/// fingerprint. `None` when the service's own source is neither kind.
fn next_source(cfg: &NodeConfig, config: &ServiceConfig, digest: &str) -> Option<Value> {
    // Only a local source has an alias that the installed template can name; an OCI source keeps its repository.
    let installed = config.source.get("fingerprint").and_then(|_| {
        crate::service::load_template(&cfg.state_dir.join("templates"), &config.template).ok()
    });
    let pinned = installed
        .as_ref()
        .and_then(|template| template.local_image_pin())
        .filter(|(_, fingerprint)| digest.strip_prefix("sha256:") == Some(*fingerprint))
        .map(|(alias, _)| alias);
    source_with(&config.source, digest, pinned)
}

/// Whether two sources name the same image. A local image is the same when its fingerprint is: the alias is only the
/// name the record keeps, and Incus decides by the fingerprint.
fn same_image(one: &Value, other: &Value) -> bool {
    match (one["fingerprint"].as_str(), other["fingerprint"].as_str()) {
        (Some(a), Some(b)) => a == b,
        _ => one == other,
    }
}

/// The refusal of an update to a local image the service project's store does not hold: a local image is copied or
/// built in by hand, and Incus's own answer to a rebuild names no reason.
fn local_image_missing(name: &str, fingerprint: &str, alias: &str, project: &str) -> CallError {
    refused(format!(
        "update service {name}: the image store of the service project {project} holds no image with the fingerprint sha256:{fingerprint} that the update would rebuild from. Put it there first (`incus image copy <image> local: --alias {alias} --project {project}`, or build the image in that project), then call service_update again. Nothing was changed"
    ))
}

/// The code of a follower's update withdrawn under the service's claim ([`FollowGuard`]): nothing was changed.
pub(crate) const FOLLOW_WITHDRAWN: &str = "follow_withdrawn";

/// The Automagik follower's decision to move a service, made again under the service's claim.
pub(crate) struct FollowGuard<'a> {
    /// Why the record read under the claim no longer lets the follower move the service to its target (following
    /// turned off, or a version that is not known or not older than the target's), or `None` while it still does.
    pub(crate) withdrawn: &'a dyn Fn(&ServiceConfig) -> Option<String>,
}

fn follow_withdrawn(name: &str, why: &str) -> CallError {
    CallError::Refused {
        code: FOLLOW_WITHDRAWN.into(),
        message: format!(
            "update service {name}: the follower's move was withdrawn under the service's claim: {why}. Nothing was changed"
        ),
    }
}

/// Why a state change or a rebuild was not sent: its pending listing could not be saved.
pub(super) const NOT_LISTED: &str =
    "Arca could not record that an operation is being sent to Incus, so nothing was sent";

fn refused(message: impl Into<String>) -> CallError {
    CallError::Refused {
        code: "refused".into(),
        message: message.into(),
    }
}

/// Why one step failed.
struct Failure {
    step: &'static str,
    why: String,
    /// What Incus was asked may have happened, or may still be going on: its outcome is not known
    /// ([`outcome_unknown`]).
    unsettled: bool,
}

impl Failure {
    fn of(step: &'static str, error: &IncusError) -> Failure {
        Failure {
            step,
            why: incus_words(error),
            unsettled: outcome_unknown(error),
        }
    }

    fn said(step: &'static str, why: String) -> Failure {
        Failure {
            step,
            why,
            unsettled: false,
        }
    }
}

/// Whether a write that failed as `error` may have happened, or may still be going on, in Incus. Only Incus's own
/// refusal (an error status answered to the request, or the operation's own failed end) and the writer's refusal
/// before it sent anything prove that it did not; anything else after the request was sent (no answer in time, an
/// answer that ended or broke off before it was read, a wait that answered an error status, a read-back that did not
/// confirm it) leaves its outcome unknown. Fail-closed: a new kind of error is unknown too.
pub(crate) fn outcome_unknown(error: &IncusError) -> bool {
    !matches!(error, IncusError::Status { .. } | IncusError::Refused(_))
}

fn incus_words(error: &IncusError) -> String {
    match error {
        IncusError::Status { code, message } => format!("Incus answered {code}: {message}"),
        IncusError::Timeout => "Incus did not answer in time".to_string(),
        IncusError::Refused(why) => why.clone(),
        other => format!("Incus: {other}"),
    }
}

pub(super) struct Journal {
    pub(super) path: PathBuf,
    pub(super) id: String,
    pub(super) service: String,
    /// The service's entry id, written on each line as `entry` so a reader tells two tenants' services of one name
    /// apart. Lines written before it existed name the service alone.
    pub(super) entry: Option<String>,
    pub(super) clock: Clock,
}

impl Journal {
    pub(super) fn line(&self, step: &str, ok: bool, detail: Value) -> std::io::Result<()> {
        let mut row = json!({
            "update": self.id,
            "at": (self.clock)(),
            "service": self.service,
            "step": step,
            "ok": ok,
            "detail": detail,
        });
        if let Some(entry) = &self.entry {
            row["entry"] = json!(entry);
        }
        match fs::symlink_metadata(&self.path) {
            Ok(meta) if !meta.is_file() || meta.permissions().mode() & 0o777 != 0o600 => {
                return Err(std::io::Error::other(
                    "the service update journal is not a private file",
                ));
            }
            Ok(meta) if meta.len() > MAX_JOURNAL_BYTES => {
                let mut aside = self.path.clone().into_os_string();
                aside.push(".1");
                fs::rename(&self.path, aside)?;
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)?;
        let mut bytes = serde_json::to_vec(&row).map_err(std::io::Error::other)?;
        bytes.push(b'\n');
        file.write_all(&bytes)?;
        file.sync_all()
    }

    /// A line after the first: a journal that cannot be written is said on the log and does not stop an update that is
    /// already under way, which must still be able to put the old version back.
    pub(super) fn step(&self, step: &str, ok: bool, detail: Value) {
        if let Err(error) = self.line(step, ok, detail) {
            eprintln!("arca: the service update journal could not be written: {error}");
        }
    }
}

/// The writer of the power state and of the root of the instance `config` names.
pub(crate) fn state_changer_for(
    cfg: &NodeConfig,
    config: &ServiceConfig,
) -> Result<StateChanger, CallError> {
    let family = arca_incus::ProjectFamily::new(
        [arca_netproject::PROJECT],
        cfg.kernel.droidd_projects.iter().map(String::as_str),
    )
    .map_err(|_| internal())?;
    let mut changer =
        StateChanger::new(cfg.incus.socket.clone(), family).with_deadline(STEP_DEADLINE);
    if config.tenant.is_some() {
        changer = changer
            .with_tenants([config.project.as_str()])
            .map_err(|_| internal())?;
    }
    Ok(changer)
}

/// Why a service that keeps `/run` in memory has it on its disk, as its answer says it.
pub(super) const RUN_ON_DISK: &str = "/run stays on the container's disk, as its image has it: an entry there is not root's (a directory a non-root image keeps for its own user, which it needs), or Arca could not remove what the image keeps there, and Incus mounts a memory /run only on an empty one. A secret staged under /run touches the disk";

/// Says in the answer of a service that keeps `/run` in memory where its container's `/run` is, read from Incus:
/// `run: "memory"` (for a stopped one, from its next start), or `run: "disk"` with `runNote` saying why, or
/// `run: "unknown"` when it could not be read.
pub(super) fn say_run(cfg: &NodeConfig, config: &ServiceConfig, answer: &mut Value) {
    let place = state_changer_for(cfg, config).ok().and_then(|changer| {
        let seen = changer.read(&config.project, &config.instance).ok()?;
        changer.run_in_memory(&seen).ok()
    });
    match place {
        Some(true) => answer["run"] = json!("memory"),
        Some(false) => {
            answer["run"] = json!("disk");
            answer["runNote"] = json!(RUN_ON_DISK);
        }
        None => answer["run"] = json!("unknown"),
    }
}

/// Where the service's template declares a data volume while its instance has no `data` device: the path its data is
/// kept at inside the container, which a rebuild of the root erases. The template is read as the record kept it, then
/// as installed on the node, then as this build ships it: an installed file that is stale, edited or half installed
/// must not hide a service that keeps its data on its root. `None` when none of them declares a volume, or the
/// instance has it.
fn data_on_the_root(
    cfg: &NodeConfig,
    config: &ServiceConfig,
    seen: &InstanceState,
) -> Option<String> {
    if seen.own_devices.contains("data") {
        return None;
    }
    if let Some(data) = &config.data {
        return Some(data.path.clone());
    }
    crate::service::load_template(&cfg.state_dir.join("templates"), &config.template)
        .ok()
        .and_then(|template| template.data.map(|data| data.path))
        .or_else(|| shipped_data_path(&config.template))
}

/// The data path of the template of this name that this build ships, when it declares one.
fn shipped_data_path(template: &str) -> Option<String> {
    let file = format!("{template}.json");
    let (_, text) = crate::cmd_templates::SHIPPED
        .iter()
        .find(|(name, _)| *name == file)?;
    let shipped: Value = serde_json::from_str(text).ok()?;
    shipped["data"]["path"].as_str().map(str::to_string)
}

/// The refusal of an update that would erase the data a service keeps inside its container.
fn erasing(config: &ServiceConfig, path: &str) -> CallError {
    let (name, template) = (&config.name, &config.template);
    refused(format!(
        "update service {name}: this update would erase the service's data: {name}, made from the {template} template, keeps its data inside the container, and that template declares a data volume at {path} which {name} does not have. Give eraseData: true, which needs the owner's approval, to update it and start over with no data. Nothing was changed"
    ))
}

/// What the service's template says about no-new-privileges when it differs from what the service has: the setting an
/// update gives it. `None` when they agree, when the template cannot be read, and in a tenant. The run and the
/// proposal work it out the same way.
fn key_change(cfg: &NodeConfig, config: &ServiceConfig) -> Option<bool> {
    config
        .tenant
        .is_none()
        .then(|| {
            crate::service::load_template(&cfg.state_dir.join("templates"), &config.template).ok()
        })
        .flatten()
        .map(|template| template.no_new_privileges)
        .filter(|wanted| *wanted != config.no_new_privileges)
}

/// The refusal of an update that moves the digest while the template's no-new-privileges differs from the service's.
fn key_first(name: &str, wanted: bool) -> CallError {
    refused(format!(
        "update service {name}: its template now {} noNewPrivileges, which is applied by its own update: call service_update with the digest the service already runs, then move the digest. Or move the digest first and change the template's key afterwards, which is safer for an image that needs a setuid helper. Nothing was changed",
        if wanted { "sets" } else { "drops" }
    ))
}

/// Whether the call states `withTemplate: true`.
fn with_template(args: &Value) -> Result<bool, CallError> {
    match args.get("withTemplate") {
        None => Ok(false),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| CallError::Invalid("withTemplate: expected true or false".into())),
    }
}

/// What `withTemplate` does not go with, and what does not go without it.
fn template_conflicts(args: &Value, with: bool) -> Result<(), CallError> {
    if with && args.get("digest").is_none() {
        return Err(CallError::Invalid(
            "withTemplate: give it with the digest the service moves to".into(),
        ));
    }
    if with && args.get("noNewPrivileges").is_some() {
        return Err(CallError::Invalid(
            "noNewPrivileges: with withTemplate the template's setting is among the changes the card shows".into(),
        ));
    }
    if !with && args.get("changes").is_some() {
        return Err(CallError::Invalid(
            "changes: it is the template's difference that a proposal with withTemplate fills in; give withTemplate: true".into(),
        ));
    }
    Ok(())
}

/// Whether the durable records doubt that the service `entry` runs the image its record names: its root marked
/// unsettled ([`crate::boot_unsettled::image_unsettled`]), its boot marked unsettled, or a write an earlier call left
/// open. The kernel's own open writes are the handler's to add ([`ServiceHandler::image_doubted`]).
pub(super) fn doubted_on_disk(cfg: &NodeConfig, entry: &EntryId) -> bool {
    crate::boot_unsettled::image_unsettled(cfg, entry)
        || crate::boot_unsettled::unsettled(cfg, entry)
        || crate::boot_unsettled::carried_open(cfg, entry)
}

impl ServiceHandler {
    /// Whether anything doubts that the service `entry` runs the image its record names ([`doubted_on_disk`], or a
    /// write the kernel holds open): then no "already runs this digest" shortcut is taken.
    pub(super) fn image_doubted(&self, entry: &EntryId) -> bool {
        doubted_on_disk(&self.cfg, entry) || self.kernel_open(&entry.0)
    }
}

/// The refusal of `withTemplate` for the digest the service already runs: there is no rebuild to ride on.
fn same_digest_with_template(name: &str) -> CallError {
    refused(format!(
        "update service {name}: the service already runs this digest, so there is no new image for withTemplate to go in with: service_reconfigure applies its template alone. Nothing was changed"
    ))
}

/// What a proposal of `service_update` is held to when it is made, so the owner is never shown a card for an update
/// the node would refuse: one that mixes `follow` with what it does not go with, or that would erase the service's
/// data without `eraseData`. Answers the arguments to record. A card that states `eraseData` for a service that has
/// its data volume would say the data is erased when it is not, so the node leaves `eraseData` out of such a
/// proposal. What cannot be read now (an instance, a record) is left to the run, which checks again.
pub(super) fn check_proposal(
    cfg: &NodeConfig,
    entries: &[Entry],
    payload: &Value,
) -> Result<Value, CallError> {
    if payload.get("settings").is_some() {
        let mut bound = payload.clone();
        bound["changes"] = service_vm_settings::plan(cfg, entries, payload)?.changes;
        return Ok(bound);
    }
    // The template's difference is the node's to work out: what a caller sent there is never kept.
    let mut payload = payload.clone();
    if let Some(object) = payload.as_object_mut() {
        object.remove("changes");
    }
    let payload = &payload;
    if payload.get("follow").is_some() {
        conflicts(payload)?;
        return Ok(payload.clone());
    }
    let with = with_template(payload)?;
    template_conflicts(payload, with)?;
    let erase = payload.get("eraseData").and_then(Value::as_bool) == Some(true);
    let Some(name) = payload["name"].as_str() else {
        return Ok(payload.clone());
    };
    let scope = tenants::tenant_arg(cfg, payload, entries)?;
    let scoped = tenants::scoped_entries(entries, scope.as_ref());
    let Some((entry, config)) = service_entries(&scoped)
        .into_iter()
        .find(|(_, config)| config.name == name)
    else {
        return Ok(payload.clone());
    };
    if config.adopted || config.function.is_some() || config.vm.is_some() {
        return Ok(payload.clone());
    }
    let moves = payload["digest"]
        .as_str()
        .and_then(|digest| next_source(cfg, &config, digest))
        .is_some_and(|source| !same_image(&source, &config.source));
    // Only a root in doubt is rebuilt for the image it names, so only then may a template go in with it: with a settled
    // root, a boot or write in doubt makes the run restart the service to verify its boot
    // ([`ServiceHandler::restart_to_settle`]) and refuse a template, so the card is decided the same way.
    let root_doubted = crate::boot_unsettled::image_unsettled(cfg, &entry.id);
    // With the template: the difference the run would apply, worked out now as `service_reconfigure` works it out,
    // so the card shows it and the approval binds it. No-new-privileges is among it, so the key's own path is not
    // taken.
    let mut payload = payload.clone();
    if with {
        if !moves && !root_doubted {
            return Err(same_digest_with_template(name));
        }
        payload["changes"] =
            service_reconfigure::plan(Doing::Update, cfg, &scoped, &config, &BTreeSet::new())?
                .changes;
        return data_check(cfg, &config, payload, erase);
    }
    let payload = &payload;
    // The key change the run will make, worked out as the run works it out. A same-digest proposal is that change
    // alone, with a card of its own: it restarts the service and erases nothing, so it needs no `eraseData`, and a
    // card that states it is refused. A digest move while the key differs is refused, so the owner never sees a card
    // the run would refuse.
    let wanted = key_change(cfg, &config);
    match (
        wanted,
        payload.get("noNewPrivileges").and_then(Value::as_bool),
    ) {
        (Some(wanted), _) if moves => return Err(key_first(name, wanted)),
        (Some(wanted), stated) => {
            if stated.is_some_and(|stated| stated != wanted) || erase {
                return Err(CallError::Invalid(
                    "noNewPrivileges, eraseData: the update at the digest the service runs only sets no-new-privileges to what its template says, and erases nothing".into(),
                ));
            }
            if wanted
                && let Some(why) = crate::handlers::no_new_privileges_refusal(
                    &arca_incus::UnixIncus::new(cfg.incus.socket.clone()),
                    &config.template,
                )
            {
                return Err(refused(format!(
                    "update service {name}: {}",
                    why.replace("Nothing was created", "Nothing was changed")
                )));
            }
            let mut keyed = payload.clone();
            keyed["noNewPrivileges"] = json!(wanted);
            return Ok(keyed);
        }
        (None, Some(_)) => {
            return Err(CallError::Invalid(format!(
                "noNewPrivileges: the service's template says what the service already has. {}",
                RETRY_WITHOUT_KEY
            )));
        }
        (None, None) => {}
    }
    // The digest the service runs, on a root not in doubt: the run restarts it (or finds nothing to do) and never
    // rebuilds or erases its root disk, so no `eraseData` is needed, and a card that states it is refused.
    if !moves && !root_doubted {
        if erase {
            return Err(CallError::Invalid(
                "eraseData: the update at the digest the service runs never rebuilds its root disk (it restarts the service to verify a boot in doubt), so it erases nothing".into(),
            ));
        }
        return Ok(payload.clone());
    }
    data_check(cfg, &config, payload.clone(), erase)
}

/// The retry a call that named no-new-privileges the service already has is told to make.
const RETRY_WITHOUT_KEY: &str = "Leave noNewPrivileges out: service_update with the service's name and its digest alone restarts it to verify a boot in doubt, and service_reconfigure applies its template";

/// The data part of [`check_proposal`]: an update that would erase the service's data without `eraseData` is refused,
/// and `eraseData` is left out for a service that has its volume. What cannot be read now is left to the run.
fn data_check(
    cfg: &NodeConfig,
    config: &ServiceConfig,
    payload: Value,
    erase: bool,
) -> Result<Value, CallError> {
    let Ok(changer) = state_changer_for(cfg, config) else {
        return Ok(payload);
    };
    let Ok(seen) = changer.read(&config.project, &config.instance) else {
        return Ok(payload);
    };
    match (data_on_the_root(cfg, config, &seen), erase) {
        (Some(path), false) => Err(erasing(config, &path)),
        (None, true) => {
            let mut plain = payload;
            if let Some(object) = plain.as_object_mut() {
                object.remove("eraseData");
            }
            Ok(plain)
        }
        _ => Ok(payload),
    }
}

/// What `follow` does not go with: a digest, a timeout, `eraseData`. Said in the words the call uses.
fn conflicts(args: &Value) -> Result<(), CallError> {
    if args.get("digest").is_some() || args.get("timeoutSeconds").is_some() {
        return Err(CallError::Invalid(
            "follow: give it alone; a call moves a service to a digest or sets whether it follows Automagik, not both".into(),
        ));
    }
    if args.get("eraseData").is_some() {
        return Err(CallError::Invalid(
            "eraseData: give it with a digest, not with follow".into(),
        ));
    }
    if args.get("noNewPrivileges").is_some() {
        return Err(CallError::Invalid(
            "noNewPrivileges: it is set by an update at the service's digest, not with follow"
                .into(),
        ));
    }
    if args.get("withTemplate").is_some() || args.get("changes").is_some() {
        return Err(CallError::Invalid(
            "withTemplate: give it with a digest, not with follow".into(),
        ));
    }
    Ok(())
}

impl ServiceHandler {
    fn update_workspace_now(
        &self,
        name: &str,
        args: &Value,
        entries: &[Entry],
    ) -> Result<Value, CallError> {
        if args["updateNow"] != true
            || [
                "digest",
                "settings",
                "timeoutSeconds",
                "follow",
                "eraseData",
                "noNewPrivileges",
                "withTemplate",
                "changes",
                "approval",
            ]
            .iter()
            .any(|key| args.get(key).is_some())
        {
            return Err(CallError::Invalid(
                "updateNow: give true without other update options".into(),
            ));
        }
        let (seen, _) = service_entries(entries)
            .into_iter()
            .find(|(_, service)| service.name == name)
            .ok_or_else(|| service_not_found(format!("service {name}: not found")))?;
        let _write = self.writes.lock().map_err(|_| internal())?;
        let (_, service) = service_entries(lock(&self.kernel)?.entries())
            .into_iter()
            .find(|(entry, service)| {
                entry.id == seen.id
                    && entry.config["id"] == seen.config["id"]
                    && matches!(
                        service.backend,
                        Some(crate::service::ServiceBackend::Firecracker { .. })
                    )
            })
            .ok_or_else(|| crate::workspace::refused("updateNow needs a Firecracker workspace"))?;
        crate::workspace::update_now(&self.cfg, &service)?;
        Ok(json!({
            "service": name, "updated": false, "scheduled": true,
            "message": "Automagik release check queued. A staged release starts on the next workspace restart.",
        }))
    }

    /// The writer of the power state and of the root of this service's instance.
    pub(super) fn state_changer(&self, config: &ServiceConfig) -> Result<StateChanger, CallError> {
        state_changer_for(&self.cfg, config)
    }

    /// Saves every object the kernel holds a write of the service open on ([`crate::kernel::Kernel::open_targets`],
    /// every object it has while it has not converged) to the open-write record, before a call's first proposal: a
    /// proposal that lets the kernel take the entry for converged (a retry of the settings it last applied, after an
    /// earlier call could not save its open write and so put nothing back) would otherwise hide a write that may still
    /// land, since a converged kernel lists nothing open. A call's own writes after it are saved one by one, by the
    /// objects each may land on ([`ServiceHandler::write_targets`]), and nothing is put back once one could not be.
    /// An error means nothing may be proposed.
    /// Once the record holds them, the entry's watermark moves over the effects carried
    /// ([`crate::kernel::Kernel::account_carried`]), as a proposal's own carry moves it: a call that saves an open write
    /// and makes no proposal after it (a boot-only retry) never leaves that effect above the watermark, where a later
    /// retry or proposal would list it again after an operator cleared it. A record that cannot be saved moves nothing.
    pub(super) fn save_open_before_proposal(&self, entry_id: &str) -> std::io::Result<()> {
        let entry = EntryId(entry_id.to_string());
        let Ok(mut kernel) = lock(&self.kernel) else {
            return self.carry_open(entry_id, &super::service_reconfigure::entry_wide());
        };
        let targets = kernel.open_targets(&entry, None);
        let through = kernel.carried_through(&entry);
        let persisted = crate::boot_unsettled::carried_watermark(&self.cfg.state_dir, &entry);
        let reconcile = through
            .into_iter()
            .chain((persisted > 0).then_some(persisted))
            .max();
        self.carry_open_through(entry_id, &targets, through)?;
        if let Some(through) = reconcile {
            kernel.account_carried(&entry, through).map_err(|error| {
                std::io::Error::other(format!(
                    "{entry_id}'s open writes were saved, but its watermark could not be persisted to desired.json ({error:?})"
                ))
            })?;
        }
        Ok(())
    }

    /// Changes one service's record as the kernel holds it now, under the node's write gate: a change that came
    /// meanwhile is kept. Answers the record before and after.
    pub(super) fn amend(
        &self,
        entry_id: &str,
        name: &str,
        change: impl FnOnce(&mut ServiceConfig),
    ) -> Result<(ServiceConfig, ServiceConfig), CallError> {
        let _write = self.writes.lock().map_err(|_| internal())?;
        self.amend_under_gate(entry_id, name, change)
    }

    /// [`ServiceHandler::amend`], made only on the incarnation `original` was read from with the instance `verified`
    /// names, checked under the write gate first ([`ServiceHandler::incarnation_holds`]): a service removed and made
    /// again under its name gets no write. With `only_live` (the follower's), the instance is read once more and one
    /// that is not that same instance live, or that cannot be read, gets no write, and the move is withdrawn
    /// ([`FOLLOW_WITHDRAWN`]).
    fn amend_checked(
        &self,
        entry_id: &str,
        original: &ServiceConfig,
        verified: (&StateChanger, &InstanceState),
        only_live: bool,
        change: impl FnOnce(&mut ServiceConfig),
    ) -> Result<(ServiceConfig, ServiceConfig), CallError> {
        let name = &original.name;
        let _write = self.writes.lock().map_err(|_| internal())?;
        if !self.incarnation_holds(entry_id, original, Some(verified)) {
            return Err(if only_live {
                follow_withdrawn(name, REPLACED_SINCE)
            } else {
                refused(format!(
                    "update service {name}: {REPLACED_SINCE}. Nothing was changed"
                ))
            });
        }
        if only_live {
            let (changer, seen) = verified;
            match changer.read(&seen.project, &seen.name) {
                Ok(now) if now.uuid == seen.uuid && now.kind == seen.kind && now.is_live() => {}
                Ok(now) => {
                    return Err(follow_withdrawn(
                        name,
                        &format!(
                            "the service is {} now, and the follower does not change a service its owner stopped",
                            now.status.to_lowercase()
                        ),
                    ));
                }
                Err(error) => {
                    return Err(follow_withdrawn(
                        name,
                        &format!(
                            "its instance was not read before the write ({})",
                            incus_words(&error)
                        ),
                    ));
                }
            }
        }
        self.amend_under_gate(entry_id, name, change)
    }

    /// [`ServiceHandler::amend`], made only on the same incarnation of the service as `original`, checked under the write
    /// gate before anything is written: its record is still there under the entry with the same id and creation time,
    /// and the instance the kernel holds for it, and the one Incus answers now under its name when `live` names the one
    /// it was verified as, is that same instance. A service removed and made again under its name (a new record, a new
    /// instance) gets no write.
    pub(super) fn amend_same(
        &self,
        entry_id: &str,
        original: &ServiceConfig,
        live: Option<(&StateChanger, &InstanceState)>,
        change: impl FnOnce(&mut ServiceConfig),
    ) -> Result<(ServiceConfig, ServiceConfig), NotAmended> {
        let _write = self.writes.lock().map_err(|_| NotAmended::Failed)?;
        if !self.incarnation_holds(entry_id, original, live) {
            return Err(NotAmended::Replaced);
        }
        self.amend_under_gate(entry_id, &original.name, change)
            .map_err(|_| NotAmended::Failed)
    }

    /// Whether the service under `entry_id` is still the incarnation `original` was read from: its record is there with
    /// the same id, creation time, project and instance, and, when `live` names the instance it was verified as, the
    /// instance the kernel holds for it and the one Incus answers now under its name are that same one. A service
    /// removed and made again under its name (a new record, a new instance) is not. The caller holds the write gate (or
    /// the service's power lock, which a removal takes first), so the answer holds until it lets go. A kernel or an
    /// instance that cannot be read is not the same.
    pub(super) fn incarnation_holds(
        &self,
        entry_id: &str,
        original: &ServiceConfig,
        live: Option<(&StateChanger, &InstanceState)>,
    ) -> bool {
        let id = EntryId(entry_id.to_string());
        let recorded = lock(&self.kernel).is_ok_and(|kernel| {
            let same = same_incarnation(&kernel, &id, original).is_some();
            let held = kernel.service_uuid(&id, &original.instance);
            same && live.is_none_or(|(_, seen)| held.is_some() && held == seen.uuid)
        });
        recorded
            && live.is_none_or(|(changer, seen)| {
                changer
                    .read(&seen.project, &seen.name)
                    .is_ok_and(|now| now.uuid == seen.uuid && now.kind == seen.kind)
            })
    }

    /// Whether the service under `entry` is still the incarnation `config` was read from ([`same_incarnation`]) with
    /// the instance `bound` that the kernel held for it then: distinguishes a confirmed match (`Holds`), an observed
    /// replacement (`Replaced`), and an unreadable kernel or Incus state (`Unreadable`).
    fn bound_check(
        &self,
        entry: &EntryId,
        config: &ServiceConfig,
        bound: Option<&str>,
        changer: &StateChanger,
    ) -> BoundCheck {
        let Some(bound) = bound else {
            return BoundCheck::Replaced;
        };
        let kernel = match lock(&self.kernel) {
            Ok(kernel) => kernel,
            Err(_) => return BoundCheck::Unreadable("the service record could not be read".into()),
        };
        let recorded = same_incarnation(&kernel, entry, config).is_some()
            && kernel.service_uuid(entry, &config.instance).as_deref() == Some(bound);
        drop(kernel);
        if !recorded {
            return BoundCheck::Replaced;
        }
        match changer.read(&config.project, &config.instance) {
            Ok(now) if now.uuid.as_deref() == Some(bound) && now.kind == "container" => {
                BoundCheck::Holds
            }
            Ok(_) => BoundCheck::Replaced,
            Err(error) => BoundCheck::Unreadable(format!(
                "its instance could not be read ({})",
                incus_words(&error)
            )),
        }
    }

    /// Whether the service under `entry` is still the incarnation `config` was read from ([`same_incarnation`]) with
    /// the instance `bound` that the kernel held for it then: the kernel holds that same instance for it now, and Incus
    /// answers that same container under its name. The caller holds the service's power lock, which a removal takes
    /// first, so the answer holds until it lets go. No bound instance, a kernel or an instance that cannot be read, is
    /// not the same.
    pub(super) fn bound_now(
        &self,
        entry: &EntryId,
        config: &ServiceConfig,
        bound: Option<&str>,
        changer: &StateChanger,
    ) -> bool {
        matches!(
            self.bound_check(entry, config, bound, changer),
            BoundCheck::Holds
        )
    }

    pub(super) fn amend_under_gate(
        &self,
        entry_id: &str,
        name: &str,
        change: impl FnOnce(&mut ServiceConfig),
    ) -> Result<(ServiceConfig, ServiceConfig), CallError> {
        let mut kernel = lock(&self.kernel)?;
        let before = service_entries(kernel.entries())
            .into_iter()
            .find(|(entry, _)| entry.id.0 == entry_id)
            .map(|(_, config)| config)
            .ok_or_else(|| service_not_found(format!("service {name}: not found")))?;
        let mut after = before.clone();
        change(&mut after);
        let change = service_wiring::change(&after)?;
        let ids = [entry_id];
        let outcomes = kernel
            .propose(vec![change], (self.clock)())
            .map_err(|error| service_wiring::state_not_saved("service_update", &error))?;
        if service_wiring::failed_for(&outcomes, &ids) {
            return Err(refused(format!(
                "service {name}: {}",
                service_wiring::failure_reason(&outcomes, &ids)
                    .unwrap_or_else(|| "the node did not apply the change".to_string())
            )));
        }
        Ok((before, after))
    }

    /// `service_update` with `follow`: whether the node's follower moves this service to Automagik's newest published
    /// server image. Only a container of the node's own project made from that image by digest can say it.
    fn set_follow(&self, name: &str, follow: bool, entries: &[Entry]) -> Result<Value, CallError> {
        let Some((entry, config)) = service_entries(entries)
            .into_iter()
            .find(|(_, config)| config.name == name)
        else {
            return Err(service_not_found(format!("service {name}: not found")));
        };
        if !config.can_follow_automagik() {
            return Err(refused(format!(
                "service {name}: only a container of this node's own project made from {} by digest can follow Automagik. Nothing was changed",
                crate::service::AUTOMAGIK_IMAGE
            )));
        }
        // Under the service's claim, as every update of it: an opt-out never lands between a follower's move reading the
        // record and its first write.
        let _claim = Claim::take(&claim_key(&self.cfg, &entry.id)).ok_or_else(|| {
            refused(format!(
                "service {name}: another update of this service is running: ask again once it has ended. Nothing was changed"
            ))
        })?;
        let value = if follow {
            crate::service::FOLLOW_AUTOMAGIK
        } else {
            crate::service::FOLLOW_NONE
        };
        let (before, _) = self.amend(&entry.id.0, name, |record| {
            record.follow = Some(value.to_string());
        })?;
        let changed = before.follows_automagik() != follow;
        if changed {
            Journal {
                path: self.cfg.state_dir.join(SERVICE_UPDATES_FILE),
                id: format!("follow-{}-{}", entry.id.0, (self.clock)()),
                service: name.to_string(),
                entry: Some(entry.id.0.clone()),
                clock: self.clock.clone(),
            }
            .step("follow set", true, json!({ "follow": follow }));
        }
        Ok(json!({
            "updated": false,
            "service": name,
            "follow": follow,
            "message": if follow {
                format!("service {name} follows Automagik's releases")
            } else {
                format!("service {name} stays where it is: it no longer follows Automagik's releases")
            },
        }))
    }

    /// `service_update`: moves the service `name` to `digest`. `entries` are the ones the call may see, a tenant's when
    /// it names one. `approved` is true when the call runs from an approved proposal: only then may `eraseData` be
    /// given, since it lets the update erase what the service keeps inside its container.
    pub(super) fn call_update(
        &self,
        args: &Value,
        entries: &[Entry],
        approved: bool,
    ) -> Result<Value, CallError> {
        self.call_update_following(args, entries, approved, None)
    }

    /// [`ServiceHandler::call_update`] for the Automagik follower, whose decision to move the service (`follow`) was
    /// made from a record and an instance read before the service's claim: it is made again under the claim, from the
    /// record read there and the instance read before the first write, and withdrawn with nothing changed
    /// ([`FOLLOW_WITHDRAWN`]) when it no longer holds.
    pub(crate) fn call_update_following(
        &self,
        args: &Value,
        entries: &[Entry],
        approved: bool,
        follow: Option<&FollowGuard<'_>>,
    ) -> Result<Value, CallError> {
        let name = service_name(args)?;
        if args.get("updateNow").is_some() {
            return self.update_workspace_now(&name, args, entries);
        }
        let erase = match args.get("eraseData") {
            None => false,
            Some(value) => value
                .as_bool()
                .ok_or_else(|| CallError::Invalid("eraseData: expected true or false".into()))?,
        };
        if args.get("follow").is_some() {
            conflicts(args)?;
        }
        if erase && !approved {
            return Err(refused(format!(
                "update service {name}: eraseData erases the service's data, so it needs the owner's approval: propose the update with action_propose, and the card says in words that the data is erased. Nothing was changed"
            )));
        }
        let with = if args.get("follow").is_some() {
            false
        } else {
            let with = with_template(args)?;
            template_conflicts(args, with)?;
            with
        };
        if with && !approved {
            return Err(refused(format!(
                "update service {name}: withTemplate also makes the service what its template says now, which runs only from a card the owner approved: propose it with action_propose, and the card shows every change it makes. Nothing was changed"
            )));
        }
        if let Some(follow) = args.get("follow") {
            if args.get("digest").is_some() || args.get("timeoutSeconds").is_some() {
                return Err(CallError::Invalid(
                    "follow: give it alone; a call moves a service to a digest or sets whether it follows Automagik, not both".into(),
                ));
            }
            let follow = follow
                .as_bool()
                .ok_or_else(|| CallError::Invalid("follow: expected true or false".into()))?;
            return self.set_follow(&name, follow, entries);
        }
        let service = service_entries(entries)
            .into_iter()
            .find(|(_, config)| config.name == name);
        if service.as_ref().is_some_and(|(_, config)| {
            matches!(
                config.backend,
                Some(crate::service::ServiceBackend::Firecracker { .. })
            )
        }) {
            return Err(crate::workspace::refused(
                "Firecracker workspaces take updates from the Automagik server lane; use updateNow",
            ));
        }
        if !with
            && !erase
            && args.get("noNewPrivileges").is_none()
            && let Some((entry, config)) = &service
            && config.vm.is_some()
            && !config.adopted
        {
            return self.update_vm_pin(entry, &name, args);
        }
        let digest = args["digest"]
            .as_str()
            .filter(|digest| digest_ok(digest))
            .ok_or_else(|| {
                CallError::Invalid("digest: expected sha256: and 64 lower-case hex digits".into())
            })?
            .to_string();
        let seconds = health_seconds(args)?;
        let Some((seen_entry, _)) = service else {
            return Err(service_not_found(format!("service {name}: not found")));
        };
        let said =
            |why: &str| refused(format!("update service {name}: {why}. Nothing was changed"));
        // The service's claim first, then its record read again under it: the entries the call was given were read
        // before the claim, so an update that finished meanwhile may have moved the image. Every decision below (the
        // "already runs" shortcut, the key's route, the image a rollback puts back) is made from the record as it is
        // once no other update of it can run.
        let claim = Claim::take(&claim_key(&self.cfg, &seen_entry.id))
            .ok_or_else(|| said("another update of this service is running"))?;
        // The owner's power words are counted from the claim on, read before it was published ([`Claim::take`]): a
        // rebuild's stop or start that finds one since honours the latest ([`Run::forward`], [`Run::start_again`]).
        let stops = claim.owner_seq();
        // The entries the call may see, as the kernel holds them under the claim and as the call's tenant scopes them: the
        // template's plan resolves its links and ports against these (a provider added since among them), never against
        // the ones read before it.
        // The instance the kernel holds for the service is read in that same snapshot, so the logical service and its
        // instance are bound together from here: every later check (and the one under the power lock before the first
        // mark or write) holds the service to both, and a service removed and made again under its name meanwhile is
        // another one, whatever both reads of its uuid say then.
        let (entries, bound_uuid): (Vec<Entry>, Option<String>) = {
            let kernel = lock(&self.kernel)?;
            let scope = tenants::tenant_arg(&self.cfg, args, kernel.entries())?;
            let scoped = tenants::scoped_entries(kernel.entries(), scope.as_ref());
            let uuid = service_entries(&scoped)
                .into_iter()
                .find(|(held, config)| held.id == seen_entry.id && config.name == name)
                .and_then(|(held, config)| kernel.service_uuid(&held.id, &config.instance));
            (scoped, uuid)
        };
        let entries = entries.as_slice();
        let Some((entry, config)) = service_entries(entries)
            .into_iter()
            .find(|(held, config)| held.id == seen_entry.id && config.name == name)
        else {
            return Err(service_not_found(format!("service {name}: not found")));
        };
        if config.adopted {
            return Err(service_wiring::adopted(&name));
        }
        // The follower's decision, made again from the record read under the claim: following still on, and the
        // version it names still older than the target's (another update may have installed a newer one meanwhile).
        if let Some(why) = follow.and_then(|guard| (guard.withdrawn)(&config)) {
            return Err(follow_withdrawn(&name, &why));
        }
        if config.function.is_some() || config.vm.is_some() {
            return Err(said(
                "only a container service made from an image by digest or a local image pinned by fingerprint can be updated",
            ));
        }
        let Some(new_source) = next_source(&self.cfg, &config, &digest) else {
            return Err(said(
                "the service is not made from an OCI image by digest on a registry, nor from a local image pinned by fingerprint",
            ));
        };
        let installed =
            crate::service::load_template(&self.cfg.state_dir.join("templates"), &config.template);
        let health = installed
            .as_ref()
            .map_or(config.health.as_ref(), |template| template.health.as_ref());
        if health.is_none() && config.ports.is_empty() {
            return Err(said(
                "its template declares no port, so there is nothing to check after the start",
            ));
        }
        // The follower's whole decision, made once more before any route (the key's, the "already runs" shortcut and
        // the rebuild alike): a record already naming the target whose root or boot is in doubt is not taken as
        // running it, as the follower's first look does not, and the instance must be the one Arca made, live.
        if follow.is_some() {
            if same_image(&new_source, &config.source) && self.image_doubted(&entry.id) {
                return Err(follow_withdrawn(
                    &name,
                    "its record names the target's image already, but its root or boot is in doubt, so it is not known to run it",
                ));
            }
            let seen = self
                .state_changer(&config)?
                .read(&config.project, &config.instance)
                .map_err(|error| {
                    said(&format!(
                        "its instance was not read ({})",
                        incus_words(&error)
                    ))
                })?;
            let journalled = lock(&self.kernel)?.service_uuid(&entry.id, &config.instance);
            if seen.kind != "container"
                || journalled.is_none()
                || journalled != seen.uuid
                || journalled != bound_uuid
            {
                return Err(said("its instance is not the one Arca created for it"));
            }
            if !seen.is_live() {
                return Err(follow_withdrawn(
                    &name,
                    &format!(
                        "the service is {} now, and the follower does not start a service its owner stopped",
                        seen.status.to_lowercase()
                    ),
                ));
            }
        }
        // What the template says now about no-new-privileges, against what the service has. A difference is applied
        // as a config write and a restart, never a rebuild, so the data stays where it is. It is its own step: an
        // update that also moves the digest is refused, so no answer mixes the two and a failure of one never
        // leaves the other half done.
        let wanted = if with {
            None
        } else {
            key_change(&self.cfg, &config)
        };
        // A root that is not in doubt holds the record's image: it is never rebuilt for that same image.
        let root_doubted = crate::boot_unsettled::image_unsettled(&self.cfg, &entry.id);
        // A card that approved erasing the data for a rebuild of a root in doubt, run once that root has settled: no
        // rebuild happens on any route (the key's among them, whatever the template says now), so the card no longer says
        // what would be done, and it is refused before any route is taken, as its proposal would be now.
        if erase && same_image(&new_source, &config.source) && !root_doubted {
            return Err(said(
                "eraseData: the owner approved erasing its data for a rebuild of a root in doubt, but its root now holds this digest and is not rebuilt, so the card no longer says what would be done: propose the update again without eraseData",
            ));
        }
        if let Some(wanted) = wanted {
            if !same_image(&new_source, &config.source) {
                return Err(key_first(&name, wanted));
            }
            // The key's route writes a setting and restarts: it never rebuilds the root, so it never erases data. A card
            // that approved erasing it (for a rebuild of a root in doubt, whatever that root's mark says now) does not say
            // what this route does, as its proposal would be refused now.
            if erase {
                return Err(said(
                    "eraseData: the owner approved erasing its data for a rebuild, but its template now changes no-new-privileges, which is a restart that rebuilds nothing and erases nothing, so the card no longer says what would be done: propose the update again without eraseData",
                ));
            }
            // A card the owner approved names the setting it gave: the template must still say it. An approved card that
            // named none was made for another route (the template said what the service has then), so it never turns
            // into this change.
            let stated = args.get("noNewPrivileges");
            if stated.is_some_and(|stated| stated.as_bool() != Some(wanted))
                || (approved && stated.is_none())
            {
                return Err(said(
                    "noNewPrivileges is not what the template says now, or the owner's card did not name it, so the card no longer says what would be done: propose it again",
                ));
            }
            let key = KeyUpdate {
                health,
                seconds,
                only_live: follow.is_some(),
            };
            return self.change_no_new_privileges(
                &claim,
                &entry,
                &config,
                bound_uuid.as_deref(),
                wanted,
                &digest,
                key,
            );
        }
        if args.get("noNewPrivileges").is_some() {
            return Err(said(&format!(
                "noNewPrivileges: the service's template says what the service already has. Nothing was changed. {RETRY_WITHOUT_KEY}",
            )));
        }
        // The record names the image, but a root or boot in doubt (a rebuild whose end was not confirmed, a rollback
        // that could not put the old image back, a write whose outcome is still open) does not prove the instance runs
        // it: the update runs, never a shortcut.
        let doubted = self.image_doubted(&entry.id);
        // Only its boot, or a write, can be in doubt when its root is not: the template alone goes through
        // service_reconfigure, and a plain retry restarts the service and verifies its boot.
        if with && same_image(&new_source, &config.source) && !root_doubted {
            return Err(same_digest_with_template(&name));
        }
        if same_image(&new_source, &config.source) && !doubted {
            return Ok(json!({
                "updated": false,
                "service": name,
                "digest": digest,
                "message": "the service already runs this digest; nothing was changed",
            }));
        }
        if same_image(&new_source, &config.source) && !root_doubted {
            // The retry's power changes are made under the service's power lock (Claim, then this lock: the one order).
            // Its health check is worked out again from the record it reads under that lock, by the template as the
            // update's would be.
            let power = power_lock(&self.cfg, &entry.id);
            let held = power.lock().unwrap_or_else(PoisonError::into_inner);
            let (restarted, _, message) = self.restart_to_settle(
                &claim,
                held,
                &entry,
                &config,
                bound_uuid.as_deref(),
                "update",
                Some(Verify {
                    seconds,
                    digest: &digest,
                }),
            )?;
            return Ok(json!({
                "updated": false,
                "service": name,
                "digest": digest,
                "restarted": restarted,
                "message": message,
            }));
        }
        let changer = self.state_changer(&config)?;
        // A local image is copied or built into the service project by hand: require its fingerprint in the store
        // before anything is stopped or rebuilt, since Incus's own answer to a rebuild names no reason.
        if let Some(fingerprint) = new_source["fingerprint"].as_str() {
            let held = changer
                .image_present(&config.project, fingerprint)
                .map_err(|error| {
                    said(&format!(
                        "the images of the service project {} could not be read to check for sha256:{fingerprint} ({})",
                        config.project,
                        incus_words(&error)
                    ))
                })?;
            if !held {
                return Err(local_image_missing(
                    &name,
                    fingerprint,
                    new_source["alias"].as_str().unwrap_or("the image's alias"),
                    &config.project,
                ));
            }
        }
        let seen = changer
            .read(&config.project, &config.instance)
            .map_err(|error| {
                said(&format!(
                    "its instance was not read ({})",
                    incus_words(&error)
                ))
            })?;
        let journalled = lock(&self.kernel)?.service_uuid(&entry.id, &config.instance);
        if seen.kind != "container"
            || journalled.is_none()
            || journalled != seen.uuid
            || journalled != bound_uuid
        {
            return Err(said("its instance is not the one Arca created for it"));
        }
        // The follower never starts a service its owner stopped: one stopped since the gate above gets nothing either.
        if follow.is_some() && !seen.is_live() {
            return Err(follow_withdrawn(
                &name,
                &format!(
                    "the service is {} now, and the follower does not start a service its owner stopped",
                    seen.status.to_lowercase()
                ),
            ));
        }
        // The rebuild replaces the root disk. A service whose template declares a data volume that its instance does not
        // have keeps its data on that root disk, so the rebuild would erase all of it: refused before any write unless
        // the call states eraseData (which only an approved proposal may).
        if !erase && let Some(path) = data_on_the_root(&self.cfg, &config, &seen) {
            return Err(erasing(&config, &path));
        }
        // A rebuild of a container that has never run leaves it unable to start (Incus 7.5.1), as a function's does.
        if !seen
            .own_config
            .contains_key(arca_incus::function_run::STARTED_KEY)
        {
            return Err(said(
                "the service has never been started, and a rebuild would leave it unable to start: start it with instance_start first",
            ));
        }
        // The template's difference, worked out again: the run changes nothing unless it is the one on the card.
        let first = if with {
            let first = service_reconfigure::plan(
                Doing::Update,
                &self.cfg,
                entries,
                &config,
                &BTreeSet::new(),
            )?;
            if args.get("changes") != Some(&first.changes) {
                return Err(said(
                    "the service or its template changed since the owner's card was made, so the card no longer says what would be applied: propose it again",
                ));
            }
            Some(first)
        } else {
            None
        };
        // The new version listens where its template says now, so the health check looks there, never at the old port.
        let target = first.as_ref().map_or(&config, |first| &first.next);
        if health.is_none() && target.ports.is_empty() {
            return Err(said(
                "its template now declares no port, so there is nothing to check after the start",
            ));
        }
        let reach = Reach::of(target, health);
        let snapshots = changer.instance_snapshots(&seen).map_err(|error| {
            said(&format!(
                "the update was not done because Arca could not read the instance's snapshots ({})",
                incus_words(&error)
            ))
        })?;
        if !snapshots.is_empty() {
            return Err(said(&format!(
                "the update was not done because the instance holds these snapshots: {}. Removing them is a separate plan for the owner's passkey card, which Arca does not offer yet",
                snapshots.join(", ")
            )));
        }
        // The service's power lock from here to the forward stop, rebuild and start ([`Run::forward`], which goes on under
        // it): the removal of a service takes it first, so the service is checked once more under it to be the
        // incarnation selected under the claim (its record, and the instance bound to it then, as the kernel and Incus
        // hold them now), and nothing (the pending gate's take-off, the open-write record, the journal, the mark, a
        // secret, a stop) is written or sent for one removed and made again under its name meanwhile.
        let power = power_lock(&self.cfg, &entry.id);
        let held = power.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.bound_now(&entry.id, &config, bound_uuid.as_deref(), &changer) {
            return Err(said(REPLACED_SINCE));
        }
        self.pending_gate_for(&changer, &config, &entry.id, bound_uuid.as_deref(), &said)?;
        // Re-read the bound instance's power state AFTER establishing that the backend is idle so an owner stop that
        // completed during the pending gate is never overridden by a stale pre-idle `Running` reading.
        let seen = changer
            .read(&config.project, &config.instance)
            .map_err(|error| {
                said(&format!(
                    "its instance was not read ({})",
                    incus_words(&error)
                ))
            })?;
        let journalled = lock(&self.kernel)?.service_uuid(&entry.id, &config.instance);
        if seen.kind != "container"
            || journalled.is_none()
            || journalled != seen.uuid
            || journalled != bound_uuid
        {
            return Err(said("its instance is not the one Arca created for it"));
        }
        if follow.is_some() && !seen.is_live() {
            return Err(follow_withdrawn(
                &name,
                &format!(
                    "the service is {} now, and the follower does not start a service its owner stopped",
                    seen.status.to_lowercase()
                ),
            ));
        }
        // On a same-digest recovery rebuild (when the root image is in doubt), preserve an owner's
        // stopped intent: if the bound instance read positively `Stopped` after the idle gate and
        // does not owe a start (`!resume_live`), rebuild the root disk while keeping the container
        // stopped instead of starting it unconditionally.
        let keep_stopped = if same_image(&new_source, &config.source) && seen.is_stopped() {
            let uuid = seen.uuid.as_deref().unwrap_or_default();
            let Ok(owed) = crate::boot_unsettled::resume_live(&self.cfg, &entry.id, uuid) else {
                return Err(said(
                    "its boot record cannot be read or trusted, so whether a start is owed to it is not known",
                ));
            };
            !owed
        } else {
            false
        };
        self.open_saved_first(&entry.id.0, &said)?;
        let journal = Journal {
            path: self.cfg.state_dir.join(SERVICE_UPDATES_FILE),
            id: format!("{}-{}", entry.id.0, (self.clock)()),
            service: name.clone(),
            entry: Some(entry.id.0.clone()),
            clock: self.clock.clone(),
        };
        let mut begin = json!({
            "from": config.source["alias"],
            "to": digest,
            "timeoutSeconds": seconds,
            "eraseData": erase,
            "tenant": config.tenant.as_ref().map(|tenant| tenant.id.clone()),
        });
        // A local alias alone does not say which image a rollback would need from the store.
        if let Some(fingerprint) = config.source["fingerprint"].as_str() {
            begin["fromFingerprint"] = json!(fingerprint);
        }
        if let Some(first) = &first {
            begin["template"] = service_reconfigure::names_of(&first.changes);
        }
        journal
            .line("begin", true, begin)
            .map_err(|_| said("the update journal could not be written"))?;
        // Its boot may not be its config from the stop on: marked durably first ([`crate::boot_unsettled`]), before the
        // secrets the template makes, so nothing (not even a secret) is written when the mark cannot be kept.
        let Ok(mark) = Mark::take(&self.cfg, &entry.id) else {
            journal.step(
                "end",
                false,
                json!({ "why": "the boot record was not written", "changedAnything": false }),
            );
            return Err(said("Arca could not record that its boot is changing"));
        };
        // The secrets the template makes are made now, and each hidden value put behind a reference, before anything
        // is stopped: a plan that moved meanwhile is refused with nothing changed, and the boot as it was before the
        // mark.
        let template = match &first {
            Some(first) => {
                let ready = if first.writes {
                    match self.ready_plan(Doing::Update, entries, &config, first, &journal) {
                        Ok(ready) => Some(ready),
                        Err(error) => {
                            mark.undo();
                            return Err(error);
                        }
                    }
                } else {
                    None
                };
                Some(TemplateStep {
                    changes: first.changes.clone(),
                    ready,
                    old: config.clone(),
                    written: Cell::new(false),
                    open: Cell::new(false),
                })
            }
            None => None,
        };
        // Nothing in a tenant's project is fetched with the node's credential.
        let registry = if config.tenant.is_some() {
            None
        } else {
            config.source["server"]
                .as_str()
                .and_then(|server| crate::registry::credential(&self.cfg, server))
        };
        let run = Run {
            handler: self,
            changer: &changer,
            config: &config,
            entry: &entry,
            new_source: &new_source,
            digest: &digest,
            reach,
            health,
            health_written: Cell::new(false),
            seconds,
            registry: registry.as_ref(),
            journal: &journal,
            // `Ready` is running too: a rollback starts it again.
            was_running: seen.is_live(),
            keep_stopped,
            run_emptied_ok: Cell::new(true),
            template: template.as_ref(),
            target: &seen,
            settle: Cell::new(Settle::Keep),
            mark: Cell::new(Some(mark)),
            image_was_unsettled: crate::boot_unsettled::image_unsettled(&self.cfg, &entry.id),
            before: self.effects_before(&entry.id.0),
            open: Cell::new(false),
            open_saved: Cell::new(true),
            stops,
            made_again: Cell::new(false),
            held_power: RefCell::new(Some(held)),
        };
        let outcome = run.go(seen.clone());
        // A mark the run did not settle itself ([`Run::settle_mark`]) is undone or kept as its end says.
        if let Some(mark) = run.mark.take() {
            match run.settle.get() {
                Settle::Settled => {
                    mark.settle();
                }
                Settle::AsBefore => mark.undo(),
                Settle::Keep => {}
            }
        }
        drop(claim);
        outcome
    }
}

impl ServiceHandler {
    /// [`ServiceHandler::save_open_before_proposal`] before a call's first proposal, refused in the call's words when the
    /// record cannot be saved.
    pub(super) fn open_saved_first(
        &self,
        entry_id: &str,
        said: &dyn Fn(&str) -> CallError,
    ) -> Result<(), CallError> {
        self.save_open_before_proposal(entry_id).map_err(|error| {
            said(&format!(
                "a write to it may still land, and Arca could not save the record of that open write ({error}), so nothing was proposed over it"
            ))
        })
    }

    /// A start, stop, restart or rebuild an earlier update or reconfigure sent may still be running in Incus: nothing is
    /// sent over it. Made under the service's claim, before the first write. Refused while Incus lists an operation that
    /// may change the instance; while an operation is listed in [`crate::boot_unsettled::OP_PENDING_FILE`] and Incus's operations
    /// cannot be read; while it is listed as in flight (no answer to it was recorded, so no time of its send is known);
    /// and while it is listed as unacknowledged (its answer was lost, so Incus may not have registered it yet) and less
    /// than [`crate::boot_unsettled::UNACKED_SETTLE_MS`] have passed since the lost answer. Otherwise an empty listing
    /// proves it ended, and takes it off. `live_uuid` MUST be the live Incus instance UUID already verified to match the
    /// kernel's recorded UUID (or `None` if unverified), so a stale-incarnation check never erases a live instance's
    /// marker.
    pub(super) fn pending_gate_for<E>(
        &self,
        changer: &StateChanger,
        config: &ServiceConfig,
        entry: &EntryId,
        live_uuid: Option<&str>,
        said: &dyn Fn(&str) -> E,
    ) -> Result<(), E> {
        use crate::boot_unsettled::PendingOp;
        let (pending, pending_uuid) = crate::boot_unsettled::op_pending_entry(&self.cfg, entry);
        let stale_in_flight = crate::boot_unsettled::is_stale_incarnation_in_flight(
            pending,
            pending_uuid.as_deref(),
            live_uuid,
        );
        match changer.operations_on(&config.project, &config.instance) {
            Ok(running) if !running.is_empty() => Err(said(
                "Incus is still running an operation on its instance (a start, stop or rebuild sent earlier may not have ended), so nothing was sent over it: ask again once it has ended",
            )),
            // An entry that cannot be taken off stays as it was: the call is refused, never let past it.
            Ok(_) if stale_in_flight || pending.settled_by_empty_listing((self.clock)()) => {
                if pending != PendingOp::None
                    && let Err(error) = crate::boot_unsettled::set_op_pending_for(
                        &self.cfg,
                        entry,
                        PendingOp::None,
                        None,
                    )
                {
                    return Err(said(&format!(
                        "an earlier start, stop, restart or rebuild of it has ended, but Arca could not take it off service-op-pending.json ({error}), so nothing was sent: ask again once the state directory takes writes"
                    )));
                }
                Ok(())
            }
            Ok(_) if pending == PendingOp::InFlight => Err(said(
                "an earlier start, stop, restart or rebuild of it was being sent and no answer to it was recorded (Arca stopped, or could not save what the answer said), so it may still be running: Incus listing no operation on its instance now does not prove it ended, so nothing was sent over it. Once Incus is confirmed idle, its entry in service-op-pending.json is taken off (docs/OPERATING.md says how) and the call may be asked for again",
            )),
            Ok(_) => Err(said(&format!(
                "an earlier start, stop, restart or rebuild of it was sent and its answer was lost, so Incus may not have registered it yet: Incus lists no operation on its instance now, which is believed only {} s after the lost answer, so nothing was sent over it: ask again then",
                crate::boot_unsettled::UNACKED_SETTLE_MS / 1000
            ))),
            Err(error) if pending != PendingOp::None => Err(said(&format!(
                "an earlier start, stop, restart or rebuild of it may still be running in Incus, and Incus's operations could not be read to tell ({}), so nothing was sent over it",
                incus_words(&error)
            ))),
            Err(_) => Ok(()),
        }
    }

    /// Lists the service's operation as in flight before it is sent ([`crate::boot_unsettled::PendingOp::InFlight`]),
    /// bound to `uuid` when known, so neither a lost answer nor a crash loses it. An error means nothing may be sent.
    pub(super) fn pending_before_for(
        &self,
        entry: &EntryId,
        uuid: Option<&str>,
    ) -> std::io::Result<()> {
        crate::boot_unsettled::begin_op_pending(&self.cfg, entry, uuid).map(|_| ())
    }

    /// The listing once the operation's answer is in. A listing that cannot be changed keeps what was saved before the
    /// send, [`crate::boot_unsettled::PendingOp::InFlight`], which no empty listing ends.
    pub(super) fn pending_after_for(
        &self,
        entry: &EntryId,
        pending: crate::boot_unsettled::PendingOp,
        uuid: Option<&str>,
    ) {
        let _ = crate::boot_unsettled::set_op_pending_for(&self.cfg, entry, pending, uuid);
    }

    /// What a failed state change leaves pending: one Incus registered and the wait stopped on is registered; one sent
    /// whose answer was lost is unacknowledged from now, the clock read once the send returned; one never sent, refused
    /// by Incus itself, or ended with only its confirming read failed, has ended.
    pub(super) fn change_pending(
        &self,
        failure: &ChangeFailure,
    ) -> crate::boot_unsettled::PendingOp {
        use crate::boot_unsettled::PendingOp;
        if failure.unfinished.is_some() {
            PendingOp::Registered
        } else if operation_may_run(failure) {
            PendingOp::Unacknowledged {
                since_ms: (self.clock)(),
            }
        } else {
            PendingOp::None
        }
    }

    /// Sends one state change of the service `entry`'s instance, listed as in flight before it is sent and as its answer
    /// says after ([`ServiceHandler::pending_before_for`], [`ServiceHandler::pending_after_for`]). A listing that cannot be
    /// saved sends nothing: the change fails as one refused before it was sent.
    pub(super) fn change_listed(
        &self,
        entry: &EntryId,
        changer: &StateChanger,
        seen: &InstanceState,
        action: StateAction,
    ) -> Result<InstanceState, ChangeFailure> {
        if self
            .pending_before_for(entry, seen.uuid.as_deref())
            .is_err()
        {
            return Err(ChangeFailure {
                error: IncusError::Refused(NOT_LISTED.to_string()),
                unfinished: None,
                sent: false,
            });
        }
        let changed = changer.change_tracked(seen, action);
        self.pending_after_for(
            entry,
            match &changed {
                Ok(_) => crate::boot_unsettled::PendingOp::None,
                Err(failure) => self.change_pending(failure),
            },
            seen.uuid.as_deref(),
        );
        changed
    }

    /// Makes a service's no-new-privileges what its template says, under the caller's claim of the service: the
    /// record, the instance's `raw.lxc` and a restart when it runs, in that order, and nothing else. The image and the data volume are not touched. The project is
    /// checked first when the key is gained; a record the node saved and could not apply, or a restart that failed,
    /// is put back, so every answer says what is true.
    #[allow(clippy::too_many_arguments)]
    fn change_no_new_privileges(
        &self,
        _claim: &Claim,
        entry: &Entry,
        config: &ServiceConfig,
        bound: Option<&str>,
        wanted: bool,
        digest: &str,
        key: KeyUpdate<'_>,
    ) -> Result<Value, CallError> {
        let name = &config.name;
        let said = |why: &str| refused(format!("update service {name}: {why}"));
        let changer = self.state_changer(config)?;
        let unchanged = |why: &str| said(&format!("{why}. Nothing was changed"));
        // The key change holds the service's power lock from before its first write (the pending gate's take-off and the
        // open-write record among them) through its last read, the key's write and restart, so an owner's stop
        // ([`crate::lifecycle`]) lands before the read (which then finds it stopped, and the follower's move is
        // withdrawn) or after the restart. The service is checked under it first to be the incarnation selected under
        // the claim, with the instance bound to it then: one removed and made again under its name meanwhile gets
        // nothing. The owner's stops are counted from here: a rollback that finds one since honours it and starts
        // nothing.
        let power = power_lock(&self.cfg, &entry.id);
        let held = power.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.bound_now(&entry.id, config, bound, &changer) {
            return Err(unchanged(REPLACED_SINCE));
        }
        // A start, stop or rebuild an earlier update sent may still be running in Incus: the key's PATCH and restart
        // are never sent over it, exactly as a digest's rebuild is not.
        self.pending_gate_for(&changer, config, &entry.id, bound, &unchanged)?;
        self.open_saved_first(&entry.id.0, &unchanged)?;
        let stops = owner_seq(&self.cfg, &entry.id);
        let seen = changer
            .read(&config.project, &config.instance)
            .map_err(|error| {
                said(&format!(
                    "its instance was not read ({}). Nothing was changed",
                    incus_words(&error)
                ))
            })?;
        let journalled = lock(&self.kernel)?.service_uuid(&entry.id, &config.instance);
        if seen.kind != "container"
            || journalled.is_none()
            || journalled != seen.uuid
            || journalled.as_deref() != bound
        {
            return Err(said(
                "its instance is not the one Arca created for it. Nothing was changed",
            ));
        }
        // A live instance (`Running` or `Ready`) is restarted for the key and a stopped one takes it at its next start:
        // one that is neither gets nothing.
        if !seen.is_stopped() && !seen.is_live() {
            return Err(said(&format!(
                "its instance is {}, neither running nor stopped. Nothing was changed",
                seen.status.to_lowercase()
            )));
        }
        // The follower never changes a service its owner stopped: one stopped since its gate read it live gets nothing.
        if key.only_live && !seen.is_live() {
            return Err(follow_withdrawn(
                name,
                &format!(
                    "the service is {} now, and the follower does not start a service its owner stopped",
                    seen.status.to_lowercase()
                ),
            ));
        }
        if wanted
            && let Some(why) = crate::handlers::no_new_privileges_refusal(
                &arca_incus::UnixIncus::new(self.cfg.incus.socket.clone()),
                &config.template,
            )
        {
            return Err(refused(format!(
                "update service {name}: {}",
                why.replace("Nothing was created", "Nothing was changed")
            )));
        }
        let journal = Journal {
            path: self.cfg.state_dir.join(SERVICE_UPDATES_FILE),
            id: format!("{}-{}", entry.id.0, (self.clock)()),
            service: name.clone(),
            entry: Some(entry.id.0.clone()),
            clock: self.clock.clone(),
        };
        journal
            .line(
                "begin",
                true,
                json!({ "noNewPrivileges": wanted, "digest": digest, "rebuild": false }),
            )
            .map_err(|_| said("the update journal could not be written. Nothing was changed"))?;
        // Its boot may not be its config from the first write on: marked durably first ([`crate::boot_unsettled`]).
        let Ok(mark) = Mark::take(&self.cfg, &entry.id) else {
            journal.step(
                "end",
                false,
                json!({ "why": "the boot record was not written", "changedAnything": false }),
            );
            return Err(said(
                "Arca could not record that its boot is changing. Nothing was changed",
            ));
        };
        // The node saves the record before it writes the instance, so a refused write leaves the new value saved:
        // it is put back here, and the answer says whether that worked.
        let was_running = seen.is_live();
        // The put-back is made only on the incarnation the change was made on ([`ServiceHandler::amend_same`]).
        let put_back = || {
            self.amend_same(&entry.id.0, config, None, |record| {
                record.no_new_privileges = !wanted;
                record.health.clone_from(&config.health);
            })
            .is_ok()
        };
        let before = self.effects_before(&entry.id.0);
        // The write is made only on the incarnation the change was verified on: its record and the instance read above,
        // checked again under the write gate right before it ([`ServiceHandler::amend_checked`]), never by the reusable
        // entry id alone. The follower's needs that instance live too: one that is not gets nothing, and the move is
        // withdrawn with nothing written.
        if let Err(error) = self.amend_checked(
            &entry.id.0,
            config,
            (&changer, &seen),
            key.only_live,
            |record| {
                record.no_new_privileges = wanted;
                if was_running {
                    record.health = key.health.cloned();
                }
            },
        ) {
            if matches!(&error, CallError::Refused { code, .. } if code == FOLLOW_WITHDRAWN) {
                journal.step(
                    "end",
                    false,
                    json!({ "withdrawn": true, "changedAnything": false }),
                );
                mark.undo();
                return Err(error);
            }
            if matches!(&error, CallError::Refused { message, .. } if message.contains(REPLACED_SINCE))
            {
                journal.step(
                    "end",
                    false,
                    json!({ "replaced": true, "changedAnything": false }),
                );
                mark.undo();
                return Err(error);
            }
            let said_so = match &error {
                CallError::Refused { message, .. } | CallError::Invalid(message) => message.clone(),
                _ => "the node did not apply it".to_string(),
            };
            // A write whose outcome is not known (an intent with no outcome, or a write whose inverse was kept because
            // it may land later) is open: nothing read after it proves it ended, since it may land after the read.
            // Its objects are carried to later calls before anything is put back: the put-back lets the kernel take
            // the entry for converged, so a crash after it, or a record that could not be saved, would leave nothing
            // to say the write is open. A record that cannot be saved puts nothing back, and the mark stays.
            let targets = self.write_targets(&entry.id.0, before.as_ref());
            if let Err(error) = self.carry_open(&entry.id.0, &targets) {
                journal.step(
                    "apply",
                    false,
                    json!({
                        "restored": false,
                        "bootAsBefore": false,
                        "intentOpen": true,
                        "configAsBefore": Value::Null,
                        "openRecordSaved": false,
                    }),
                );
                journal.step(
                    "end",
                    false,
                    json!({ "restored": false, "intentOpen": true }),
                );
                return Err(refused(format!(
                    "update service {name}: noNewPrivileges was not applied: {said_so}. Its write's outcome is still open, and Arca could not save the record of that open write ({error}), so the service's record was not put back: it keeps the setting the node did not apply, the service stays marked unsettled until a later change settles it, and service_status shows what it says"
                )));
            }
            let before_back = self.effects_before(&entry.id.0);
            let restored = put_back();
            let back_targets = self.write_targets(&entry.id.0, before_back.as_ref());
            let saved = self.carry_open(&entry.id.0, &back_targets).is_ok();
            // An earlier call's write still open is never told as ended either.
            let open = !targets.is_empty()
                || !back_targets.is_empty()
                || !saved
                || self.open_effect(&entry.id.0);
            // A write that reports an error may still have reached Incus (the node reconciles the instance before its
            // save can fail), and a record put back to what the node last applied writes nothing to the instance, so
            // the instance is read: only a record put back on the same instance, found stopped before and positively
            // `Stopped` after, with its managed config (`raw.lxc` among it) read back as it was, left nothing in a
            // boot. A live one, one not read, or one whose config differs keeps the mark until a later change
            // settles it.
            let back = Back::read(&changer, &seen);
            let undone = !open && restored && back == Back::AsBefore;
            if undone {
                mark.undo();
            }
            let mut detail = back.detail();
            detail["restored"] = json!(restored);
            detail["bootAsBefore"] = json!(undone);
            detail["intentOpen"] = json!(open);
            if !saved {
                detail["openRecordSaved"] = json!(false);
            }
            if open && back == Back::AsBefore {
                detail["configAsBefore"] = Value::Null;
            }
            journal.step("apply", false, detail);
            journal.step(
                "end",
                false,
                json!({ "restored": restored, "intentOpen": open }),
            );
            return Err(refused(format!(
                "update service {name}: noNewPrivileges was not applied: {said_so}. {}",
                match (&back, restored) {
                    _ if undone => "The service's record is as it was. Nothing was changed".to_string(),
                    (Back::Differs(keys), true) => format!(
                        "The service's record is as it was, but its instance's config was not put back as it was (it differs at {}), so its next start may take the setting that was not applied: it stays marked unsettled until a later change settles it",
                        keys.join(", ")
                    ),
                    (_, true) if open => "The service's record is as it was, but the write's outcome is still open: Incus may still apply the setting to its instance after it was read, so its next start may take it, and it stays marked unsettled until a later change settles it".to_string(),
                    (_, true) => "The service's record is as it was, but its running boot may hold the setting that was not applied: it stays marked unsettled until a later change settles it".to_string(),
                    (_, false) => "The service's record could not be put back: service_status shows what it says".to_string(),
                }
            )));
        }
        journal.step("apply", true, json!({}));
        // The restart is listed as in flight before it is sent, and as its answer says after it: a later key or digest
        // update waits on it ([`ServiceHandler::pending_gate`]). A failed restart may have booted the new setting before
        // the read after it failed: the mark stays.
        if was_running
            && let Err(failure) =
                self.change_listed(&entry.id, &changer, &seen, StateAction::Restart)
        {
            // A restart Incus may still be running (its answer was lost, or the wait on its operation stopped before
            // its end) gets nothing over it: no put-back, whose write would reconcile the instance while the restart may
            // still boot the setting, and no start. Its listing stays, the record keeps the setting and the mark stays.
            if operation_may_run(&failure) {
                let pending = crate::boot_unsettled::op_pending(&self.cfg, &entry.id)
                    != crate::boot_unsettled::PendingOp::None;
                journal.step(
                    "restart",
                    false,
                    json!({
                        "restored": false,
                        "unfinished": true,
                        "opPending": pending,
                        "why": incus_words(&failure.error),
                    }),
                );
                journal.step(
                    "end",
                    false,
                    json!({ "restored": false, "unsettled": true, "opPending": pending }),
                );
                return Err(CallError::Refused {
                    code: "update_unsettled".into(),
                    message: format!(
                        "update service {name}: Incus did not finish the restart for no-new-privileges {} in time, or its end is not known ({}), and it may still be going on. Nothing was put back over it, so as not to write the instance while it may still boot: the service's record keeps the new setting, it stays marked unsettled, and service_status shows what is there. Once Incus is idle, the same update asked for again without noNewPrivileges (the record now holds it) restarts the service and verifies its boot, without rebuilding its root disk",
                        if wanted { "on" } else { "off" },
                        incus_words(&failure.error),
                    ),
                });
            }
            // The put-back is a write of its own: one whose answer is lost may still land, so it is carried to later
            // calls, which never settle over it.
            let before_back = self.effects_before(&entry.id.0);
            let restored = put_back();
            let back_targets = self.write_targets(&entry.id.0, before_back.as_ref());
            let saved = self.carry_open(&entry.id.0, &back_targets).is_ok();
            let open = !back_targets.is_empty() || !saved || self.open_effect(&entry.id.0);
            // A restart Incus may still be running gets nothing more: a start sent between its halves would be a
            // second one. Otherwise one read decides: live is running, and only a positively `Stopped` instance is
            // started. Any other status, or a read that fails, is not told as either.
            // The recovery's start may itself lose its answer: then a start may still be running, and the answer says
            // so instead of advising one over it.
            let AfterFailed {
                power: after,
                unfinished,
            } = Power::after_failed(&changer, &seen, &failure, |now| {
                self.change_listed(&entry.id, &changer, now, StateAction::Start)
            });
            let pending = crate::boot_unsettled::op_pending(&self.cfg, &entry.id)
                != crate::boot_unsettled::PendingOp::None;
            journal.step(
                "restart",
                false,
                json!({
                    "restored": restored,
                    "running": after == Power::Live,
                    "power": after.word(),
                    "unfinished": may_still_run(&failure) || unfinished,
                    "intentOpen": open,
                    "openRecordSaved": saved,
                    "opPending": pending,
                }),
            );
            journal.step(
                "end",
                false,
                if unfinished {
                    json!({ "restored": restored, "intentOpen": open, "unsettled": true, "unfinished": true, "opPending": pending })
                } else {
                    json!({ "restored": restored, "intentOpen": open })
                },
            );
            return Err(CallError::Refused {
                code: if unfinished {
                    "update_unsettled"
                } else {
                    "refused"
                }
                .into(),
                message: format!(
                    "update service {name}: the restart failed ({}). {} {}",
                    incus_words(&failure.error),
                    if restored && open {
                        "The service's record is as it was, but a write to its instance is still open (Incus may still apply it after this answer), so it stays marked unsettled until a later change settles it."
                    } else if restored {
                        "The service's record and its instance's config are as they were."
                    } else {
                        "The service's record could not be put back: service_status shows what it says."
                    },
                    if unfinished {
                        UNFINISHED_START
                    } else {
                        after.sentence()
                    },
                ),
            });
        }
        journal.step("restart", true, json!({ "restarted": was_running }));
        // The write and the restart are done: an owner's stop may land from here on.
        drop(held);
        // A restart stops the instance: a command that did not answer in it has ended (Rule 82).
        if was_running {
            self.exec
                .clear_hung_seen_stopped(&seen.name, seen.uuid.as_deref());
        }
        // The same health check a digest update runs, within the call's timeout: a service that does not come back
        // (an image whose setuid helper breaks under the key, say) gets the old setting back and a restart.
        let reach = Reach::of(config, key.health);
        if was_running {
            let run = Run {
                handler: self,
                changer: &changer,
                config,
                entry,
                new_source: &config.source,
                digest,
                reach,
                health: key.health,
                health_written: Cell::new(false),
                seconds: key.seconds,
                registry: None,
                journal: &journal,
                was_running,
                keep_stopped: false,
                run_emptied_ok: Cell::new(true),
                template: None,
                target: &seen,
                settle: Cell::new(Settle::Keep),
                mark: Cell::new(None),
                image_was_unsettled: crate::boot_unsettled::image_unsettled(&self.cfg, &entry.id),
                before: before.clone(),
                open: Cell::new(false),
                open_saved: Cell::new(true),
                stops: owner_seq(&self.cfg, &entry.id),
                made_again: Cell::new(false),
                held_power: RefCell::new(None),
            };
            if let Err(failure) = run.healthy() {
                journal.step("health", false, json!({ "why": failure.why }));
                // The rollback's decision, its put-back and its start are made under the power lock again: an owner's
                // stop or start lands wholly before or after them, and one that landed during the health check is seen.
                let again = power.lock().unwrap_or_else(PoisonError::into_inner);
                // Before the first compensating write or power send, verify incarnation and run the pending gate:
                // an unreadable/unverified identity MUST abort rollback immediately (never skipping the pending gate
                // and never proceeding to `amend_same` or power sends!), and an owner operation that became pending
                // during the health check must NOT be overwritten or cleared.
                let bound_status =
                    self.bound_check(&entry.id, config, seen.uuid.as_deref(), &changer);
                let abort_unsettled = |why: String, op_pending: bool| {
                    let targets = self.write_targets(&entry.id.0, before.as_ref());
                    let saved = self.carry_open(&entry.id.0, &targets).is_ok();
                    let open = !targets.is_empty()
                        || !saved
                        || run.open.get()
                        || self.open_effect(&entry.id.0);
                    if open {
                        self.carry_kernel_open(&entry.id.0);
                    }
                    journal.step(
                        "end",
                        false,
                        json!({
                            "rolledBack": false,
                            "restarted": false,
                            "unsettled": true,
                            "opPending": op_pending,
                            "intentOpen": open,
                            "why": why,
                        }),
                    );
                    CallError::Refused {
                        code: "update_unsettled".into(),
                        message: format!(
                            "update service {name}: it did not come back healthy with no-new-privileges {}: {}. Nothing was rolled back over it: {why}",
                            if wanted { "on" } else { "off" },
                            failure.why,
                        ),
                    }
                };
                match &bound_status {
                    BoundCheck::Unreadable(why) => {
                        let op_pending = crate::boot_unsettled::op_pending(&self.cfg, &entry.id)
                            != crate::boot_unsettled::PendingOp::None;
                        drop(again);
                        return Err(abort_unsettled(why.clone(), op_pending));
                    }
                    BoundCheck::Holds => {
                        if let Err(why) = self.pending_gate_for(
                            &changer,
                            config,
                            &entry.id,
                            seen.uuid.as_deref(),
                            &|why| why.to_string(),
                        ) {
                            drop(again);
                            return Err(abort_unsettled(why, true));
                        }
                    }
                    BoundCheck::Replaced => {}
                }
                let owner_stopped =
                    owner_since(&self.cfg, &entry.id, stops) == Some(OwnerPower::Stop);
                // The record is put back only on the service the update was made on, and only once its identity was
                // verified above (`BoundCheck::Holds`): a replaced instance gets no write and no restart or start,
                // and an unreadable identity already aborted above as `update_unsettled`.
                let amended = match &bound_status {
                    BoundCheck::Holds => {
                        self.amend_same(&entry.id.0, config, Some((&changer, &seen)), |record| {
                            record.no_new_privileges = !wanted;
                            record.health.clone_from(&config.health);
                        })
                    }
                    BoundCheck::Replaced => Err(NotAmended::Replaced),
                    BoundCheck::Unreadable(_) => unreachable!("unreadable identity returned above"),
                };
                let made_again = matches!(amended, Err(NotAmended::Replaced));
                let restored = amended.is_ok();
                // Only the instance the update was verified on is restarted: another under the name gets nothing.
                let unsent = |error| ChangeFailure {
                    error,
                    unfinished: None,
                    sent: false,
                };
                let recovery = if made_again {
                    Err(unsent(IncusError::Refused(RECREATED.to_string())))
                } else {
                    changer
                        .read(&config.project, &config.instance)
                        .map_err(unsent)
                }
                .and_then(|state| {
                    if state.uuid != seen.uuid || state.kind != seen.kind {
                        return Err(unsent(IncusError::Refused(
                            "the instance was recreated since it was read".to_string(),
                        )));
                    }
                    // The owner stopped it while its health was checked: that stop is honoured, never reversed.
                    if owner_stopped && state.is_stopped() {
                        return Err(unsent(IncusError::Refused(OWNER_STOPPED.to_string())));
                    }
                    // Incus refuses to restart a stopped instance: start it, restart a live one (`Running` or
                    // `Ready`), which a start would be refused for.
                    let action = if state.is_live() {
                        StateAction::Restart
                    } else {
                        StateAction::Start
                    };
                    // Listed as in flight before it is sent, as every state change of an update is.
                    self.change_listed(&entry.id, &changer, &state, action)
                });
                let restarted = recovery.is_ok();
                let kept_stopped = recovery.as_ref().is_err_and(|failure| {
                    matches!(&failure.error, IncusError::Refused(why) if why == OWNER_STOPPED)
                });
                // A recovery restart or start Incus may still be running (its answer was lost, or the wait on it
                // stopped) has not ended: the update ends unsettled, and no start is advised while it may still run.
                let recovering = recovery.as_ref().is_err_and(operation_may_run);
                // Every power change of the rollback is sent: the old version's health is watched without the lock.
                drop(again);
                // The old version's health and identity are looked at first: a replacement seen while it is watched,
                // or one under the name at the end (or a read that fails), is never taken for the instance the
                // setting was put back on.
                let old_reach = run.old_reach();
                let old_seconds = key.seconds.min(OLD_ANSWERS_SECONDS);
                let answer = if restarted {
                    run.answer_within(old_reach, old_seconds)
                } else {
                    Answer::Silent
                };
                let answers = answer == Answer::Answers;
                let replaced = answer == Answer::Replaced;
                let end = changer.read(&config.project, &config.instance);
                let same = !replaced
                    && end
                        .as_ref()
                        .is_ok_and(|now| now.uuid == seen.uuid && now.kind == seen.kind);
                // The whole managed config (`raw.lxc` among it: the key's write replaces an operator's own value, and
                // putting the old record back does not bring that value back) is read back against the instance as it
                // was before the update. Observed drift is false whatever else is known; a write that may still land,
                // a replacement or a read that failed is not known; only no drift, nothing open and the same instance
                // is true.
                let targets = self.write_targets(&entry.id.0, before.as_ref());
                let saved = self.carry_open(&entry.id.0, &targets).is_ok();
                let open = !targets.is_empty()
                    || !saved
                    || run.open.get()
                    || self.open_effect(&entry.id.0);
                let differs = match &end {
                    Ok(now) if same => config_differs(&seen, now),
                    _ => Vec::new(),
                };
                let config_as_before = if !differs.is_empty() {
                    Some(false)
                } else if same && !open {
                    Some(true)
                } else {
                    None
                };
                // A rollback never undoes the mark, whatever it read back: a negative cannot be proven across every way
                // Incus can fail. The boot stays marked unsettled until a later change settles it.
                if open {
                    self.carry_kernel_open(&entry.id.0);
                }
                journal.step(
                    "end",
                    false,
                    json!({
                        "rolledBack": restored,
                        "restarted": restarted,
                        "answers": answers,
                        "replaced": replaced,
                        "sameInstance": same,
                        "configAsBefore": config_as_before,
                        "configDiffers": differs,
                        "intentOpen": open,
                        "bootAsBefore": false,
                        "unfinished": recovering,
                        "ownerStopped": kept_stopped,
                        "madeAgain": made_again,
                        "opPending": crate::boot_unsettled::op_pending(&self.cfg, &entry.id)
                            != crate::boot_unsettled::PendingOp::None,
                    }),
                );
                return Err(CallError::Refused {
                    code: if recovering { "update_unsettled" } else { "rolled_back" }.into(),
                    message: format!(
                        "update service {name}: it did not come back healthy with no-new-privileges {}: {}. {} {}",
                        if wanted { "on" } else { "off" },
                        failure.why,
                        match (restored, config_as_before) {
                            (true, Some(true)) => "The old setting is back, in its record and in its instance's config.".to_string(),
                            (true, Some(false)) => format!(
                                "The old setting is back in its record, but its instance's config is not the one it had before the update (it differs at {}), so it may not run what it ran before.",
                                differs.join(", ")
                            ),
                            (true, None) if open => "The old setting is back in its record, but a write's outcome is still open (Incus may still apply it after the read), so its instance's config is not confirmed as it was.".to_string(),
                            (true, None) => "The old setting is back in its record, but its instance's config could not be read back as the same instance's, so it is not confirmed as it was.".to_string(),
                            (false, _) if !differs.is_empty() => format!(
                                "The old setting could not be put back in its record: service_status shows what it says. Its instance's config is not the one it had before the update either (it differs at {}).",
                                differs.join(", ")
                            ),
                            (false, _) if made_again => "The old setting could not be put back in its record: the service was removed or made again under its name while its health was checked, so nothing was written to the one there now, and nothing was started or stopped.".to_string(),
                            (false, _) => "The old setting could not be put back in its record: service_status shows what it says.".to_string(),
                        },
                        if made_again {
                            "service_status shows what is there now.".to_string()
                        } else if recovering {
                            "Incus did not finish the restart that brings it back on the old setting in time, or its end is not known, and it may still be going on: nothing more was sent over it, the service stays marked unsettled, and service_status shows how it is once Incus is idle.".to_string()
                        } else if kept_stopped {
                            "Its owner stopped it while its health was checked, so it was left stopped and not started again: it takes the old setting at its next start, and the service stays marked unsettled until a later change settles it.".to_string()
                        } else if !restarted {
                            "It could not be restarted again: instance_start starts it, and the service stays marked unsettled until a later change settles it.".to_string()
                        } else if replaced {
                            "It was restarted again, but the instance under the service's name is another one now, made since, so the old setting is not known to be running: service_status shows what is there, and the service stays marked unsettled until a later change settles it.".to_string()
                        } else if !same {
                            "It was restarted again, but its instance could not be read as the same one after it, so the old setting is not confirmed running: service_status shows how it is, and the service stays marked unsettled until a later change settles it.".to_string()
                        } else if answers {
                            format!(
                                "It was restarted again and {}; the service stays marked unsettled until a later change settles it.",
                                old_reach.success(old_seconds)
                            )
                        } else {
                            format!(
                                "It was restarted again, but {}: service_status and service_logs show how it is, and the service stays marked unsettled until a later change settles it.",
                                old_reach.failure(old_seconds)
                            )
                        },
                    ),
                });
            }
            journal.step("health", true, reach.detail(key.seconds));
        }
        // Found stopped, it was not restarted: an ordinary start between the first read and the write would have booted
        // the setting from before, so only an instance still positively stopped after the write takes the key at its
        // next start. Started meanwhile, or not read, it keeps the mark until a later change settles it.
        // A read that fails, or a status that is neither (`Frozen`, `Starting`, `Stopping`), keeps the mark too, but
        // is told as not known, never as a start.
        // Only the instance the key was written on tells it: another under the name (recreated meanwhile) is not known.
        let after = (!was_running).then(|| Power::of(&changer, &seen));
        let started_meanwhile = after == Some(Power::Live);
        let unknown_meanwhile = after == Some(Power::Unknown);
        journal.step(
            "end",
            true,
            json!({
                "noNewPrivileges": wanted,
                "startedMeanwhile": started_meanwhile,
                "stateUnknown": unknown_meanwhile,
            }),
        );
        // Restarted on it and healthy, or positively stopped before and after the write: the key is the boot's. Nothing
        // else of the config was read back, so an earlier change's doubt stays.
        if !started_meanwhile && !unknown_meanwhile && !self.open_effect(&entry.id.0) {
            mark.undo();
        }
        Ok(json!({
            "updated": true,
            "service": name,
            "digest": digest,
            "noNewPrivileges": wanted,
            "restarted": was_running,
            "message": format!(
                "the service now runs {} no-new-privileges, as its template says{}; its image and data were not touched{}",
                if wanted { "with" } else { "without" },
                if was_running {
                    format!(", and was restarted for it (the restart interrupts it) and {}", reach.success(key.seconds))
                } else {
                    ", from its next start".to_string()
                },
                if started_meanwhile {
                    "; it was started while it was changed, so it may run the setting from before until it is restarted"
                } else if unknown_meanwhile {
                    "; its state after the change could not be told, so it may run the setting from before if it was started meanwhile: service_status shows how it is"
                } else {
                    ""
                },
            ),
        }))
    }

    /// The recovery of a service whose root holds its record's image (it is not marked by
    /// [`crate::boot_unsettled::image_unsettled`]) and whose boot or an earlier write is in doubt, with nothing of its
    /// config left to write: what retrying a key change or a reconfigure whose restart's end was not known does. Under
    /// the caller's claim, nothing is sent over an operation Incus may still run, the boot is marked before the restart,
    /// a live instance is restarted once (listed as every state change is) and checked as `health` says, and the boot is
    /// settled only when the same instance reads back live (or, found stopped, still positively stopped) with the whole
    /// managed config as its record says ([`service_reconfigure::boot_differs`]), a memory `/run` its record names
    /// proven or emptied, and no write left open. The root is never rebuilt. Answers whether it was restarted, whether
    /// it runs, and the words that say what is known.
    ///
    /// `power` is the service's [`power_lock`], held by the caller: the read of the instance and of the start it owes
    /// ([`crate::boot_unsettled::resume_live`]), the `/run` emptying and every power change are made under it, so an
    /// owner's stop or start lands wholly before or after them. It is let go before the health check. The start owed is
    /// taken off only with the settlement ([`Mark::settle`]), never before the health check and the final read.
    ///
    /// The caller read `config` before it took the power lock, with `bound`, the instance the kernel held for it in that
    /// same read: the record is read again under the lock, and the retry goes on only on the same incarnation of the
    /// service (the same entry, id, creation time, project and instance) whose instance the kernel and Incus both still
    /// say is `bound`, from the record as it is now (its `/run`, its health check and every other setting). A service
    /// removed and made again under its name meanwhile gets nothing: no `/run` emptied, no mark, no state change.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn restart_to_settle(
        &self,
        _claim: &Claim,
        power: MutexGuard<'_, ()>,
        entry: &Entry,
        config: &ServiceConfig,
        bound: Option<&str>,
        doing: &str,
        verify: Option<Verify<'_>>,
    ) -> Result<(bool, bool, String), CallError> {
        let name = &config.name;
        let said = |why: &str| {
            refused(format!(
                "{doing} service {name}: {why}. Nothing was changed"
            ))
        };
        let Some(current) = same_incarnation(&*lock(&self.kernel)?, &entry.id, config) else {
            return Err(said(REPLACED_SINCE));
        };
        let changer = self.state_changer(&current)?;
        if !self.bound_now(&entry.id, config, bound, &changer) {
            return Err(said(REPLACED_SINCE));
        }
        let config = &current;
        // The health check is the one the record read under the lock names: a boot-only retry verifies
        // the persisted service configuration, never an unapplied installed template.
        let health = verify.map(|verify| {
            (
                KeyUpdate::checking(config.health.as_ref(), verify.seconds),
                verify.digest,
            )
        });
        // Verify live Incus instance identity against the kernel BEFORE the pending gate so a mismatched instance
        // never triggers stale-marker clearing on the live incarnation's pending entry.
        let seen = changer
            .read(&config.project, &config.instance)
            .map_err(|error| {
                said(&format!(
                    "its instance was not read ({})",
                    incus_words(&error)
                ))
            })?;
        let journalled = lock(&self.kernel)?.service_uuid(&entry.id, &config.instance);
        if seen.kind != "container"
            || journalled.is_none()
            || journalled != seen.uuid
            || journalled.as_deref() != bound
        {
            return Err(said("its instance is not the one Arca created for it"));
        }
        self.pending_gate_for(&changer, config, &entry.id, seen.uuid.as_deref(), &said)?;
        // Re-read the bound instance's power state AFTER establishing that the backend is idle so an owner stop
        // (or any other operation) that finished before the idle listing is never overridden by a stale pre-idle
        // `Running` reading firing a restart and compensating start.
        let seen = changer
            .read(&config.project, &config.instance)
            .map_err(|error| {
                said(&format!(
                    "its instance was not read ({})",
                    incus_words(&error)
                ))
            })?;
        let journalled = lock(&self.kernel)?.service_uuid(&entry.id, &config.instance);
        if seen.kind != "container"
            || journalled.is_none()
            || journalled != seen.uuid
            || journalled.as_deref() != bound
        {
            return Err(said("its instance is not the one Arca created for it"));
        }
        self.open_saved_first(&entry.id.0, &said)?;
        if !seen.is_stopped() && !seen.is_live() {
            return Err(said(&format!(
                "its instance is {}, neither running nor stopped",
                seen.status.to_lowercase()
            )));
        }
        let uuid = seen.uuid.clone().unwrap_or_default();
        // A live service an earlier retry or reconfigure stopped to empty its `/run` and did not start again and verify
        // (Arca stopped between the stop and the start, the start failed or its end was not known, or it did not come
        // back healthy) is to run again: found stopped (the gate above saw no operation left on it), it is started, its
        // `/run` emptied first, and checked as `health` says, never settled stopped. The obligation is bound to this
        // instance, read under the power lock (an owner's stop takes it off under the same lock), and read before the
        // mark: a record that cannot be read is never taken for one with no obligation in it.
        let Ok(owed) = crate::boot_unsettled::resume_live(&self.cfg, &entry.id, &uuid) else {
            return Err(said(
                "its boot record cannot be read or trusted, so whether a start is owed to it is not known",
            ));
        };
        let journal = Journal {
            path: self.cfg.state_dir.join(SERVICE_UPDATES_FILE),
            id: format!("{doing}-{}-{}", entry.id.0, (self.clock)()),
            service: name.clone(),
            entry: Some(entry.id.0.clone()),
            clock: self.clock.clone(),
        };
        journal
            .line("begin", true, json!({ "recovery": true, "rebuild": false }))
            .map_err(|_| said("the update journal could not be written"))?;
        let Ok(mark) = Mark::take(&self.cfg, &entry.id) else {
            journal.step(
                "end",
                false,
                json!({ "why": "the boot record was not written" }),
            );
            return Err(said("Arca could not record that its boot is changing"));
        };
        let was_running = seen.is_live();
        let resuming = seen.is_stopped() && owed;
        let live_wanted = was_running || resuming;
        // A memory `/run` that is not proven (a change that gave it one may have ended before its image's files were
        // removed from the root disk, or this node has not emptied it since it began) is emptied while the service is
        // stopped, as a reconfigure that gives it one does: a live service is stopped, emptied and started in place of
        // the restart, a stopped one is emptied. A removal that did not happen keeps the mark.
        let memory = config.run_tmpfs && !changer.run_in_memory(&seen).unwrap_or(false);
        let emptied = Cell::new(!memory);
        // Whether an emptying was tried: one that failed may still have removed some of the files.
        let tried = Cell::new(false);
        // What is known of `/run`, for every `end` row: `runEmptied` is true only when an emptying was done; `run` says
        // what is known of it: one its template opts out of (Arca does not manage it), a memory one proven before,
        // emptied now, or not emptied.
        let run_fields = |end: &mut Value| {
            end["runEmptied"] = json!(tried.get() && emptied.get());
            end["run"] = json!(if !config.run_tmpfs {
                "optedOut"
            } else if !memory {
                "memory"
            } else if emptied.get() {
                "emptied"
            } else {
                "notEmptied"
            });
        };
        let empty = |stopped: &InstanceState| {
            tried.set(true);
            let result = changer.empty_run(stopped);
            journal.step(
                "empty /run",
                result.is_ok(),
                match &result {
                    Ok(removed) => json!({ "removed": removed }),
                    Err(error) => json!({ "why": error.to_string() }),
                },
            );
            emptied.set(result.is_ok());
        };
        let restart = || -> Result<(), ChangeFailure> {
            if resuming {
                if memory {
                    empty(&seen);
                }
                return self
                    .change_listed(&entry.id, &changer, &seen, StateAction::Start)
                    .map(|_| ());
            }
            if !memory {
                return self
                    .change_listed(&entry.id, &changer, &seen, StateAction::Restart)
                    .map(|_| ());
            }
            // Recorded durably before the stop, bound to this instance, so an Arca that stops before the start never
            // leaves a running service stopped and settled: a later retry starts it. Not recorded, nothing is sent.
            if crate::boot_unsettled::set_resume_live(&self.cfg, &entry.id, Some(&uuid)).is_err() {
                return Err(ChangeFailure {
                    error: IncusError::Refused(
                        "Arca could not record that it is to be started again after the stop that empties its /run, so it was not stopped".into(),
                    ),
                    unfinished: None,
                    sent: false,
                });
            }
            let stopped = self.change_listed(&entry.id, &changer, &seen, StateAction::Stop)?;
            empty(&stopped);
            self.change_listed(&entry.id, &changer, &stopped, StateAction::Start)
                .map(|_| ())
        };
        if !live_wanted && memory {
            empty(&seen);
        }
        if live_wanted && let Err(failure) = restart() {
            // Nothing was written, so nothing is put back. A state change Incus may still be running gets nothing more:
            // the last one sent decides, the recovery's start when one was sent after a restart that surely ended. A
            // start that failed is not sent again: one read tells where it is.
            let AfterFailed {
                power: after,
                unfinished,
            } = if resuming {
                AfterFailed {
                    power: if may_still_run(&failure) {
                        Power::Unknown
                    } else {
                        Power::of(&changer, &seen)
                    },
                    unfinished: operation_may_run(&failure),
                }
            } else {
                Power::after_failed(&changer, &seen, &failure, |now| {
                    self.change_listed(&entry.id, &changer, now, StateAction::Start)
                })
            };
            // A start owed stays owed until a retry settles the boot: one live now is restarted by the next retry, one
            // stopped is started by it, and an owner's stop takes it off.
            journal.step(
                "restart",
                false,
                json!({ "unfinished": unfinished, "power": after.word(), "why": incus_words(&failure.error) }),
            );
            let mut end = json!({
                "unsettled": true,
                "unfinished": unfinished,
                "opPending": crate::boot_unsettled::op_pending(&self.cfg, &entry.id)
                    != crate::boot_unsettled::PendingOp::None,
            });
            run_fields(&mut end);
            journal.step("end", false, end);
            return Err(CallError::Refused {
                code: if unfinished {
                    "update_unsettled"
                } else {
                    "refused"
                }
                .into(),
                message: format!(
                    "{doing} service {name}: the restart that verifies its boot failed ({}). {}, and it stays marked unsettled. {}",
                    incus_words(&failure.error),
                    untouched(tried.get(), emptied.get()),
                    if unfinished {
                        "A state change sent for it may still be going on: nothing more was sent over it, and service_status shows how it is once Incus is idle"
                    } else {
                        after.sentence()
                    },
                ),
            });
        }
        // Every power change is sent: an owner's stop or start may land from here on. The start owed stays owed through
        // the health check and the final read, and goes only with the settlement: a service that started and then
        // stopped during its health check is started again by the next retry, never settled stopped.
        drop(power);
        journal.step(
            "restart",
            true,
            json!({ "restarted": was_running, "resumed": resuming }),
        );
        if live_wanted {
            self.exec
                .clear_hung_seen_stopped(&seen.name, seen.uuid.as_deref());
        }
        let mut answered = String::new();
        if let (Some((key, digest)), true) = (health, live_wanted) {
            let reach = Reach::of(config, key.health);
            let run = Run {
                handler: self,
                changer: &changer,
                config,
                entry,
                new_source: &config.source,
                digest,
                reach,
                health: key.health,
                health_written: Cell::new(false),
                seconds: key.seconds,
                registry: None,
                journal: &journal,
                was_running: live_wanted,
                keep_stopped: false,
                run_emptied_ok: Cell::new(true),
                template: None,
                target: &seen,
                settle: Cell::new(Settle::Keep),
                mark: Cell::new(None),
                image_was_unsettled: false,
                before: None,
                open: Cell::new(false),
                open_saved: Cell::new(true),
                stops: owner_seq(&self.cfg, &entry.id),
                made_again: Cell::new(false),
                held_power: RefCell::new(None),
            };
            if let Err(failure) = run.healthy() {
                journal.step("health", false, json!({ "why": failure.why }));
                let mut end = json!({ "unsettled": true });
                run_fields(&mut end);
                journal.step("end", false, end);
                return Err(refused(format!(
                    "{doing} service {name}: it was restarted to verify its boot, but it did not come back healthy: {}. {}, it stays marked unsettled, and service_status and service_logs show how it is",
                    failure.why,
                    untouched(tried.get(), emptied.get()),
                )));
            }
            journal.step("health", true, reach.detail(key.seconds));
            answered = format!(" and {}", reach.success(key.seconds));
        }
        // Only the instance the restart was made on tells its boot: live after a restart, still positively stopped when
        // it was found so, with the setting a key change writes as its record says, and no write left open.
        let read = changer.read(&config.project, &config.instance);
        let now = read
            .as_ref()
            .ok()
            .filter(|now| now.uuid == seen.uuid && now.kind == seen.kind);
        let running = now.is_some_and(InstanceState::is_live);
        let as_claimed = if live_wanted {
            running
        } else {
            now.is_some_and(InstanceState::is_stopped)
        };
        // The whole managed config the record says (`raw.lxc`, the environment, the entrypoint, the limits), not one key:
        // a boot whose config drifted, or whose reference cannot be read, is not its record's.
        let differs = now
            .map(|now| service_reconfigure::boot_differs(&self.cfg, now, config))
            .unwrap_or_default();
        let config_back = now.is_some() && differs.is_empty();
        let run_back = emptied.get();
        let open = self.open_effect(&entry.id.0);
        let settled = as_claimed && config_back && run_back && !open && mark.settle();
        let mut end = json!({
            "sameInstance": now.is_some(),
            "running": running,
            "configAsRecorded": config_back,
            "configDiffers": differs,
            "intentOpen": open,
            "settled": settled,
        });
        run_fields(&mut end);
        journal.step("end", settled, end);
        let state = if resuming {
            format!(
                "was stopped by an earlier retry to empty its /run and not started again, so it was started to verify its boot{answered}"
            )
        } else if was_running {
            format!("was restarted once to verify its boot{answered}")
        } else {
            "is stopped, and takes the config its record holds at its next start".to_string()
        };
        let why = if settled {
            "its boot is settled".to_string()
        } else if now.is_none() {
            "its instance could not be read back as the same one afterwards, so its boot stays marked unsettled: service_status shows what is there".to_string()
        } else if !as_claimed {
            format!(
                "it was not read back {} afterwards, so its boot stays marked unsettled: service_status shows how it is",
                if live_wanted { "running" } else { "stopped" }
            )
        } else if !config_back {
            format!(
                "its config read back differs from what its record says at {}, so its boot stays marked unsettled: service_status shows how it is",
                differs.join(", ")
            )
        } else if !run_back {
            "its /run could not be emptied on its disk, so it is not known to boot the memory /run its record says, and its boot stays marked unsettled: service_status shows how it is".to_string()
        } else if open {
            "a write's outcome is still open (Incus may still apply it to its instance after this read), so its boot stays marked unsettled until a later change settles it".to_string()
        } else {
            "the settlement of its boot could not be written, so it stays marked unsettled"
                .to_string()
        };
        Ok((
            live_wanted,
            running,
            format!(
                "service {name} {state}; its root disk was not rebuilt and its data was not touched{}, and {why}",
                match (tried.get(), emptied.get()) {
                    (true, true) =>
                        ", but the files its image keeps in /run were removed from its disk so it boots a memory /run",
                    (true, false) =>
                        ", but the emptying of /run on its disk failed and may have removed some of its files",
                    _ => "",
                }
            ),
        ))
    }
}

impl ServiceHandler {
    /// The health check of a service a change started or restarted on the instance `seen` (another one under the name
    /// is never taken for it), as `key` says, within its seconds, its address and port read from `config` (the record
    /// as the change wrote it). Journalled as a `health` step. The words that say it answered, or why it did not.
    pub(super) fn check_started(
        &self,
        changer: &StateChanger,
        entry: &Entry,
        config: &ServiceConfig,
        seen: &InstanceState,
        journal: &Journal,
        key: KeyUpdate<'_>,
    ) -> Result<String, String> {
        let reach = Reach::of(config, key.health);
        let run = Run {
            handler: self,
            changer,
            config,
            entry,
            new_source: &config.source,
            digest: "",
            reach,
            health: key.health,
            health_written: Cell::new(false),
            seconds: key.seconds,
            registry: None,
            journal,
            was_running: true,
            keep_stopped: false,
            run_emptied_ok: Cell::new(true),
            template: None,
            target: seen,
            settle: Cell::new(Settle::Keep),
            mark: Cell::new(None),
            image_was_unsettled: false,
            before: None,
            open: Cell::new(false),
            open_saved: Cell::new(true),
            stops: owner_seq(&self.cfg, &entry.id),
            made_again: Cell::new(false),
            held_power: RefCell::new(None),
        };
        match run.healthy() {
            Ok(()) => {
                journal.step("health", true, reach.detail(key.seconds));
                Ok(reach.success(key.seconds))
            }
            Err(failure) => {
                journal.step("health", false, json!({ "why": failure.why }));
                Err(failure.why)
            }
        }
    }
}

/// What a boot-only retry that failed says it left of the service: its record and config untouched, and its root disk
/// too unless `/run` on it was emptied (`tried`), wholly (`emptied`) or in part.
fn untouched(tried: bool, emptied: bool) -> &'static str {
    match (tried, emptied) {
        (false, _) => "Its record, its config and its root disk were not touched",
        (true, true) => {
            "Its record and its config were not touched, and of its root disk only the files its image keeps in /run were removed"
        }
        (true, false) => {
            "Its record and its config were not touched, and of its root disk only /run was being emptied, which failed and may have removed some of its files"
        }
    }
}

/// An instance's power as one read tells it: live (`Running` or `Ready`), positively `Stopped`, or not known (a read
/// that failed, or any other status).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Power {
    Live,
    Stopped,
    Unknown,
}

/// What follows a failed state change ([`Power::after_failed`]): the power it ends at, and whether a change sent for it,
/// the failed one or the recovery's start, may still be running in Incus. An unfinished one gets nothing more, and no
/// answer advises a start over it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct AfterFailed {
    pub(crate) power: Power,
    pub(crate) unfinished: bool,
}

/// What an answer says in place of [`Power::sentence`] when the recovery's start may still be running: it stays marked
/// unsettled, and nothing advises a start over the one Incus may still run.
pub(crate) const UNFINISHED_START: &str = "The start sent to bring it back may still be going on in Incus: nothing more was sent over it, it stays marked unsettled, and service_status shows how it is once Incus is idle.";

impl Power {
    /// The power of the instance `seen` was verified as, read now. Another instance under the name (another uuid or
    /// kind) is [`Power::Unknown`]: its power says nothing of the one the change was made on.
    pub(crate) fn of(changer: &StateChanger, seen: &InstanceState) -> Power {
        match changer.read(&seen.project, &seen.name) {
            Ok(state) if state.uuid != seen.uuid || state.kind != seen.kind => Power::Unknown,
            Ok(state) if state.is_live() => Power::Live,
            Ok(state) if state.is_stopped() => Power::Stopped,
            _ => Power::Unknown,
        }
    }

    /// After a state change of the instance `seen` failed as `failure`: one Incus may still be running (its wait ran
    /// out or broke off, or its request was not answered in time) is [`Power::Unknown`] and gets nothing, since Incus
    /// reports a restarting instance stopped until its start half comes up and a start sent then would be a second one;
    /// any other is [`Power::recovered`].
    /// Whether a change may still be running comes with the power, the recovery's start's as well as `failure`'s, so
    /// no caller can tell an instance as stopped (and advise `instance_start`) over a start Incus may still be running.
    pub(crate) fn after_failed(
        changer: &StateChanger,
        seen: &InstanceState,
        failure: &ChangeFailure,
        start: impl FnOnce(&InstanceState) -> Result<InstanceState, ChangeFailure>,
    ) -> AfterFailed {
        if may_still_run(failure) {
            AfterFailed {
                power: Power::Unknown,
                unfinished: operation_may_run(failure),
            }
        } else {
            Power::recovered(changer, seen, start)
        }
    }

    /// After a failed restart of the instance `seen` was verified as: one read decides, and only that instance, found
    /// positively `Stopped`, is started. Another instance under the name (another uuid or kind: the one restarted was
    /// recreated) is [`Power::Unknown`] and gets nothing. Answers the power it ends at: [`Power::Live`] once a start is
    /// confirmed, [`Power::Stopped`] only when Incus refused or failed the start, so the instance did not start, and
    /// [`Power::Unknown`] when the start's end is not known (a read-back that failed or did not confirm it once Incus
    /// took the start, a wait that ran out). `start` sends the start: the caller's, which lists it as pending before it
    /// is sent ([`ServiceHandler::change_listed`]).
    pub(crate) fn recovered(
        changer: &StateChanger,
        seen: &InstanceState,
        start: impl FnOnce(&InstanceState) -> Result<InstanceState, ChangeFailure>,
    ) -> AfterFailed {
        let ended = |power| AfterFailed {
            power,
            unfinished: false,
        };
        match changer.read(&seen.project, &seen.name) {
            Ok(now) if now.uuid != seen.uuid || now.kind != seen.kind => ended(Power::Unknown),
            Ok(now) if now.is_live() => ended(Power::Live),
            Ok(now) if now.is_stopped() => match start(&now) {
                Ok(_) => ended(Power::Live),
                Err(failure) if matches!(failure.error, IncusError::Status { .. }) => {
                    ended(Power::Stopped)
                }
                Err(failure) => AfterFailed {
                    power: Power::Unknown,
                    unfinished: operation_may_run(&failure),
                },
            },
            _ => ended(Power::Unknown),
        }
    }

    pub(crate) fn word(self) -> &'static str {
        match self {
            Power::Live => "running",
            Power::Stopped => "stopped",
            Power::Unknown => "unknown",
        }
    }

    pub(crate) fn sentence(self) -> &'static str {
        match self {
            Power::Live => "The service is running.",
            Power::Stopped => "The service is stopped: instance_start starts it.",
            Power::Unknown => {
                "Its power state could not be told: service_status shows how it is, and instance_start starts it if it is stopped."
            }
        }
    }
}

/// Whether a state change that failed as `failure` may still be running in Incus: its operation's wait ran out or broke
/// off, or its request was sent and failed as anything but Incus's own refusal ([`outcome_unknown`]): a reply lost
/// before its operation's id was read (the connection closed, an answer cut short), no answer in time, or a read-back
/// that did not confirm it. Only a change refused before it was sent, or refused by Incus itself, has surely ended.
pub(crate) fn may_still_run(failure: &ChangeFailure) -> bool {
    failure.unfinished.is_some() || (failure.sent && outcome_unknown(&failure.error))
}

/// Whether the operation a state change that failed as `failure` was sent as may still be running in Incus: its wait
/// stopped before its end, or its request was sent and no end of it was read ([`outcome_unknown`]). One Incus ended
/// whose confirming read failed ([`IncusError::AppliedUnconfirmed`]) runs no more, whatever state it left.
pub(crate) fn operation_may_run(failure: &ChangeFailure) -> bool {
    failure.unfinished.is_some()
        || (failure.sent
            && outcome_unknown(&failure.error)
            && !matches!(failure.error, IncusError::AppliedUnconfirmed(_)))
}

/// The keys of an instance's own config (Incus's `volatile.*` ones aside) and own devices whose value read `now` is not
/// the one read `before`: by key, never by value. Arca's managed config (`environment.*`, `limits.*`, `raw.lxc`, the
/// entrypoint, `user.arca.*` marks) and managed devices are all there.
pub(crate) fn config_differs(before: &InstanceState, now: &InstanceState) -> Vec<String> {
    let managed = |key: &&String| !key.starts_with("volatile.");
    let keys: BTreeSet<&String> = before
        .own_config
        .keys()
        .filter(managed)
        .chain(now.own_config.keys().filter(managed))
        .collect();
    let mut differs: Vec<String> = keys
        .into_iter()
        .filter(|key| before.own_config.get(*key) != now.own_config.get(*key))
        .cloned()
        .collect();
    let devices: BTreeSet<&String> = before
        .own_device_configs
        .keys()
        .chain(now.own_device_configs.keys())
        .collect();
    for device in devices {
        match (
            before.own_device_configs.get(device),
            now.own_device_configs.get(device),
        ) {
            (Some(a), Some(b)) => {
                let props: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
                for prop in props {
                    if a.get(prop) != b.get(prop) {
                        differs.push(format!("device.{device}.{prop}"));
                    }
                }
            }
            (None, None) => {}
            _ => differs.push(format!("device.{device}")),
        }
    }
    differs.sort();
    differs.dedup();
    differs
}

/// The managed keys a rollback reads back, against the instance as it was before the update: [`config_differs`]
/// without Incus's `image.*` keys, which a rebuild writes from the image it took.
fn rollback_differs(before: &InstanceState, now: &InstanceState) -> Vec<String> {
    config_differs(before, now)
        .into_iter()
        .filter(|key| !key.starts_with("image."))
        .collect()
}

/// How an instance found positively `Stopped` as `seen` is read after a refused write was put back.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Back {
    /// The same instance, still positively `Stopped`, with its managed config as it was: nothing of the write is left
    /// for its next start.
    AsBefore,
    /// The same instance, still positively `Stopped`, whose managed config differs at these keys.
    Differs(Vec<String>),
    /// Found live before, or read now as another instance, as anything but `Stopped`, or not read at all.
    Unknown,
}

impl Back {
    /// One read decides, against the instance as it was read before the write.
    pub(crate) fn read(changer: &StateChanger, seen: &InstanceState) -> Back {
        if !seen.is_stopped() {
            return Back::Unknown;
        }
        match changer.read(&seen.project, &seen.name) {
            Ok(now) if now.is_stopped() && now.uuid == seen.uuid && now.kind == seen.kind => {
                let differs = config_differs(seen, &now);
                if differs.is_empty() {
                    Back::AsBefore
                } else {
                    Back::Differs(differs)
                }
            }
            _ => Back::Unknown,
        }
    }

    /// The journal's account of it.
    pub(crate) fn detail(&self) -> Value {
        match self {
            Back::AsBefore => json!({ "configAsBefore": true, "configDiffers": [] }),
            Back::Differs(keys) => json!({ "configAsBefore": false, "configDiffers": keys }),
            Back::Unknown => json!({ "configAsBefore": null }),
        }
    }
}

pub(super) struct KeyUpdate<'a> {
    health: Option<&'a PortHealth>,
    seconds: u64,
    /// The follower's call: only a live service is changed, one stopped since its gate gets nothing.
    only_live: bool,
}

/// How a boot-only retry ([`ServiceHandler::restart_to_settle`]) checks a service it starts or restarts: within
/// `seconds`, by the health check its persisted record names as read again under the power lock, never from one read
/// before it or from an unapplied installed template.
#[derive(Clone, Copy)]
pub(super) struct Verify<'a> {
    pub(super) seconds: u64,
    pub(super) digest: &'a str,
}

impl<'a> KeyUpdate<'a> {
    /// A direct call's check of a service it starts or restarts: `health` (or the service's ports) within `seconds`.
    pub(super) fn checking(health: Option<&'a PortHealth>, seconds: u64) -> KeyUpdate<'a> {
        KeyUpdate {
            health,
            seconds,
            only_live: false,
        }
    }
}

/// How the node tells that a service answers.
#[derive(Clone, Copy)]
enum Reach<'a> {
    Port {
        address: &'a str,
        port: u16,
        forwarded: bool,
        http_path: Option<&'a str>,
    },
    Running,
}

impl<'a> Reach<'a> {
    fn of(config: &'a ServiceConfig, health: Option<&'a PortHealth>) -> Self {
        // A named port uses a proxy for that port if there is one. The legacy check uses any existing proxy.
        let matches = |port| health.is_none_or(|health| health.port == port);
        let (address, port, forwarded) =
            if let Some(lan) = config.lan.as_ref().filter(|lan| matches(lan.port)) {
                ("127.0.0.1", lan.port, true)
            } else if let Some(private) = config
                .private_port
                .as_ref()
                .filter(|private| matches(private.port))
            {
                (private.address.as_str(), private.port, true)
            } else if let Some(port) = health.map(|health| health.port).or(config
                .droidd_port
                .filter(|port| config.ports.first() == Some(port)))
            {
                (config.ipv4.as_str(), port, false)
            } else {
                return Self::Running;
            };
        Self::Port {
            address,
            port,
            forwarded,
            http_path: health.and_then(|health| health.http_path.as_deref()),
        }
    }

    fn success(self, seconds: u64) -> String {
        match self {
            Self::Port {
                port,
                http_path: Some(path),
                ..
            } => format!("HTTP {path} on port {port} answered"),
            Self::Port { port, .. } => format!("port {port} answered"),
            Self::Running => format!("kept running for {} s", seconds.min(STAY_RUNNING_SECONDS)),
        }
    }

    fn failure(self, seconds: u64) -> String {
        match self {
            Self::Port {
                port,
                http_path: Some(path),
                ..
            } => {
                format!("HTTP {path} on port {port} did not answer successfully within {seconds} s")
            }
            Self::Port { port, .. } => format!("port {port} did not answer within {seconds} s"),
            Self::Running => format!(
                "the instance did not stay running for {} s",
                seconds.min(STAY_RUNNING_SECONDS)
            ),
        }
    }

    fn detail(self, seconds: u64) -> Value {
        match self {
            Self::Port {
                port,
                http_path: Some(path),
                ..
            } => json!({ "port": port, "httpPath": path }),
            Self::Port { port, .. } => json!({ "port": port }),
            Self::Running => json!({ "runningSeconds": seconds.min(STAY_RUNNING_SECONDS) }),
        }
    }
}

/// The template's part of an update with `withTemplate`.
struct TemplateStep {
    /// The difference the card showed and the run applies.
    changes: Value,
    /// The record to write, or `None` when the difference writes nothing (a secret whose value is set separately).
    ready: Option<Ready>,
    /// The record a rollback puts back, exactly: one that named no entrypoint names none again, and the node takes
    /// the template's off the instance.
    old: ServiceConfig,
    /// Whether the new record may be saved, so a rollback must put the old one back.
    written: Cell<bool>,
    /// Whether the template's write may still land on the instance (its outcome is not known): then nothing read back
    /// after it proves the old config is there.
    open: Cell<bool>,
}

struct Run<'a> {
    handler: &'a ServiceHandler,
    changer: &'a StateChanger,
    config: &'a ServiceConfig,
    entry: &'a Entry,
    new_source: &'a Value,
    digest: &'a str,
    reach: Reach<'a>,
    health: Option<&'a PortHealth>,
    health_written: Cell<bool>,
    seconds: u64,
    registry: Option<&'a arca_incus::RegistryCredential>,
    journal: &'a Journal,
    was_running: bool,
    /// Same-digest recovery of a root in doubt on a bound instance found positively `Stopped` with
    /// no owed start (`!resume_live`): rebuild the root disk and keep the instance stopped instead
    /// of reversing the owner's Stop.
    keep_stopped: bool,
    /// Whether `/run` is ready for memory mount (true when not `run_tmpfs` or `empty_run` succeeded).
    run_emptied_ok: Cell<bool>,
    template: Option<&'a TemplateStep>,
    /// The instance as it was verified before the first write: its uuid and kind are the only ones the run acts on or
    /// counts as the service, to its end. Another instance under the name (recreated meanwhile) is never started,
    /// confirmed or rolled back onto.
    target: &'a InstanceState,
    /// What the run's end says of the service's boot ([`crate::boot_unsettled`]).
    settle: Cell<Settle>,
    /// The boot mark the update took, while the run has not settled it itself ([`Run::settle_mark`]): the caller
    /// undoes or keeps what is left as [`Run::settle`] says. `None` for the key's health check.
    mark: Cell<Option<Mark>>,
    /// Whether the service's root was marked unsettled when the run began ([`crate::boot_unsettled::image_unsettled`]):
    /// then the image its record named is not known to be what ran, and a rollback never rebuilds it as such.
    image_was_unsettled: bool,
    /// The service's effects that counted before the run's first write (`None` when the kernel could not be read):
    /// what each write of the run is told against.
    before: Option<BTreeSet<u64>>,
    /// Whether a write of the run (the template's record, the health check and its host-only ACL rule, the record
    /// naming the new image, and each of their put-backs) may still land: then nothing read after it proves the old
    /// settings are there.
    open: Cell<bool>,
    /// Whether every open write of the run was saved to the open-write record. Once one could not be, nothing is put
    /// back: a put-back lets the kernel take the entry for converged and list nothing open, so the unconverged entry
    /// is what keeps that write open.
    open_saved: Cell<bool>,
    /// The count of the owner's power words on the service ([`owner_seq`]) when the call took its claim: a stop or a
    /// start of the run that finds it moved honours the owner's latest word ([`Run::owner_word`]).
    stops: u64,
    /// Set once a check found the service under the entry is not the incarnation the run was made on (removed, or made
    /// again under its name): nothing more of it is written, started or stopped.
    made_again: Cell<bool>,
    /// The service's power lock, when the caller took it before the run's first mark and write and verified the
    /// incarnation under it: [`Run::forward`] goes on under it, so nothing lands between that check and its stop.
    held_power: RefCell<Option<MutexGuard<'a, ()>>>,
}

/// What an update's end makes of the mark it took before its first write.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Settle {
    /// The boot may not be the config: the mark stays.
    Keep,
    /// Started on the config, which read back whole as applied: settled.
    Settled,
    /// Nothing of the update is in the boot (or it was started on it without a whole read back): as it was before.
    AsBefore,
}

impl Run<'_> {
    fn go(&self, seen: InstanceState) -> Result<Value, CallError> {
        let name = &self.config.name;
        let mut instance = seen;
        let mut rebuild_attempted = false;
        let failure = match self.forward(&mut instance, &mut rebuild_attempted) {
            Ok(()) => {
                let Some(template) = self.template else {
                    if self.keep_stopped {
                        let read = self
                            .changer
                            .read(&self.config.project, &self.config.instance);
                        let now = read.as_ref().ok().filter(|now| self.is_target(now));
                        let confirmed = now.is_some();
                        let running = now.map(InstanceState::is_live);
                        let stopped = now.map(InstanceState::is_stopped);
                        let image_settled = confirmed && self.image_settled();
                        let open = self
                            .handler
                            .account_open(&self.entry.id.0, self.before.as_ref())
                            || self.open.get();
                        let differs = now
                            .map(|now| {
                                service_reconfigure::boot_differs(
                                    &self.handler.cfg,
                                    now,
                                    self.config,
                                )
                            })
                            .unwrap_or_default();
                        let config_back = confirmed && differs.is_empty();
                        let run_back = self.run_emptied_ok.get();
                        let settle = if confirmed
                            && stopped == Some(true)
                            && config_back
                            && run_back
                            && !open
                        {
                            Settle::Settled
                        } else {
                            Settle::Keep
                        };
                        let settled = settle == Settle::Settled && self.settle_mark();
                        self.settle.set(settle);
                        self.journal.step(
                            "end",
                            confirmed && stopped == Some(true),
                            json!({
                                "digest": self.digest,
                                "intentOpen": open,
                                "settled": settled,
                                "sameInstance": read.as_ref().ok().map(|now| self.is_target(now)),
                                "running": running,
                                "stopped": stopped,
                                "imageConfirmed": confirmed,
                                "imageSettled": image_settled,
                            }),
                        );
                        let mut answer = json!({
                            "updated": true,
                            "service": name,
                            "digest": self.digest,
                            "snapshot": null,
                            "restarted": false,
                            "running": running,
                            "imageConfirmed": confirmed,
                            "message": if confirmed && stopped == Some(true) {
                                format!(
                                    "service {name} was rebuilt for {} and kept stopped; it will run this image at its next start",
                                    self.digest,
                                )
                            } else {
                                format!(
                                    "service {name} was rebuilt for {} while stopped, but its final state could not be confirmed stopped: service_status shows how it is",
                                    self.digest,
                                )
                            },
                        });
                        if self.config.run_tmpfs {
                            say_run(&self.handler.cfg, self.config, &mut answer);
                        }
                        return Ok(answer);
                    }
                    // Rebuilt, started, healthy and recorded on the instance the run was for: the running root is the
                    // record's image.
                    self.image_settled();
                    // Started from stopped on the new root: no setting changed, none was read back. A write that may
                    // still land, this run's or an earlier call's, keeps the mark.
                    let open = self
                        .handler
                        .account_open(&self.entry.id.0, self.before.as_ref())
                        || self.open.get();
                    self.settle
                        .set(if open { Settle::Keep } else { Settle::AsBefore });
                    self.journal.step(
                        "end",
                        true,
                        json!({ "digest": self.digest, "intentOpen": open }),
                    );
                    let mut answer = json!({
                        "updated": true,
                        "service": name,
                        "digest": self.digest,
                        "snapshot": null,
                        "message": format!(
                            "service {name} runs {} and {}",
                            self.digest, self.reach.success(self.seconds),
                        ),
                    });
                    if self.config.run_tmpfs {
                        say_run(&self.handler.cfg, self.config, &mut answer);
                    }
                    return Ok(answer);
                };
                let ReadBack {
                    differs,
                    same,
                    running,
                    stopped,
                } = self.read_back(template);
                // The root is the record's image only once the final read found the instance the run was for under
                // the name: another one there (or a read that failed) keeps the root's mark and the boot's, and the
                // answer never says the service runs the digest. The image is confirmed on disk whatever the power;
                // the journal says whether the mark was taken off, not only whether it was due.
                let confirmed = same == Some(true);
                let image_settled = confirmed && self.image_settled();
                // Running on the final read too (or positively confirmed `Stopped` when `keep_stopped` kept the
                // owner's stop; never an indeterminate state such as `Frozen`): only then is the boot told as the
                // template's.
                let runs = confirmed && running == Some(true);
                let power_ok = if self.keep_stopped {
                    confirmed && stopped == Some(true) && self.run_emptied_ok.get()
                } else {
                    runs
                };
                // A write that may still land, this run's or an earlier call's, is never settled over. An earlier
                // call's is taken off only when this run's own write landed and converged after it.
                let open = self
                    .handler
                    .account_open(&self.entry.id.0, self.before.as_ref())
                    || self.open.get()
                    || template.open.get();
                // Started from stopped with the template's settings, read back as applied and running (or positively
                // confirmed `Stopped` when honoring an owner stop), nothing open: settled. Nothing written (a secret
                // alone differed) was not written by this run: as before only when the whole managed config reads back
                // clean and nothing is open. A read back that failed or differs, another instance, unexpected or
                // indeterminate power on the final read, or a write still open: kept.
                let settle = match (&template.ready, differs.is_empty()) {
                    _ if !power_ok => Settle::Keep,
                    (Some(_), true) if !open => Settle::Settled,
                    (None, true) if !open => Settle::AsBefore,
                    _ => Settle::Keep,
                };
                // The settlement is written here, so the journal says whether it was, not only whether it was due.
                let settled = settle == Settle::Settled && self.settle_mark();
                self.settle.set(settle);
                self.journal.step(
                    "end",
                    differs.is_empty() && power_ok,
                    json!({
                        "digest": self.digest,
                        "intentOpen": open,
                        "settled": settled,
                        "sameInstance": same,
                        "running": running,
                        "stopped": stopped,
                        "imageConfirmed": confirmed,
                        "imageSettled": image_settled,
                    }),
                );
                let started = format!(
                    "service {name} was rebuilt for the new image and its template's settings, started once for both, and {}",
                    self.reach.success(self.seconds),
                );
                let runs_words = if self.keep_stopped && confirmed && stopped == Some(true) {
                    format!(
                        "service {name} was rebuilt for {} and its template's settings and kept stopped; it will run them at its next start",
                        self.digest,
                    )
                } else if self.keep_stopped {
                    format!(
                        "service {name} was rebuilt for {} and its template's settings while stopped, but its final state could not be confirmed stopped: service_status shows how it is",
                        self.digest,
                    )
                } else if runs && differs.is_empty() {
                    format!(
                        "service {name} runs {} and what its template says now, started once for both, and {}",
                        self.digest,
                        self.reach.success(self.seconds),
                    )
                } else if runs {
                    format!(
                        "service {name} runs {}, started once for it and its template's settings, and {}",
                        self.digest,
                        self.reach.success(self.seconds),
                    )
                } else if confirmed {
                    format!(
                        "{started}, and its root is confirmed to be that image, but it was {} on the final read, so it is not confirmed to run it: it stays marked unsettled, and service_status shows how it is",
                        match running {
                            Some(false) => "not running",
                            _ => "of a power that could not be told",
                        },
                    )
                } else {
                    format!(
                        "{started}, but {} afterwards, so it is not confirmed to run that image: it stays marked unsettled, and service_status shows what is there",
                        if same == Some(false) {
                            "the instance under its name was another one"
                        } else {
                            "its instance could not be read"
                        },
                    )
                };
                let mut answer = json!({
                    "updated": true,
                    "service": name,
                    "digest": self.digest,
                    "snapshot": null,
                    "changes": template.changes,
                    "readBack": { "matches": confirmed && differs.is_empty(), "differs": differs },
                    "imageConfirmed": confirmed,
                    "running": running,
                    "message": format!(
                        "{runs_words}; {}",
                        if !confirmed {
                            "its config was not read back from it either".to_string()
                        } else if differs.is_empty() {
                            "its config read back as applied".to_string()
                        } else {
                            format!("its config read back differs from what its template says at {}, so it does not run exactly that config: service_status shows how it is", differs.join(", "))
                        },
                    ) + if open {
                        "; an earlier write's outcome is still open (Incus may still apply it to its instance after this read), so its boot stays marked unsettled until a later change settles it"
                    } else {
                        ""
                    },
                });
                let record = template
                    .ready
                    .as_ref()
                    .map_or(self.config, |ready| &ready.next);
                if record.run_tmpfs {
                    say_run(&self.handler.cfg, record, &mut answer);
                }
                return Ok(answer);
            }
            Err(failure) => failure,
        };
        self.journal
            .step(failure.step, false, json!({ "why": failure.why }));
        // A rebuild or a start that was sent and whose end is not known may have happened or may still be going on in
        // Incus: nothing is rolled back, so no rollback rebuild is sent under an outstanding rebuild or start, and the
        // new root is never taken for the old one.
        if failure.unsettled && matches!(failure.step, "stop" | "rebuild" | "start") {
            // The operation may still be running in Incus: it was listed before it was sent, and a later direct update
            // waits until Incus's listing proves it ended ([`crate::boot_unsettled::op_pending`]). A stop whose end is
            // not known gets no start either: one sent under it would be a second operation on the instance.
            let pending = self.pending_now();
            let mut end = json!({
                "rolledBack": false,
                "unsettled": true,
                "rootKept": false,
                "opPending": pending,
            });
            self.say_open_saved(&mut end);
            self.journal.step("end", false, end);
            return Err(CallError::Refused {
                code: "update_unsettled".into(),
                message: format!(
                    "update service {name} to {}: Incus did not finish the {} in time, or its end is not known ({}), and it may have happened or still be going on. Nothing was rolled back, so as not to send a rebuild under it or take the new root for the old one: service_status shows what is there, the service stays marked unsettled, and the same update may be asked for again once Incus is idle",
                    self.digest, failure.step, failure.why,
                ),
            });
        }
        if !rebuild_attempted {
            // Nothing was changed but the power state: the old version is started again when it ran, and its root is
            // as doubted as it was before. A write still open (an earlier call's, or the kernel's) keeps the mark.
            self.settle.set(if self.intent_open_now() {
                Settle::Keep
            } else {
                Settle::AsBefore
            });
            if !self.image_was_unsettled {
                self.image_settled();
            }
            let restarted = self.start_again(&mut instance);
            self.journal.step(
                "end",
                false,
                json!({ "rolledBack": false, "changedAnything": false }),
            );
            if failure.why == OWNER_STOPPED_FIRST {
                return Err(refused(format!(
                    "update service {name}: {OWNER_STOPPED_FIRST}, so it was not stopped, rebuilt or started for the update. Nothing was changed, and Arca sent it no start, as its owner asked"
                )));
            }
            return Err(refused(format!(
                "update service {name}: {} failed: {}. Nothing was changed{}",
                failure.step,
                failure.why,
                match &restarted {
                    Ok(()) => "",
                    Err(again) if again.why == OWNER_STOPPED => {
                        ", and Arca did not start it again, as its owner stopped it"
                    }
                    Err(_) =>
                        ", but the service could not be started again: instance_start starts it",
                },
            )));
        }
        match self.roll_back(&mut instance) {
            Ok(back) => {
                // A rollback never undoes the mark, whatever it read back: the boot stays marked unsettled until a
                // later change settles it, so no negative has to be proven across every way Incus can fail. What it
                // read back is journalled and told.
                let config_back = back.config_as_before == Some(true);
                if back.intent_open {
                    self.handler.carry_kernel_open(&self.entry.id.0);
                }
                // The entrypoint keys tell for themselves: drift there is false, an unknown comparison is never true.
                let entrypoint_as_before = if back.same != Some(true) {
                    None
                } else if back
                    .config_differs
                    .iter()
                    .any(|key| ENTRYPOINT_KEYS.contains(&key.as_str()))
                {
                    Some(false)
                } else if back.intent_open {
                    None
                } else {
                    Some(true)
                };
                let mut end = json!({
                    "rolledBack": true,
                    "rootKept": false,
                    "oldAnswers": back.answers,
                    "power": back.power.word(),
                    "sameInstance": back.same,
                    "configAsBefore": back.config_as_before,
                    "configDiffers": back.config_differs,
                    "entrypointAsBefore": entrypoint_as_before,
                    "intentOpen": back.intent_open,
                });
                if let Some(restored) = back.record {
                    end["recordRestored"] = json!(restored);
                }
                if let Some(restored) = back.source {
                    end["sourceRestored"] = json!(restored);
                }
                if back.source_kept {
                    end["sourceKept"] = json!(true);
                }
                if back.owner_stopped {
                    end["ownerStopped"] = json!(true);
                }
                self.say_open_saved(&mut end);
                self.journal.step("end", false, end);
                let old = match back.same {
                    Some(true) => format!(
                        "the old version is {}{}",
                        // Told from the power the rollback's last read of the same instance found, never from an
                        // earlier read: running again only when that read is live, it answered, and its config is the
                        // one it ran before. A config that differs, or is not known, is never the old version running.
                        match back.power {
                            Power::Live if self.was_running && back.answers && config_back => {
                                "running again"
                            }
                            Power::Live if self.was_running => "back and was started again",
                            Power::Stopped if !self.was_running => {
                                "in place, and the service is stopped as it was"
                            }
                            Power::Stopped if back.owner_stopped => {
                                "in place, and Arca did not start it again, as its owner stopped it during the update"
                            }
                            Power::Live => "in place, and the service is running, though it was stopped before the update",
                            Power::Stopped => "in place, but the service is stopped: instance_start starts it",
                            Power::Unknown => "in place, but its power state at the end could not be told: service_status shows how it is",
                        },
                        if self.was_running && back.power == Power::Live && !back.answers {
                            format!(
                                ", but {}: service_status and service_logs show how it is",
                                self.old_reach()
                                    .failure(self.seconds.min(OLD_ANSWERS_SECONDS))
                            )
                        } else {
                            String::new()
                        },
                    ),
                    Some(false) => "the instance under the service's name is another one now, made since, so the old version is not known to be back or running: service_status shows what is there".to_string(),
                    None => "its instance could not be read after it, so the old version is not confirmed back: service_status shows how it is".to_string(),
                };
                let config = match back.config_as_before {
                    _ if back.same != Some(true) => String::new(),
                    Some(true) => String::new(),
                    Some(false) => format!(
                        ". Its instance's config is not the one it had before the update (it differs at {}){}, so it may not run what it ran before",
                        back.config_differs.join(", "),
                        if entrypoint_as_before == Some(false) {
                            ": its entrypoint is not the one it had before the update"
                        } else {
                            ""
                        },
                    ),
                    None => ". A write of the update may still land (its outcome is still open), so its config is not confirmed as it was before the update".to_string(),
                };
                Err(CallError::Refused {
                    code: "rolled_back".into(),
                    message: format!(
                        "update service {name} to {}: {} failed: {}. The update was rolled back: {}{}{old}{config}. The service stays marked unsettled until a later change settles it",
                        self.digest,
                        failure.step,
                        failure.why,
                        self.record_words(back.record, config_back, back.intent_open)
                            .map(|words| format!("{words}; "))
                            .unwrap_or_default(),
                        self.source_words(back.source)
                            .map(|words| format!("{words}; "))
                            .unwrap_or_default(),
                    ),
                })
            }
            Err((second, record)) => {
                // Power as observed, never assumed: a start whose end is not known is unknown, and otherwise one read
                // of the instance the run was for tells it.
                let power = if second.step == "start" && second.unsettled {
                    Power::Unknown
                } else {
                    Power::of(self.changer, self.target)
                };
                let intent_open = self.intent_open_now();
                if intent_open {
                    self.handler.carry_kernel_open(&self.entry.id.0);
                }
                // The record is never put back to the old image here: the new root may still be in place.
                let names_new = self.stored_source().as_ref() == Some(self.new_source)
                    && !same_image(self.new_source, &self.config.source);
                let mut end = json!({
                    "rolledBack": false,
                    "why": second.why,
                    "power": power.word(),
                    "rootKept": false,
                    "intentOpen": intent_open,
                });
                if let Some(restored) = record {
                    end["recordRestored"] = json!(restored);
                }
                if names_new {
                    end["sourceKept"] = json!(true);
                }
                if second.unsettled {
                    end["opPending"] = json!(self.pending_now());
                }
                self.say_open_saved(&mut end);
                self.journal.step("end", false, end);
                Err(CallError::Refused {
                    code: "rollback_failed".into(),
                    message: format!(
                        "update service {name} to {}: {} failed: {}. It was NOT rolled back: {} failed: {}. {}{}{}",
                        self.digest,
                        failure.step,
                        failure.why,
                        second.step,
                        second.why,
                        // Its instance's config was not read back: the record alone is told.
                        self.record_words(record, false, intent_open)
                            .map(|words| format!("{}. ", sentence(words)))
                            .unwrap_or_default(),
                        if names_new {
                            format!(
                                "Its record names {} as the update left it: the old image was not put back in it while the new root may still be in place, and the service stays marked unsettled. ",
                                self.digest
                            )
                        } else {
                            "The service stays marked unsettled until a later change settles it. "
                                .to_string()
                        },
                        match power {
                            Power::Live =>
                                "The service is running; service_status shows what is there",
                            Power::Stopped =>
                                "The service is stopped; service_status shows what is there",
                            Power::Unknown =>
                                "Its power state is not known: service_status shows what is there",
                        },
                    ),
                })
            }
        }
    }

    /// An edge's rebuilt root holds the image's own Caddyfile: the render of its route record goes there before it
    /// starts. A write Incus does not take is journalled and the update goes on: the entrypoint then puts the copy on
    /// the data volume back, which holds the routes as they were at the edge's last start.
    fn edge_root(&self) {
        if self.config.edge.is_some() {
            // The record as the kernel holds it now, as `record` reads it: a route changed since the call began is in
            // the render too. The lock is let go before the write, which takes it again.
            let now = self.handler.kernel.lock().ok().and_then(|kernel| {
                service_entries(kernel.entries())
                    .into_iter()
                    .find(|(entry, _)| entry.id == self.entry.id)
                    .map(|(_, config)| config)
            });
            let config = now
                .filter(|config| config.edge.is_some())
                .unwrap_or_else(|| self.config.clone());
            let written = self.handler.write_edge_root(self.entry, &config);
            self.journal.step(
                "edge config",
                written.is_ok(),
                match written {
                    Ok(()) => json!({}),
                    Err(why) => json!({ "why": why }),
                },
            );
        }
    }

    /// A rebuilt root may hold files under `/run`. For a service that keeps `/run` in memory, they are removed while
    /// the instance is stopped, so its start mounts a memory `/run`. A
    /// removal Incus does not take is journalled and the update goes on, with `/run` on the disk as before.
    /// `memory` is whether the record the instance starts with says so: the template's, when this update writes it, so
    /// a service whose template now keeps `/run` in memory has it from the one start, as a reconfigure gives it.
    fn run_emptied(&self, instance: &InstanceState, memory: bool) {
        if memory {
            let emptied = self.changer.empty_run(instance);
            self.run_emptied_ok.set(emptied.is_ok());
            self.journal.step(
                "empty /run",
                emptied.is_ok(),
                match emptied {
                    Ok(removed) => json!({ "removed": removed }),
                    Err(error) => json!({ "why": incus_words(&error) }),
                },
            );
        }
    }

    /// Whether `state` is the instance the run was authorized for: the same uuid and kind.
    fn is_target(&self, state: &InstanceState) -> bool {
        state.uuid == self.target.uuid && state.kind == self.target.kind
    }

    /// Starts the instance, tracking the start's send stage: a start Incus may still be running (its wait ran out or
    /// broke off, or it was sent and failed as anything but Incus's own refusal, a lost reply among them) is unsettled
    /// ([`may_still_run`]), and a start refused before it was sent is not.
    fn started(&self, instance: &mut InstanceState) -> Result<(), Failure> {
        self.tracked(instance, StateAction::Start, "start")
    }

    /// Sends one state change of the instance, listed as pending before it is sent ([`Run::pending_before`]) and as
    /// its answer says after ([`Run::pending_after`]).
    fn tracked(
        &self,
        instance: &mut InstanceState,
        action: StateAction,
        step: &'static str,
    ) -> Result<(), Failure> {
        self.pending_before(step)?;
        match self.changer.change_tracked(instance, action) {
            Ok(state) => {
                *instance = state;
                self.pending_after(crate::boot_unsettled::PendingOp::None);
                Ok(())
            }
            Err(failure) => {
                self.pending_after(self.handler.change_pending(&failure));
                // A stop Incus finished, only its confirming read failed, has ended: the recovery's own fresh read
                // decides whether to start the old version. A start's unconfirmed end may have booted the new root.
                let unsettled = if action == StateAction::Stop {
                    operation_may_run(&failure)
                } else {
                    may_still_run(&failure)
                };
                Err(Failure {
                    step,
                    why: incus_words(&failure.error),
                    unsettled,
                })
            }
        }
    }

    /// Lists the service's operation as in flight before it is sent ([`ServiceHandler::pending_before_for`]). Nothing is
    /// sent when the listing cannot be saved.
    fn pending_before(&self, step: &'static str) -> Result<(), Failure> {
        self.handler
            .pending_before_for(&self.entry.id, self.target.uuid.as_deref())
            .map_err(|_| Failure::said(step, NOT_LISTED.to_string()))
    }

    /// The listing once the operation's answer is in ([`ServiceHandler::pending_after_for`]).
    fn pending_after(&self, pending: crate::boot_unsettled::PendingOp) {
        self.handler
            .pending_after_for(&self.entry.id, pending, self.target.uuid.as_deref());
    }

    /// Whether an operation of the service is listed as pending now.
    fn pending_now(&self) -> bool {
        crate::boot_unsettled::op_pending(&self.handler.cfg, &self.entry.id)
            != crate::boot_unsettled::PendingOp::None
    }

    /// Says in a journal line that an open write of the run could not be saved, when one could not.
    fn say_open_saved(&self, detail: &mut Value) {
        if !self.open_saved.get() {
            detail["openRecordSaved"] = json!(false);
        }
    }

    /// Settles the boot mark the update took, now: whether the settlement was written. A mark already given up, or a
    /// run with none, settles nothing.
    fn settle_mark(&self) -> bool {
        self.mark.take().is_some_and(Mark::settle)
    }

    /// Starts the old version again when it ran before the update. The cached state is not trusted: a stop Incus
    /// finished whose confirmation read failed leaves it saying live, so the instance is read now, and only the same
    /// instance found live counts as running again. Found positively `Stopped`, it is started; anything else, a read
    /// that fails or another instance under the name included, is a failure the answer reports.
    fn start_again(&self, instance: &mut InstanceState) -> Result<(), Failure> {
        // The read and the start are made under the service's power lock: an owner's stop since the call began is seen
        // and honoured, never reversed, and so is a start.
        let power = power_lock(&self.handler.cfg, &self.entry.id);
        let _held = power.lock().unwrap_or_else(PoisonError::into_inner);
        self.start_again_under(instance).map(|_| ())
    }

    /// [`Run::start_again`] with the service's power lock held by the caller. What is wanted is the owner's latest power
    /// word since the call began ([`Run::owner_word`]): a stop is honoured (nothing is started), a start is started
    /// again, whatever the service was before the update; with no word, it is started again when it ran before. Answers
    /// whether it is wanted live.
    fn start_again_under(&self, instance: &mut InstanceState) -> Result<bool, Failure> {
        let word = self.owner_word();
        let wanted = match word {
            Some(OwnerPower::Stop) => false,
            Some(OwnerPower::Start) => true,
            None => self.was_running,
        };
        // Nothing to start, and no stop of a running service to tell: as it was.
        if !wanted && (word != Some(OwnerPower::Stop) || !self.was_running) {
            return Ok(false);
        }
        let now = self
            .changer
            .read(&instance.project, &instance.name)
            .map_err(|error| Failure::of("start", &error))?;
        if !self.is_target(&now) || now.uuid != instance.uuid || now.kind != instance.kind {
            return Err(Failure::said(
                "start",
                "the instance was recreated since it was read".to_string(),
            ));
        }
        *instance = now;
        if instance.is_live() {
            return Ok(true);
        }
        if !instance.is_stopped() {
            return Err(Failure::said(
                "start",
                format!(
                    "its instance is {}, neither running nor stopped",
                    instance.status.to_lowercase()
                ),
            ));
        }
        if !wanted {
            return Err(Failure::said("start", OWNER_STOPPED.to_string()));
        }
        self.started(instance).map(|()| true)
    }

    /// The owner's latest power word on the service since the call took its claim ([`owner_since`]), if any.
    fn owner_word(&self) -> Option<OwnerPower> {
        owner_since(&self.handler.cfg, &self.entry.id, self.stops)
    }

    /// Whether the service under the entry is still the incarnation the run was made on, its instance the one the run
    /// was verified on ([`ServiceHandler::incarnation_holds`]). One that is not is marked ([`Run::made_again`]).
    fn same_now(&self) -> bool {
        let same = self.handler.incarnation_holds(
            &self.entry.id.0,
            self.config,
            Some((self.changer, self.target)),
        );
        if !same {
            self.made_again.set(true);
        }
        same
    }

    /// Stops the instance, or finds it stopped. Either way it runs nothing now, so its hung mark goes (Rule 82). The
    /// stop is tracked like a start: one Incus may still run is unsettled, listed pending, and gets no start after it.
    fn stopped(&self, instance: &mut InstanceState) -> Result<(), Failure> {
        if !instance.is_stopped() {
            self.tracked(instance, StateAction::Stop, "stop")?;
        }
        self.handler
            .exec
            .clear_hung_seen_stopped(&instance.name, instance.uuid.as_deref());
        Ok(())
    }

    /// Steps 1 to 5. A failed rebuild can still require putting the old root back.
    fn forward(
        &self,
        instance: &mut InstanceState,
        rebuild_attempted: &mut bool,
    ) -> Result<(), Failure> {
        // The stop, the rebuild and the start are made under the service's power lock, so an owner's stop or start lands
        // wholly before or after them; it is let go before the health check. A service its owner stopped since the call
        // began is not stopped, rebuilt or started for it.
        let power = power_lock(&self.handler.cfg, &self.entry.id);
        let held = match self.held_power.borrow_mut().take() {
            Some(held) => held,
            None => power.lock().unwrap_or_else(PoisonError::into_inner),
        };
        // The owner's latest word since the call began decides, whatever the service was when it was read: a stop is
        // honoured (nothing is stopped, rebuilt or started, a stopped one included), and after a start the instance is
        // read again, so the stop below sees it running.
        match self.owner_word() {
            Some(OwnerPower::Stop) => {
                return Err(Failure::said("stop", OWNER_STOPPED_FIRST.to_string()));
            }
            Some(OwnerPower::Start) => {
                let now = self
                    .changer
                    .read(&instance.project, &instance.name)
                    .map_err(|error| Failure::of("stop", &error))?;
                if !self.is_target(&now) {
                    return Err(Failure::said("stop", RECREATED.to_string()));
                }
                *instance = now;
            }
            None => {}
        }
        self.stopped(instance)?;
        self.journal.step("stop", true, json!({}));
        // The root may not be the record's image from the rebuild on: marked durably first, and nothing is rebuilt when
        // the mark cannot be kept.
        if crate::boot_unsettled::set_image_unsettled(&self.handler.cfg, &self.entry.id, true)
            .is_err()
        {
            return Err(Failure::said(
                "rebuild",
                "Arca could not record that its image is changing, so nothing was rebuilt"
                    .to_string(),
            ));
        }
        // Only a rebuild whose POST was sent may have touched the root: a failure before it (the read of the instance
        // again, its checks, a connect that never wrote a byte) leaves the old root as it was, and the run recovers
        // the old version's power.
        self.rebuild_from(instance, self.new_source)
            .inspect(|()| *rebuild_attempted = true)
            .map_err(|failure| {
                *rebuild_attempted = failure.sent;
                Failure {
                    step: "rebuild",
                    why: incus_words(&failure.error),
                    unsettled: failure.sent && outcome_unknown(&failure.error),
                }
            })?;
        self.journal
            .step("rebuild", true, json!({ "digest": self.digest }));
        self.edge_root();
        // The template's record goes in first: whether `/run` is memory from this start is what it says.
        self.apply_template()?;
        self.apply_health()?;
        self.run_emptied(instance, self.memory_run());
        if self.keep_stopped {
            drop(held);
            self.journal
                .step("start", true, json!({ "skipped": true, "stopped": true }));
            self.record()?;
            self.journal.step("record", true, json!({}));
            return Ok(());
        }
        self.started(instance)?;
        drop(held);
        self.journal.step("start", true, json!({}));
        self.healthy()?;
        self.journal
            .step("health", true, self.reach.detail(self.seconds));
        self.record()?;
        self.journal.step("record", true, json!({}));
        Ok(())
    }

    /// The service answers within the timeout, as its reach lets the node tell.
    fn healthy(&self) -> Result<(), Failure> {
        match self.answer_within(self.reach, self.seconds) {
            Answer::Answers => Ok(()),
            Answer::Silent => Err(Failure::said(
                "health check",
                self.reach.failure(self.seconds),
            )),
            Answer::Replaced => Err(Failure::said("health check", RECREATED.to_string())),
        }
    }

    fn old_reach(&self) -> Reach<'_> {
        Reach::of(self.config, self.config.health.as_ref())
    }

    /// Whether the instance the run is for answers within `seconds`, as `reach` lets the node tell. Another instance
    /// under the name, read while it is looked at, is [`Answer::Replaced`] on either path: a replacement that stays
    /// running, or that answers on the same address and port, is never taken for the service. A port that answers
    /// counts only once the instance under the name is read as the one the run is for, live.
    fn answer_within(&self, reach: Reach<'_>, seconds: u64) -> Answer {
        let options = &self.handler.update;
        let Reach::Port {
            address,
            port,
            forwarded,
            http_path,
        } = reach
        else {
            let replaced = Cell::new(false);
            let stays = stays_running(seconds, options.pace, || {
                match self
                    .changer
                    .read(&self.config.project, &self.config.instance)
                {
                    Ok(state) if !self.is_target(&state) => {
                        replaced.set(true);
                        false
                    }
                    Ok(state) => state.is_live(),
                    Err(_) => false,
                }
            });
            return if replaced.get() {
                Answer::Replaced
            } else if stays {
                Answer::Answers
            } else {
                Answer::Silent
            };
        };
        let deadline = Instant::now() + Duration::from_secs(seconds);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Answer::Silent;
            }
            if (options.probe)(address, port, forwarded, http_path, remaining) {
                if Instant::now() > deadline {
                    return Answer::Silent;
                }
                // The probe reached an address, not an instance: the instance under the name is read, and only the one
                // the run is for, read live, answered. Another one there answered in place of the service; one that is
                // not live, or a read that fails, confirms nothing, and the check goes on until its deadline. The read
                // gets what is left of the deadline and no more, and one that ends after it confirms nothing.
                let read = self.changer.read_within(
                    &self.config.project,
                    &self.config.instance,
                    deadline.saturating_duration_since(Instant::now()),
                );
                if Instant::now() > deadline {
                    return Answer::Silent;
                }
                match read {
                    Ok(state) if !self.is_target(&state) => return Answer::Replaced,
                    Ok(state) if state.is_live() => return Answer::Answers,
                    _ => {}
                }
            }
            std::thread::sleep(
                options
                    .pace
                    .min(deadline.saturating_duration_since(Instant::now())),
            );
        }
    }

    /// The new digest goes into the service's record, so a restart keeps it.
    fn record(&self) -> Result<(), Failure> {
        let failed = |why: &str| Failure::said("record", why.to_string());
        let _write = self
            .handler
            .writes
            .lock()
            .map_err(|_| failed("the node's write gate is not usable"))?;
        // Only the incarnation the run was made on gets the new image in its record: one removed and made again under
        // its name meanwhile (from the same old image, even) never had its root rebuilt.
        if !self.same_now() {
            return Err(failed(RECREATED));
        }
        let mut kernel = self
            .handler
            .kernel
            .lock()
            .map_err(|_| failed("the kernel is not usable"))?;
        // The record as the kernel holds it now: a change that came meanwhile is kept.
        let mut next = service_entries(kernel.entries())
            .into_iter()
            .find(|(entry, _)| entry.id == self.entry.id)
            .map(|(_, config)| config)
            .ok_or_else(|| failed("the service's record is gone"))?;
        if next.source != self.config.source {
            return Err(failed("the service's record changed while it was updated"));
        }
        next.source = self.new_source.clone();
        let change =
            service_wiring::change(&next).map_err(|_| failed("the record could not be made"))?;
        let ids = [self.entry.id.0.as_str()];
        let before = kernel.effect_ids(&self.entry.id);
        let proposed = kernel.propose(vec![change], (self.handler.clock)());
        // The record's apply can reconcile a drifted managed key of the instance: a write of it whose outcome is not
        // known stays open, whatever the call reads after it.
        let targets = kernel.open_targets(&self.entry.id, Some(&before));
        if !targets.is_empty() {
            self.open.set(true);
            self.carry_targets(&targets);
        }
        let outcomes = proposed.map_err(|_| failed("the node could not save the change"))?;
        if service_wiring::failed_for(&outcomes, &ids) {
            return Err(failed(
                &service_wiring::failure_reason(&outcomes, &ids)
                    .unwrap_or_else(|| "the node did not apply the change".to_string()),
            ));
        }
        Ok(())
    }

    /// Gives the stopped instance the root of `source`: a local image's from the project's own store, by its
    /// fingerprint, or an OCI image's from its registry. Listed as pending before its POST, and not sent when that
    /// listing cannot be saved.
    fn rebuild_from(
        &self,
        instance: &mut InstanceState,
        source: &Value,
    ) -> Result<(), RebuildFailure> {
        use crate::boot_unsettled::PendingOp;
        if let Err(failure) = self.pending_before("rebuild") {
            return Err(RebuildFailure {
                error: IncusError::Refused(failure.why),
                sent: false,
                registered: false,
            });
        }
        let rebuilt = if source.get("fingerprint").is_some() {
            self.changer.rebuild_from_local_tracked(instance, source)
        } else {
            self.changer
                .rebuild_from_registry_tracked(instance, source, self.registry)
        };
        // A rebuild whose operation Incus registered (its id was read) and whose wait stopped before its end is
        // registered; one sent whose answer naming an operation was lost is unacknowledged from now, the clock read once
        // the send returned. One Incus ended, refused, or never sent runs no more.
        self.pending_after(match &rebuilt {
            Err(failure)
                if failure.registered
                    && outcome_unknown(&failure.error)
                    && !matches!(failure.error, IncusError::AppliedUnconfirmed(_)) =>
            {
                PendingOp::Registered
            }
            Err(failure)
                if failure.sent
                    && outcome_unknown(&failure.error)
                    && !matches!(failure.error, IncusError::AppliedUnconfirmed(_)) =>
            {
                PendingOp::Unacknowledged {
                    since_ms: (self.handler.clock)(),
                }
            }
            _ => PendingOp::None,
        });
        rebuilt
    }

    /// Puts the old version back, and starts it when it ran before the update. The run gets here only once the
    /// forward rebuild's POST was sent, and Incus may have put the new root in place even when that rebuild's operation
    /// failed (it deletes the old volume, makes the new one, and then updates its database, which can still fail). So
    /// the old root is back only once a rebuild from the old image is confirmed: one that fails is a rollback that
    /// failed, and nothing is started as the old version.
    fn roll_back(&self, instance: &mut InstanceState) -> Result<Rolled, (Failure, Option<bool>)> {
        // Only the incarnation the run was made on is rolled back: a service removed and made again under its name
        // (another record, another instance) gets no write, no stop, no rebuild and no start. Reacquire the service's
        // power lock FIRST (Claim -> power_lock -> writes -> kernel) and run the pending gate before the first
        // compensating write or power send so an owner operation that became pending during health is never overwritten.
        let made_again = || {
            (
                Failure::said("rebuild back", RECREATED.to_string()),
                None::<bool>,
            )
        };
        let power = power_lock(&self.handler.cfg, &self.entry.id);
        let held = power.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.same_now() {
            return Err(made_again());
        }
        let pending_err = |why: &str| Failure {
            step: "rollback",
            why: why.to_string(),
            unsettled: true,
        };
        self.handler
            .pending_gate_for(
                self.changer,
                self.config,
                &self.entry.id,
                self.target.uuid.as_deref(),
                &pending_err,
            )
            .map_err(|failure| (failure, None))?;
        // The template's settings go back first, whatever happens to the root after: the node writes the old config
        // while the instance is still stopped (or running, which takes it at its next start).
        let template = self.put_template_back();
        let health = self.put_health_back();
        let record = template
            .or(health)
            .map(|_| template != Some(false) && health != Some(false));
        if self.made_again.get() {
            return Err((made_again().0, record));
        }
        // The image the record named when this update began was not known to be the running root (an earlier rebuild
        // or rollback left it in doubt): rebuilding it is no rollback to what ran before, and is never told as one.
        if self.image_was_unsettled {
            return Err((
                Failure::said(
                    "rebuild back",
                    "the image the service ran before this update is not known (an earlier update or rollback left its root in doubt), so no image was rebuilt and told as the one it ran before".to_string(),
                ),
                record,
            ));
        }
        match self.root_back(instance, record, &power, held) {
            // The record names the old image again only once the old root is confirmed back on the instance the run
            // was for: a record step whose save failed after the node saved the document leaves the new digest
            // recorded, and a later update to it would be told it runs already. A rollback that did not confirm the
            // old root, or saw another instance under the name, leaves the record as it is, since the new root may
            // still be the one in place. `_held_post` is the reacquired power lock, held continuously across the
            // post-health identity & pending recheck, `put_source_back`, and `image_settled`.
            Ok((mut back, _held_post)) => {
                if back.same == Some(true) {
                    let kernel_same = match lock(&self.handler.kernel) {
                        Ok(kernel) => {
                            same_incarnation(&kernel, &self.entry.id, self.config).is_some()
                                && kernel.service_uuid(&self.entry.id, &self.config.instance)
                                    == self.target.uuid
                        }
                        Err(_) => {
                            return Err((
                                Failure {
                                    step: "put source back",
                                    why: "the service record could not be read".to_string(),
                                    unsettled: true,
                                },
                                record,
                            ));
                        }
                    };
                    if !kernel_same {
                        self.made_again.set(true);
                        back.same = Some(false);
                        back.source_kept = self.stored_source().as_ref() == Some(self.new_source)
                            && !same_image(self.new_source, &self.config.source);
                    } else {
                        self.handler
                            .pending_gate_for(
                                self.changer,
                                self.config,
                                &self.entry.id,
                                self.target.uuid.as_deref(),
                                &pending_err,
                            )
                            .map_err(|failure| (failure, record))?;
                        back.source = self.put_source_back();
                        if back.source.is_some() {
                            // The put-back reconciles the instance: identity, config and power are read again after it,
                            // so what the answer tells is the state it left.
                            let end = self.end_read(instance, back.replaced);
                            back.same = end.same;
                            back.power = end.power;
                            back.config_differs = end.config_differs;
                            back.config_as_before = end.config_as_before;
                            back.intent_open = end.intent_open;
                        }
                    }
                } else {
                    back.source_kept = self.stored_source().as_ref() == Some(self.new_source)
                        && !same_image(self.new_source, &self.config.source);
                }
                // The put-back of the source is a write too: one whose outcome is not known is open.
                back.intent_open = back.intent_open || self.intent_open_now();
                if back.intent_open && back.config_as_before == Some(true) {
                    back.config_as_before = None;
                }
                // The old root rebuilt on the instance the run was for, back healthy (or stopped as it was) and named
                // by the record again: the root is the record's image.
                if back.same == Some(true)
                    && back.answers
                    && self.stored_source().as_ref() == Some(&self.config.source)
                {
                    self.image_settled();
                }
                Ok(back)
            }
            Err(failure) => Err((failure, record)),
        }
    }

    /// Takes the image mark off: the running root is confirmed to be the record's image. Whether the mark is off on
    /// disk now; a mark that cannot be taken off stays, which only keeps the shortcuts off.
    fn image_settled(&self) -> bool {
        crate::boot_unsettled::set_image_unsettled(&self.handler.cfg, &self.entry.id, false).is_ok()
    }

    fn root_back<'p>(
        &self,
        instance: &mut InstanceState,
        record: Option<bool>,
        power: &'p Mutex<()>,
        held: MutexGuard<'p, ()>,
    ) -> Result<(Rolled, MutexGuard<'p, ()>), Failure> {
        // `held` is the service's power lock, held continuously from `roll_back`'s incarnation & pending checks through
        // the stop, rebuild, `/run` emptying and start; it is let go before the old version's health is watched.
        let now = self
            .changer
            .read(&instance.project, &instance.name)
            .map_err(|error| Failure::of("read", &error))?;
        if !self.is_target(&now) || !self.same_now() {
            return Err(Failure::said("rebuild back", RECREATED.to_string()));
        }
        *instance = now;
        self.stopped(instance)?;
        match self.rebuild_from(instance, &self.config.source) {
            Ok(()) => {
                self.journal.step("rebuild back", true, json!({}));
                self.edge_root();
                self.run_emptied(instance, self.config.run_tmpfs);
            }
            Err(failure) => {
                self.journal.step(
                    "rebuild back",
                    false,
                    json!({ "why": incus_words(&failure.error), "sent": failure.sent }),
                );
                return Err(Failure {
                    step: "rebuild back",
                    why: incus_words(&failure.error),
                    unsettled: failure.sent && outcome_unknown(&failure.error),
                });
            }
        }
        // Read again, the instance must still be the one the run was authorized for: a rebuild refused because the
        // instance was recreated, or a replacement made after it, is a rollback that failed. The replacement is never
        // taken for the service, started, or counted as its old version.
        let now = self
            .changer
            .read(&instance.project, &instance.name)
            .map_err(|error| Failure::of("read", &error))?;
        if !self.is_target(&now) {
            return Err(Failure::said(
                "rebuild back",
                "the instance under the service's name is not the one the update was for: it was recreated meanwhile"
                    .to_string(),
            ));
        }
        *instance = now;
        // The owner's stop during the failed update, honoured on an instance confirmed stopped, is the power the
        // rollback was asked for: the old root is back and the service stays as its owner left it, so the rollback goes
        // on to its readback and puts the old image back in the record. Only a power change that failed is a failure.
        let mut owner_stopped = false;
        let live = match self.start_again_under(instance) {
            Ok(live) => live,
            Err(failure) if failure.why == OWNER_STOPPED && instance.is_stopped() => {
                owner_stopped = true;
                self.journal
                    .step("start", true, json!({ "old": true, "ownerStopped": true }));
                false
            }
            Err(failure) => return Err(failure),
        };
        drop(held);
        let mut answers = true;
        let mut replaced = false;
        if live {
            self.journal.step("start", true, json!({ "old": true }));
            let answer =
                self.answer_within(self.old_reach(), self.seconds.min(OLD_ANSWERS_SECONDS));
            answers = answer == Answer::Answers;
            replaced = answer == Answer::Replaced;
            self.journal
                .step("old answers", answers, json!({ "replaced": replaced }));
        }
        let held_post = power.lock().unwrap_or_else(PoisonError::into_inner);
        let end = self.end_read(instance, replaced);
        Ok((
            Rolled {
                power: end.power,
                answers,
                record,
                source: None,
                same: end.same,
                config_as_before: end.config_as_before,
                config_differs: end.config_differs,
                intent_open: end.intent_open,
                replaced,
                source_kept: false,
                owner_stopped,
            },
            held_post,
        ))
    }

    /// Reads the instance once more at the rollback's end: only the instance the run was for, carrying the whole managed
    /// config (environment, limits, `raw.lxc`, Arca's keys, the entrypoint and Arca's mark of it) it carried before the
    /// update, is the old version back. A replacement seen at any point (`replaced`), a read that fails, a config that
    /// differs, or a write whose outcome is still open (it may land after this read) is never told as the old version.
    fn end_read(&self, instance: &InstanceState, replaced: bool) -> EndRead {
        let end = self.changer.read(&instance.project, &instance.name);
        let same = match &end {
            Ok(now) => Some(!replaced && self.is_target(now)),
            Err(_) if replaced => Some(false),
            Err(_) => None,
        };
        // The power that last read found, of the same instance only: what the answer tells, never an earlier read.
        let power = match &end {
            Ok(now) if same == Some(true) && now.is_live() => Power::Live,
            Ok(now) if same == Some(true) && now.is_stopped() => Power::Stopped,
            _ => Power::Unknown,
        };
        let intent_open = self.intent_open_now();
        let config_differs = match &end {
            Ok(now) if same == Some(true) => rollback_differs(self.target, now),
            _ => Vec::new(),
        };
        // Some(true) only when the final read positively identified the original target, every managed key read back
        // as before and no write is open; Some(false) on observed drift; None when replaced, unread or open.
        let config_as_before = match same {
            Some(true) if !config_differs.is_empty() => Some(false),
            Some(true) if !intent_open => Some(true),
            _ => None,
        };
        self.journal.step(
            "rolled back",
            config_as_before == Some(true),
            json!({
                "sameInstance": same,
                "power": power.word(),
                "configAsBefore": config_as_before,
                "configDiffers": config_differs,
                "intentOpen": intent_open,
            }),
        );
        EndRead {
            same,
            power,
            config_differs,
            config_as_before,
            intent_open,
        }
    }

    /// With the template: its record is written, under the node's write gate and only while the record is the one the
    /// card was made from. The node writes the instance's config from it while the instance is stopped, so the one
    /// start that follows takes the new image and the new settings together.
    fn apply_template(&self) -> Result<(), Failure> {
        let Some(ready) = self.template.and_then(|step| step.ready.as_ref()) else {
            return Ok(());
        };
        let step = self.template.expect("a template step");
        let _write = self.handler.writes.lock().map_err(|_| {
            Failure::said("apply", "the node's write gate was unavailable".to_string())
        })?;
        match self
            .handler
            .write_plan(&self.entry.id.0, self.config, &ready.next)
        {
            Written::Done => {
                step.written.set(true);
                self.journal.step("apply", true, json!({}));
                Ok(())
            }
            Written::Stale { .. } => Err(Failure::said(
                "apply",
                "the service's record changed since the card was made (a link or a secret was set meanwhile), so its template's settings were not written: propose it again".to_string(),
            )),
            Written::Refused { why, targets, .. } => {
                step.written.set(true);
                // Carried at once, before anything is put back: the put-back lets the kernel take the entry for
                // converged.
                let open = !targets.is_empty();
                step.open.set(open);
                if open {
                    self.open.set(true);
                    self.carry_targets(&targets);
                }
                Err(Failure::said(
                    "apply",
                    format!("the node did not apply the template's settings: {why}"),
                ))
            }
        }
    }

    /// Apply the installed template's health check, including its host-only ACL rule, before starting the new image.
    fn apply_health(&self) -> Result<(), Failure> {
        if self.health == self.config.health.as_ref() {
            return Ok(());
        }
        // The record is saved before its effects are applied. Restore it even if an effect is refused.
        self.health_written.set(true);
        let before = self.handler.effects_before(&self.entry.id.0);
        let applied = self
            .handler
            .amend(&self.entry.id.0, &self.config.name, |record| {
                record.health = self.health.cloned();
            });
        // The host-only ACL rule of a changed direct port is a synchronous PATCH that may land after a refusal.
        self.note_open(before.as_ref());
        applied.map_err(|_| {
            Failure::said(
                "apply health",
                "the node did not apply its template's health check".into(),
            )
        })?;
        self.journal.step("apply health", true, json!({}));
        Ok(())
    }

    fn put_health_back(&self) -> Option<bool> {
        if !self.health_written.get() {
            return None;
        }
        if !self.may_put_back("put health back") {
            return Some(false);
        }
        let before = self.handler.effects_before(&self.entry.id.0);
        let restored = self
            .amend_same(|record| {
                record.health.clone_from(&self.config.health);
            })
            .is_some();
        self.note_open(before.as_ref());
        self.journal.step(
            "put health back",
            restored,
            json!({ "intentOpen": self.open.get() }),
        );
        Some(restored)
    }

    /// Whether the instance keeps `/run` in memory from the start this update gives it: as the template's record says
    /// when this update writes one, else as the service's record does.
    fn memory_run(&self) -> bool {
        self.template
            .and_then(|step| step.ready.as_ref())
            .map_or(self.config.run_tmpfs, |ready| ready.next.run_tmpfs)
    }

    /// Puts the old record back when the template's was written: `None` when there was nothing to put back, else whether
    /// it worked.
    fn put_template_back(&self) -> Option<bool> {
        let step = self.template.filter(|step| step.written.get())?;
        if !self.may_put_back("put back") {
            step.open.set(true);
            return Some(false);
        }
        let before = self.handler.effects_before(&self.entry.id.0);
        let restored = self
            .amend_same(|record| {
                super::service_reconfigure::put_fields_back(record, &step.old, true);
            })
            .is_some();
        // A put-back to what the node last applied writes nothing to the instance: a refused write whose outcome is
        // not known stays open, and so does a put-back that leaves its own write open.
        if self.note_open(before.as_ref()) {
            step.open.set(true);
        }
        if step.open.get() {
            self.open.set(true);
        }
        self.journal.step(
            "put back",
            restored,
            json!({ "intentOpen": step.open.get() }),
        );
        Some(restored)
    }

    /// Changes the service's record by `change` only on the incarnation the run was made on, its instance the one the
    /// run was verified on ([`ServiceHandler::amend_same`]): one removed and made again under its name gets no write,
    /// and is marked ([`Run::made_again`]). The record as written, or `None` when nothing was.
    fn amend_same(&self, change: impl FnOnce(&mut ServiceConfig)) -> Option<ServiceConfig> {
        match self.handler.amend_same(
            &self.entry.id.0,
            self.config,
            Some((self.changer, self.target)),
            change,
        ) {
            Ok((_, after)) => Some(after),
            Err(NotAmended::Replaced) => {
                self.made_again.set(true);
                None
            }
            Err(NotAmended::Failed) => None,
        }
    }

    /// Notes a write of the run, made when the service's effects that counted were `before`, whose outcome is not
    /// known ([`ServiceHandler::write_targets`]).
    /// The objects it may still land on are carried to later calls at once. Whether it is open.
    fn note_open(&self, before: Option<&BTreeSet<u64>>) -> bool {
        let targets = self.handler.write_targets(&self.entry.id.0, before);
        if targets.is_empty() {
            return false;
        }
        self.open.set(true);
        self.carry_targets(&targets);
        true
    }

    /// Carries `targets` to later calls; a record that could not be written is said on the log and in
    /// [`Run::open_saved`], so nothing is put back after it, and the run's writes are open either way. Whether it was
    /// written.
    fn carry_targets(&self, targets: &BTreeSet<String>) -> bool {
        let saved = self
            .handler
            .carry_open(&self.entry.id.0, targets)
            .inspect_err(|error| {
                eprintln!(
                    "arca: the record of a service's open writes could not be written: {error}"
                );
            })
            .is_ok();
        if !saved {
            self.open_saved.set(false);
        }
        saved
    }

    /// Whether a put-back may be proposed: not once an open write of the run could not be saved. A put-back skipped
    /// so is journalled under `step` and is `Some(false)`: the record was not put back.
    fn may_put_back(&self, step: &str) -> bool {
        if self.open_saved.get() {
            return true;
        }
        self.open.set(true);
        self.journal.step(
            step,
            false,
            json!({ "skipped": true, "openRecordSaved": false, "intentOpen": true }),
        );
        false
    }

    /// Whether any write to the service may still land, so nothing read now proves it ended: one of the run's own
    /// (the template's record, the health check and its ACL rule, the record naming the new image, their put-backs),
    /// any the kernel holds open for the entry, or one an earlier call left open.
    fn intent_open_now(&self) -> bool {
        self.open.get()
            || self.template.is_some_and(|step| step.open.get())
            || self.handler.open_effect(&self.entry.id.0)
    }

    /// The image the service's record names now, as the kernel holds it: `None` when it cannot be read.
    fn stored_source(&self) -> Option<Value> {
        let kernel = self.handler.kernel.lock().ok()?;
        service_entries(kernel.entries())
            .into_iter()
            .find(|(entry, _)| entry.id == self.entry.id)
            .map(|(_, config)| config.source)
    }

    /// Puts the old image back in the service's record when the record names the new one: the node saves a record
    /// before it applies it and saves what follows, so a record step that failed can leave the new digest recorded
    /// while the old root is put back. `None` when the record does not name the new image (it was never written, or
    /// changed since), else whether it was put back. A kernel that cannot be read is not put back.
    fn put_source_back(&self) -> Option<bool> {
        // An update to the image the record already named (a retry of a boot in doubt) has nothing to put back.
        if same_image(self.new_source, &self.config.source) {
            return None;
        }
        let names_new = match self.handler.kernel.lock() {
            Ok(kernel) => service_entries(kernel.entries())
                .into_iter()
                .find(|(entry, _)| entry.id == self.entry.id)
                .is_some_and(|(_, config)| config.source == *self.new_source),
            Err(_) => return Some(false),
        };
        if !names_new {
            return None;
        }
        if !self.may_put_back("put source back") {
            return Some(false);
        }
        let before = self.handler.effects_before(&self.entry.id.0);
        let restored = self
            .amend_same(|record| {
                if record.source == *self.new_source {
                    record.source = self.config.source.clone();
                }
            })
            .is_some_and(|after| after.source == self.config.source);
        self.note_open(before.as_ref());
        self.journal.step(
            "put source back",
            restored,
            json!({ "digest": self.digest }),
        );
        Some(restored)
    }

    /// What a refusal says of the record a rollback put back, or `None` when there was nothing to put back.
    /// `config_back` is whether the instance's whole managed config was read back as it was before the update, with
    /// no write left open: only then is the instance's config told as back.
    fn record_words(
        &self,
        record: Option<bool>,
        config_back: bool,
        open: bool,
    ) -> Option<&'static str> {
        record.map(|restored| {
            if restored {
                let template = self.template.is_some_and(|step| step.written.get());
                match (template, open, config_back) {
                    (true, false, true) => {
                        "its old settings are back in its record and its instance's config, its entrypoint among them"
                    }
                    (true, false, false) => "its old settings are back in its record",
                    (true, true, _) => {
                        "its old settings were put back in its record, but a write's outcome is still open, so they are not confirmed in place"
                    }
                    (false, false, _) => "its old health check is back",
                    (false, true, _) => {
                        "its old health check was put back in its record, but a write's outcome is still open (its host-only rule may still change after it), so it is not confirmed in place"
                    }
                }
            } else {
                "its old settings could not be put back in its record (service_status shows what it says)"
            }
        })
    }

    /// What a refusal says of the image the record names after a rollback, or `None` when the record never named the
    /// new one.
    fn source_words(&self, source: Option<bool>) -> Option<String> {
        source.map(|restored| {
            if restored {
                "its record names the old image again".to_string()
            } else if self.stored_source().as_ref() == Some(self.new_source) {
                // Read back: the record says the new image now.
                format!(
                    "its record still names {}, which could not be put back (service_status shows what it says), so the service stays marked unsettled",
                    self.digest
                )
            } else {
                "putting the old image back in its record was not confirmed (service_status shows what it says), so the service stays marked unsettled".to_string()
            }
        })
    }

    /// The final read after the rebuild/start: the whole managed config against the resulting desired record (the
    /// keys that differ, never a value), whether the instance under the name is the one the run was for, whether it
    /// runs (`None` when the bound target was not observed), and whether it is positively `Stopped` (`Some(true)` only
    /// for literal `Stopped`, `Some(false)` for live or indeterminate states such as `Frozen`/`Starting`/`Stopping`,
    /// `None` when another instance was observed or the read failed). Made even when the template wrote nothing, so
    /// neither image nor boot settlement is claimed without it. Journalled.
    fn read_back(&self, template: &TemplateStep) -> ReadBack {
        let read = self
            .changer
            .read(&self.config.project, &self.config.instance);
        let target = read.as_ref().ok().filter(|state| self.is_target(state));
        let same = read.as_ref().ok().map(|state| self.is_target(state));
        // Live is `Running` or `Ready`, as the start's confirmation and the health check take it. Positively stopped
        // is `Stopped` alone: `Frozen` and other indeterminate power states are neither live nor stopped. Another
        // instance under the name tells no power of the service's.
        let running = target.map(InstanceState::is_live);
        let stopped = target.map(InstanceState::is_stopped);
        // Only the instance the run was for tells its config: another one under the name, or a read that failed, names
        // no key that differs (`same` says which it was). Compare the whole managed config against the resulting
        // desired record (including unchanged limits and ownership-marked residue) before settling.
        let differs = match (target, &template.ready) {
            (Some(state), Some(ready)) => {
                let mut differs = service_reconfigure::read_back_differs(
                    state,
                    &ready.applied,
                    self.config,
                    &ready.next,
                );
                differs.extend(service_reconfigure::boot_differs(
                    &self.handler.cfg,
                    state,
                    &ready.next,
                ));
                differs.sort();
                differs.dedup();
                differs
            }
            (Some(state), None) => {
                service_reconfigure::boot_differs(&self.handler.cfg, state, self.config)
            }
            (None, _) => Vec::new(),
        };
        self.journal.step(
            "read back",
            differs.is_empty() && same == Some(true),
            json!({
                "differs": differs,
                "sameInstance": same,
                "running": running,
                "stopped": stopped,
            }),
        );
        ReadBack {
            differs,
            same,
            running,
            stopped,
        }
    }
}

/// Result of [`Run::read_back`].
struct ReadBack {
    differs: Vec<String>,
    same: Option<bool>,
    running: Option<bool>,
    stopped: Option<bool>,
}

/// `words` with its first letter in upper case, to begin a sentence.
fn sentence(words: &str) -> String {
    let mut letters = words.chars();
    letters
        .next()
        .map(|first| first.to_uppercase().chain(letters).collect())
        .unwrap_or_default()
}

/// What a rollback did.
struct Rolled {
    /// The power the rollback's last read found the same instance at: [`Power::Unknown`] for another instance, or a
    /// read that failed.
    power: Power,
    /// The old version answered after it was started.
    answers: bool,
    /// Whether the old template settings or health check were put back, if either was written.
    record: Option<bool>,
    /// Whether the old image was put back in the record, if the record named the new one.
    source: Option<bool>,
    /// Whether the instance under the name at the rollback's end is the one the update was for: `None` when it could not
    /// be read then.
    same: Option<bool>,
    /// Whether its whole managed config read back as it was before the update: `None` when that is not known (another
    /// instance, one not read, or a write still open).
    config_as_before: Option<bool>,
    /// The managed keys whose value at the rollback's end is not the one the instance carried before the update.
    config_differs: Vec<String>,
    /// Whether a write of the update (the template's record, the health check and its ACL rule, the record naming the
    /// new image, or a put-back of one) may still land.
    intent_open: bool,
    /// Whether another instance was seen under the name while the old version was watched.
    replaced: bool,
    /// Whether the record was left naming the new image because the instance at the rollback's end was not confirmed
    /// as the one the run was for.
    source_kept: bool,
    /// Whether the old version was not started again because its owner stopped the service during the update, found
    /// positively stopped under the power lock: the stop was honoured, and the rollback went on.
    owner_stopped: bool,
}

/// What the rollback's last read found ([`Run::end_read`]).
struct EndRead {
    same: Option<bool>,
    power: Power,
    config_differs: Vec<String>,
    config_as_before: Option<bool>,
    intent_open: bool,
}

/// What a health check found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Answer {
    /// The instance the run is for answered (stayed live, or the probe reached it).
    Answers,
    /// Nothing answered in time.
    Silent,
    /// Another instance is under the name (recreated meanwhile): whatever answered is not the service.
    Replaced,
}

/// Why a step found another instance under the service's name.
const RECREATED: &str = "the instance under the service's name is not the one the update was for: it was recreated meanwhile";

/// The instance's entrypoint and Arca's mark of it.
const ENTRYPOINT_KEYS: [&str; 2] = ["oci.entrypoint", crate::service::ENTRYPOINT_KEY];

#[cfg(test)]
mod health_tests {
    use super::{CONNECT_WAIT, probe_port};
    use std::io::{BufRead, BufReader, Write as _};
    use std::net::{Ipv4Addr, TcpListener};

    #[test]
    fn http_health_requests_the_path_and_requires_a_successful_status() {
        for (status, healthy) in [
            ("204 No Content", true),
            ("302 Found", false),
            ("503 Unavailable", false),
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let addr = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(CONNECT_WAIT)).unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(line, "GET /ready?mode=full HTTP/1.1\r\n");
                loop {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                write!(stream, "HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").unwrap();
            });
            let answered = probe_port(
                &addr.ip().to_string(),
                addr.port(),
                false,
                Some("/ready?mode=full"),
                CONNECT_WAIT,
            );
            server.join().unwrap();
            assert_eq!(answered, healthy, "{status}");
        }
    }
}

#[cfg(test)]
mod claim_tests {
    use super::{Claim, OwnerPower, owner_power_map, updating};
    use std::sync::PoisonError;
    use std::time::Duration;

    /// Round 19 (Astra HIGH #6): the owner's power-word count a claim begins from is read before the claim is published.
    /// While that read cannot be made (the count is held), the claim is not seen by anyone, so an owner's stop that
    /// ends once the claim may be seen is always counted after its baseline.
    #[test]
    fn a_claims_baseline_is_read_before_the_claim_is_published() {
        let key = "/claim-test-state\nservice-baseline".to_string();
        let held = owner_power_map()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (said, baseline_of) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let taking = {
            let key = key.clone();
            std::thread::spawn(move || {
                let claim = Claim::take(&key).expect("claimed");
                said.send(claim.owner_seq()).expect("told");
                // The claim is kept until the test lets it go.
                let _ = released.recv();
                drop(claim);
            })
        };
        std::thread::sleep(Duration::from_millis(300));
        let published = updating()
            .try_lock()
            .map(|set| set.contains(&key))
            .unwrap_or(false);
        assert!(
            !published,
            "the claim was published before its baseline was read"
        );
        drop(held);
        let baseline = baseline_of.recv().expect("the baseline");
        // A stop counted now, with the claim published, is after the baseline.
        let mut words = owner_power_map()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = words.entry(key.clone()).or_insert((0, OwnerPower::Start));
        *entry = (entry.0.wrapping_add(1), OwnerPower::Stop);
        assert_ne!(entry.0, baseline);
        words.remove(&key);
        drop(words);
        release.send(()).expect("released");
        taking.join().expect("the claim's thread");
        assert!(
            !updating()
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains(&key)
        );
    }
}
