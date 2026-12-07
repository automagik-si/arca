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
use arca_incus::{ChangeFailure, IncusError, InstanceState, StateAction, StateChanger};
use arca_kernel::desired::Entry;
use std::cell::Cell;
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

/// The services being updated now, so one service is never moved by two calls at once.
fn updating() -> &'static Mutex<BTreeSet<String>> {
    static SET: std::sync::OnceLock<Mutex<BTreeSet<String>>> = std::sync::OnceLock::new();
    SET.get_or_init(|| Mutex::new(BTreeSet::new()))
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

pub(super) struct Claim(String);

impl Claim {
    pub(super) fn take(id: &str) -> Option<Claim> {
        let mut set = updating().lock().unwrap_or_else(PoisonError::into_inner);
        set.insert(id.to_string()).then(|| Claim(id.to_string()))
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        updating()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.0);
    }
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
    let Some((_, config)) = service_entries(&scoped)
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
    // With the template: the difference the run would apply, worked out now as `service_reconfigure` works it out,
    // so the card shows it and the approval binds it. No-new-privileges is among it, so the key's own path is not
    // taken.
    let mut payload = payload.clone();
    if with {
        if !moves {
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
            return Err(CallError::Invalid(
                "noNewPrivileges: the service's template says what the service already has".into(),
            ));
        }
        (None, None) => {}
    }
    data_check(cfg, &config, payload.clone(), erase)
}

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
        let Some((entry, config)) = service else {
            return Err(service_not_found(format!("service {name}: not found")));
        };
        let said =
            |why: &str| refused(format!("update service {name}: {why}. Nothing was changed"));
        if config.adopted {
            return Err(service_wiring::adopted(&name));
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
        // What the template says now about no-new-privileges, against what the service has. A difference is applied
        // as a config write and a restart, never a rebuild, so the data stays where it is. It is its own step: an
        // update that also moves the digest is refused, so no answer mixes the two and a failure of one never
        // leaves the other half done.
        let wanted = if with {
            None
        } else {
            key_change(&self.cfg, &config)
        };
        if let Some(wanted) = wanted {
            if !same_image(&new_source, &config.source) {
                return Err(key_first(&name, wanted));
            }
            // A card the owner approved names the setting it gave: the template must still say it.
            if let Some(stated) = args.get("noNewPrivileges")
                && stated.as_bool() != Some(wanted)
            {
                return Err(said(
                    "noNewPrivileges is not what the template says now. Nothing was changed",
                ));
            }
            let key = KeyUpdate { health, seconds };
            return self.change_no_new_privileges(&entry, &config, wanted, &digest, key);
        }
        if args.get("noNewPrivileges").is_some() {
            return Err(said(
                "noNewPrivileges: the service's template says what the service already has. Nothing was changed",
            ));
        }
        if with && same_image(&new_source, &config.source) {
            return Err(same_digest_with_template(&name));
        }
        if same_image(&new_source, &config.source) {
            return Ok(json!({
                "updated": false,
                "service": name,
                "digest": digest,
                "message": "the service already runs this digest; nothing was changed",
            }));
        }
        let claim = Claim::take(&claim_key(&self.cfg, &entry.id))
            .ok_or_else(|| said("another update of this service is running"))?;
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
        if seen.kind != "container" || journalled.is_none() || journalled != seen.uuid {
            return Err(said("its instance is not the one Arca created for it"));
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
            template: template.as_ref(),
            target: &seen,
            settle: Cell::new(Settle::Keep),
        };
        let outcome = run.go(seen.clone());
        match run.settle.get() {
            Settle::Settled => {
                mark.settle();
            }
            Settle::AsBefore => mark.undo(),
            Settle::Keep => {}
        }
        drop(claim);
        outcome
    }
}

impl ServiceHandler {
    /// Makes a service's no-new-privileges what its template says: the record, the instance's `raw.lxc` and a restart
    /// when it runs, in that order, and nothing else. The image and the data volume are not touched. The project is
    /// checked first when the key is gained; a record the node saved and could not apply, or a restart that failed,
    /// is put back, so every answer says what is true.
    fn change_no_new_privileges(
        &self,
        entry: &Entry,
        config: &ServiceConfig,
        wanted: bool,
        digest: &str,
        key: KeyUpdate<'_>,
    ) -> Result<Value, CallError> {
        let name = &config.name;
        let said = |why: &str| refused(format!("update service {name}: {why}"));
        let _claim = Claim::take(&claim_key(&self.cfg, &entry.id)).ok_or_else(|| {
            said("another update of this service is running. Nothing was changed")
        })?;
        let changer = self.state_changer(config)?;
        let seen = changer
            .read(&config.project, &config.instance)
            .map_err(|error| {
                said(&format!(
                    "its instance was not read ({}). Nothing was changed",
                    incus_words(&error)
                ))
            })?;
        let journalled = lock(&self.kernel)?.service_uuid(&entry.id, &config.instance);
        if seen.kind != "container" || journalled.is_none() || journalled != seen.uuid {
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
        let put_back = || {
            self.amend(&entry.id.0, name, |record| {
                record.no_new_privileges = !wanted;
                record.health.clone_from(&config.health);
            })
            .is_ok()
        };
        let before = self.effects_before(&entry.id.0);
        if let Err(error) = self.amend(&entry.id.0, name, |record| {
            record.no_new_privileges = wanted;
            if was_running {
                record.health = key.health.cloned();
            }
        }) {
            let said_so = match &error {
                CallError::Refused { message, .. } | CallError::Invalid(message) => message.clone(),
                _ => "the node did not apply it".to_string(),
            };
            // A write whose outcome is not known (an intent with no outcome, or a write whose inverse was kept because
            // it may land later) is open: nothing read after it proves it ended, since it may land after the read.
            let open = self.write_open(&entry.id.0, before.as_ref());
            let restored = put_back();
            let open = open || self.write_open(&entry.id.0, before.as_ref());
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
        // A failed restart may have booted the new setting before the read after it failed: the mark stays.
        if was_running && let Err(failure) = changer.change_tracked(&seen, StateAction::Restart) {
            let restored = put_back();
            // A restart Incus may still be running gets nothing more: a start sent between its halves would be a
            // second one. Otherwise one read decides: live is running, and only a positively `Stopped` instance is
            // started. Any other status, or a read that fails, is not told as either.
            let after = Power::after_failed(&changer, &seen, &failure);
            let started = after == Power::Live;
            journal.step(
                "restart",
                false,
                json!({
                    "restored": restored,
                    "running": started,
                    "power": after.word(),
                    "unfinished": may_still_run(&failure),
                }),
            );
            journal.step("end", false, json!({ "restored": restored }));
            return Err(refused(format!(
                "update service {name}: the restart failed ({}). {} {}",
                incus_words(&failure.error),
                if restored {
                    "The service's record and its instance's config are as they were."
                } else {
                    "The service's record could not be put back: service_status shows what it says."
                },
                after.sentence(),
            )));
        }
        journal.step("restart", true, json!({ "restarted": was_running }));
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
                template: None,
                target: &seen,
                settle: Cell::new(Settle::Keep),
            };
            if let Err(failure) = run.healthy() {
                journal.step("health", false, json!({ "why": failure.why }));
                let restored = put_back();
                // Only the instance the update was verified on is restarted: another under the name gets nothing.
                let restarted = changer
                    .read(&config.project, &config.instance)
                    .and_then(|state| {
                        if state.uuid != seen.uuid || state.kind != seen.kind {
                            return Err(IncusError::Refused(
                                "the instance was recreated since it was read".to_string(),
                            ));
                        }
                        // Incus refuses to restart a stopped instance: start it, restart a live one (`Running` or
                        // `Ready`), which a start would be refused for.
                        let action = if state.is_live() {
                            StateAction::Restart
                        } else {
                            StateAction::Start
                        };
                        changer.change(&state, action)
                    })
                    .is_ok();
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
                let same = !replaced
                    && changer
                        .read(&config.project, &config.instance)
                        .is_ok_and(|now| now.uuid == seen.uuid && now.kind == seen.kind);
                // Only then: the old setting is back in the record and the config, and the same instance was restarted
                // on it, so the boot is what it was, healthy or not (an original that is merely unhealthy is its own
                // old boot). A rollback that was not put back, not restarted, or whose instance is not known to be the
                // same one keeps the mark.
                let undone = restored && restarted && same;
                if undone {
                    mark.undo();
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
                        "bootAsBefore": undone,
                    }),
                );
                return Err(CallError::Refused {
                    code: "rolled_back".into(),
                    message: format!(
                        "update service {name}: it did not come back healthy with no-new-privileges {}: {}. {} {}",
                        if wanted { "on" } else { "off" },
                        failure.why,
                        if restored {
                            "The old setting is back, in its record and in its instance's config."
                        } else {
                            "The old setting could not be put back in its record: service_status shows what it says."
                        },
                        if !restarted {
                            "It could not be restarted again: instance_start starts it.".to_string()
                        } else if replaced {
                            "It was restarted again, but the instance under the service's name is another one now, made since, so the old setting is not known to be running: service_status shows what is there, and the service stays marked unsettled until a later change settles it.".to_string()
                        } else if !same {
                            "It was restarted again, but its instance could not be read as the same one after it, so the old setting is not confirmed running: service_status shows how it is, and the service stays marked unsettled until a later change settles it.".to_string()
                        } else if answers {
                            format!(
                                "It was restarted again and {}.",
                                old_reach.success(old_seconds)
                            )
                        } else {
                            format!(
                                "It was restarted again, but {}: service_status and service_logs show how it is.",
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
        if !started_meanwhile && !unknown_meanwhile {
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
}

/// An instance's power as one read tells it: live (`Running` or `Ready`), positively `Stopped`, or not known (a read
/// that failed, or any other status).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Power {
    Live,
    Stopped,
    Unknown,
}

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
    pub(crate) fn after_failed(
        changer: &StateChanger,
        seen: &InstanceState,
        failure: &ChangeFailure,
    ) -> Power {
        if may_still_run(failure) {
            Power::Unknown
        } else {
            Power::recovered(changer, seen)
        }
    }

    /// After a failed restart of the instance `seen` was verified as: one read decides, and only that instance, found
    /// positively `Stopped`, is started. Another instance under the name (another uuid or kind: the one restarted was
    /// recreated) is [`Power::Unknown`] and gets nothing. Answers the power it ends at: [`Power::Live`] once a start is
    /// confirmed, [`Power::Stopped`] only when Incus refused or failed the start, so the instance did not start, and
    /// [`Power::Unknown`] when the start's end is not known (a read-back that failed or did not confirm it once Incus
    /// took the start, a wait that ran out).
    pub(crate) fn recovered(changer: &StateChanger, seen: &InstanceState) -> Power {
        match changer.read(&seen.project, &seen.name) {
            Ok(now) if now.uuid != seen.uuid || now.kind != seen.kind => Power::Unknown,
            Ok(now) if now.is_live() => Power::Live,
            Ok(now) if now.is_stopped() => match changer.change(&now, StateAction::Start) {
                Ok(_) => Power::Live,
                Err(IncusError::Status { .. }) => Power::Stopped,
                Err(_) => Power::Unknown,
            },
            _ => Power::Unknown,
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

/// The keys of an instance's own config, Incus's `volatile.*` ones aside, whose value read `now` is not the one read
/// `before`: by key, never by value. Arca's managed config (`environment.*`, `limits.*`, `raw.lxc`, the entrypoint and
/// Arca's marks of them) is all there.
pub(crate) fn config_differs(before: &InstanceState, now: &InstanceState) -> Vec<String> {
    let managed = |key: &&String| !key.starts_with("volatile.");
    let keys: BTreeSet<&String> = before
        .own_config
        .keys()
        .filter(managed)
        .chain(now.own_config.keys().filter(managed))
        .collect();
    keys.into_iter()
        .filter(|key| before.own_config.get(*key) != now.own_config.get(*key))
        .cloned()
        .collect()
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

struct KeyUpdate<'a> {
    health: Option<&'a PortHealth>,
    seconds: u64,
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
    template: Option<&'a TemplateStep>,
    /// The instance as it was verified before the first write: its uuid and kind are the only ones the run acts on or
    /// counts as the service, to its end. Another instance under the name (recreated meanwhile) is never started,
    /// confirmed or rolled back onto.
    target: &'a InstanceState,
    /// What the run's end says of the service's boot ([`crate::boot_unsettled`]).
    settle: Cell<Settle>,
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
                    // Started from stopped on the new root: no setting changed, none was read back.
                    self.settle.set(Settle::AsBefore);
                    self.journal
                        .step("end", true, json!({ "digest": self.digest }));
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
                let differs = self.read_back(template);
                // Started from stopped with the template's settings, read back as applied: settled. Nothing written
                // (a secret alone differed) was not read back: as before. A read back that failed or differs: kept.
                self.settle
                    .set(match (&template.ready, differs.is_empty()) {
                        (Some(_), true) => Settle::Settled,
                        (None, _) => Settle::AsBefore,
                        (Some(_), false) => Settle::Keep,
                    });
                self.journal
                    .step("end", differs.is_empty(), json!({ "digest": self.digest }));
                let mut answer = json!({
                    "updated": true,
                    "service": name,
                    "digest": self.digest,
                    "snapshot": null,
                    "changes": template.changes,
                    "readBack": { "matches": differs.is_empty(), "differs": differs },
                    "message": format!(
                        "service {name} runs {} and what its template says now, started once for both, and {}; {}",
                        self.digest,
                        self.reach.success(self.seconds),
                        if differs.is_empty() {
                            "its config read back as applied".to_string()
                        } else {
                            format!("its config read back differs at {}: service_status shows how it is", differs.join(", "))
                        },
                    ),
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
        if failure.unsettled && failure.step == "rebuild" {
            self.journal.step(
                "end",
                false,
                json!({ "rolledBack": false, "unsettled": true }),
            );
            return Err(CallError::Refused {
                code: "update_unsettled".into(),
                message: format!(
                    "update service {name} to {}: Incus did not finish the rebuild in time, or its end is not known ({}), and it may have happened or still be going on. Nothing was rolled back, so as not to rebuild twice at once or take the new root for the old one: service_status shows what is there, the service stays marked unsettled, and the same update may be asked for again once Incus is idle",
                    self.digest, failure.why,
                ),
            });
        }
        if !rebuild_attempted {
            // Nothing was changed but the power state: the old version is started again when it ran.
            self.settle.set(Settle::AsBefore);
            let restarted = self.start_again(&mut instance);
            self.journal.step(
                "end",
                false,
                json!({ "rolledBack": false, "changedAnything": false }),
            );
            return Err(refused(format!(
                "update service {name}: {} failed: {}. Nothing was changed{}",
                failure.step,
                failure.why,
                if restarted.is_ok() {
                    ""
                } else {
                    ", but the service could not be started again: instance_start starts it"
                },
            )));
        }
        match self.roll_back(&mut instance, &failure) {
            Ok(back) => {
                // The old root, record and settings are back on the instance the update was for, its whole managed
                // config read back as it was before (the entrypoint among it), with no write left open, and the old
                // version was started on them from stopped when it ran: as before. A record that could not be put
                // back, another instance under the name (or one not read) at the end, a config that differs or is not
                // known, or a write whose outcome is still open keeps the mark.
                let config_back = back.config_as_before == Some(true);
                if back.record != Some(false)
                    && back.source != Some(false)
                    && back.same == Some(true)
                    && config_back
                    && !back.intent_open
                {
                    self.settle.set(Settle::AsBefore);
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
                    "rootKept": back.root_kept,
                    "oldAnswers": back.answers,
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
                self.journal.step("end", false, end);
                let old = match back.same {
                    Some(true) => format!(
                        "the old version is {}{}",
                        // Running again only when its config is the one it ran before: a config that differs, or is not
                        // known, is never told as the old version running.
                        if self.was_running && back.answers && config_back {
                            "running again"
                        } else if self.was_running {
                            "back and was started again"
                        } else {
                            "in place, and the service is stopped as it was"
                        },
                        if self.was_running && !back.answers {
                            format!(
                                ", but {}: service_status and service_logs show how it is",
                                self.old_reach()
                                    .failure(self.seconds.min(OLD_ANSWERS_SECONDS))
                            )
                        } else {
                            String::new()
                        },
                    ),
                    Some(false) => "the instance under the service's name is another one now, made since, so the old version is not known to be back or running: service_status shows what is there, and the service stays marked unsettled until a later change settles it".to_string(),
                    None => "its instance could not be read after it, so the old version is not confirmed back: service_status shows how it is, and the service stays marked unsettled until a later change settles it".to_string(),
                };
                let config = match back.config_as_before {
                    _ if back.same != Some(true) => String::new(),
                    Some(true) => String::new(),
                    Some(false) => format!(
                        ". Its instance's config is not the one it had before the update (it differs at {}){}, so it may not run what it ran before: the service stays marked unsettled until a later change settles it",
                        back.config_differs.join(", "),
                        if entrypoint_as_before == Some(false) {
                            ": its entrypoint is not the one it had before the update"
                        } else {
                            ""
                        },
                    ),
                    None => ". The template's write to its instance may still land (its outcome is still open), so its config is not confirmed as it was before the update: the service stays marked unsettled until a later change settles it".to_string(),
                };
                Err(CallError::Refused {
                    code: "rolled_back".into(),
                    message: format!(
                        "update service {name} to {}: {} failed: {}. The update was rolled back: {}{}{}{old}{config}",
                        self.digest,
                        failure.step,
                        failure.why,
                        if back.root_kept {
                            "Incus could not fetch the image again, so the old root was left as it was, and "
                        } else {
                            ""
                        },
                        self.record_words(back.record, config_back)
                            .map(|words| format!("{words}; "))
                            .unwrap_or_default(),
                        self.source_words(back.source)
                            .map(|words| format!("{words}; "))
                            .unwrap_or_default(),
                    ),
                })
            }
            Err((second, record, source)) => {
                // Power as observed, never assumed: a start whose end is not known is unknown, and otherwise one read
                // of the instance the run was for tells it.
                let power = if second.step == "start" && second.unsettled {
                    Power::Unknown
                } else {
                    Power::of(self.changer, self.target)
                };
                let mut end =
                    json!({ "rolledBack": false, "why": second.why, "power": power.word() });
                if let Some(restored) = record {
                    end["recordRestored"] = json!(restored);
                }
                if let Some(restored) = source {
                    end["sourceRestored"] = json!(restored);
                }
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
                        self.record_words(record, false)
                            .map(|words| format!("{}. ", sentence(words)))
                            .unwrap_or_default(),
                        self.source_words(source)
                            .map(|words| format!("{}. ", sentence(&words)))
                            .unwrap_or_default(),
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

    fn started(&self, instance: &mut InstanceState) -> Result<(), Failure> {
        self.changer
            .change(instance, StateAction::Start)
            .map(|state| *instance = state)
            .map_err(|error| Failure::of("start", &error))
    }

    /// Starts the old version again when it ran before the update. The cached state is not trusted: a stop Incus
    /// finished whose confirmation read failed leaves it saying live, so the instance is read now, and only the same
    /// instance found live counts as running again. Found positively `Stopped`, it is started; anything else, a read
    /// that fails or another instance under the name included, is a failure the answer reports.
    fn start_again(&self, instance: &mut InstanceState) -> Result<(), Failure> {
        if !self.was_running {
            return Ok(());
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
            return Ok(());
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
        self.started(instance)
    }

    /// Stops the instance, or finds it stopped. Either way it runs nothing now, so its hung mark goes (Rule 82).
    fn stopped(&self, instance: &mut InstanceState) -> Result<(), Failure> {
        if !instance.is_stopped() {
            self.changer
                .change(instance, StateAction::Stop)
                .map(|state| *instance = state)
                .map_err(|error| Failure::of("stop", &error))?;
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
        self.stopped(instance)?;
        self.journal.step("stop", true, json!({}));
        *rebuild_attempted = true;
        self.rebuild_from(instance, self.new_source)
            .map_err(|error| Failure::of("rebuild", &error))?;
        self.journal
            .step("rebuild", true, json!({ "digest": self.digest }));
        self.edge_root();
        // The template's record goes in first: whether `/run` is memory from this start is what it says.
        self.apply_template()?;
        self.apply_health()?;
        self.run_emptied(instance, self.memory_run());
        self.started(instance)?;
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
                // not live, or a read that fails, confirms nothing, and the check goes on until its deadline.
                match self
                    .changer
                    .read(&self.config.project, &self.config.instance)
                {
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
        let outcomes = kernel
            .propose(vec![change], (self.handler.clock)())
            .map_err(|_| failed("the node could not save the change"))?;
        if service_wiring::failed_for(&outcomes, &ids) {
            return Err(failed(
                &service_wiring::failure_reason(&outcomes, &ids)
                    .unwrap_or_else(|| "the node did not apply the change".to_string()),
            ));
        }
        Ok(())
    }

    /// Gives the stopped instance the root of `source`: a local image's from the project's own store, by its
    /// fingerprint, or an OCI image's from its registry.
    fn rebuild_from(&self, instance: &mut InstanceState, source: &Value) -> Result<(), IncusError> {
        if source.get("fingerprint").is_some() {
            self.changer.rebuild_from_local(instance, source)
        } else {
            self.changer
                .rebuild_from_registry(instance, source, self.registry)
        }
    }

    /// Puts the old version back, and starts it when it ran before the update. The record still names the old
    /// image. A failed rebuild from the old image after a failed
    /// rebuild from the new one leaves the old root as it was (Incus resolves the image before it takes the root
    /// away), so the old version is simply started.
    fn roll_back(
        &self,
        instance: &mut InstanceState,
        failed: &Failure,
    ) -> Result<Rolled, (Failure, Option<bool>, Option<bool>)> {
        // The template's settings go back first, whatever happens to the root after: the node writes the old config
        // while the instance is still stopped (or running, which takes it at its next start).
        let template = self.put_template_back();
        let health = self.put_health_back();
        let record = template
            .or(health)
            .map(|_| template != Some(false) && health != Some(false));
        let rolled = self.root_back(instance, failed, record);
        // The record names the old image again once the root was put back: a record step whose save failed after the
        // node saved the document leaves the new digest recorded, and a later update to it would be told it runs
        // already.
        let source = self.put_source_back();
        match rolled {
            Ok(mut back) => {
                back.source = source;
                Ok(back)
            }
            Err(failure) => Err((failure, record, source)),
        }
    }

    fn root_back(
        &self,
        instance: &mut InstanceState,
        failed: &Failure,
        record: Option<bool>,
    ) -> Result<Rolled, Failure> {
        self.stopped(instance)?;
        let mut root_kept = false;
        match self.rebuild_from(instance, &self.config.source) {
            Ok(()) => {
                self.journal.step("rebuild back", true, json!({}));
                self.edge_root();
                self.run_emptied(instance, self.config.run_tmpfs);
            }
            // Incus refused the forward rebuild itself, and now refuses this one: it resolves the image before it takes
            // a root away, so the old root is still there. A forward rebuild whose end is not known may have put the new
            // root in place, and a refusal of this one whose end is not known proves nothing: never told as the old root.
            Err(error)
                if failed.step == "rebuild"
                    && !failed.unsettled
                    && matches!(error, IncusError::Status { .. }) =>
            {
                root_kept = true;
                self.journal
                    .step("rebuild back", false, json!({ "why": incus_words(&error) }));
            }
            Err(error) => return Err(Failure::of("rebuild back", &error)),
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
        self.start_again(instance)?;
        let mut answers = true;
        let mut replaced = false;
        if self.was_running {
            self.journal.step("start", true, json!({ "old": true }));
            let answer =
                self.answer_within(self.old_reach(), self.seconds.min(OLD_ANSWERS_SECONDS));
            answers = answer == Answer::Answers;
            replaced = answer == Answer::Replaced;
            self.journal
                .step("old answers", answers, json!({ "replaced": replaced }));
        }
        // Read once more at the rollback's end: only the instance the run was for, carrying the whole managed config
        // (environment, limits, `raw.lxc`, Arca's keys, the entrypoint and Arca's mark of it) it carried before the
        // update, is the old version back. A replacement seen at any point, a read that fails, a config that differs,
        // or a template write whose outcome is still open (it may land after this read) is never told as the old
        // version.
        let end = self.changer.read(&instance.project, &instance.name);
        let same = match &end {
            Ok(now) => Some(!replaced && self.is_target(now)),
            Err(_) if replaced => Some(false),
            Err(_) => None,
        };
        let intent_open = self.intent_open();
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
                "configAsBefore": config_as_before,
                "configDiffers": config_differs,
                "intentOpen": intent_open,
            }),
        );
        Ok(Rolled {
            root_kept,
            answers,
            record,
            source: None,
            same,
            config_as_before,
            config_differs,
            intent_open,
        })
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
            Written::Refused { why, open, .. } => {
                step.written.set(true);
                step.open.set(open);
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
        self.handler
            .amend(&self.entry.id.0, &self.config.name, |record| {
                record.health = self.health.cloned();
            })
            .map_err(|_| {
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
        let restored = self
            .handler
            .amend(&self.entry.id.0, &self.config.name, |record| {
                record.health.clone_from(&self.config.health);
            })
            .is_ok();
        self.journal.step("put health back", restored, json!({}));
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
        let before = self.handler.effects_before(&self.entry.id.0);
        let restored = self.handler.writes.lock().is_ok_and(|_write| {
            self.handler
                .put_plan_back(&self.entry.id.0, &step.old, true)
        });
        // A put-back to what the node last applied writes nothing to the instance: a refused write whose outcome is
        // not known stays open, and so does a put-back that leaves its own write open.
        step.open
            .set(step.open.get() || self.handler.write_open(&self.entry.id.0, before.as_ref()));
        self.journal.step(
            "put back",
            restored,
            json!({ "intentOpen": step.open.get() }),
        );
        Some(restored)
    }

    /// Whether a write of the template may still land on the instance, so nothing read after it proves it ended.
    fn intent_open(&self) -> bool {
        self.template.is_some_and(|step| step.open.get())
    }

    /// Puts the old image back in the service's record when the record names the new one: the node saves a record
    /// before it applies it and saves what follows, so a record step that failed can leave the new digest recorded
    /// while the old root is put back. `None` when the record does not name the new image (it was never written, or
    /// changed since), else whether it was put back. A kernel that cannot be read is not put back.
    fn put_source_back(&self) -> Option<bool> {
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
        let restored = self
            .handler
            .amend(&self.entry.id.0, &self.config.name, |record| {
                if record.source == *self.new_source {
                    record.source = self.config.source.clone();
                }
            })
            .is_ok_and(|(_, after)| after.source == self.config.source);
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
    fn record_words(&self, record: Option<bool>, config_back: bool) -> Option<&'static str> {
        record.map(|restored| {
            if restored {
                if self.template.is_some_and(|step| step.written.get()) {
                    if config_back {
                        "its old settings are back in its record and its instance's config, its entrypoint among them"
                    } else {
                        "its old settings are back in its record"
                    }
                } else {
                    "its old health check is back"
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
            } else {
                format!(
                    "its record still names {}, which could not be put back (service_status shows what it says), so the service stays marked unsettled",
                    self.digest
                )
            }
        })
    }

    /// The config read back after the start, against the template's settings that were applied: the keys that differ,
    /// never a value. Journalled.
    fn read_back(&self, template: &TemplateStep) -> Vec<String> {
        let Some(ready) = &template.ready else {
            return Vec::new();
        };
        let differs = match self
            .changer
            .read(&self.config.project, &self.config.instance)
        {
            Ok(state) if self.is_target(&state) => service_reconfigure::read_back_differs(
                &state,
                &ready.applied,
                self.config,
                &ready.next,
            ),
            Ok(_) => vec!["(the instance under the name is another one)".to_string()],
            Err(_) => vec!["(the instance could not be read)".to_string()],
        };
        self.journal.step(
            "read back",
            differs.is_empty(),
            json!({ "differs": differs }),
        );
        differs
    }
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
    /// The old root was never taken away.
    root_kept: bool,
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
    /// Whether a write of the template may still land on the instance.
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
