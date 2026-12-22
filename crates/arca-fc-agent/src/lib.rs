//! The agent inside a Firecracker job machine or workspace ([`Role`]), and the protocol the host speaks to it.
//!
//! The agent listens on vsock port [`PORT`]. The host reaches it through Firecracker's vsock socket (it writes
//! `CONNECT 52\n` and reads `OK <port>\n`), then sends one [`Request`] per connection as one JSON line and reads one
//! [`Response`] line; a `logs` answer is followed by `size` raw bytes. `docs/RUNNERS.md` ("The Firecracker launcher")
//! has the design.
//!
//! [`serve`] answers one connection for any [`Guest`]: [`system::SystemGuest`] acts on the machine it runs in, and the
//! launcher's tests give it a fake one. [`call`] is the host's side of one request.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::time::Duration;

use serde::{Deserialize, Serialize};

mod rng;
mod workload;
pub use workload::{
    AllowedSignal, AppStart, EphemeralMount, FunctionStart, MAX_INVOKE_PAYLOAD, ephemeral_mounts_ok,
};
pub mod system;

/// The vsock port the agent listens on.
pub const PORT: u32 = 52;
/// The agent's version, answered to `hello`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The version of what the host and a runner machine's agent say to each other. A runner class's memory snapshot, which
/// has a running agent in it, is kept for as long as this number, its files and its host stay the same; Arca's release
/// is no part of it. Add one when a change here or in the agent means a machine restored from a snapshot made before it
/// would not understand this host, or this host it.
pub const RUNNER_PROTOCOL: u32 = 1;
/// The longest request or answer line: a request carries the runner's script and its configuration.
pub const MAX_LINE: usize = 1 << 20;
/// The largest packed log the agent hands back.
pub const MAX_LOGS: u64 = 256 << 20;

/// One request of the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
pub enum Request {
    /// Whether the machine can start a runner.
    Hello,
    /// Makes a restored machine unique. Sent once, before `start`.
    Identity(Identity),
    /// Writes the runner's script and configuration and starts the script.
    Start(Start),
    /// Waits up to `ms` for the script to exit.
    Wait {
        ms: u64,
    },
    /// The packed `runner.log` and `_diag`.
    Logs,
    /// How far the runner's output has come: the size of `runner.log`.
    Status,
    WorkspaceStart(WorkspaceStart),
    WorkspaceReady,
    WorkspaceRelease,
    WorkspaceUpdateNow,
    WorkspaceStop,
    CxStart(CxStart),
    CxHealth {},
    CxStop {},
    AppStart(AppStart),
    Health {},
    Drain {},
    Signal {
        signal: AllowedSignal,
    },
    Exec {
        id: String,
    },
    Invoke {
        payload: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        settings: Option<FunctionStart>,
    },
}

/// What makes one job machine unlike every other restore of the same snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Identity {
    pub hostname: String,
    /// 32 hex digits.
    pub machine_id: String,
    /// 64 bytes from the host's random source, as 128 hex digits: mixed into the guest kernel's pool.
    pub seed: String,
    /// The host's clock, in milliseconds since the epoch.
    pub unix_ms: u64,
    /// The guest's address with its prefix, such as `10.217.0.2/30`.
    pub address: String,
    pub gateway: String,
    pub dns: Vec<String>,
}

/// The runner's one start.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Start {
    /// The `arca-job` script.
    pub script: String,
    /// The runner's just-in-time configuration.
    pub jit: String,
    pub runner_dir: String,
    pub work_folder: String,
}

impl std::fmt::Debug for Start {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Start")
            .field("runner_dir", &self.runner_dir)
            .field("work_folder", &self.work_folder)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceStart {
    pub settings: serde_json::Value,
    pub secrets: std::collections::BTreeMap<String, String>,
}

impl std::fmt::Debug for WorkspaceStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkspaceStart").finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CxStart {
    pub policy: CxPolicy,
    pub secrets: std::collections::BTreeMap<String, String>,
}

impl std::fmt::Debug for CxStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CxStart").finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CxPolicy {
    pub network: CxNetwork,
    pub scratch_mib: u32,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CxNetwork {
    #[default]
    EgressAllowlist,
    Airgapped,
}

pub fn cx_secret_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

impl Request {
    fn allowed(&self, role: Role) -> bool {
        match self {
            Self::Hello | Self::Identity(_) => true,
            Self::Logs => matches!(role, Role::Runner | Role::Cx | Role::App | Role::Function),
            Self::Wait { .. } => matches!(role, Role::Runner | Role::Function),
            Self::Start(_) | Self::Status => role == Role::Runner,
            Self::AppStart(_)
            | Self::Health {}
            | Self::Drain {}
            | Self::Signal { .. }
            | Self::Exec { .. } => role == Role::App,
            Self::Invoke { .. } => role == Role::Function,
            Self::WorkspaceStart(_)
            | Self::WorkspaceReady
            | Self::WorkspaceRelease
            | Self::WorkspaceUpdateNow
            | Self::WorkspaceStop => role == Role::Workspace,
            Self::CxStart(_) | Self::CxHealth {} | Self::CxStop {} => role == Role::Cx,
        }
    }
}

/// The Automagik follower's record, as read from the workspace's mounted data disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunningRelease {
    pub current: Release,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous: Option<Release>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending: Option<Release>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
    /// Unix seconds, given when the follower has a retry deadline for the refused digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub version: String,
    pub digest: String,
}

/// A release version as the Automagik follower writes it: `x.y.z`, each part `0` or one to nine digits without a
/// leading zero. The node's `service_status` result schema carries the same pattern.
pub const VERSION_PATTERN: &str =
    r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$";

/// Whether `text` is a version as [`VERSION_PATTERN`] spells it.
pub fn is_version(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|part| {
            *part == "0"
                || (!part.is_empty()
                    && part.len() <= 9
                    && !part.starts_with('0')
                    && part.bytes().all(|b| b.is_ascii_digit()))
        })
}

/// Whether `text` is an image digest as the node takes it: `sha256:` and 64 lower-case hex digits.
pub fn is_digest(text: &str) -> bool {
    text.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

impl RunningRelease {
    /// The record's shape as the follower writes it, checked by the guest before it answers and by the node before it
    /// shows the answer: every version is [`is_version`], every digest and `refused` is [`is_digest`], and `retryAfter`
    /// comes only with `refused`.
    pub fn check(&self) -> Result<(), &'static str> {
        for release in [
            Some(&self.current),
            self.previous.as_ref(),
            self.pending.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if !is_version(&release.version) {
                return Err("the release record has an invalid version");
            }
            if !is_digest(&release.digest) {
                return Err("the release record has an invalid image digest");
            }
        }
        if self
            .refused
            .as_deref()
            .is_some_and(|digest| !is_digest(digest))
        {
            return Err("the release record has an invalid image digest");
        }
        if self.retry_after.is_some() && self.refused.is_none() {
            return Err("the release record has a retry time without a refused release");
        }
        Ok(())
    }
}

/// One answer. Fields a request does not use are absent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// A workspace start refusal known to precede mounting the data disk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_start_failure: Option<WorkspaceStartFailure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// `workspaceRelease`: the workspace follower's current release and any rollback or staging state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running_release: Option<RunningRelease>,
    /// `wait`: the script's exit code; absent while it runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<i64>,
    /// `logs`: the number of raw bytes that follow the line; absent when there are no logs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// `status`: the size of `runner.log`, 0 before the script wrote it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_bytes: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WorkspaceStartFailure {
    BeforeMount,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WorkspaceStartError {
    BeforeMount(String),
    Unclassified(String),
}

impl Response {
    fn done() -> Self {
        Self {
            ok: true,
            ..Self::default()
        }
    }

    fn failed(error: String) -> Self {
        Self {
            ok: false,
            error: Some(error),
            ..Self::default()
        }
    }
}

/// Which machine the agent runs in: a job machine's runner, or a person's workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Runner,
    Workspace,
    Cx,
    App,
    Function,
}

impl Role {
    /// The role the kernel command line names with its last `arca.role=`, given as the result of reading it. A line
    /// that could not be read or is not text names no role; a line that was read and names no workspace is a runner's.
    pub fn from_kernel(read: io::Result<Vec<u8>>) -> Result<Self, String> {
        let bytes = read.map_err(|error| format!("the kernel command line: {error}"))?;
        let line = String::from_utf8(bytes)
            .map_err(|error| format!("the kernel command line is not text: {error}"))?;
        let last = line
            .split_whitespace()
            .filter_map(|word| word.strip_prefix("arca.role="))
            .next_back();
        Ok(match last {
            Some("workspace") => Self::Workspace,
            Some("cx") => Self::Cx,
            Some("app") => Self::App,
            Some("function") => Self::Function,
            _ => Self::Runner,
        })
    }
}

/// What the agent does on the machine it runs in.
pub trait Guest: Send + Sync {
    /// The machine's role; a runner unless the guest says otherwise.
    fn role(&self) -> Role {
        Role::Runner
    }
    /// Whether the machine has come far enough to take its work (a runner: Docker is active; a workspace: multi-user).
    fn ready(&self) -> bool;
    fn identity(&self, identity: &Identity) -> Result<(), String>;
    fn start(&self, start: &Start) -> Result<(), String>;
    /// Waits up to `wait` for the script; its exit code once it has exited.
    fn wait(&self, wait: Duration) -> Result<Option<i64>, String>;
    fn logs(&self) -> Result<Option<Vec<u8>>, String>;
    /// The size of the runner's output so far.
    fn log_bytes(&self) -> u64;
    fn workspace_start(&self, _: &WorkspaceStart) -> Result<(), WorkspaceStartError> {
        Err(WorkspaceStartError::Unclassified(
            "workspace start is unavailable".into(),
        ))
    }
    fn workspace_ready(&self) -> bool {
        false
    }
    fn workspace_release(&self) -> Result<RunningRelease, String> {
        Err("workspace release status is unavailable".into())
    }
    fn workspace_update_now(&self) -> Result<(), String> {
        Err("workspace release check is unavailable".into())
    }
    fn workspace_stop(&self) -> Result<(), String> {
        Err("workspace stop is unavailable".into())
    }
    fn workspace_reboot(&self) -> Result<(), String> {
        Err("workspace reboot is unavailable".into())
    }
    fn cx_identified(&self) -> bool {
        false
    }
    fn cx_start(&self, _: &CxStart) -> Result<(), String> {
        Err("CX start is unavailable".into())
    }
    fn cx_health(&self) -> bool {
        false
    }
    fn cx_stop(&self) -> Result<(), String> {
        Err("CX stop is unavailable".into())
    }
    fn workload_identified(&self) -> bool {
        false
    }
    fn app_start(&self, _: &AppStart) -> Result<(), String> {
        Err("app start is unavailable".into())
    }
    fn app_health(&self) -> bool {
        false
    }
    fn app_drain(&self) -> Result<(), String> {
        Err("app drain is unavailable".into())
    }
    fn app_signal(&self, _: AllowedSignal) -> Result<(), String> {
        Err("app signal is unavailable".into())
    }
    fn app_exec(&self, _: &str) -> Result<(), String> {
        Err("app exec is unavailable".into())
    }
    fn invoke(&self, _: &[u8], _: Option<&FunctionStart>) -> Result<(), String> {
        Err("function invoke is unavailable".into())
    }
}

/// Answers one connection: reads one request line, acts, writes one answer line (and the logs' bytes).
pub fn serve<S: Read + Write>(stream: S, guest: &dyn Guest) -> io::Result<()> {
    let mut reader = BufReader::new(stream);
    let line = read_line(&mut reader)?;
    let request = serde_json::from_str::<Request>(&line);
    let mut stream = reader.into_inner();
    let mut body = None;
    let mut reboot = false;
    let answer = match request {
        Err(error) => Response::failed(format!("not a request: {error}")),
        Ok(request) if !request.allowed(guest.role()) => Response::failed(
            match guest.role() {
                Role::Runner => "a job machine takes no workspace request",
                Role::Workspace => "a workspace machine runs no job runner",
                Role::Cx => "a CX machine takes only CX requests",
                Role::App => "an app machine takes only app requests",
                Role::Function => "a function machine takes only function requests",
            }
            .to_string(),
        ),
        Ok(Request::Hello) => Response {
            ready: Some(guest.ready()),
            version: Some(VERSION.to_string()),
            ..Response::done()
        },
        Ok(Request::Identity(identity)) => {
            match check_identity(&identity, guest.role()).and_then(|()| guest.identity(&identity)) {
                Ok(()) => Response::done(),
                Err(error) => Response::failed(error),
            }
        }
        Ok(Request::Start(start)) => match guest.start(&start) {
            Ok(()) => Response::done(),
            Err(error) => Response::failed(error),
        },
        Ok(Request::Wait { ms }) => match guest.wait(Duration::from_millis(ms.min(60_000))) {
            Ok(exit) => Response {
                exit,
                ..Response::done()
            },
            Err(error) => Response::failed(error),
        },
        Ok(Request::Logs) => match guest.logs() {
            Ok(logs) => {
                let size = logs.as_ref().map(|bytes| bytes.len() as u64);
                body = logs;
                Response {
                    size,
                    ..Response::done()
                }
            }
            Err(error) => Response::failed(error),
        },
        Ok(Request::WorkspaceStart(start)) => match guest.workspace_start(&start) {
            Ok(()) => Response::done(),
            Err(WorkspaceStartError::BeforeMount(error)) => Response {
                workspace_start_failure: Some(WorkspaceStartFailure::BeforeMount),
                ..Response::failed(error)
            },
            Err(WorkspaceStartError::Unclassified(error)) => Response::failed(error),
        },
        Ok(Request::WorkspaceReady) => Response {
            ready: Some(guest.workspace_ready()),
            ..Response::done()
        },
        Ok(Request::WorkspaceRelease) => match guest.workspace_release() {
            Ok(release) => Response {
                running_release: Some(release),
                ..Response::done()
            },
            Err(error) => Response::failed(error),
        },
        Ok(Request::WorkspaceUpdateNow) => match guest.workspace_update_now() {
            Ok(()) => Response::done(),
            Err(error) => Response::failed(error),
        },
        Ok(Request::WorkspaceStop) => match guest.workspace_stop() {
            Ok(()) => {
                reboot = true;
                Response::done()
            }
            Err(error) => Response::failed(error),
        },
        Ok(Request::Status) => Response {
            log_bytes: Some(guest.log_bytes()),
            ..Response::done()
        },
        Ok(Request::CxStart(_)) if !guest.cx_identified() => {
            Response::failed("CX start requires identity".into())
        }
        Ok(Request::CxStart(start)) => match guest.cx_start(&start) {
            Ok(()) => Response::done(),
            Err(_) => Response::failed("CX start failed".into()),
        },
        Ok(Request::CxHealth {}) => Response {
            ready: Some(guest.cx_health()),
            ..Response::done()
        },
        Ok(Request::CxStop {}) => match guest.cx_stop() {
            Ok(()) => Response::done(),
            Err(_) => Response::failed("CX stop failed".into()),
        },
        Ok(Request::AppStart(_)) if !guest.workload_identified() => {
            Response::failed("app start requires identity".into())
        }
        Ok(Request::AppStart(start)) => {
            // The command settings and any errors from the guest may contain secrets.
            result(guest.app_start(&start).map_err(|why| {
                if why == workload::INVALID_ACCOUNT {
                    why
                } else {
                    "app start failed".into()
                }
            }))
        }
        Ok(Request::Health {}) => Response {
            ready: Some(guest.app_health()),
            ..Response::done()
        },
        Ok(Request::Drain {}) => result(guest.app_drain()),
        Ok(Request::Signal { signal }) => result(guest.app_signal(signal)),
        Ok(Request::Exec { id }) => result(guest.app_exec(&id)),
        Ok(Request::Invoke { .. }) if !guest.workload_identified() => {
            Response::failed("function invoke requires identity".into())
        }
        Ok(Request::Invoke { payload, .. }) if payload.len() > MAX_INVOKE_PAYLOAD => {
            Response::failed("function payload exceeds its size limit".into())
        }
        Ok(Request::Invoke { payload, settings }) => {
            result(guest.invoke(&payload, settings.as_ref()))
        }
    };
    let mut text = serde_json::to_string(&answer).map_err(io::Error::other)?;
    text.push('\n');
    stream.write_all(text.as_bytes())?;
    if let Some(bytes) = body {
        stream.write_all(&bytes)?;
    }
    let flushed = stream.flush();
    if reboot {
        guest.workspace_reboot().map_err(io::Error::other)?;
    }
    flushed
}

fn result(result: Result<(), String>) -> Response {
    match result {
        Ok(()) => Response::done(),
        Err(error) => Response::failed(error),
    }
}

/// The host's side of one request on a connected stream: the answer, and the bytes a `logs` answer carries. An answer to
/// any other request that announces bytes is refused: nothing is allocated for the size it names, and nothing is read
/// after the reply line. The line is read through a buffer, so body bytes that arrive in the same read as its end
/// are taken off the stream with it and dropped.
pub fn call<S: Read + Write>(
    stream: S,
    request: &Request,
) -> io::Result<(Response, Option<Vec<u8>>)> {
    let mut stream = stream;
    let mut text = serde_json::to_string(request).map_err(io::Error::other)?;
    text.push('\n');
    stream.write_all(text.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let line = read_line(&mut reader)?;
    let answer: Response = serde_json::from_str(&line)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let body = match answer.size {
        // Only `logs` carries a body: any other answer that announces one is refused before any read past the buffered
        // read that held the reply line, and before anything is sized by it.
        Some(_) if *request != Request::Logs => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the agent announced a body for a request that takes none",
            ));
        }
        Some(size) if size > MAX_LOGS => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the agent's logs are larger than the host takes",
            ));
        }
        Some(size) => {
            let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
            reader.take(size).read_to_end(&mut bytes)?;
            if bytes.len() as u64 != size {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the agent's logs ended early",
                ));
            }
            Some(bytes)
        }
        None => None,
    };
    Ok((answer, body))
}

fn read_line<R: BufRead>(reader: &mut R) -> io::Result<String> {
    let mut line = Vec::new();
    let read = reader
        .take(MAX_LINE as u64 + 1)
        .read_until(b'\n', &mut line)?;
    if read == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the connection closed before a line",
        ));
    }
    if line.last() != Some(&b'\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a line longer than the protocol allows",
        ));
    }
    line.pop();
    String::from_utf8(line).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// The shape of an identity, before any of it is applied: the guest runs commands with these values. A workspace also
/// takes a `/32` address, spelled `/32` and no other way, routed through an on-link gateway.
pub fn check_identity(identity: &Identity, role: Role) -> Result<(), String> {
    let hostname_ok = !identity.hostname.is_empty()
        && identity.hostname.len() <= 63
        && identity
            .hostname
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && !identity.hostname.starts_with('-');
    if !hostname_ok {
        return Err("the hostname is not a plain name".to_string());
    }
    if identity.machine_id.len() != 32 || !hex(&identity.machine_id) {
        return Err("the machine-id is not 32 hex digits".to_string());
    }
    if identity.seed.len() != 128 || !hex(&identity.seed) {
        return Err("the seed is not 64 bytes as hex".to_string());
    }
    let (address, prefix) = identity
        .address
        .split_once('/')
        .ok_or("the address has no prefix")?;
    address
        .parse::<std::net::Ipv4Addr>()
        .map_err(|_| "the address is not IPv4")?;
    prefix
        .parse::<u8>()
        .ok()
        .filter(|bits| (8..=30).contains(bits) || (role == Role::Workspace && prefix == "32"))
        .ok_or(match role {
            Role::Runner | Role::Cx | Role::App | Role::Function => {
                "the address's prefix is not 8 to 30"
            }
            Role::Workspace => "the address's prefix is not 8 to 30 or 32",
        })?;
    identity
        .gateway
        .parse::<std::net::Ipv4Addr>()
        .map_err(|_| "the gateway is not IPv4")?;
    if identity.dns.is_empty()
        || identity
            .dns
            .iter()
            .any(|server| server.parse::<std::net::Ipv4Addr>().is_err())
    {
        return Err("the DNS servers are not IPv4 addresses".to_string());
    }
    Ok(())
}

fn hex(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Hex digits as bytes.
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    use std::sync::Mutex;

    #[test]
    fn a_release_record_takes_only_the_followers_versions_and_digests() {
        for version in ["0.0.0", "3.2.0", "999999999.0.10"] {
            assert!(is_version(version), "{version}");
        }
        for version in [
            "",
            "3.2",
            "3.2.0.1",
            "03.2.0",
            "1234567890.0.0",
            "3.2.x",
            "3..0",
            "+3.2.0",
            "3.2.0\n",
        ] {
            assert!(!is_version(version), "{version:?}");
        }
        let digest = format!("sha256:{}", "0a".repeat(32));
        assert!(is_digest(&digest));
        for digest in [
            "latest".to_string(),
            format!("sha256:{}", "A".repeat(64)),
            format!("sha256:{}", "a".repeat(63)),
            format!("sha512:{}", "a".repeat(64)),
        ] {
            assert!(!is_digest(&digest), "{digest}");
        }
        let release = |version: &str| Release {
            version: version.into(),
            digest: digest.clone(),
        };
        let record = RunningRelease {
            current: release("3.2.0"),
            previous: Some(release("3.1.0")),
            pending: None,
            refused: Some(digest.clone()),
            retry_after: Some(60),
        };
        assert_eq!(record.check(), Ok(()));
        let broken = [
            RunningRelease {
                pending: Some(release("3.2")),
                ..record.clone()
            },
            RunningRelease {
                refused: Some("latest".into()),
                ..record.clone()
            },
            RunningRelease {
                refused: None,
                ..record.clone()
            },
        ];
        for broken in broken {
            assert!(broken.check().is_err(), "{broken:?}");
        }
    }

    /// A guest whose first reads hand over `first`, then offer endless body bytes, counting every read past `first`.
    struct Announcing {
        first: Vec<u8>,
        later_reads: usize,
    }

    impl Read for Announcing {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.first.is_empty() {
                self.later_reads += 1;
                buf.fill(0);
                return Ok(buf.len());
            }
            let n = buf.len().min(self.first.len());
            buf[..n].copy_from_slice(&self.first[..n]);
            self.first.drain(..n);
            Ok(n)
        }
    }

    impl Write for Announcing {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_body_on_a_request_other_than_logs_is_refused_with_no_read_after_its_line() {
        let line = format!("{{\"ok\":true,\"size\":{}}}\n", 16 << 20);
        for request in [Request::WorkspaceRelease, Request::Hello, Request::Status] {
            // The line alone, then a body that never ends: nothing past the line is read.
            let mut guest = Announcing {
                first: line.clone().into_bytes(),
                later_reads: 0,
            };
            let error = call(&mut guest, &request).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{request:?}");
            assert_eq!(guest.later_reads, 0, "{request:?}");

            // The line and a short body in one read, as a socket can deliver them: the buffered read takes the body
            // bytes that came with the line, and the call still refuses without reading again.
            let mut guest = Announcing {
                first: format!("{line}body").into_bytes(),
                later_reads: 0,
            };
            let error = call(&mut guest, &request).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{request:?}");
            assert!(guest.first.is_empty(), "{request:?}");
            assert_eq!(guest.later_reads, 0, "{request:?}");
        }
    }

    #[derive(Default)]
    struct Recorded {
        identity: Mutex<Option<Identity>>,
    }

    impl Guest for Recorded {
        fn ready(&self) -> bool {
            true
        }
        fn identity(&self, identity: &Identity) -> Result<(), String> {
            *self.identity.lock().expect("lock") = Some(identity.clone());
            Ok(())
        }
        fn start(&self, _: &Start) -> Result<(), String> {
            Ok(())
        }
        fn wait(&self, _: Duration) -> Result<Option<i64>, String> {
            Ok(Some(0))
        }
        fn logs(&self) -> Result<Option<Vec<u8>>, String> {
            Ok(Some(b"packed\nlogs".to_vec()))
        }
        fn log_bytes(&self) -> u64 {
            7
        }
    }

    /// The recorded guest, in a workspace.
    struct InWorkspace(Recorded);

    impl Guest for InWorkspace {
        fn role(&self) -> Role {
            Role::Workspace
        }
        fn ready(&self) -> bool {
            self.0.ready()
        }
        fn identity(&self, identity: &Identity) -> Result<(), String> {
            self.0.identity(identity)
        }
        fn start(&self, start: &Start) -> Result<(), String> {
            self.0.start(start)
        }
        fn wait(&self, wait: Duration) -> Result<Option<i64>, String> {
            self.0.wait(wait)
        }
        fn logs(&self) -> Result<Option<Vec<u8>>, String> {
            self.0.logs()
        }
        fn log_bytes(&self) -> u64 {
            self.0.log_bytes()
        }
    }

    struct CxGuest {
        role: Role,
        recorded: Recorded,
    }

    impl Guest for CxGuest {
        fn role(&self) -> Role {
            self.role
        }
        fn ready(&self) -> bool {
            true
        }
        fn identity(&self, identity: &Identity) -> Result<(), String> {
            self.recorded.identity(identity)
        }
        fn start(&self, _: &Start) -> Result<(), String> {
            panic!("CX accepted a runner start")
        }
        fn wait(&self, _: Duration) -> Result<Option<i64>, String> {
            panic!("CX accepted a runner wait")
        }
        fn logs(&self) -> Result<Option<Vec<u8>>, String> {
            self.recorded.logs()
        }
        fn log_bytes(&self) -> u64 {
            0
        }
        fn cx_identified(&self) -> bool {
            self.recorded.identity.lock().unwrap().is_some()
        }
        fn cx_start(&self, _: &CxStart) -> Result<(), String> {
            Ok(())
        }
        fn cx_health(&self) -> bool {
            true
        }
        fn cx_stop(&self) -> Result<(), String> {
            Ok(())
        }
    }

    struct WorkloadGuest {
        role: Role,
        recorded: Recorded,
    }

    impl Guest for WorkloadGuest {
        fn role(&self) -> Role {
            self.role
        }
        fn ready(&self) -> bool {
            true
        }
        fn identity(&self, identity: &Identity) -> Result<(), String> {
            self.recorded.identity(identity)
        }
        fn start(&self, _: &Start) -> Result<(), String> {
            panic!("workload accepted runner start")
        }
        fn wait(&self, wait: Duration) -> Result<Option<i64>, String> {
            self.recorded.wait(wait)
        }
        fn logs(&self) -> Result<Option<Vec<u8>>, String> {
            self.recorded.logs()
        }
        fn log_bytes(&self) -> u64 {
            0
        }
        fn workload_identified(&self) -> bool {
            self.recorded.identity.lock().unwrap().is_some()
        }
        fn app_start(&self, _: &AppStart) -> Result<(), String> {
            Ok(())
        }
        fn invoke(&self, _: &[u8], _: Option<&FunctionStart>) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn app_and_function_require_successful_identity_and_refuse_cross_role_verbs() {
        let app = WorkloadGuest {
            role: Role::App,
            recorded: Recorded::default(),
        };
        let function = WorkloadGuest {
            role: Role::Function,
            recorded: Recorded::default(),
        };
        let start = Request::AppStart(crate::workload::app_fixture());
        let invoke = Request::Invoke {
            payload: vec![1],
            settings: None,
        };
        let failed_identity = Request::Identity(Identity {
            seed: String::new(),
            ..identity()
        });

        assert!(!round(&app, &failed_identity).0.ok);
        assert_eq!(
            round(&app, &start).0.error.as_deref(),
            Some("app start requires identity")
        );
        assert_eq!(
            round(&function, &invoke).0.error.as_deref(),
            Some("function invoke requires identity")
        );
        for guest in [&app, &function] {
            assert!(round(guest, &Request::Identity(identity())).0.ok);
        }
        assert!(round(&app, &start).0.ok);
        assert!(round(&function, &invoke).0.ok);
        assert!(!round(&function, &start).0.ok);
        assert!(!round(&app, &invoke).0.ok);
        assert!(!round(&app, &Request::Wait { ms: 0 }).0.ok);
        assert!(!round(&function, &Request::Drain {}).0.ok);
        assert!(round(&function, &Request::Wait { ms: 0 }).0.ok);
        assert!(round(&function, &Request::Logs).1.is_some());
        let oversized = Request::Invoke {
            payload: vec![0; MAX_INVOKE_PAYLOAD + 1],
            settings: None,
        };
        assert!(!round(&function, &oversized).0.ok);
    }

    #[test]
    fn workload_wire_fields_signals_and_roles_are_closed() {
        for json in [
            r#"{"op":"signal","signal":9}"#,
            r#"{"op":"signal","signal":"kill"}"#,
            r#"{"op":"signal","signal":"term","pid":1}"#,
            r#"{"op":"drain","deadline":0}"#,
            r#"{"op":"health","command":"anything"}"#,
            r#"{"op":"exec","id":"one","command":"anything"}"#,
            r#"{"op":"invoke","payload":[],"handler":"anything"}"#,
        ] {
            assert!(serde_json::from_str::<Request>(json).is_err(), "{json}");
        }
        let mut app =
            serde_json::to_value(Request::AppStart(crate::workload::app_fixture())).unwrap();
        app["command"] = "unexpected".into();
        assert!(serde_json::from_value::<Request>(app).is_err());
        assert_eq!(
            Role::from_kernel(Ok(b"ro arca.role=app".to_vec())),
            Ok(Role::App)
        );
        assert_eq!(
            Role::from_kernel(Ok(b"ro arca.role=function".to_vec())),
            Ok(Role::Function)
        );
    }

    #[test]
    fn cx_role_and_identity_order_are_enforced() {
        assert_eq!(
            Role::from_kernel(Ok(b"arca.role=workspace arca.role=cx".to_vec())),
            Ok(Role::Cx)
        );
        let start = Request::CxStart(CxStart {
            policy: CxPolicy {
                network: CxNetwork::Airgapped,
                scratch_mib: 64,
            },
            secrets: [("FIXTURE".into(), "value".into())].into(),
        });
        let guest = |role| CxGuest {
            role,
            recorded: Recorded::default(),
        };
        for role in [Role::Runner, Role::Workspace] {
            let guest = guest(role);
            assert!(round(&guest, &Request::Identity(identity())).0.ok);
            for request in [&start, &Request::CxHealth {}, &Request::CxStop {}] {
                assert!(
                    !round(&guest, request).0.ok,
                    "{role:?} accepted {request:?}"
                );
            }
        }
        let cx = guest(Role::Cx);
        assert!(round(&cx, &Request::Hello).0.ok);
        assert_eq!(
            round(&cx, &start).0.error.as_deref(),
            Some("CX start requires identity")
        );
        assert!(round(&cx, &Request::Identity(identity())).0.ok);
        assert!(round(&cx, &start).0.ok);
        assert_eq!(round(&cx, &Request::CxHealth {}).0.ready, Some(true));
        assert!(round(&cx, &Request::Logs).0.ok);
        assert!(round(&cx, &Request::CxStop {}).0.ok);
        for request in [
            Request::Start(Start {
                script: String::new(),
                jit: String::new(),
                runner_dir: String::new(),
                work_folder: String::new(),
            }),
            Request::Wait { ms: 1 },
            Request::Status,
            Request::WorkspaceReady,
            Request::WorkspaceStart(WorkspaceStart {
                settings: serde_json::Value::Null,
                secrets: Default::default(),
            }),
            Request::WorkspaceRelease,
            Request::WorkspaceUpdateNow,
            Request::WorkspaceStop,
        ] {
            assert!(!round(&cx, &request).0.ok, "CX accepted {request:?}");
        }
        for line in [
            r#"{"op":"cxStart","policy":{"network":"airgapped","scratchMib":64,"injected":true},"secrets":{}}"#,
            r#"{"op":"cxStart","policy":{"network":"airgapped","scratchMib":64},"secrets":{},"unexpected":true}"#,
            r#"{"op":"cxHealth","unexpected":true}"#,
            r#"{"op":"cxStop","unexpected":true}"#,
        ] {
            assert!(
                raw(&cx, &format!("{line}\n"))
                    .error
                    .unwrap()
                    .starts_with("not a request:")
            );
        }
    }

    fn identity() -> Identity {
        Identity {
            hostname: "acme-0-0123abcd".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            seed: "ab".repeat(64),
            unix_ms: 1,
            address: "10.217.0.2/30".to_string(),
            gateway: "10.217.0.1".to_string(),
            dns: vec!["192.0.2.53".to_string()],
        }
    }

    fn round(guest: &dyn Guest, request: &Request) -> (Response, Option<Vec<u8>>) {
        let (host, agent) = UnixStream::pair().expect("pair");
        std::thread::scope(|scope| {
            scope.spawn(|| serve(agent, guest).expect("serve"));
            call(host, request).expect("call")
        })
    }

    #[test]
    fn requests_are_answered_and_logs_follow_their_line() {
        let guest = Recorded::default();
        let (hello, _) = round(&guest, &Request::Hello);
        assert_eq!(hello.ready, Some(true));
        let (logs, bytes) = round(&guest, &Request::Logs);
        assert_eq!(logs.size, Some(11));
        assert_eq!(bytes.as_deref(), Some(&b"packed\nlogs"[..]));
        let (status, _) = round(&guest, &Request::Status);
        assert_eq!(status.log_bytes, Some(7));
        let (wait, _) = round(&guest, &Request::Wait { ms: 1 });
        assert_eq!(wait.exit, Some(0));
        let (done, _) = round(&guest, &Request::Identity(identity()));
        assert!(done.ok);
        assert_eq!(
            guest.identity.lock().expect("lock").clone(),
            Some(identity())
        );
    }

    #[test]
    fn an_identity_of_the_wrong_shape_is_refused_before_it_is_applied() {
        let guest = Recorded::default();
        for broken in [
            Identity {
                hostname: "a;reboot".to_string(),
                ..identity()
            },
            Identity {
                address: "10.217.0.2".to_string(),
                ..identity()
            },
            Identity {
                seed: "00".to_string(),
                ..identity()
            },
            Identity {
                dns: vec!["one.one.one.one".to_string()],
                ..identity()
            },
        ] {
            let (answer, _) = round(&guest, &Request::Identity(broken));
            assert!(!answer.ok, "refused");
        }
        assert_eq!(*guest.identity.lock().expect("lock"), None);
    }

    /// One raw line to `guest`, and its answer.
    fn raw(guest: &dyn Guest, line: &str) -> Response {
        let (mut host, agent) = UnixStream::pair().expect("pair");
        std::thread::scope(|scope| {
            scope.spawn(|| serve(agent, guest).expect("serve"));
            host.write_all(line.as_bytes()).expect("write");
            let answer = read_line(&mut BufReader::new(host)).expect("answer");
            serde_json::from_str(&answer).expect("an answer")
        })
    }

    #[test]
    fn characterize_a_guest_is_a_runner_by_the_traits_default() {
        assert_eq!(Recorded::default().role(), Role::Runner);
    }

    #[test]
    fn characterize_a_read_command_line_that_names_no_workspace_selects_runner() {
        for line in [
            &b"console=ttyS0 reboot=k panic=1 pci=off\n"[..],
            b"",
            b"ro arca.role=workspaces",
            b"ro xarca.role=workspace",
            b"ro arca.role=workspace arca.role=runner",
        ] {
            assert_eq!(
                Role::from_kernel(Ok(line.to_vec())),
                Ok(Role::Runner),
                "{}",
                String::from_utf8_lossy(line)
            );
        }
    }

    #[test]
    fn a_kernel_command_line_that_cannot_be_read_selects_no_role() {
        let unread = Role::from_kernel(Err(io::Error::other("permission denied")));
        assert!(unread.is_err(), "an unread line chose {unread:?}");
    }

    #[test]
    fn a_kernel_command_line_that_is_not_text_selects_no_role() {
        let undecoded = Role::from_kernel(Ok(b"ro arca.role=workspace \xff\xfe".to_vec()));
        assert!(
            undecoded.is_err(),
            "a line that is not text chose {undecoded:?}"
        );
    }

    #[test]
    fn a_read_kernel_command_line_whose_last_role_is_workspace_selects_workspace() {
        for line in [
            &b"reboot=k ro root=/dev/vda arca.role=workspace systemd.hostname=ws\n"[..],
            b"arca.role=runner arca.role=workspace",
        ] {
            assert_eq!(
                Role::from_kernel(Ok(line.to_vec())),
                Ok(Role::Workspace),
                "{}",
                String::from_utf8_lossy(line)
            );
        }
    }

    #[test]
    fn characterize_a_runner_refuses_a_32_address_and_a_request_it_does_not_know() {
        let guest = Recorded::default();
        let routed = Identity {
            address: "192.0.2.10/32".to_string(),
            ..identity()
        };
        let (answer, _) = round(&guest, &Request::Identity(routed));
        assert_eq!(
            answer.error.as_deref(),
            Some("the address's prefix is not 8 to 30")
        );
        assert_eq!(*guest.identity.lock().expect("lock"), None);
        let unknown = raw(&guest, "{\"op\":\"format\"}\n");
        assert!(!unknown.ok);
        assert!(
            unknown
                .error
                .is_some_and(|error| error.starts_with("not a request:"))
        );
    }

    #[test]
    fn a_workspace_refuses_the_runners_requests_before_its_guest_sees_them() {
        let workspace = InWorkspace(Recorded::default());
        let start = Start {
            script: "#!/bin/sh".to_string(),
            jit: "{}".to_string(),
            runner_dir: "/r".to_string(),
            work_folder: "/w".to_string(),
        };
        for request in [
            Request::Start(start),
            Request::Wait { ms: 1 },
            Request::Logs,
            Request::Status,
        ] {
            let (answer, body) = round(&workspace, &request);
            assert_eq!(
                (answer.ok, answer.error.as_deref()),
                (false, Some("a workspace machine runs no job runner")),
                "{request:?}"
            );
            assert_eq!((answer.exit, answer.log_bytes, body), (None, None, None));
        }
    }

    #[test]
    fn a_start_never_prints_its_configuration() {
        let start = Start {
            script: "#!/bin/sh".to_string(),
            jit: "secret-jit".to_string(),
            runner_dir: "/r".to_string(),
            work_folder: "/w".to_string(),
        };
        assert!(!format!("{start:?}").contains("secret-jit"));
    }
}
