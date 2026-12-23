//! Narrow incus-osd OS update client over Incus's Unix socket (`/os/1.0/...`).
//!
//! Only fixed incus-osd endpoints are reachable through this module:
//! - `GET /os/1.0/system/update`
//! - `GET /os/1.0`
//! - `POST /os/1.0/system/update/:check` (`{"os_only": true}`)
//! - `POST /os/1.0/system/update/:retry` (`{"version": "<ver>"}`)
//! - `POST /os/1.0/system/:reboot` (`{"next_boot_version": "newest" | "oldest" | "current"}`)

use std::path::PathBuf;
use std::time::Duration;

use serde_json::{Value, json};

use crate::read::{
    IncusError, IncusRead, TIMEOUT, UnixIncus, check_path, checked_envelope, exchange,
};

/// The OS environment document (`/os/1.0`).
pub const OS_PATH: &str = "/os/1.0";
/// The system update document (`/os/1.0/system/update`).
pub const UPDATE_PATH: &str = "/os/1.0/system/update";
/// Triggers an immediate update check and staging (`/os/1.0/system/update/:check`).
pub const UPDATE_CHECK_PATH: &str = "/os/1.0/system/update/:check";
/// Clears a failed/refused version and re-checks (`/os/1.0/system/update/:retry`).
pub const UPDATE_RETRY_PATH: &str = "/os/1.0/system/update/:retry";
/// Reboots the host into the requested A/B boot slot (`/os/1.0/system/:reboot`).
pub const SYSTEM_REBOOT_PATH: &str = "/os/1.0/system/:reboot";

/// Boot slot selection passed to `POST /os/1.0/system/:reboot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextBootVersion {
    /// Boot into the newest installed OS version (staged update).
    Newest,
    /// Boot into the prior installed OS version (rollback).
    Oldest,
    /// Reboot into the currently running OS version.
    Current,
}

impl NextBootVersion {
    /// The exact JSON token incus-osd's `SystemNextBootVersion` expects.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Newest => "newest",
            Self::Oldest => "oldest",
            Self::Current => "current",
        }
    }
}

/// One signed release, as the owner reads and approves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedRelease {
    pub version: String,
    /// SHA-256 of the signed release metadata, in hex. The metadata names every file with its own digest.
    pub digest: String,
}

/// Why the OS cannot tell its state or has no release for a step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trouble {
    /// A fixed sentence for everybody who may propose.
    pub words: String,
    /// What the OS itself says, for the owner alone.
    pub detail: Option<String>,
}

impl Trouble {
    pub fn told(self, owner: bool) -> String {
        match self.detail {
            Some(detail) if owner => detail,
            _ => self.words,
        }
    }
}

impl From<String> for Trouble {
    fn from(words: String) -> Self {
        Self {
            words,
            detail: None,
        }
    }
}

/// A step the owner approves for one [`NamedRelease`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseStep {
    Stage,
    Retry,
    Reboot,
}

/// Client for reading live incus-osd update state and invoking its closed OTA mutation endpoints.
pub trait IncusOsUpdate: Send + Sync {
    /// Live `GET /os/1.0/system/update`.
    fn get_update(&self) -> Result<Value, IncusError>;

    /// Why the OS cannot tell its state.
    fn trouble(&self) -> Option<Trouble> {
        None
    }

    /// Live `GET /os/1.0`.
    fn get_os(&self) -> Result<Value, IncusError>;

    /// `POST /os/1.0/system/update/:check` with `{"os_only": true}`.
    fn check_os_only(&self) -> Result<(), IncusError>;

    /// `POST /os/1.0/system/update/:retry` with `{"version": "<version>"}`.
    fn retry_version(&self, version: &str) -> Result<(), IncusError>;

    /// `POST /os/1.0/system/:reboot` with `{"next_boot_version": "newest" | "oldest" | "current"}`.
    fn reboot(&self, next_boot_version: NextBootVersion) -> Result<(), IncusError>;

    /// The release a step would run with now, or a sentence that says why there is none. `version` names the failed version
    /// of a retry. `None` on incus-osd, which picks the release itself.
    fn release(
        &self,
        _step: ReleaseStep,
        _version: Option<&str>,
    ) -> Option<Result<NamedRelease, Trouble>> {
        None
    }

    /// Runs a step with exactly this release or not at all.
    fn apply(&self, _step: ReleaseStep, _release: &NamedRelease) -> Result<(), IncusError> {
        Err(IncusError::Refused("the OS picks the release".into()))
    }

    /// Takes releases from another place from now on. Refused where the OS's own configuration names it.
    fn follow(&self, _source: Option<&str>, _channel: Option<&str>) -> Result<(), IncusError> {
        Err(IncusError::Refused(
            "the OS configures its own source".into(),
        ))
    }
}

/// Unix-socket implementation of [`IncusOsUpdate`], reusing [`crate::read::exchange`].
#[derive(Debug, Clone)]
pub struct UnixOsUpdate {
    socket: PathBuf,
    timeout: Duration,
}

impl UnixOsUpdate {
    /// Creates a client for the Incus Unix socket at `socket` using [`TIMEOUT`].
    pub fn new(socket: PathBuf) -> Self {
        Self {
            socket,
            timeout: TIMEOUT,
        }
    }

    /// Overrides the per-request deadline.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn post_json(&self, path: &str, body: &Value) -> Result<(), IncusError> {
        check_path(path)?;
        let bytes = serde_json::to_vec(body)
            .map_err(|_| IncusError::Refused("could not encode request body".to_string()))?;
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: incus\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bytes.len()
        );
        let mut request = Vec::with_capacity(head.len() + bytes.len());
        request.extend_from_slice(head.as_bytes());
        request.extend_from_slice(&bytes);
        let framed = exchange(&self.socket, self.timeout, &request)?;
        let envelope = checked_envelope(&framed.into_raw())?;
        let sync_ok = envelope.get("type").and_then(Value::as_str) == Some("sync")
            && envelope.get("status_code").and_then(Value::as_u64) == Some(200);
        if !sync_ok {
            return Err(IncusError::Decode(
                "incus-osd did not return a sync 200 envelope".to_string(),
            ));
        }
        Ok(())
    }
}

impl IncusOsUpdate for UnixOsUpdate {
    fn get_update(&self) -> Result<Value, IncusError> {
        UnixIncus::new(self.socket.clone())
            .with_timeout(self.timeout)
            .get(UPDATE_PATH)
    }

    fn get_os(&self) -> Result<Value, IncusError> {
        UnixIncus::new(self.socket.clone())
            .with_timeout(self.timeout)
            .get(OS_PATH)
    }

    fn check_os_only(&self) -> Result<(), IncusError> {
        self.post_json(UPDATE_CHECK_PATH, &json!({ "os_only": true }))
    }

    fn retry_version(&self, version: &str) -> Result<(), IncusError> {
        if version.is_empty() || version.len() > 128 || version.chars().any(char::is_control) {
            return Err(IncusError::Refused(
                "version must be a non-empty plain version string".to_string(),
            ));
        }
        self.post_json(UPDATE_RETRY_PATH, &json!({ "version": version }))
    }

    fn reboot(&self, next_boot_version: NextBootVersion) -> Result<(), IncusError> {
        self.post_json(
            SYSTEM_REBOOT_PATH,
            &json!({ "next_boot_version": next_boot_version.as_str() }),
        )
    }
}
