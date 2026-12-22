//! A deadman watchdog for Verda machines, run on another host than the fabric.
//!
//! The fabric deletes its own machines. When its host dies, nothing does, and they keep
//! billing. This process deletes them after the fabric fell silent, after a machine grew
//! too old, or when the slot has more than one. It touches a machine only if its
//! description is exactly a marker that the fabric writes for that slot.
use crate::{
    Result,
    config::{
        FileUse, Kind, endpoint, instance_id_valid, oauth_credentials, private_file,
        private_parent, token,
    },
    provider::{Control, http_client, marker_generation, verda_ended},
};
use chrono::{DateTime, Utc};
use reqwest::{Client, StatusCode};
use rustix::fs::{AtFlags, Mode, OFlags, openat, renameat, unlinkat};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(15);
// Shown instead of a machine ID that holds a credential.
const HIDDEN_ID: &str = "burst-slot";

fn default_true() -> bool {
    true
}
fn default_silence() -> u64 {
    900
}
fn default_age() -> u64 {
    14400
}
fn default_poll() -> u64 {
    60
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WatchdogConfig {
    fabric_status_url: String,
    // When the fabric last answered, so that separate runs share one silence.
    state_path: PathBuf,
    api_base: Option<String>,
    token_file: Option<PathBuf>,
    oauth_credentials_file: Option<PathBuf>,
    marker_prefix: String,
    // A Verda slot never keeps a disk, so this accepts only true.
    #[serde(default = "default_true")]
    delete_permanently: bool,
    #[serde(default = "default_silence")]
    fabric_silence_s: u64,
    #[serde(default = "default_age")]
    max_age_s: u64,
    #[serde(default = "default_poll")]
    poll_interval_s: u64,
}

impl WatchdogConfig {
    /// Read and check the configuration. This calls neither the fabric nor Verda.
    pub fn load(path: &str) -> Result<Self> {
        let bytes = fs::read(path).map_err(|_| "cannot read watchdog configuration")?;
        let cfg: Self =
            serde_json::from_slice(&bytes).map_err(|_| "invalid watchdog configuration")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        endpoint(&self.fabric_status_url, false, false)?;
        endpoint(self.base(), false, true)?;
        // The fabric marks machines with the UUID of their slot. Anything shorter could
        // also match a machine of someone else.
        let slot = self
            .marker_prefix
            .strip_prefix("fabric-")
            .and_then(|s| s.strip_suffix('-'));
        if !slot.is_some_and(|id| instance_id_valid(Kind::Verda, id)) {
            return Err("markerPrefix must be fabric-<instanceId>- of one Verda slot");
        }
        if !self.delete_permanently {
            return Err("a Verda slot never keeps a disk: deletePermanently must be true");
        }
        let credential = match (&self.token_file, &self.oauth_credentials_file) {
            (Some(path), None) => token(path).map(|_| path)?,
            (None, Some(path)) => oauth_credentials(path).map(|_| path)?,
            _ => return Err("the watchdog requires either tokenFile or oauthCredentialsFile"),
        };
        // Every healthy pass replaces the state file, so it must not be the credential.
        if let Some(state) = private_file(&self.state_path, FileUse::JournalCheck)? {
            let id = |f: &File| f.metadata().map(|m| (m.dev(), m.ino()));
            let key = private_file(credential, FileUse::Credential)?.ok_or("missing credential")?;
            match (id(&state), id(&key)) {
                (Ok(a), Ok(b)) if a != b => {}
                _ => return Err("state and credentials require separate files"),
            }
        }
        if self.fabric_silence_s < 60 || self.max_age_s < 60 || self.poll_interval_s < 5 {
            return Err("invalid watchdog interval");
        }
        Ok(())
    }

    fn base(&self) -> &str {
        let base = self.api_base.as_deref();
        base.unwrap_or("https://api.verda.com/v1")
            .trim_end_matches('/')
    }
}

#[derive(Deserialize)]
struct Machine {
    id: String,
    #[serde(default)]
    status: String,
    created_at: Option<String>,
    is_spot: Option<bool>,
    contract: Option<String>,
}

impl Machine {
    fn ended(&self) -> bool {
        verda_ended(&self.status, self.is_spot, self.contract.as_deref())
            || self.status.eq_ignore_ascii_case("deleted")
    }
    fn created(&self) -> Option<DateTime<Utc>> {
        let raw = self.created_at.as_deref()?;
        Some(DateTime::parse_from_rfc3339(raw).ok()?.to_utc())
    }
}

pub(crate) struct Watchdog {
    cfg: WatchdogConfig,
    probe: Client,
    control: Control,
    // The state file can be lost while the process runs.
    seen: Option<i64>,
}

impl Watchdog {
    pub fn new(cfg: WatchdogConfig) -> Result<Self> {
        let client = |timeout| {
            http_client(PROBE_TIMEOUT)
                .timeout(timeout)
                .build()
                .map_err(|_| "cannot build watchdog client")
        };
        let (token, oauth) = (cfg.token_file.clone(), cfg.oauth_credentials_file.clone());
        let base = cfg.base().to_owned();
        Ok(Self {
            probe: client(PROBE_TIMEOUT)?,
            control: Control::new(client(CONTROL_TIMEOUT)?, base, token, oauth),
            seen: None,
            cfg,
        })
    }

    async fn fabric_healthy(&self) -> bool {
        let Ok(response) = self.probe.get(&self.cfg.fabric_status_url).send().await else {
            return false;
        };
        response.status() == StatusCode::OK
            && response
                .json::<Value>()
                .await
                .is_ok_and(|v| v["budget"].is_object() && v["tier1"].is_object())
    }

    /// Seconds since the fabric last answered. The first failure without any earlier
    /// answer starts the count, so a fabric that died before this watchdog was installed
    /// falls silent too.
    fn silence(&mut self, healthy: bool, now: i64, problems: &mut Vec<String>) -> u64 {
        let recorded = if healthy {
            None
        } else {
            let recorded = read_state(&self.cfg.state_path).unwrap_or_else(|msg| {
                problems.push(msg.into());
                None
            });
            // A timestamp in the future would postpone the silence without end.
            recorded.max(self.seen).filter(|at| *at <= now)
        };
        let seen = recorded.unwrap_or(now);
        self.seen = Some(seen);
        if recorded.is_none()
            && let Err(msg) = write_state(&self.cfg.state_path, now)
        {
            problems.push(msg.into());
        }
        u64::try_from(now - seen).unwrap_or(0)
    }

    /// Check the fabric and every Verda machine once. `problems` in the summary names
    /// what this pass could not do; the next pass tries again.
    pub async fn pass(&mut self, now: DateTime<Utc>) -> Value {
        let mut problems = Vec::new();
        let healthy = self.fabric_healthy().await;
        let silent_s = self.silence(healthy, now.timestamp(), &mut problems);
        let silent = !healthy && silent_s >= self.cfg.fabric_silence_s;
        let (mut checked, mut ignored, mut deleted) = (0, 0, Vec::new());
        match self.machines(&mut ignored, &mut problems).await {
            Err(msg) => problems.push(msg.into()),
            Ok(machines) => {
                checked = machines.len();
                // Without a readable age, a machine counts as the oldest.
                let newest = (0..checked).max_by_key(|&i| machines[i].0.created());
                for (i, (machine, shown)) in machines.iter().enumerate() {
                    let age = machine.created().map(|at| (now - at).num_seconds());
                    if age.is_none() {
                        problems.push(format!("cannot read the age of machine {shown}"));
                    }
                    let old = age.is_some_and(|age| {
                        u64::try_from(age).is_ok_and(|age| age >= self.cfg.max_age_s)
                    });
                    let reason = if silent {
                        "fabric_silent"
                    } else if old {
                        "max_age"
                    } else if Some(i) != newest {
                        "duplicate"
                    } else {
                        continue;
                    };
                    if self.control.verda_delete(&machine.id).await {
                        deleted.push(json!({"id":shown,"reason":reason}));
                    } else {
                        problems.push(format!("cannot delete machine {shown} ({reason})"));
                    }
                }
            }
        }
        json!({
            "fabric_healthy": healthy,
            "fabric_silent_s": silent_s,
            "checked": checked,
            "deleted": deleted,
            "ignored_unmarked_count": ignored,
            "problems": problems,
        })
    }

    /// The live machines that carry the marker, each with the ID to show for it.
    async fn machines(
        &self,
        ignored: &mut usize,
        problems: &mut Vec<String>,
    ) -> Result<Vec<(Machine, String)>> {
        let (response, access) = self.control.verda_list().await.map_err(|e| e.message)?;
        // One odd record of someone else must not hide a machine of the fabric.
        let records: Vec<Value> = response
            .json()
            .await
            .map_err(|_| "invalid active compute list")?;
        let (ours, others): (Vec<_>, Vec<_>) = records.into_iter().partition(|r| {
            let description = r["description"].as_str();
            description.is_some_and(|d| marker_generation(&self.cfg.marker_prefix, d).is_some())
        });
        *ignored = others.len();
        // An ID that is also listed without the marker may be a machine of someone else.
        let mut taken: HashSet<_> = others.iter().filter_map(|r| r["id"].as_str()).collect();
        let mut marked = Vec::new();
        for record in &ours {
            match Machine::deserialize(record) {
                Ok(m) if m.ended() => {}
                Ok(m)
                    if instance_id_valid(Kind::Verda, &m.id)
                        && record["id"].as_str().is_some_and(|id| taken.insert(id)) =>
                {
                    let secret = access.appears_in(&m.id);
                    let shown = if secret { HIDDEN_ID } else { &m.id }.to_owned();
                    marked.push((m, shown));
                }
                _ => problems.push("a marked machine has an invalid record".into()),
            }
        }
        Ok(marked)
    }
}

fn read_state(path: &Path) -> Result<Option<i64>> {
    let Some(file) = private_file(path, FileUse::JournalCheck)? else {
        return Ok(None);
    };
    let mut text = String::new();
    file.take(32)
        .read_to_string(&mut text)
        .map_err(|_| "cannot read watchdog state")?;
    let at = text.trim().parse();
    at.map(Some).map_err(|_| "watchdog state was unreadable")
}

// Replace the file in one step, so that a crash leaves the old or the new timestamp.
fn write_state(path: &Path, at: i64) -> Result<()> {
    const FAILED: &str = "cannot write watchdog state";
    let (dir, name) = private_parent(path)?;
    let mut temporary = name.to_owned();
    temporary.push(format!(".{}.tmp", std::process::id()));
    let _ = unlinkat(&dir, &temporary, AtFlags::empty());
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut file = openat(&dir, &temporary, flags, Mode::RUSR | Mode::WUSR)
        .map(File::from)
        .map_err(|_| FAILED)?;
    let written = writeln!(file, "{at}")
        .and_then(|()| file.sync_all())
        .is_ok()
        && renameat(&dir, &temporary, &dir, name).is_ok();
    if !written {
        let _ = unlinkat(&dir, &temporary, AtFlags::empty());
        return Err(FAILED);
    }
    Ok(())
}

/// Run one pass and return its summary.
pub async fn watch_once(cfg: WatchdogConfig) -> Result<Value> {
    Ok(Watchdog::new(cfg)?.pass(Utc::now()).await)
}

/// Run a pass every `pollIntervalS` without end, and report each summary.
pub async fn watch(cfg: WatchdogConfig, mut report: impl FnMut(Value)) -> Result<()> {
    let mut poll = tokio::time::interval(Duration::from_secs(cfg.poll_interval_s));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut watchdog = Watchdog::new(cfg)?;
    loop {
        poll.tick().await;
        report(watchdog.pass(Utc::now()).await);
    }
}
