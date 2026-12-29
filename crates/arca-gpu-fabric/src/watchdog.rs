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
use serde::{
    Deserialize, Deserializer,
    de::{IgnoredAny, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    fmt::{self, Write as _},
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
// How many machines the state file remembers. Of several, all but one are deleted.
const MAX_SEEN: usize = 64;
const MAX_STATE: u64 = 8192;
// A creation time before the year 2000 or beyond the clock skew is a placeholder.
const EARLIEST: i64 = 946_684_800;
const CLOCK_SKEW_S: i64 = 300;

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
    // When the fabric last answered and since when each machine is known, so that separate
    // runs share one silence and one age.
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

/// The fields that decide about a listed machine, as Verda sent them.
#[derive(Default)]
struct Machine {
    id: Option<Value>,
    description: Option<Value>,
    status: Option<Value>,
    created_at: Option<Value>,
    is_spot: Option<Value>,
    contract: Option<Value>,
    // One of the first three came more than once, so this may be another machine.
    ambiguous: bool,
}

/// A `Value` would keep the last of several equal fields and hide the others. A record that
/// is no object names no machine.
impl<'de> Deserialize<'de> for Machine {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Record;
        impl<'de> Visitor<'de> for Record {
            type Value = Machine;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a machine")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Machine, A::Error> {
                let mut m = Machine::default();
                while let Some(key) = map.next_key::<String>()? {
                    let (field, identity) = match key.as_str() {
                        "id" => (&mut m.id, true),
                        "description" => (&mut m.description, true),
                        "status" => (&mut m.status, true),
                        "created_at" => (&mut m.created_at, false),
                        "is_spot" => (&mut m.is_spot, false),
                        "contract" => (&mut m.contract, false),
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                            continue;
                        }
                    };
                    if field.replace(map.next_value()?).is_some() {
                        // Any other field is then unknown, which never protects a machine.
                        *field = Some(Value::Null);
                        m.ambiguous |= identity;
                    }
                }
                Ok(m)
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Machine, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Machine::default())
            }
            fn visit_unit<E>(self) -> std::result::Result<Machine, E> {
                Ok(Machine::default())
            }
            fn visit_bool<E>(self, _: bool) -> std::result::Result<Machine, E> {
                Ok(Machine::default())
            }
            fn visit_i64<E>(self, _: i64) -> std::result::Result<Machine, E> {
                Ok(Machine::default())
            }
            fn visit_u64<E>(self, _: u64) -> std::result::Result<Machine, E> {
                Ok(Machine::default())
            }
            fn visit_f64<E>(self, _: f64) -> std::result::Result<Machine, E> {
                Ok(Machine::default())
            }
            fn visit_str<E>(self, _: &str) -> std::result::Result<Machine, E> {
                Ok(Machine::default())
            }
        }
        deserializer.deserialize_any(Record)
    }
}

impl Machine {
    fn id(&self) -> Option<&str> {
        self.id.as_ref()?.as_str()
    }

    fn marked(&self, prefix: &str) -> bool {
        let description = self.description.as_ref().and_then(Value::as_str);
        description.is_some_and(|d| marker_generation(prefix, d).is_some())
    }

    /// Whether Verda finished with this machine, as the fabric decides it. A machine with an
    /// unknown status may still bill.
    fn ended(&self) -> bool {
        let status = self.status.as_ref().and_then(Value::as_str);
        let is_spot = self.is_spot.as_ref().and_then(Value::as_bool);
        let contract = self.contract.as_ref().and_then(Value::as_str);
        status.is_some_and(|status| verda_ended(status, is_spot, contract))
    }

    /// When Verda created this machine: RFC 3339, or Unix seconds or milliseconds.
    fn created(&self, now: i64) -> Option<i64> {
        let at = match self.created_at.as_ref()? {
            Value::String(raw) => DateTime::parse_from_rfc3339(raw).ok()?.timestamp(),
            Value::Number(raw) => {
                let raw = raw.as_f64()?;
                // As seconds, this is the year 5138. As milliseconds, it is 1973.
                (if raw < 1e11 { raw } else { raw / 1000.0 }) as i64
            }
            _ => return None,
        };
        (EARLIEST..=now.saturating_add(CLOCK_SKEW_S))
            .contains(&at)
            .then_some(at)
    }
}

/// A live machine with the marker.
struct Marked {
    id: String,
    /// The ID to show for it.
    shown: String,
    created: Option<i64>,
}

pub(crate) struct Watchdog {
    cfg: WatchdogConfig,
    probe: Client,
    control: Control,
    // The state file can be lost while the process runs.
    seen: Option<i64>,
    first_seen: FirstSeen,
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
            first_seen: FirstSeen::new(),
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

    /// Take over what earlier runs recorded.
    fn recall(&mut self, now: i64, problems: &mut Vec<String>) {
        let recorded = read_state(&self.cfg.state_path).unwrap_or_else(|msg| {
            note(problems, msg);
            None
        });
        if let Some((seen, first_seen)) = recorded {
            self.seen = self.seen.max(Some(seen));
            for (id, at) in first_seen {
                self.remember(&id, at);
            }
        }
        // A time in the future would postpone a deletion without end.
        self.seen = self.seen.filter(|at| *at <= now);
        self.first_seen.retain(|_, at| *at <= now);
    }

    fn record(&self, seen: i64, problems: &mut Vec<String>) {
        if let Err(msg) = write_state(&self.cfg.state_path, seen, &self.first_seen) {
            note(problems, msg);
        }
    }

    /// Seconds since the fabric last answered. The first failure without any earlier
    /// answer starts the count, so a fabric that died before this watchdog was installed
    /// falls silent too.
    fn silence(&mut self, healthy: bool, now: i64, problems: &mut Vec<String>) -> u64 {
        let recorded = self.seen.filter(|_| !healthy);
        let seen = recorded.unwrap_or(now);
        self.seen = Some(seen);
        if recorded.is_none() {
            self.record(now, problems);
        }
        u64::try_from(now - seen).unwrap_or(0)
    }

    /// Keep the earliest time at which this machine is known to have existed.
    fn remember(&mut self, id: &str, at: i64) {
        if let Some(known) = self.first_seen.get_mut(id) {
            *known = at.min(*known);
        } else if self.first_seen.len() < MAX_SEEN {
            self.first_seen.insert(id.to_owned(), at);
        }
    }

    /// Remember since when each listed machine is known, until it is gone. Verda may
    /// stop reporting a creation time that it reported before.
    fn observe(&mut self, machines: &[Marked], now: i64, problems: &mut Vec<String>) {
        let before = self.first_seen.clone();
        self.first_seen
            .retain(|id, _| machines.iter().any(|m| m.id == *id));
        for m in machines {
            self.remember(&m.id, m.created.map_or(now, |at| at.min(now)));
        }
        if self.first_seen != before {
            self.record(self.seen.unwrap_or(now), problems);
        }
    }

    /// Check the fabric and every Verda machine once. `problems` in the summary names
    /// what this pass could not do; the next pass tries again.
    pub async fn pass(&mut self, now: DateTime<Utc>) -> Value {
        let now = now.timestamp();
        let mut problems = Vec::new();
        let healthy = self.fabric_healthy().await;
        self.recall(now, &mut problems);
        let silent_s = self.silence(healthy, now, &mut problems);
        let silent = !healthy && silent_s >= self.cfg.fabric_silence_s;
        let (mut checked, mut ignored, mut deleted) = (0, 0, Vec::new());
        match self.machines(now, &mut ignored, &mut problems).await {
            Err(msg) => problems.push(msg.into()),
            Ok(machines) => {
                checked = machines.len();
                self.observe(&machines, now, &mut problems);
                // Without a readable age, a machine counts as the oldest.
                let newest = (0..checked).max_by_key(|&i| machines[i].created);
                for (i, Marked { id, shown, created }) in machines.iter().enumerate() {
                    if created.is_none() {
                        problems.push(format!("cannot read the age of machine {shown}"));
                    }
                    // It is at least as old as this watchdog has known it.
                    let since = created.iter().chain(self.first_seen.get(id)).min();
                    let old = since.is_some_and(|at| {
                        u64::try_from(now - at).is_ok_and(|age| age >= self.cfg.max_age_s)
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
                    if self.control.verda_delete(id).await {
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

    /// The live machines that carry the marker.
    async fn machines(
        &self,
        now: i64,
        ignored: &mut usize,
        problems: &mut Vec<String>,
    ) -> Result<Vec<Marked>> {
        let (response, access) = self.control.verda_list().await.map_err(|e| e.message)?;
        // One odd record of someone else must not hide a machine of the fabric.
        let records: Vec<Machine> = response
            .json()
            .await
            .map_err(|_| "invalid active compute list")?;
        // Any record may name the machine that another one marks, so none is safe to delete.
        if records.iter().any(|m| m.ambiguous) {
            return Err("ambiguous active compute list");
        }
        let (ours, others): (Vec<_>, Vec<_>) = records
            .into_iter()
            .partition(|m| m.marked(&self.cfg.marker_prefix));
        *ignored = others.len();
        // An ID that is also listed without the marker may be a machine of someone else.
        let mut taken: HashSet<_> = others
            .iter()
            .filter_map(|m| Some(m.id()?.to_ascii_lowercase()))
            .collect();
        let mut marked = Vec::new();
        for m in ours.iter().filter(|m| !m.ended()) {
            let id = m.id().filter(|id| instance_id_valid(Kind::Verda, id));
            let Some(id) = id.filter(|id| taken.insert((*id).to_owned())) else {
                problems.push("a marked machine has an invalid record".into());
                continue;
            };
            let secret = access.appears_in(id);
            marked.push(Marked {
                id: id.to_owned(),
                shown: if secret { HIDDEN_ID } else { id }.to_owned(),
                created: m.created(now),
            });
        }
        Ok(marked)
    }
}

/// When each machine was created or first listed, whichever is earlier, in Unix seconds.
type FirstSeen = BTreeMap<String, i64>;

// Reading and writing the state file can fail for the same reason.
fn note(problems: &mut Vec<String>, msg: &str) {
    if !problems.iter().any(|p| p == msg) {
        problems.push(msg.into());
    }
}

/// The first line holds when the fabric last answered. Each other line holds a machine ID
/// and since when it is known. An older version wrote no line for a dated machine.
fn read_state(path: &Path) -> Result<Option<(i64, FirstSeen)>> {
    let Some(file) = private_file(path, FileUse::JournalCheck)? else {
        return Ok(None);
    };
    let mut text = String::new();
    file.take(MAX_STATE)
        .read_to_string(&mut text)
        .map_err(|_| "cannot read watchdog state")?;
    parse_state(&text)
        .map(Some)
        .ok_or("watchdog state was unreadable")
}

fn parse_state(text: &str) -> Option<(i64, FirstSeen)> {
    let mut lines = text.lines();
    let seen = lines.next()?.trim().parse().ok()?;
    let machine = |line: &str| {
        let (id, at) = line.split_once(' ')?;
        instance_id_valid(Kind::Verda, id).then_some((id.to_owned(), at.parse().ok()?))
    };
    Some((seen, lines.map(machine).collect::<Option<_>>()?))
}

// Replace the file in one step, so that a crash leaves the old or the new state.
fn write_state(path: &Path, seen: i64, first_seen: &FirstSeen) -> Result<()> {
    const FAILED: &str = "cannot write watchdog state";
    let (dir, name) = private_parent(path)?;
    let mut temporary = name.to_owned();
    temporary.push(format!(".{}.tmp", std::process::id()));
    let _ = unlinkat(&dir, &temporary, AtFlags::empty());
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut file = openat(&dir, &temporary, flags, Mode::RUSR | Mode::WUSR)
        .map(File::from)
        .map_err(|_| FAILED)?;
    let mut text = format!("{seen}\n");
    for (id, at) in first_seen {
        let _ = writeln!(text, "{id} {at}");
    }
    let written = file
        .write_all(text.as_bytes())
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
    cfg.validate()?;
    Ok(Watchdog::new(cfg)?.pass(Utc::now()).await)
}

/// Run a pass every `pollIntervalS` without end, and report each summary.
pub async fn watch(cfg: WatchdogConfig, mut report: impl FnMut(Value)) -> Result<()> {
    cfg.validate()?;
    let mut poll = tokio::time::interval(Duration::from_secs(cfg.poll_interval_s));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut watchdog = Watchdog::new(cfg)?;
    loop {
        poll.tick().await;
        report(watchdog.pass(Utc::now()).await);
    }
}
