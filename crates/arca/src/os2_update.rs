//! OS updates on a machine that runs Arca OS 2, which has no incus-osd: Arca finds and downloads a signed release, and the
//! OS's own root step ([`HELPER`]) checks it again and writes it to the slot that is not running.
//!
//! [`Os2Updates`] answers with the document incus-osd would, so [`crate::os_update`] proposes, approves and reports a step
//! the same way on both kinds of machine.
//!
//! A release is `update.json`, its raw Ed25519 signature `update.json.sig` and the files it names. `<source>/<origin>-<channel>/`
//! holds the newest metadata of a channel, and `<source>/<origin>-<version>/` a release with its files. `<origin>` is the
//! image's signed origin with its slashes as dashes, such as `arca-os2-tpm2-required`. GitHub serves its release assets this
//! way, and so does any static file server.
//!
//! The owner approves one release: its version and the SHA-256 of its `update.json`, which names every file with its own
//! digest. Exactly that release is fetched and handed to the root step, or nothing is.

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arca_incus::{IncusError, IncusOsUpdate, NamedRelease, NextBootVersion, ReleaseStep, Trouble};
use arca_metrics::sysupdate::{Systemd, SysupdateSource};
use arca_store::{Opened, Store, StoreError};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::config::{NodeConfig, OsUpdateConfig, check_os_update};
use crate::handlers::{Clock, OsUpdatePublished, now_ms};
use crate::self_update::{Fetch, Http, Stopped, run_for, sha256_file, signed_by};

/// The root step of an Arca OS 2 image. An image without it cannot be updated by Arca.
pub const HELPER: &str = "/usr/lib/arca-os2/os-update";
/// The result of the last look, in the state directory.
pub const RECORD_FILE: &str = "os-update-state.json";
/// The source and channel the owner chose with an approval, in the state directory. They replace the node config's.
pub const SOURCE_FILE: &str = "os-update-source.json";
/// Where a release is downloaded, in the state directory.
const DOWNLOADS: &str = "os-update";

/// A stand-in for the root step, in a scratch kernel of a build with debug assertions alone.
const TEST_HELPER_ENV: &str = "ARCA_TEST_OS_UPDATE";
/// How often a start on trial asks whether the trial is over.
pub const TRIAL_LOOK: Duration = Duration::from_secs(10);

const FIRST_LOOK: Duration = Duration::from_secs(120);
const STATUS_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_METADATA: usize = 1 << 20;
/// Room left on the state volume after a download.
const RESERVE: u64 = 512 << 20;
/// Tries in a row that bring no new byte before a download is given up.
const IDLE_TRIES: u32 = 3;
/// A newest release older than this may mean that updates no longer reach the machine.
const OLD_RELEASE_MS: u64 = 90 * 24 * 60 * 60 * 1000;

const CHECKING: &str = "Checking for OS updates";
const NOTHING_NEW: &str = "OS update check completed";
const FAILED: &str = "Failed to check for OS updates";
const NEVER_LOOKED: &str = "Automatic updates are off";

/// What the root step's `status` prints.
#[derive(Debug, Clone, Deserialize)]
struct Status {
    schema: u64,
    version: String,
    origin: String,
    /// The keys that may sign a release, each good on its own.
    keys: Vec<String>,
    trying: bool,
    #[serde(default)]
    tries_done: u64,
    pending: Option<String>,
    pending_digest: Option<String>,
    previous: Option<String>,
    /// The newest version that ever ran healthy here. Nothing older is installed again.
    confirmed: Option<String>,
    /// Newer versions that did not start or did not pass their trial.
    #[serde(default)]
    failed: Vec<Attempt>,
    /// Why nothing can be staged now, and what to do.
    blocked: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct Attempt {
    version: String,
    #[serde(default)]
    digest: String,
    #[serde(default)]
    reason: String,
}

impl Status {
    fn failure(&self, version: &str) -> Option<&Attempt> {
        self.failed.iter().find(|failed| failed.version == version)
    }

    /// Why the root step would refuse to stage `version`, if it would.
    fn refusal(&self, version: &str) -> Option<String> {
        if version <= self.version.as_str() {
            Some(format!(
                "the newest release this node knows is {version}, and it runs {}",
                self.version
            ))
        } else if self.pending.as_deref() == Some(version) {
            Some(format!("version {version} is already staged"))
        } else if self.confirmed.as_deref().is_some_and(|c| version < c) {
            Some(format!(
                "the source offers version {version}, which is older than {} that already ran on this node",
                self.confirmed.as_deref().unwrap_or_default()
            ))
        } else {
            None
        }
    }
}

#[derive(Debug, Deserialize)]
struct Release {
    format: String,
    version: String,
    origin: String,
    #[serde(default)]
    channels: Vec<String>,
    #[serde(default)]
    files: Vec<ReleaseFile>,
}

#[derive(Debug, Deserialize)]
struct ReleaseFile {
    architecture: String,
    component: String,
    filename: String,
    sha256: String,
    size: u64,
    #[serde(rename = "type")]
    kind: String,
}

impl ReleaseFile {
    /// The files the root step reads: the four parts of the operating system.
    fn is_part(&self) -> bool {
        self.architecture == "x86_64"
            && self.component == "os"
            && matches!(
                self.kind.as_str(),
                "update-efi" | "update-usr" | "update-usr-verity" | "update-usr-verity-signature"
            )
    }

    fn name(&self) -> &str {
        self.filename.rsplit('/').next().unwrap_or_default()
    }
}

/// A release whose signature was checked, with the exact signed bytes for the root step.
struct Signed {
    release: Release,
    raw: Vec<u8>,
    signature: Vec<u8>,
}

impl Signed {
    fn name(&self) -> NamedRelease {
        NamedRelease {
            version: self.release.version.clone(),
            digest: hex(&Sha256::digest(&self.raw)),
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// When a version was made, in epoch milliseconds: versions are `YYYYMMDDHHMM` in UTC.
fn made_at(version: &str) -> Option<u64> {
    let part = |range: std::ops::Range<usize>| version.get(range);
    arca_metrics::rfc3339_ms(&format!(
        "{}-{}-{}T{}:{}:00Z",
        part(0..4)?,
        part(4..6)?,
        part(6..8)?,
        part(8..10)?,
        part(10..12)?
    ))
}

/// Why a look or a step failed: one of the kinds `os_update` reports, and words for the log.
#[derive(Debug)]
struct Problem {
    kind: &'static str,
    words: String,
}

impl Problem {
    fn new(kind: &'static str, words: impl Into<String>) -> Self {
        Self {
            kind,
            words: words.into(),
        }
    }

    fn disk(error: &std::io::Error) -> Self {
        let kind = match error.kind() {
            std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded => "space",
            _ => "other",
        };
        Self::new(kind, format!("the download could not be stored: {error}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Look,
    Install { release: NamedRelease, retry: bool },
}

struct Inner {
    state_dir: PathBuf,
    config: OsUpdateConfig,
    helper: Vec<String>,
    clock: Clock,
    pause: Duration,
    /// When the step that runs now started.
    running: Mutex<Option<u64>>,
    published: Option<OsUpdatePublished>,
}

/// The updater of an Arca OS 2 machine. It never restarts the machine on its own and stages only an approved step.
#[derive(Clone)]
pub struct Os2Updates(Arc<Inner>);

impl Os2Updates {
    /// `None` on a machine without the root step.
    pub fn installed(cfg: &NodeConfig, published: Option<OsUpdatePublished>) -> Option<Self> {
        let stand_in = std::env::var(TEST_HELPER_ENV)
            .ok()
            .filter(|_| cfg!(debug_assertions) && cfg.kernel.scratch);
        let helper = match stand_in {
            Some(program) => vec![program],
            None if Path::new(HELPER).exists() => {
                ["/usr/bin/sudo", "-n", HELPER].map(String::from).to_vec()
            }
            None => return None,
        };
        Some(Self::new(
            &cfg.state_dir,
            cfg.os_update.clone(),
            helper,
            Arc::new(now_ms),
            published,
        ))
    }

    /// An updater that runs `helper` as the root step.
    pub fn new(
        state_dir: &Path,
        config: OsUpdateConfig,
        helper: Vec<String>,
        clock: Clock,
        published: Option<OsUpdatePublished>,
    ) -> Self {
        Self(Arc::new(Inner {
            state_dir: state_dir.to_path_buf(),
            config,
            helper,
            clock,
            pause: Duration::from_secs(5),
            running: Mutex::new(None),
            published,
        }))
    }

    /// Waits `pause` between two tries of a download that brought nothing.
    pub fn with_pause(mut self, pause: Duration) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.0) {
            inner.pause = pause;
        }
        self
    }

    /// Looks for a newer version now, on its own thread.
    pub fn look(&self) -> Result<(), IncusError> {
        self.start(Step::Look)
    }

    /// Looks for a newer version soon after start and then on the configured interval. It only looks.
    pub fn spawn_looks(&self) -> std::io::Result<()> {
        let updates = self.clone();
        std::thread::Builder::new()
            .name("arca-os-update".into())
            .spawn(move || {
                std::thread::sleep(FIRST_LOOK);
                loop {
                    // A step that runs now looks as well.
                    let _ = updates.look();
                    std::thread::sleep(Duration::from_secs(updates.0.config.check_every_seconds));
                }
            })
            .map(drop)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(&self.0.helper[0]);
        command.args(&self.0.helper[1..]).args(args);
        command
    }

    fn status(&self) -> Result<Status, Trouble> {
        let silent = |detail| Trouble {
            words: "the OS did not report its update state (other)".into(),
            detail,
        };
        let (ok, out, _) = run_for(&mut self.command(&["status"]), STATUS_TIMEOUT)
            .map_err(|words| silent(Some(words)))?;
        let answer: Value = serde_json::from_str(&out).unwrap_or(Value::Null);
        if let (Some("state"), Some(words)) = (answer["error"].as_str(), answer["message"].as_str())
        {
            return Err(Trouble {
                words: "the OS cannot tell its update state (state)".into(),
                detail: Some(words.into()),
            });
        }
        serde_json::from_value::<Status>(answer)
            .ok()
            .filter(|status| ok && status.schema == 1)
            .ok_or_else(|| silent(None))
    }

    fn record(&self) -> Value {
        fs::read(self.0.state_dir.join(RECORD_FILE))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or(Value::Null)
    }

    /// The source and channel in use: the owner's choice when there is one, or the node config's.
    fn config(&self) -> OsUpdateConfig {
        let mut config = self.0.config.clone();
        let chosen = fs::read(self.0.state_dir.join(SOURCE_FILE))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .unwrap_or(Value::Null);
        if let (Some(source), Some(channel)) =
            (chosen["source"].as_str(), chosen["channel"].as_str())
        {
            config.source = source.into();
            config.channel = channel.into();
            if check_os_update(&config).is_err() {
                return self.0.config.clone();
            }
        }
        config
    }

    /// Whether the running version still has to prove itself. A version that cannot say counts as one that does.
    pub fn on_trial(&self) -> bool {
        self.status().map_or(true, |status| status.trying)
    }

    fn running(&self) -> std::sync::MutexGuard<'_, Option<u64>> {
        self.0
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The update document incus-osd would serve for this machine, while the step that started at `started` runs.
    fn document(&self, started: Option<u64>) -> Result<Value, Trouble> {
        let status = self.status()?;
        let record = self.record();
        let config = self.config();
        let available = record["available_version"].as_str().unwrap_or_default();
        let newest = available.max(status.version.as_str());
        let release_old =
            made_at(newest).map(|made| (self.0.clock)().saturating_sub(made) > OLD_RELEASE_MS);
        let last_check = started.or_else(|| record["last_check"].as_u64());
        let result = match started {
            Some(_) => CHECKING,
            None => record["last_result"].as_str().unwrap_or(NEVER_LOOKED),
        };
        // `good_version` stays out: the running version is the good one, and a rollback compares it with the previous.
        let mut health = json!({
            "current_version": status.version,
            "pending_version": status.pending,
            "previous_version": status.previous,
            "last_result": "good",
        });
        if !status.failed.is_empty() {
            health["failed_versions"] = status
                .failed
                .iter()
                .map(|failed| (failed.version.clone(), json!("")))
                .collect::<serde_json::Map<_, _>>()
                .into();
        }
        // Another version in the inactive slot means that something worked since.
        if let Some(failed) = status.failed.last()
            && status.pending.is_none()
            && status.previous.is_none()
        {
            health["last_result"] = json!("rolled_back");
            health["last_reason"] = json!(failed.reason);
        }
        if status.trying {
            health["last_result"] = json!("baking");
            health["last_reason"] = json!("waiting for the bake time");
            health["bake"] = json!({
                "version": status.version,
                "previous": status.previous,
                "boots": status.tries_done,
            });
        }
        Ok(json!({
            "config": {
                "channel": config.channel,
                "check_frequency": format!("{}s", self.0.config.check_every_seconds),
                "auto_updates_off": true,
            },
            "state": {
                "status": result,
                "last_check": last_check.map(arca_runners::time::format_rfc3339),
                "last_error_kind": started.is_none().then(|| record["last_error_kind"].clone()),
                "available_version": available,
                "update_available": status.refusal(available).is_none()
                    && status.failure(available).is_none(),
                "release_old": release_old,
                "needs_reboot": status.pending.is_some(),
                "health": health,
            },
        }))
    }

    /// Runs a step on its own thread and records how it ended. One step runs at a time.
    fn start(&self, step: Step) -> Result<(), IncusError> {
        let started = (self.0.clock)();
        {
            let mut running = self.running();
            if running.is_some() {
                return Err(IncusError::Refused(
                    "another OS update step is running".into(),
                ));
            }
            *running = Some(started);
        }
        let updates = self.clone();
        let spawned = std::thread::Builder::new()
            .name("arca-os-update-step".into())
            .spawn(move || updates.finish(&step, started));
        if spawned.is_err() {
            *self.running() = None;
            return Err(IncusError::Refused(
                "the OS update step could not start".into(),
            ));
        }
        Ok(())
    }

    fn finish(&self, step: &Step, started: u64) {
        let mut available = self.available();
        let result = self.work(step, &mut available);
        let (words, kind) = match result {
            Ok(Some(version)) => (
                format!("Arca OS has been updated to version {version}"),
                None,
            ),
            Ok(None) => (NOTHING_NEW.to_string(), None),
            Err(problem) => {
                eprintln!("arca: the OS update did not complete: {}", problem.words);
                (FAILED.to_string(), Some(problem.kind))
            }
        };
        let record = json!({
            "channel": self.config().channel,
            "automatic": false,
            "last_check": started,
            "last_result": words,
            "last_error_kind": kind,
            "available_version": available.as_ref().map(|release| &release.version),
            "available_digest": available.as_ref().map(|release| &release.digest),
        });
        if let Err(error) = write_whole(&self.0.state_dir.join(RECORD_FILE), &record) {
            eprintln!("arca: the OS update result could not be stored: {error}");
        }
        // Published first: whoever sees that no step runs also sees how this one ended.
        if let Some(published) = &self.0.published
            && let Ok(document) = self.document(None)
            && let Ok(state) = crate::os_update::read_document(&document, (self.0.clock)())
        {
            published.publish_live(state);
        }
        *self.running() = None;
    }

    /// The newest signed release the last look found.
    fn available(&self) -> Option<NamedRelease> {
        let record = self.record();
        Some(NamedRelease {
            version: record["available_version"].as_str()?.into(),
            digest: record["available_digest"].as_str()?.into(),
        })
    }

    /// The version this step staged, if any. A look sets `available` to the newest signed release of the channel.
    fn work(
        &self,
        step: &Step,
        available: &mut Option<NamedRelease>,
    ) -> Result<Option<String>, Problem> {
        let status = self
            .status()
            .map_err(|trouble| Problem::new("other", trouble.told(true)))?;
        let config = self.config();
        let http = Http::new(&config.source).map_err(|words| Problem::new("other", words))?;
        let at = |name: &str| {
            format!(
                "{}/{}-{name}",
                config.source,
                status.origin.replace('/', "-")
            )
        };
        let Step::Install { release, retry } = step else {
            let look = |name: &str| self.signed(&http, &at(name), &status, &config.channel);
            let newest = match look(&config.channel) {
                // An image from before a change of the update key cannot check the newest release. The bridge is signed with
                // a key it knows, and brings the new one.
                Err(problem) if problem.kind == "signature" => {
                    match look(&format!("{}-bridge", config.channel)) {
                        Ok(Some(bridge)) if bridge.release.version > status.version => Some(bridge),
                        _ => return Err(problem),
                    }
                }
                newest => newest?,
            };
            *available = newest.map(|newest| newest.name());
            return Ok(None);
        };
        let from = at(&release.version);
        let signed = self
            .signed(&http, &from, &status, &config.channel)?
            .filter(|signed| signed.name() == *release)
            .ok_or_else(|| {
                Problem::new("trust", "the source no longer has the approved release")
            })?;
        let files = self.download(&http, &from, &signed)?;
        let verb = if *retry { "retry" } else { "stage" };
        let args = [verb, &release.version, &config.channel, &release.digest];
        self.hand_over(&args, &signed, &files)?;
        let _ = fs::remove_dir_all(self.0.state_dir.join(DOWNLOADS));
        Ok(Some(release.version.clone()))
    }

    /// The signed metadata at an address, or `None` when nothing was published there.
    fn signed(
        &self,
        http: &Http,
        at: &str,
        status: &Status,
        channel: &str,
    ) -> Result<Option<Signed>, Problem> {
        let fetch = |name: &str| match http.get(&format!("{at}/{name}"), MAX_METADATA) {
            Ok(body) => Ok(Some(body)),
            Err(Fetch::NotFound) => Ok(None),
            Err(Fetch::Failed(words)) => Err(Problem::new("network", words)),
        };
        let keys: Vec<[u8; 32]> = status
            .keys
            .iter()
            .filter_map(|key| STANDARD.decode(key).ok()?.try_into().ok())
            .collect();
        if keys.is_empty() {
            return Err(Problem::new("trust", "this image has no update key"));
        }
        let Some(raw) = fetch("update.json")? else {
            return Ok(None);
        };
        // Half a release is a fault of the source, not a key that this image does not know, so no bridge is looked for.
        let signature = fetch("update.json.sig")?.ok_or_else(|| {
            Problem::new(
                "network",
                format!(
                    "{at}/update.json.sig is missing: the source does not hold the whole release"
                ),
            )
        })?;
        if !signed_by(&keys, &raw, &signature) {
            return Err(Problem::new(
                "signature",
                "the release is not signed by a key this image trusts",
            ));
        }
        let release: Release = serde_json::from_slice(&raw)
            .map_err(|_| Problem::new("parse", "the release metadata cannot be read"))?;
        let plain = |text: &str| {
            text.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        };
        let version_ok =
            release.version.len() == 12 && release.version.bytes().all(|b| b.is_ascii_digit());
        if release.format != "1.0" || !version_ok || !release.files.iter().all(|f| plain(f.name()))
        {
            return Err(Problem::new("parse", "the release metadata cannot be used"));
        }
        if release.origin != status.origin {
            return Err(Problem::new(
                "trust",
                "the release is for another kind of image",
            ));
        }
        if !release.channels.iter().any(|named| named == channel) {
            return Err(Problem::new(
                "trust",
                format!("the release is not for the {channel} channel"),
            ));
        }
        Ok(Some(Signed {
            release,
            raw,
            signature,
        }))
    }

    /// Downloads the parts of `signed`, continuing what an earlier try left. Every file matches its signed size and digest.
    fn download(&self, http: &Http, from: &str, signed: &Signed) -> Result<Vec<PathBuf>, Problem> {
        let parts: Vec<&ReleaseFile> = signed
            .release
            .files
            .iter()
            .filter(|f| f.is_part())
            .collect();
        let all = self.0.state_dir.join(DOWNLOADS);
        let dir = all.join(&signed.release.version);
        // Only one release is kept, so failed downloads cannot fill the disk.
        for entry in fs::read_dir(&all).into_iter().flatten().flatten() {
            if entry.path() != dir {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|e| Problem::disk(&e))?;
        let have = |file: &ReleaseFile| fs::metadata(dir.join(file.name())).map_or(0, |m| m.len());
        let missing = parts
            .iter()
            .try_fold(0u64, |sum, file| {
                sum.checked_add(file.size.saturating_sub(have(file)))
            })
            .ok_or_else(|| Problem::new("parse", "the release names an impossible size"))?;
        let volume = rustix::fs::statvfs(&dir).map_err(|e| Problem::disk(&e.into()))?;
        let free = volume.f_bavail.saturating_mul(volume.f_frsize);
        if free < missing.saturating_add(RESERVE) {
            return Err(Problem::new(
                "space",
                format!(
                    "the update needs {} MiB more and {} MiB are free",
                    missing.saturating_add(RESERVE) >> 20,
                    free >> 20
                ),
            ));
        }
        parts
            .into_iter()
            .map(|file| {
                let path = dir.join(file.name());
                self.fetch_file(http, &format!("{from}/{}", file.name()), file, &path)?;
                Ok(path)
            })
            .collect()
    }

    fn fetch_file(
        &self,
        http: &Http,
        url: &str,
        file: &ReleaseFile,
        path: &Path,
    ) -> Result<(), Problem> {
        let mut out = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| Problem::disk(&e))?;
        let length = |out: &File| {
            out.metadata()
                .map(|m| m.len())
                .map_err(|e| Problem::disk(&e))
        };
        let mut idle = 0;
        loop {
            let had = length(&out)?;
            if had == file.size {
                break;
            }
            let error = match http.resume(url, &mut out, file.size) {
                Ok(()) => None,
                Err(Stopped::Disk(error)) => return Err(Problem::disk(&error)),
                Err(Stopped::Source(error)) => Some(error),
            };
            if length(&out)? > had {
                idle = 0;
                continue;
            }
            idle += 1;
            if idle == IDLE_TRIES {
                let words = error.map_or_else(|| format!("{url} sent nothing"), Fetch::words);
                return Err(Problem::new("network", words));
            }
            std::thread::sleep(self.0.pause);
        }
        let digest = sha256_file(path).map_err(|e| Problem::disk(&e))?;
        if !digest.eq_ignore_ascii_case(&file.sha256) {
            let _ = fs::remove_file(path);
            return Err(Problem::new(
                "signature",
                format!("{} does not match its signed digest", file.name()),
            ));
        }
        Ok(())
    }

    /// Streams the release to the root step, which trusts none of the checks above and repeats them on its own copy.
    fn hand_over(&self, args: &[&str], signed: &Signed, files: &[PathBuf]) -> Result<(), Problem> {
        let failed =
            |e: std::io::Error| Problem::new("other", format!("the OS update step failed: {e}"));
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(failed)?;
        if let Some(mut stdin) = child.stdin.take() {
            let length = u32::try_from(signed.raw.len()).unwrap_or(u32::MAX);
            let mut send = || -> std::io::Result<()> {
                stdin.write_all(&signed.signature)?;
                stdin.write_all(&length.to_be_bytes())?;
                stdin.write_all(&signed.raw)?;
                for file in files {
                    std::io::copy(&mut File::open(file)?, &mut stdin)?;
                }
                Ok(())
            };
            // A refusal closes the pipe early. The answer below says why.
            let _ = send();
        }
        let mut answer = String::new();
        if let Some(stdout) = child.stdout.take() {
            let _ = stdout.take(1 << 16).read_to_string(&mut answer);
        }
        if child.wait().map_err(failed)?.success() {
            return Ok(());
        }
        let answer: Value = serde_json::from_str(&answer).unwrap_or(Value::Null);
        let kind = match answer["error"].as_str() {
            Some("signature") => "signature",
            Some("space") => "space",
            Some("version") => "trust",
            Some("metadata" | "input") => "parse",
            _ => "other",
        };
        let words = answer["message"]
            .as_str()
            .unwrap_or("the OS update step gave no reason");
        Err(Problem::new(kind, words))
    }
}

impl IncusOsUpdate for Os2Updates {
    fn get_update(&self) -> Result<Value, IncusError> {
        let started = *self.running();
        self.document(started)
            .map_err(|trouble| IncusError::Decode(trouble.words))
    }

    fn trouble(&self) -> Option<Trouble> {
        self.status().err()
    }

    fn get_os(&self) -> Result<Value, IncusError> {
        Err(IncusError::Refused("Arca OS 2 serves one document".into()))
    }

    fn check_os_only(&self) -> Result<(), IncusError> {
        self.start(Step::Look)
    }

    fn retry_version(&self, _version: &str) -> Result<(), IncusError> {
        Err(IncusError::Refused("a retry names its release".into()))
    }

    /// Only the rollback goes by its place. The staged version is started by its name, with [`Self::apply`].
    fn reboot(&self, next: NextBootVersion) -> Result<(), IncusError> {
        let status = self
            .status()
            .map_err(|trouble| IncusError::Decode(trouble.words))?;
        match (next, status.previous) {
            (NextBootVersion::Oldest, Some(previous)) => self.restart("rollback", &previous),
            _ => Err(IncusError::Refused("no such version is installed".into())),
        }
    }

    fn release(
        &self,
        step: ReleaseStep,
        version: Option<&str>,
    ) -> Option<Result<NamedRelease, Trouble>> {
        let status = match self.status() {
            Ok(status) => status,
            Err(trouble) => return Some(Err(trouble)),
        };
        let named = |version: &str, digest: &str| NamedRelease {
            version: version.into(),
            digest: digest.into(),
        };
        // Nothing is approved without a name, so a look starts and the owner is asked again.
        let look = || {
            let _ = self.look();
            "this node knows no newer release yet and is looking now. Read os_update in a minute, and propose the step again"
                .to_string()
                .into()
        };
        let known = self.available();
        Some(match step {
            ReleaseStep::Reboot => match (&status.pending, &status.pending_digest) {
                (Some(version), Some(digest)) => Ok(named(version, digest)),
                _ => Err("no staged release is known here: stage it again"
                    .to_string()
                    .into()),
            },
            ReleaseStep::Stage | ReleaseStep::Retry if status.blocked.is_some() => Err(Trouble {
                words: "the OS takes no version now (state)".into(),
                detail: status.blocked,
            }),
            ReleaseStep::Retry => {
                let version = version.unwrap_or_default();
                known
                    .filter(|release| release.version == version)
                    .or_else(|| {
                        let failed = status.failure(version)?;
                        (!failed.digest.is_empty()).then(|| named(version, &failed.digest))
                    })
                    .ok_or_else(look)
            }
            ReleaseStep::Stage => match known {
                None => Err(look()),
                Some(release) => match status.refusal(&release.version) {
                    Some(words) => {
                        let _ = self.look();
                        Err(format!("{words}. It is looking for a newer one now").into())
                    }
                    None if status.failure(&release.version).is_some() => Err(format!(
                        "version {} failed on this node. Propose a retry of it, or wait for a newer release",
                        release.version
                    )
                    .into()),
                    None => Ok(release),
                },
            },
        })
    }

    fn apply(&self, step: ReleaseStep, release: &NamedRelease) -> Result<(), IncusError> {
        match step {
            ReleaseStep::Stage | ReleaseStep::Retry => self.start(Step::Install {
                release: release.clone(),
                retry: step == ReleaseStep::Retry,
            }),
            ReleaseStep::Reboot => self.restart("reboot", &release.version),
        }
    }

    fn follow(&self, source: Option<&str>, channel: Option<&str>) -> Result<(), IncusError> {
        let mut config = self.config();
        if let Some(source) = source {
            config.source = source.into();
        }
        if let Some(channel) = channel {
            config.channel = channel.into();
        }
        check_os_update(&config).map_err(|error| IncusError::Refused(error.to_string()))?;
        if self.running().is_some() {
            return Err(IncusError::Refused(
                "another OS update step is running".into(),
            ));
        }
        let chosen = json!({ "source": config.source, "channel": config.channel });
        write_whole(&self.0.state_dir.join(SOURCE_FILE), &chosen)
            .map_err(|_| IncusError::Refused("the choice could not be stored".into()))?;
        // What the earlier source offered is not an offer of this one.
        let _ = fs::remove_file(self.0.state_dir.join(RECORD_FILE));
        self.look()
    }
}

impl Os2Updates {
    /// The root step looks at the network first, for up to half a minute, so that the other version can be compared with it.
    fn restart(&self, verb: &str, version: &str) -> Result<(), IncusError> {
        match run_for(
            &mut self.command(&[verb, version]),
            Duration::from_secs(120),
        ) {
            Ok((true, _, _)) => Ok(()),
            Ok((false, out, _)) => {
                let answer: Value = serde_json::from_str(&out).unwrap_or(Value::Null);
                let words = match (answer["error"].as_str(), answer["message"].as_str()) {
                    (Some("state" | "busy"), Some(words)) => words,
                    _ => "the OS refused the restart",
                };
                Err(IncusError::Refused(words.into()))
            }
            Err(words) => Err(IncusError::Decode(words)),
        }
    }
}

impl SysupdateSource for Os2Updates {
    fn installed_versions(&self) -> Option<Value> {
        None
    }

    fn boot_status(&self) -> Option<String> {
        None
    }

    fn booted_version(&self) -> Option<String> {
        None
    }

    fn update_document(&self) -> Option<Value> {
        let started = *self.running();
        self.document(started).ok()
    }
}

/// What waits until the running OS version is confirmed. The version before starts again when this one fails, so nothing it
/// may not be able to read is written before: no migration of the store and no newer template. Decided once for a start, so
/// that its parts agree.
pub struct Trial {
    updates: Option<Os2Updates>,
    confirmed: Arc<AtomicBool>,
}

impl Trial {
    /// A machine without the root step has no trials.
    pub fn new(updates: Option<Os2Updates>) -> Self {
        let confirmed = Arc::new(AtomicBool::new(
            !updates.as_ref().is_some_and(Os2Updates::on_trial),
        ));
        Self { updates, confirmed }
    }

    /// Turns true when the trial is over, and is true from the start when there is none.
    pub fn confirmed(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.confirmed)
    }

    /// Opens the store. On Arca OS 2 its migrations always run in the open store after [`Self::confirmed`], so that one
    /// that fails never keeps Arca, the way to the next update, from starting.
    pub fn open_store(&self, state_dir: &Path, now_ms: u64) -> Result<Opened, StoreError> {
        match self.updates {
            Some(_) => Store::open_held(state_dir, now_ms),
            None => Store::open(state_dir, now_ms),
        }
    }

    /// Does `work` now, or on a thread as soon as the version is confirmed, which it asks for `every` so often. There it is
    /// tried until it succeeds. A process that ends before that leaves it to the next start, so `work` can run again.
    pub fn when_confirmed<E: std::fmt::Display>(
        &self,
        every: Duration,
        mut work: impl FnMut() -> Result<(), E> + Send + 'static,
    ) {
        let mut said = false;
        let mut done = move || match work() {
            Ok(()) => true,
            Err(error) => {
                if !std::mem::replace(&mut said, true) {
                    eprintln!("arca: work that waited for the OS version is not done: {error}");
                }
                false
            }
        };
        let waiting = self
            .updates
            .clone()
            .filter(|_| !self.confirmed.load(Ordering::SeqCst));
        let Some(updates) = waiting else {
            done();
            return;
        };
        eprintln!(
            "arca: this OS version is on trial: stored data keeps its form until it is confirmed"
        );
        let confirmed = self.confirmed();
        let spawned = std::thread::Builder::new()
            .name("arca-os-trial".into())
            .spawn(move || {
                while updates.on_trial() {
                    std::thread::sleep(every);
                }
                eprintln!("arca: this OS version is confirmed");
                confirmed.store(true, Ordering::SeqCst);
                while !done() {
                    std::thread::sleep(every);
                }
            });
        if let Err(error) = spawned {
            eprintln!("arca: the end of the trial is noticed at the next start only: {error}");
        }
    }
}

/// Where the sampler reads the update state of a machine without incus-osd.
pub fn native_source(cfg: &NodeConfig) -> Arc<dyn SysupdateSource> {
    match Os2Updates::installed(cfg, None) {
        Some(updates) => Arc::new(updates),
        None => Arc::new(Systemd),
    }
}

fn write_whole(path: &Path, value: &Value) -> std::io::Result<()> {
    let partial = path.with_extension("partial");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&partial)?;
    file.write_all(value.to_string().as_bytes())?;
    file.sync_all()?;
    fs::rename(&partial, path)
}
