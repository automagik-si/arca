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

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arca_incus::{IncusError, IncusOsUpdate, NextBootVersion};
use arca_metrics::sysupdate::{Systemd, SysupdateSource};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::config::{NodeConfig, OsUpdateConfig};
use crate::handlers::{Clock, OsUpdatePublished, now_ms};
use crate::self_update::{Fetch, Http, run_for, sha256_file, signed_by};

/// The root step of an Arca OS 2 image. An image without it cannot be updated by Arca.
pub const HELPER: &str = "/usr/lib/arca-os2/os-update";
/// The result of the last look, in the state directory.
pub const RECORD_FILE: &str = "os-update-state.json";
/// Where a release is downloaded, in the state directory.
const DOWNLOADS: &str = "os-update";

const FIRST_LOOK: Duration = Duration::from_secs(120);
const STATUS_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_METADATA: usize = 1 << 20;
/// Room left on the state volume after a download.
const RESERVE: u64 = 512 << 20;
/// Tries in a row that bring no new byte before a download is given up.
const IDLE_TRIES: u32 = 3;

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
    key: String,
    trying: bool,
    #[serde(default)]
    tries_done: u64,
    pending: Option<String>,
    previous: Option<String>,
    failed: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Release {
    format: String,
    version: String,
    origin: String,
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
        Self::new(
            "other",
            format!("the download could not be stored: {error}"),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Look,
    Stage,
    Retry(String),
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
        Path::new(HELPER).exists().then(|| {
            Self::new(
                &cfg.state_dir,
                cfg.os_update.clone(),
                ["/usr/bin/sudo", "-n", HELPER].map(String::from).to_vec(),
                Arc::new(now_ms),
                published,
            )
        })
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

    fn status(&self) -> Result<Status, String> {
        let (ok, out, _) = run_for(&mut self.command(&["status"]), STATUS_TIMEOUT)?;
        serde_json::from_str::<Status>(&out)
            .ok()
            .filter(|status| ok && status.schema == 1)
            .ok_or_else(|| "the OS did not report its update state".to_string())
    }

    fn record(&self) -> Value {
        fs::read(self.0.state_dir.join(RECORD_FILE))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or(Value::Null)
    }

    fn running(&self) -> std::sync::MutexGuard<'_, Option<u64>> {
        self.0
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The update document incus-osd would serve for this machine.
    fn document(&self) -> Result<Value, String> {
        let started = *self.running();
        let status = self.status()?;
        let record = self.record();
        let available = record["available_version"].as_str().unwrap_or_default();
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
        if let Some(failed) = &status.failed {
            health["failed_versions"] = json!({ failed: "" });
            health["last_result"] = json!("rolled_back");
            health["last_reason"] = json!("boot marked bad");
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
                "channel": self.0.config.channel,
                "check_frequency": format!("{}s", self.0.config.check_every_seconds),
                "auto_updates_off": true,
            },
            "state": {
                "status": result,
                "last_check": last_check.map(arca_runners::time::format_rfc3339),
                "last_error_kind": started.is_none().then(|| record["last_error_kind"].clone()),
                "available_version": available,
                "update_available": available > status.version.as_str()
                    && status.pending.as_deref() != Some(available),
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
        let mut available = self.record()["available_version"]
            .as_str()
            .map(str::to_string);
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
            "channel": self.0.config.channel,
            "automatic": false,
            "last_check": started,
            "last_result": words,
            "last_error_kind": kind,
            "available_version": available,
        });
        if let Err(error) = write_whole(&self.0.state_dir.join(RECORD_FILE), &record) {
            eprintln!("arca: the OS update result could not be stored: {error}");
        }
        *self.running() = None;
        if let Some(published) = &self.0.published
            && let Ok(state) = crate::os_update::read_live(self, (self.0.clock)())
        {
            published.publish_live(state);
        }
    }

    /// The version this step staged, if any. `available` becomes the newest signed version of the channel.
    fn work(&self, step: &Step, available: &mut Option<String>) -> Result<Option<String>, Problem> {
        let status = self
            .status()
            .map_err(|words| Problem::new("other", words))?;
        let http =
            Http::new(&self.0.config.source).map_err(|words| Problem::new("other", words))?;
        let channel = self.address(&status, &self.0.config.channel);
        let Some(newest) = self.signed(&http, &channel, &status)? else {
            *available = None;
            return Ok(None);
        };
        let version = newest.release.version.clone();
        *available = Some(version.clone());
        let failed = status.failed.as_deref() == Some(version.as_str());
        let wanted = match step {
            Step::Look => false,
            Step::Stage => !failed,
            // A version published after the failed one replaces it.
            Step::Retry(retried) => !failed || *retried == version,
        };
        if !wanted || version <= status.version || status.pending.as_deref() == Some(&version) {
            return Ok(None);
        }
        let files = self.download(&http, &status, &newest)?;
        self.hand_over(if failed { "retry" } else { "stage" }, &newest, &files)?;
        let _ = fs::remove_dir_all(self.0.state_dir.join(DOWNLOADS));
        Ok(Some(version))
    }

    fn address(&self, status: &Status, name: &str) -> String {
        format!(
            "{}/{}-{name}",
            self.0.config.source,
            status.origin.replace('/', "-")
        )
    }

    /// The signed metadata of a channel, or `None` when nothing was published for this kind of image.
    fn signed(&self, http: &Http, at: &str, status: &Status) -> Result<Option<Signed>, Problem> {
        let fetch = |name: &str| match http.get(&format!("{at}/{name}"), MAX_METADATA) {
            Ok(body) => Ok(Some(body)),
            Err(Fetch::NotFound) => Ok(None),
            Err(Fetch::Failed(words)) => Err(Problem::new("network", words)),
        };
        let key: [u8; 32] = STANDARD
            .decode(&status.key)
            .ok()
            .and_then(|key| key.try_into().ok())
            .ok_or_else(|| Problem::new("trust", "this image has no update key"))?;
        let Some(raw) = fetch("update.json")? else {
            return Ok(None);
        };
        let signature = fetch("update.json.sig")?
            .ok_or_else(|| Problem::new("signature", "the release has no signature"))?;
        if !signed_by(&[key], &raw, &signature) {
            return Err(Problem::new(
                "signature",
                "the release is not signed by the key in this image",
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
        Ok(Some(Signed {
            release,
            raw,
            signature,
        }))
    }

    /// Downloads the parts of `signed`, continuing what an earlier try left. Every file matches its signed size and digest.
    fn download(
        &self,
        http: &Http,
        status: &Status,
        signed: &Signed,
    ) -> Result<Vec<PathBuf>, Problem> {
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
                "other",
                format!(
                    "the update needs {} MiB more and {} MiB are free",
                    missing.saturating_add(RESERVE) >> 20,
                    free >> 20
                ),
            ));
        }
        let from = self.address(status, &signed.release.version);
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
            let error = http.resume(url, &mut out, file.size).err();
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
    fn hand_over(&self, verb: &str, signed: &Signed, files: &[PathBuf]) -> Result<(), Problem> {
        let failed =
            |e: std::io::Error| Problem::new("other", format!("the OS update step failed: {e}"));
        let mut child = self
            .command(&[verb, &signed.release.version])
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
        self.document().map_err(IncusError::Decode)
    }

    fn get_os(&self) -> Result<Value, IncusError> {
        Err(IncusError::Refused("Arca OS 2 serves one document".into()))
    }

    fn check_os_only(&self) -> Result<(), IncusError> {
        self.start(Step::Stage)
    }

    fn retry_version(&self, version: &str) -> Result<(), IncusError> {
        self.start(Step::Retry(version.to_string()))
    }

    fn reboot(&self, next: NextBootVersion) -> Result<(), IncusError> {
        let status = self.status().map_err(IncusError::Decode)?;
        let (verb, version) = match next {
            NextBootVersion::Newest => ("reboot", status.pending),
            NextBootVersion::Oldest => ("rollback", status.previous),
            NextBootVersion::Current => ("reboot", None),
        };
        let version =
            version.ok_or_else(|| IncusError::Refused("no such version is installed".into()))?;
        match run_for(
            &mut self.command(&[verb, &version]),
            Duration::from_secs(60),
        ) {
            Ok((true, _, _)) => Ok(()),
            Ok(_) => Err(IncusError::Refused("the OS refused the restart".into())),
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
        self.document().ok()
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
