//! GPU services: one OCI container with NVIDIA cards, run by `crun` under a systemd unit of its own.
//!
//! The service shares the host's kernel and NVIDIA driver. It is for the owner's own services only, which the caller
//! (Arca) enforces; what the helper enforces is that no request, image or CDI spec can get more than the config of
//! [`spec::config`] gives. It starts cold every time: there is no snapshot of a card's memory and no move.
//!
//! Everything a run makes lives in its unit: the mounts in the unit's mount namespace, the network link in the
//! container's. When the unit ends, however it ends, all of it is gone, and the unit outlives a restart of Arca.

pub mod cdi;
mod seccomp;
pub mod spec;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, Metadata};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::workload::{protected, provision, remove, staged};
use crate::{
    GUEST_MAC, POOL_USERS, Settings, Subnet, WorkloadImage, WorkloadImageFormat, capture, jail_uid,
    name_ok, number, pool_ok, pool_ranges, sh, start_lock, tap_name, volume_ok, volume_size,
};
use cdi::Cards;
use spec::{GpuCount, MAX_REQUEST, Request};

/// How many GPU services a pool holds at once.
pub const SLOTS: u32 = 4;
/// The users and groups of one service's user namespace.
pub const IDS: u32 = POOL_USERS / SLOTS;
/// Holds one folder per service that is running or was: in memory, so a request's secrets never reach a disk.
const RUNS: &str = "/run/arca-gpu";
const CRUN: &str = "/usr/bin/crun";
/// The oldest `crun` that may run a GPU service. Before 1.31 an image could turn the read-only remount of its root to
/// another mount and keep a root it can write to (CVE-2026-115521). Before 1.26 no service starts at all: the root was
/// made read-only before the `createContainer` hooks, so NVIDIA's could not write the driver's links
/// (containers/crun#1924).
const CRUN_NEEDED: (u32, u32) = (1, 31);
const DRIVER_CARDS: &str = "/proc/driver/nvidia/gpus";
/// The largest root image `gpu publish` takes: Arca's own limit for a GPU image, with room for the file system.
const MAX_IMAGE: u64 = 48 << 30;
/// What the copy of an image leaves free on the disk of the store. The volumes and roots of the microVMs grow there: a
/// disk that is full stops their writes.
const KEPT_FREE: u64 = 10 << 30;
/// The volumes of the GPU services, which the host mounts. No microVM's disk can be one of them, so only this helper
/// and the host's own kernel ever write what the host's kernel reads.
const VOLUMES: &[&str] = &[".gpu", "data"];
const MAX_LOG_LINES: u32 = 1000;
const MAX_LOG_BYTES: usize = 1 << 20;

/// The sub-commands of `arca-fc-helper gpu`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GpuCommand {
    /// What the node has and lacks for a GPU service, and its cards.
    Probe,
    /// Copies one unprivileged OCI build from stdin into the protected store, if it has this size and SHA-256.
    Publish {
        image: WorkloadImage,
        bytes: u64,
        sha256: String,
    },
    /// Deletes every published image that no service holds.
    Prune,
    /// Provisions the ext4 volume of a service, unless it is there.
    Volume {
        pool: String,
        name: String,
        bytes: u64,
    },
    VolumeRemove {
        pool: String,
        name: String,
    },
    /// Starts a service from the [`Request`] on stdin.
    Start {
        pool: String,
        name: String,
    },
    Stop {
        pool: String,
        name: String,
    },
    State {
        pool: String,
        name: String,
    },
    Logs {
        pool: String,
        name: String,
        lines: u32,
    },
    /// The pool's services with a unit or a folder left.
    List {
        pool: String,
    },
    /// The unit's own process: makes the mounts and becomes `crun`. Refused anywhere else.
    Run {
        pool: String,
        name: String,
    },
    /// `crun`'s `createRuntime` hook: links the container to its pool. Refused anywhere else.
    Net {
        pool: String,
        name: String,
    },
}

impl GpuCommand {
    /// Whether the command starts something, or prepares or asks for a start. Only those need root's setting: what runs
    /// can always be seen, stopped and removed.
    pub fn starts(&self) -> bool {
        match self {
            Self::Probe
            | Self::Publish { .. }
            | Self::Volume { .. }
            | Self::Start { .. }
            | Self::Run { .. }
            | Self::Net { .. } => true,
            Self::Stop { .. }
            | Self::State { .. }
            | Self::Logs { .. }
            | Self::List { .. }
            | Self::VolumeRemove { .. }
            | Self::Prune => false,
        }
    }

    pub(crate) fn parse(words: &[&str]) -> Result<Self, String> {
        let named =
            |pool: &str, name: &str| Ok::<_, String>((pool_ok(pool)?, name_ok(pool, name)?));
        Ok(match words {
            ["probe"] => Self::Probe,
            ["publish", image, bytes, sha256] => {
                let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
                if sha256.len() != 64 || !sha256.bytes().all(hex) {
                    return Err("invalid image digest".into());
                }
                let bytes = number(bytes, "image size")?;
                if !(1..=MAX_IMAGE).contains(&bytes) {
                    return Err("invalid image size".into());
                }
                Self::Publish {
                    image: WorkloadImage::parse(image)?,
                    bytes,
                    sha256: (*sha256).into(),
                }
            }
            ["prune"] => Self::Prune,
            ["volume", pool, name, bytes] => Self::Volume {
                pool: pool_ok(pool)?,
                name: volume_ok(name)?,
                bytes: volume_size(bytes)?,
            },
            ["volume-remove", pool, name] => Self::VolumeRemove {
                pool: pool_ok(pool)?,
                name: volume_ok(name)?,
            },
            ["list", pool] => Self::List {
                pool: pool_ok(pool)?,
            },
            ["logs", pool, name, lines] => {
                let (pool, name) = named(pool, name)?;
                let lines = number(lines, "number of lines")?;
                if !(1..=MAX_LOG_LINES).contains(&lines) {
                    return Err(format!("from 1 to {MAX_LOG_LINES} lines"));
                }
                Self::Logs { pool, name, lines }
            }
            [
                verb @ ("start" | "stop" | "state" | "run" | "net"),
                pool,
                name,
            ] => {
                let (pool, name) = named(pool, name)?;
                match *verb {
                    "start" => Self::Start { pool, name },
                    "stop" => Self::Stop { pool, name },
                    "state" => Self::State { pool, name },
                    "run" => Self::Run { pool, name },
                    _ => Self::Net { pool, name },
                }
            }
            _ => return Err("not a gpu command of this helper".into()),
        })
    }

    pub(crate) fn args(&self) -> Vec<String> {
        let named = |verb: &str, pool: &String, name: &String| {
            vec![verb.into(), pool.clone(), name.clone()]
        };
        let mut words = match self {
            Self::Probe => vec!["probe".into()],
            Self::Publish {
                image,
                bytes,
                sha256,
            } => vec![
                "publish".into(),
                image.name().into(),
                bytes.to_string(),
                sha256.clone(),
            ],
            Self::Prune => vec!["prune".into()],
            Self::Volume { pool, name, bytes } => {
                let mut words = named("volume", pool, name);
                words.push(bytes.to_string());
                words
            }
            Self::VolumeRemove { pool, name } => named("volume-remove", pool, name),
            Self::List { pool } => vec!["list".into(), pool.clone()],
            Self::Start { pool, name } => named("start", pool, name),
            Self::Stop { pool, name } => named("stop", pool, name),
            Self::State { pool, name } => named("state", pool, name),
            Self::Run { pool, name } => named("run", pool, name),
            Self::Net { pool, name } => named("net", pool, name),
            Self::Logs { pool, name, lines } => {
                let mut words = named("logs", pool, name);
                words.push(lines.to_string());
                words
            }
        };
        words.insert(0, "gpu".into());
        words
    }
}

/// A character device as its node says it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub path: String,
    pub major: u32,
    pub minor: u32,
    pub mode: u32,
}

impl Device {
    /// The minor of a card's own node, `/dev/nvidia<minor>`; `None` for a device every card shares.
    fn card(&self) -> Option<u32> {
        self.path
            .strip_prefix("/dev/nvidia")
            .filter(|number| cdi::card_number(number))
            .map(|_| self.minor)
    }
}

/// The host's files the helper reads. A test's host is a folder whose device nodes are text files.
pub struct Host {
    root: PathBuf,
    owner: u32,
    fake: bool,
}

impl Host {
    /// The host itself, always, when the helper is root. `ARCA_FC_HELPER_HOST_ROOT` names a test's folder only when it
    /// is not, as `ARCA_FC_HELPER_SETTINGS` does for the settings.
    pub fn current() -> Self {
        let root = std::env::var_os("ARCA_FC_HELPER_HOST_ROOT");
        Self::choose(rustix::process::geteuid().as_raw(), root)
    }

    fn choose(user: u32, root: Option<OsString>) -> Self {
        match root {
            Some(root) if user != 0 => Self {
                root: root.into(),
                owner: user,
                fake: true,
            },
            _ => Self {
                root: "/".into(),
                owner: 0,
                fake: false,
            },
        }
    }

    pub(crate) fn path(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    /// What is free on the disk of `folder`.
    fn free(&self, folder: &Path) -> Result<u64, String> {
        // A test says how full its disk is.
        if self.fake
            && let Ok(free) = self.read("/free")
        {
            return number(free.trim(), "free space");
        }
        let disk = rustix::fs::statvfs(folder)
            .map_err(|error| format!("{}: {error}", folder.display()))?;
        Ok(disk.f_bavail.saturating_mul(disk.f_frsize))
    }

    fn read(&self, path: &str) -> io::Result<String> {
        fs::read_to_string(self.path(path))
    }

    /// Refuses a file that anyone but root could have written.
    fn trusted_file(&self, path: &str, meta: &Metadata) -> Result<(), String> {
        if meta.is_file() && meta.uid() == self.owner && meta.mode() & 0o022 == 0 {
            Ok(())
        } else {
            Err(format!(
                "{path} must be a file of root's that nobody else may write"
            ))
        }
    }

    fn program(&self, path: &str, what: &str) -> Result<PathBuf, String> {
        let real = self.path(path);
        let meta = fs::metadata(&real).map_err(|_| format!("the node has no {what} ({path})"))?;
        self.trusted_file(path, &meta)?;
        if meta.mode() & 0o111 == 0 {
            return Err(format!("{path} is not a program"));
        }
        Ok(real)
    }

    /// Refuses a `crun` that is too old, or that does not say how old it is.
    fn crun(&self) -> Result<PathBuf, String> {
        let program = self.program(CRUN, "container runtime")?;
        // A test's program was written a moment ago: read by a shell, it cannot be "busy".
        let mut command = if self.fake {
            let mut shell = std::process::Command::new("/bin/sh");
            shell.arg(&program);
            shell
        } else {
            std::process::Command::new(&program)
        };
        let output = command
            .arg("--version")
            .env_clear()
            .stdin(Stdio::null())
            .output()
            .map_err(|error| format!("{CRUN}: {error}"))?;
        let text = String::from_utf8_lossy(&output.stdout);
        let (major, minor) = CRUN_NEEDED;
        match crun_version(&text) {
            Some(version) if version >= CRUN_NEEDED => Ok(program),
            Some((is, at)) => Err(format!(
                "crun {is}.{at} is too old: a GPU service needs {major}.{minor} or newer, because with an older one an image can keep a root it may write to, and before 1.26 no service starts"
            )),
            None => Err(format!(
                "{CRUN} does not say its version: a GPU service needs crun {major}.{minor} or newer"
            )),
        }
    }

    fn device(&self, path: &str) -> Result<Device, String> {
        use std::os::unix::fs::FileTypeExt as _;
        let at = self.path(path);
        let meta = fs::symlink_metadata(&at).map_err(|error| format!("{path}: {error}"))?;
        let not_one = || format!("{path} is not a character device");
        // Before anything is read: a link here could lead to a real device of the machine a test runs on.
        let (major, minor) = if self.fake {
            if !meta.is_file() {
                return Err(not_one());
            }
            let text = fs::read_to_string(&at).map_err(|error| format!("{path}: {error}"))?;
            text.strip_prefix("c ")
                .and_then(|numbers| numbers.trim().split_once(':'))
                .and_then(|(major, minor)| Some((major.parse().ok()?, minor.parse().ok()?)))
                .ok_or_else(not_one)?
        } else if meta.file_type().is_char_device() {
            (
                rustix::fs::major(meta.rdev()),
                rustix::fs::minor(meta.rdev()),
            )
        } else {
            return Err(not_one());
        };
        Ok(Device {
            path: path.into(),
            major,
            minor,
            mode: meta.mode() & 0o777,
        })
    }

    /// The device majors the NVIDIA driver holds, from `/proc/devices`.
    fn nvidia_majors(&self) -> Result<BTreeSet<u32>, String> {
        let text = self
            .read("/proc/devices")
            .map_err(|error| format!("/proc/devices: {error}"))?;
        Ok(text
            .lines()
            .take_while(|line| !line.starts_with("Block"))
            .filter_map(|line| line.trim().split_once(' '))
            .filter(|(_, name)| name.starts_with("nvidia"))
            .filter_map(|(major, _)| major.parse().ok())
            .collect())
    }

    fn chown(&self, path: &Path, uid: u32, gid: u32) -> Result<(), String> {
        if self.fake {
            Ok(())
        } else {
            crate::chown(path, uid, gid)
        }
    }
}

/// The version in the first line of `crun --version`, such as `crun version 1.26` or `crun version 1.27.1-dirty`.
fn crun_version(text: &str) -> Option<(u32, u32)> {
    let version = text.lines().next()?.strip_prefix("crun version ")?;
    let mut parts = version.split(|c: char| !c.is_ascii_digit());
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// A card as the driver lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Card {
    pub minor: u32,
    pub pci: String,
    pub uuid: String,
    pub model: String,
}

fn driver_cards(host: &Host) -> Result<Vec<Card>, String> {
    let none = "the node has no NVIDIA card with its driver loaded";
    let mut cards = Vec::new();
    for folder in fs::read_dir(host.path(DRIVER_CARDS)).map_err(|_| none)? {
        let pci = folder
            .map_err(|error| error.to_string())?
            .file_name()
            .to_string_lossy()
            .to_ascii_lowercase();
        let text = host
            .read(&format!("{DRIVER_CARDS}/{pci}/information"))
            .map_err(|error| format!("card {pci}: {error}"))?;
        let field = |name: &str| {
            text.lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(key, _)| key.trim() == name)
                .map(|(_, value)| value.trim().to_string())
        };
        cards.push(Card {
            minor: field("Device Minor")
                .and_then(|minor| minor.parse().ok())
                .ok_or_else(|| format!("card {pci} has no device minor"))?,
            uuid: field("GPU UUID").unwrap_or_default(),
            model: field("Model").unwrap_or_default(),
            pci,
        });
    }
    cards.sort_by_key(|card| card.minor);
    if cards.is_empty() {
        Err(none.into())
    } else {
        Ok(cards)
    }
}

/// What a start needs from the host.
struct Ready {
    spec: Cards,
    cards: Vec<Card>,
}

impl Ready {
    /// The parts, or everything that is missing, one reason each.
    fn check(host: &Host) -> Result<Self, Vec<String>> {
        let mut missing = Vec::new();
        let mut keep = |why: String| missing.push(why);
        let cards = driver_cards(host).map_err(&mut keep).ok();
        let crun = host.crun().map_err(&mut keep).ok();
        let hook = host
            .program(cdi::CDI_HOOK, "NVIDIA container hook")
            .map_err(&mut keep)
            .ok();
        let spec = Cards::read(host).map_err(&mut keep).ok();
        if let (Some(cards), Some(spec)) = (&cards, &spec)
            && !cards.iter().map(|card| card.minor).eq(spec.minors())
        {
            keep("the CDI spec does not list the cards the driver has now: write it again".into());
        }
        match (crun, hook, spec, cards) {
            (Some(_), Some(_), Some(spec), Some(cards)) if missing.is_empty() => {
                Ok(Self { spec, cards })
            }
            _ => Err(missing),
        }
    }
}

/// What a run holds, kept beside its config: root's alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Claim {
    pool: String,
    slot: u32,
    subnet: String,
    /// The host user the service's root is.
    first: u32,
    image: String,
    data: Option<String>,
    owner: (u32, u32),
    cards: Vec<Card>,
}

fn unit(name: &str) -> String {
    format!("arca-gpu-{name}.service")
}

fn bundle(host: &Host, name: &str) -> PathBuf {
    host.path(RUNS).join(name)
}

fn claims(host: &Host) -> Result<BTreeMap<String, Claim>, String> {
    let mut claims = BTreeMap::new();
    let folders = match fs::read_dir(host.path(RUNS)) {
        Ok(folders) => folders,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(claims),
        Err(error) => return Err(format!("{RUNS}: {error}")),
    };
    for folder in folders {
        let folder = folder.map_err(|error| error.to_string())?;
        let name = folder.file_name().to_string_lossy().into_owned();
        // A folder with no claim is a start that never got to its unit.
        match fs::read(folder.path().join("claim.json")) {
            Ok(text) => {
                let claim =
                    serde_json::from_slice(&text).map_err(|error| format!("{name}: {error}"))?;
                claims.insert(name, claim);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("{name}: {error}")),
        }
    }
    Ok(claims)
}

/// Whether the workspace ID `id` is a GPU service this host runs: its unit is named after its pool and that ID. A folder
/// whose claim is missing or cannot be read counts too.
pub(crate) fn is_service(host: &Host, id: &str) -> Result<bool, String> {
    let end = format!("-{}", id.strip_prefix("svc_").unwrap_or(id));
    let folders = match fs::read_dir(host.path(RUNS)) {
        Ok(folders) => folders,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(format!("{RUNS}: {error}")),
    };
    for folder in folders {
        let name = folder
            .map_err(|error| format!("{RUNS}: {error}"))?
            .file_name();
        if name.to_string_lossy().ends_with(&end) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The unit's own words for how it is.
#[derive(Debug, Default)]
struct Unit(BTreeMap<String, String>);

impl Unit {
    fn read(name: &str) -> Result<Self, String> {
        let text = capture(
            "systemctl",
            &[
                "show",
                &unit(name),
                "--property=LoadState,ActiveState,SubState,Result,ExecMainStatus,NRestarts",
            ],
        )?;
        Ok(Self(
            text.lines()
                .filter_map(|line| line.split_once('='))
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect(),
        ))
    }

    fn get(&self, key: &str) -> &str {
        self.0.get(key).map_or("", String::as_str)
    }

    fn loaded(&self) -> bool {
        self.get("LoadState") == "loaded"
    }

    /// Whether the unit holds its cards: also while it waits to be started again. An answer that cannot be read counts
    /// as holding them.
    fn live(&self) -> bool {
        !matches!(
            (self.get("LoadState"), self.get("ActiveState")),
            ("not-found", _) | (_, "inactive" | "failed")
        )
    }

    fn state(&self) -> UnitState {
        match (self.get("ActiveState"), self.get("SubState")) {
            ("active", _) => UnitState::Running,
            ("activating", "auto-restart") => UnitState::Restarting,
            ("activating", _) => UnitState::Starting,
            ("deactivating", _) => UnitState::Stopping,
            ("failed", _) => UnitState::Failed,
            _ => UnitState::Stopped,
        }
    }
}

/// How a service's unit is, in the answers of `gpu state` and `gpu list`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum UnitState {
    Running,
    /// Its program ended and systemd starts it again.
    Restarting,
    Starting,
    Stopping,
    Failed,
    Stopped,
}

/// The answer of `gpu state`, and one row of `gpu list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub name: String,
    pub state: UnitState,
    pub restarts: u32,
    /// The cards of its last start.
    pub cards: Vec<Card>,
    /// systemd's word for why a failed unit failed, and its program's exit code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<i32>,
}

/// The answer of `gpu probe`: every part a GPU service needs that is not there, and each card with its holder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Readiness {
    pub ready: bool,
    pub missing: Vec<String>,
    pub cards: Vec<HeldCard>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeldCard {
    #[serde(flatten)]
    pub card: Card,
    /// The service that holds it.
    pub held_by: Option<String>,
}

fn status(name: &str, claim: Option<&Claim>) -> Result<Status, String> {
    let unit = Unit::read(name)?;
    let state = unit.state();
    let failed = state == UnitState::Failed;
    Ok(Status {
        name: name.into(),
        state,
        restarts: unit.get("NRestarts").parse().unwrap_or(0),
        cards: claim.map(|claim| claim.cards.clone()).unwrap_or_default(),
        result: failed.then(|| unit.get("Result").into()),
        exit: unit.get("ExecMainStatus").parse().ok().filter(|_| failed),
    })
}

/// Picks the cards of a start. A card is held by the service in `taken`, or by another program (`busy`).
pub fn choose(
    cards: &[Card],
    count: GpuCount,
    taken: &BTreeMap<u32, String>,
    busy: &[String],
) -> Result<Vec<Card>, String> {
    let holder = |card: &Card| {
        taken
            .get(&card.minor)
            .map(|name| format!("service {name}"))
            .or_else(|| {
                busy.iter()
                    .any(|pci| pci.eq_ignore_ascii_case(&card.pci))
                    .then(|| "another program".to_string())
            })
    };
    let free: Vec<_> = cards
        .iter()
        .filter(|card| holder(card).is_none())
        .cloned()
        .collect();
    let needed = match count {
        GpuCount::All => cards.len(),
        GpuCount::Count(count) => count.into(),
    };
    if needed > cards.len() {
        return Err(format!(
            "the service needs {needed} NVIDIA cards and the node has {}",
            cards.len()
        ));
    }
    if free.len() < needed {
        let held: Vec<_> = cards
            .iter()
            .filter_map(|card| Some(format!("card {} is held by {}", card.minor, holder(card)?)))
            .collect();
        return Err(format!(
            "the service needs {needed} NVIDIA cards and {} are free: {}",
            free.len(),
            held.join(", ")
        ));
    }
    Ok(free.into_iter().take(needed).collect())
}

fn images(settings: &Settings) -> PathBuf {
    settings.store.join(".gpu").join("images")
}

/// The image store, made if `make`, and in either case root's alone to write.
fn image_store(settings: &Settings, make: bool) -> Result<PathBuf, String> {
    let store = images(settings);
    for folder in [store.parent().unwrap_or(&store), &store] {
        if make {
            match fs::DirBuilder::new().mode(0o700).create(folder) {
                Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
                    return Err(format!("{}: {error}", folder.display()));
                }
                _ => {}
            }
        }
        protected(folder)?;
    }
    Ok(store)
}

/// The name of a copy under way: the image's, and the process that writes it.
fn part(image: &str, process: u32) -> String {
    format!(".{image}.{process}.part")
}

/// Whether `name` is a copy whose process is gone: it was killed, and nobody will finish or delete the file.
fn abandoned(name: &str) -> bool {
    name.strip_prefix('.')
        .and_then(|name| name.strip_suffix(".part"))
        .and_then(|name| name.rsplit_once('.'))
        .filter(|(image, _)| WorkloadImage::parse(image).is_ok())
        .and_then(|(_, process)| rustix::process::Pid::from_raw(process.parse().ok()?))
        .is_some_and(|process| {
            rustix::process::test_kill_process(process) == Err(rustix::io::Errno::SRCH)
        })
}

/// Deletes the files of the store that `stale` names. The caller holds the lock.
fn sweep(store: &Path, stale: impl Fn(&str) -> bool) -> Result<(), String> {
    for file in fs::read_dir(store).map_err(|error| error.to_string())? {
        let file = file.map_err(|error| error.to_string())?;
        let name = file.file_name().to_string_lossy().into_owned();
        if stale(&name) {
            fs::remove_file(file.path()).map_err(|error| format!("{name}: {error}"))?;
        }
    }
    Ok(())
}

/// Refuses `more` bytes that would not leave [`KEPT_FREE`] of what is `free`.
fn room(free: u64, more: u64) -> Result<(), String> {
    if free >= more.saturating_add(KEPT_FREE) {
        return Ok(());
    }
    let mib = |bytes: u64| bytes.div_ceil(1 << 20);
    Err(format!(
        "the disk of the images and volumes has {} MiB free: the image needs {} MiB more, and {} GiB stay free for the volumes that grow there",
        free >> 20,
        mib(more),
        KEPT_FREE >> 30
    ))
}

/// Copies an image of exactly `bytes` with this SHA-256. `room` is asked before each part for what is still to come:
/// another copy, or a volume, may fill the same disk meanwhile.
fn copy_image(
    mut from: impl io::Read,
    to: &mut impl io::Write,
    bytes: u64,
    sha256: &str,
    room: impl Fn(u64) -> Result<(), String>,
) -> Result<(), String> {
    let mut hash = Sha256::new();
    let mut part = vec![0; 1 << 20];
    let mut left = bytes;
    for turn in 0_u32.. {
        if turn.is_multiple_of(64) {
            room(left)?;
        }
        let read = from.read(&mut part).map_err(|error| error.to_string())?;
        if read == 0 {
            break;
        }
        left = left
            .checked_sub(read as u64)
            .ok_or("the image is larger than it was said to be")?;
        hash.update(&part[..read]);
        to.write_all(&part[..read])
            .map_err(|error| error.to_string())?;
    }
    if left > 0 {
        return Err("the image is not whole".into());
    }
    let is: String = hash
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if is == sha256 {
        Ok(())
    } else {
        Err("the image is not the one that was built".into())
    }
}

fn publish(
    settings: &Settings,
    host: &Host,
    image: &WorkloadImage,
    bytes: u64,
    sha256: &str,
) -> Result<String, String> {
    let store = {
        let _lock = start_lock(settings)?;
        let store = image_store(settings, true)?;
        // Before this copy takes its own room on the disk.
        sweep(&store, abandoned)?;
        store
    };
    let path = store.join(image.name());
    if fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file() && meta.len() != 0) {
        return Ok(String::new());
    }
    // A model server's image takes minutes to copy: not under the lock every microVM start needs. The temporary name is
    // this process's own.
    let temporary = store.join(part(image.name(), std::process::id()));
    staged(&temporary, &path, |file| {
        let room = |more| room(host.free(&store)?, more);
        copy_image(io::stdin().lock(), &mut &*file, bytes, sha256, room)
    })
}

fn prune(settings: &Settings, host: &Host) -> Result<String, String> {
    let _lock = start_lock(settings)?;
    if !images(settings).exists() {
        return Ok(String::new());
    }
    let store = image_store(settings, false)?;
    let used: BTreeSet<String> = claims(host)?
        .into_values()
        .map(|claim| claim.image)
        .collect();
    sweep(&store, |name| {
        abandoned(name) || (WorkloadImage::parse(name).is_ok() && !used.contains(name))
    })?;
    Ok(String::new())
}

fn write_new(path: &Path, mode: u32, bytes: &[u8]) -> Result<(), String> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .and_then(|mut file| file.write_all(bytes))
        .map_err(|error| format!("{}: {error}", path.display()))
}

fn start(settings: &Settings, host: &Host, pool: &str, name: &str) -> Result<String, String> {
    let mut text = String::new();
    io::stdin()
        .lock()
        .take(MAX_REQUEST + 1)
        .read_to_string(&mut text)
        .map_err(|error| format!("the request: {error}"))?;
    if text.len() as u64 > MAX_REQUEST {
        return Err("the request is too large".into());
    }
    let request: Request =
        serde_json::from_str(&text).map_err(|error| format!("the request: {error}"))?;
    let (image, subnet) = request.check()?;
    let ready = Ready::check(host).map_err(|missing| missing.join("; "))?;
    let _lock = start_lock(settings)?;
    if pool_ranges(settings)?.get(pool) != Some(&Some(request.users)) {
        return Err(format!(
            "pool {pool} does not hold UID range {}",
            request.users
        ));
    }
    let stored = image_store(settings, false)?.join(image.name());
    if !fs::symlink_metadata(&stored).is_ok_and(|meta| meta.is_file() && meta.len() != 0) {
        return Err("the image is not published".into());
    }
    if let Some(data) = &request.data {
        let volume = volume(settings, pool, &data.file);
        if !fs::symlink_metadata(&volume).is_ok_and(|meta| meta.is_file() && meta.nlink() == 1) {
            return Err("the data volume is missing".into());
        }
    }
    if Unit::read(name)?.live() {
        return Err("the service is already running".into());
    }
    let mut taken = BTreeMap::new();
    for (other, claim) in claims(host)? {
        if other != name && Unit::read(&other)?.live() {
            if claim.pool == pool && claim.slot == request.slot {
                return Err(format!("service {other} holds slot {}", request.slot));
            }
            if claim.data.is_some()
                && claim.pool == pool
                && claim.data.as_ref() == request.data.as_ref().map(|data| &data.file)
            {
                return Err(format!("service {other} holds the data volume"));
            }
            taken.extend(claim.cards.iter().map(|card| (card.minor, other.clone())));
        }
    }
    let cards = choose(&ready.cards, request.cards, &taken, &request.busy)?;
    let minors: Vec<_> = cards.iter().map(|card| card.minor).collect();
    let edits = ready.spec.edits(&minors)?;
    let claim = Claim {
        pool: pool.into(),
        slot: request.slot,
        subnet: subnet.to_string(),
        first: jail_uid(settings, request.users, request.slot * IDS),
        image: image.name().into(),
        data: request.data.as_ref().map(|data| data.file.clone()),
        owner: (request.uid, request.gid),
        cards,
    };
    let bundle = bundle(host, name);
    clear(&bundle)?;
    let started = lay_out(host, &bundle, name, &request, &edits, &claim)
        .and_then(|()| start_unit(name, &request, &edits, &claim));
    if let Err(why) = started {
        let _ = sh("systemctl", &["reset-failed", &unit(name)]);
        let _ = clear(&bundle);
        return Err(why);
    }
    Ok(json!(status(name, Some(&claim))?).to_string())
}

fn volume(settings: &Settings, pool: &str, file: &str) -> PathBuf {
    let mut path = settings.store.clone();
    path.extend(VOLUMES);
    path.join(pool).join(file)
}

fn clear(bundle: &Path) -> Result<(), String> {
    match fs::remove_dir_all(bundle) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            Err(format!("{}: {error}", bundle.display()))
        }
        _ => Ok(()),
    }
}

/// The folder a run starts from. The NVIDIA hooks read `config.json` as the service's root, so that user's group may;
/// nobody else may enter the folder.
fn lay_out(
    host: &Host,
    bundle: &Path,
    name: &str,
    request: &Request,
    edits: &cdi::Edits,
    claim: &Claim,
) -> Result<(), String> {
    let made = |path: &Path, mode: u32| {
        fs::DirBuilder::new()
            .mode(mode)
            .create(path)
            .map_err(|error| format!("{}: {error}", path.display()))
    };
    let runs = host.path(RUNS);
    if !runs.is_dir() {
        made(&runs, 0o711)?;
    }
    protected(&runs)?;
    made(bundle, 0o750)?;
    host.chown(bundle, 0, claim.first)?;
    for folder in ["image", "layer", "rootfs", "data"] {
        made(&bundle.join(folder), 0o755)?;
    }
    let subnet = Subnet::parse(&claim.subnet)?;
    let resolvers: String = request
        .dns
        .iter()
        .map(|ip| format!("nameserver {ip}\n"))
        .collect();
    write_new(&bundle.join("resolv.conf"), 0o644, resolvers.as_bytes())?;
    let hosts = format!(
        "127.0.0.1 localhost\n{} gpu-service\n",
        subnet.guest(claim.slot)
    );
    write_new(&bundle.join("hosts"), 0o644, hosts.as_bytes())?;
    let own = own_program()?;
    let hook: Vec<String> = std::iter::once(own)
        .chain(
            GpuCommand::Net {
                pool: claim.pool.clone(),
                name: name.into(),
            }
            .args(),
        )
        .collect();
    let config = spec::config(request, edits, bundle, claim.first, &hook).to_string();
    let config_path = bundle.join("config.json");
    write_new(&config_path, 0o640, config.as_bytes())?;
    host.chown(&config_path, 0, claim.first)?;
    let claim = serde_json::to_vec(claim).map_err(|error| error.to_string())?;
    // Last: a folder with a claim is a whole one.
    write_new(&bundle.join("claim.json"), 0o600, &claim)
}

fn own_program() -> Result<String, String> {
    std::env::current_exe()
        .ok()
        .and_then(|path| path.to_str().map(String::from))
        .ok_or_else(|| "the helper's own path is unknown".into())
}

fn start_unit(
    name: &str,
    request: &Request,
    edits: &cdi::Edits,
    claim: &Claim,
) -> Result<(), String> {
    // The unit's device rule names the loop driver, which must be there when the unit starts.
    sh("modprobe", &["loop"])?;
    let _ = sh("systemctl", &["reset-failed", &unit(name)]);
    let mut properties: Vec<String> = [
        "PrivateMounts=yes",
        "KillMode=mixed",
        "TimeoutStopSec=30",
        "UMask=0022",
        "MemorySwapMax=0",
        "OOMPolicy=stop",
        "TasksMax=16384",
        "LimitNOFILE=1048576",
        "LimitCORE=0",
        // A service is meant to run until it is stopped. A server killed under a wrapper script ends its unit with
        // success, so how the program ended says nothing.
        "Restart=always",
        "RestartSec=5",
        "StartLimitIntervalSec=600",
        "StartLimitBurst=5",
        // The cards of the service and the loop devices of its image and volume, for the whole unit: a second wall
        // behind the container's own `/dev`.
        "DevicePolicy=closed",
        "DeviceAllow=/dev/loop-control rw",
        "DeviceAllow=block-loop rw",
    ]
    .map(String::from)
    .to_vec();
    properties.push(format!("MemoryMax={}", request.memory_bytes));
    properties.push(format!("CPUQuota={}%", request.cpus * 100));
    properties.extend(
        edits
            .devices
            .iter()
            .map(|device| format!("DeviceAllow={} rw", device.path)),
    );
    let unit = unit(name);
    let mut args = vec![
        "--quiet".to_string(),
        format!("--unit={unit}"),
        "--service-type=exec".into(),
        "--description=Arca GPU service".into(),
    ];
    args.extend(
        properties
            .iter()
            .map(|property| format!("--property={property}")),
    );
    args.push("--".into());
    args.push(own_program()?);
    args.extend(
        GpuCommand::Run {
            pool: claim.pool.clone(),
            name: name.into(),
        }
        .args(),
    );
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    sh("systemd-run", &args)
}

/// Refuses a process that is not in the service's own unit: `run` mounts and `net` enters a namespace, and neither may
/// happen to the host because someone called them by hand.
fn in_unit(host: &Host, name: &str, process: &str) -> Result<(), String> {
    let text = host
        .read(&format!("/proc/{process}/cgroup"))
        .unwrap_or_default();
    let inside = text
        .lines()
        .filter_map(|line| line.strip_prefix("0::"))
        .any(|group| group.split('/').any(|part| part == unit(name)));
    if inside {
        Ok(())
    } else {
        Err("this step runs only inside the service's own unit".into())
    }
}

fn claim_of(host: &Host, pool: &str, name: &str) -> Result<Claim, String> {
    claims(host)?
        .remove(name)
        .filter(|claim| claim.pool == pool)
        .ok_or_else(|| format!("{name} has no claim in pool {pool}"))
}

/// Makes the service's file systems in the unit's own mount namespace and becomes `crun`.
fn run(settings: &Settings, host: &Host, pool: &str, name: &str) -> Result<String, String> {
    in_unit(host, name, "self")?;
    let namespace = |process: &str| fs::read_link(host.path(&format!("/proc/{process}/ns/mnt")));
    if namespace("self")
        .ok()
        .is_none_or(|own| namespace("1").ok() == Some(own))
    {
        return Err("the unit has no mount namespace of its own".into());
    }
    let claim = claim_of(host, pool, name)?;
    // Again: systemd starts the unit anew when its program ends, and the file may be another one since.
    let crun = host.crun()?;
    let bundle = bundle(host, name);
    let at = |folder: &str| bundle.join(folder).display().to_string();
    // On disk a file keeps the user it has in the image or in the service; in the mount it is that user of the
    // service's range, so neither ever belongs to a user of the host.
    let ids = format!("X-mount.idmap=b:0:{}:{IDS}", claim.first);
    let image = WorkloadImage::parse(&claim.image)?;
    let kind = match image.format() {
        WorkloadImageFormat::Erofs => "erofs",
        WorkloadImageFormat::Squashfs => "squashfs",
    };
    let file = image_store(settings, false)?
        .join(image.name())
        .display()
        .to_string();
    sh(
        "mount",
        &[
            "-t",
            kind,
            "-o",
            &format!("loop,ro,nodev,nosuid,{ids}"),
            &file,
            &at("image"),
        ],
    )?;
    // The container's root is read-only. Its mount points and the driver's links are made in this small layer first.
    sh(
        "mount",
        &[
            "-t",
            "tmpfs",
            "-o",
            "size=64m,mode=0700,nodev,nosuid",
            "tmpfs",
            &at("layer"),
        ],
    )?;
    for folder in ["layer/upper", "layer/work"] {
        fs::DirBuilder::new()
            .mode(0o755)
            .create(bundle.join(folder))
            .map_err(|error| format!("{folder}: {error}"))?;
    }
    host.chown(&bundle.join("layer/upper"), claim.first, claim.first)?;
    let layers = format!(
        "lowerdir={},upperdir={},workdir={},nodev,nosuid",
        at("image"),
        at("layer/upper"),
        at("layer/work")
    );
    sh(
        "mount",
        &["-t", "overlay", "-o", &layers, "overlay", &at("rootfs")],
    )?;
    if let Some(data) = &claim.data {
        let file = volume(settings, pool, data).display().to_string();
        sh(
            "mount",
            &[
                "-t",
                "ext4",
                "-o",
                &format!("loop,rw,nodev,nosuid,{ids}"),
                &file,
                &at("data"),
            ],
        )?;
        let (uid, gid) = claim.owner;
        host.chown(&bundle.join("data"), claim.first + uid, claim.first + gid)?;
    }
    // A run that was killed leaves crun's own record of it, which would refuse the next one.
    let record = bundle.join("crun");
    clear(&record)?;
    let error = std::process::Command::new(crun)
        .arg("--root")
        .arg(&record)
        .args(["--cgroup-manager=disabled", "run", "--bundle"])
        .arg(&bundle)
        .arg(name)
        .stdin(Stdio::null())
        .exec();
    Err(format!("{CRUN}: {error}"))
}

/// Gives the container its one network card: the far end of a link whose near end is the pool slot's, so the pool's
/// nftables rules hold it as they hold a microVM's tap.
fn net(host: &Host, pool: &str, name: &str) -> Result<String, String> {
    in_unit(host, name, "self")?;
    let mut text = String::new();
    io::stdin()
        .lock()
        .take(64 << 10)
        .read_to_string(&mut text)
        .map_err(|error| format!("the container's state: {error}"))?;
    let state: Value =
        serde_json::from_str(&text).map_err(|error| format!("the container's state: {error}"))?;
    let pid = state["pid"]
        .as_u64()
        .filter(|pid| *pid > 1)
        .ok_or("the container's state names no process")?
        .to_string();
    in_unit(host, name, &pid)?;
    let claim = claim_of(host, pool, name)?;
    let subnet = Subnet::parse(&claim.subnet)?;
    let link = tap_name(pool, claim.slot);
    let near = format!("{}/30", subnet.gateway(claim.slot));
    let far = format!("{}/30", subnet.guest(claim.slot));
    let gateway = subnet.gateway(claim.slot).to_string();
    let _ = sh("ip", &["link", "del", &link]);
    sh(
        "ip",
        &[
            "link", "add", &link, "type", "veth", "peer", "name", "eth0", "address", GUEST_MAC,
            "netns", &pid,
        ],
    )?;
    let _ = fs::write(
        host.path(&format!("/proc/sys/net/ipv6/conf/{link}/disable_ipv6")),
        "1",
    );
    sh("ip", &["addr", "add", &near, "dev", &link])?;
    sh("ip", &["link", "set", &link, "up"])?;
    let inside = |words: &[&str]| {
        let mut args = vec!["-t", pid.as_str(), "-n", "ip"];
        args.extend(words);
        sh("nsenter", &args)
    };
    inside(&["addr", "add", &far, "dev", "eth0"])?;
    inside(&["link", "set", "lo", "up"])?;
    inside(&["link", "set", "eth0", "up"])?;
    inside(&["route", "add", "default", "via", &gateway])?;
    Ok(String::new())
}

fn stop(settings: &Settings, host: &Host, name: &str) -> Result<String, String> {
    // Not under the lock: a service may take its whole stop time to end, and every microVM start needs the lock.
    if Unit::read(name)?.loaded() {
        sh("systemctl", &["stop", &unit(name)])?;
    }
    let _lock = start_lock(settings)?;
    if Unit::read(name)?.live() {
        return Err("the service is still running".into());
    }
    let _ = sh("systemctl", &["reset-failed", &unit(name)]);
    clear(&bundle(host, name))?;
    Ok(String::new())
}

/// Stops the services of every pool that is not in `pools`, before its network is taken down. The answer is each one
/// that did not stop: its pool, and why.
pub(crate) fn retire(
    settings: &Settings,
    host: &Host,
    pools: &[String],
) -> Result<Vec<(String, String)>, String> {
    let gone = claims(host)?
        .into_iter()
        .filter(|(_, claim)| !pools.contains(&claim.pool));
    Ok(gone
        .filter_map(|(name, claim)| {
            let why = stop(settings, host, &name).err()?;
            Some((claim.pool, format!("{name}: {why}")))
        })
        .collect())
}

fn probe(host: &Host) -> Result<Readiness, String> {
    let held = claims(host)?;
    let mut holders = BTreeMap::new();
    for (name, claim) in &held {
        if Unit::read(name)?.live() {
            holders.extend(claim.cards.iter().map(|card| (card.minor, name.clone())));
        }
    }
    let missing = Ready::check(host).err().unwrap_or_default();
    let cards = driver_cards(host)
        .unwrap_or_default()
        .into_iter()
        .map(|card| HeldCard {
            held_by: holders.get(&card.minor).cloned(),
            card,
        })
        .collect();
    Ok(Readiness {
        ready: missing.is_empty(),
        missing,
        cards,
    })
}

/// What every command that [starts](GpuCommand::starts) something answers while root has not turned GPU services on.
pub const OFF: &str = r#"root has not turned GPU services on for this machine: /etc/arca/firecracker.json needs "gpuServices": true"#;

pub(crate) fn execute(settings: &Settings, command: &GpuCommand) -> Result<String, String> {
    if command.starts() && !settings.gpu_services {
        return Err(OFF.into());
    }
    let host = Host::current();
    match command {
        GpuCommand::Probe => Ok(json!(probe(&host)?).to_string()),
        GpuCommand::Publish {
            image,
            bytes,
            sha256,
        } => publish(settings, &host, image, *bytes, sha256),
        GpuCommand::Prune => prune(settings, &host),
        GpuCommand::Volume { pool, name, bytes } => {
            provision(settings, VOLUMES, pool, name, *bytes)
        }
        GpuCommand::VolumeRemove { pool, name } => {
            remove(settings, VOLUMES, pool, name, &host.path("/sys/block"))
        }
        GpuCommand::Start { pool, name } => start(settings, &host, pool, name),
        GpuCommand::Stop { pool: _, name } => stop(settings, &host, name),
        GpuCommand::State { pool: _, name } => {
            Ok(json!(status(name, claims(&host)?.get(name))?).to_string())
        }
        GpuCommand::Logs {
            pool: _,
            name,
            lines,
        } => {
            let text = capture(
                "journalctl",
                &[
                    &format!("--unit={}", unit(name)),
                    "--output=cat",
                    "--no-pager",
                    "--quiet",
                    &format!("--lines={lines}"),
                ],
            )?;
            let from = text.ceil_char_boundary(text.len().saturating_sub(MAX_LOG_BYTES));
            Ok(text[from..].to_string())
        }
        GpuCommand::List { pool } => {
            let views = claims(&host)?
                .iter()
                .filter(|(_, claim)| claim.pool == *pool)
                .map(|(name, claim)| status(name, Some(claim)))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(json!(views).to_string())
        }
        GpuCommand::Run { pool, name } => run(settings, &host, pool, name),
        GpuCommand::Net { pool, name } => net(&host, pool, name),
    }
}

#[cfg(test)]
mod tests;
