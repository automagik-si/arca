//! GPU services: the owner's containers with NVIDIA cards, on a node without Incus. The root helper
//! (`arca-fc-helper gpu`) runs each under its own systemd unit, so a service outlives a restart of Arca; this module
//! decides what runs, builds the image, and watches.
//!
//! A service shares the host's kernel and NVIDIA driver, so it is never a tenant's. It starts cold: there is no snapshot
//! of a card's memory, and it does not move to another node.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock, TryLockError, Weak};
use std::time::{Duration, Instant};

use arca_metrics::gpu::{Nvidia, normalize_pci};
use arca_mvm_engine::helper::gpu::spec::{DataVolume, GpuCount, Request};
use arca_mvm_engine::helper::gpu::{
    Card, GpuCommand, OFF, Readiness, SLOTS, Status, UnitState, choose,
};
use arca_mvm_engine::helper::{Command, Subnet, WorkloadImage, pool_tag};
use arca_mvm_engine::image::{Cancel, FilesystemBuilder, ImageConfig, Limits};
use arca_mvm_engine::workload::public_dns;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::runtime::Handle;

use crate::config::NodeConfig;
use crate::fleet::heartbeat::{Gpu, GpuMode, Vendor};
use crate::kernel::Kernel;
use crate::service::{GpuApp, Runtime, ServiceConfig};
use crate::workloads::{self, EXPLICIT_BOOT, ImageBuild};

/// How often the node looks at its cards for the fleet.
const WATCH: Duration = Duration::from_secs(60);
/// How long the node waits before it tries again to make what runs match the records: twice as long after each try that
/// failed, up to the second. It never gives up, since a driver may load, or a disk be freed, hours after Arca started.
const RETRY: (Duration, Duration) = (Duration::from_secs(15), Duration::from_secs(600));
/// How long the fetch and build of an image may take. The published CUDA servers are 2 to 17 GiB to download, and
/// unpacking goes at some 30 MB/s, so the largest takes 18 minutes after its download.
const IMAGE_BUILD: Duration = Duration::from_secs(2 * 3600);
/// What an image may unpack to. The published CUDA servers measure 4 to 31 GiB.
const MAX_UNPACKED: u64 = 40 << 30;
/// What the build of an image leaves free on the node's disk.
const KEPT_FREE: u64 = 10 << 30;
/// How long a stop or a removal waits for the start it ends: longer than the 30 seconds a program has to stop.
const CANCEL: Duration = Duration::from_secs(120);

/// The one pool of GPU services: `gpuServices` in the node's config.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    pub name: String,
    /// A private `/28`: four services, one `/30` each.
    pub subnet: String,
    pub uid_range: u32,
    /// Public DNS servers: a service reaches the internet for DNS and HTTPS only.
    pub dns: Vec<Ipv4Addr>,
    /// The root helper's command line, such as `["sudo", "-n", "/usr/local/sbin/arca-fc-helper"]`.
    pub helper: Vec<String>,
}

impl Config {
    fn network(&self) -> Result<(Command, Subnet), String> {
        let subnet = Subnet::parse(&self.subnet)?;
        if subnet.slots() != SLOTS {
            return Err(format!("{subnet} is not a /28"));
        }
        // The helper's own parser is the rule for a pool's name and UID range.
        let words = [
            "app-net-up",
            &self.name,
            &self.subnet,
            &self.uid_range.to_string(),
        ]
        .map(String::from);
        Ok((Command::parse(&words)?, subnet))
    }

    pub(crate) fn check(&self, cfg: &NodeConfig) -> Result<(), String> {
        if cfg.incus.is_some() {
            return Err("GPU services are for a node without Incus; an Incus node attaches a card with gpu_attach".into());
        }
        if crate::handlers::node_only_looks(cfg) {
            return Err("GPU services require a kernel-mode node".into());
        }
        if self.helper.is_empty() {
            return Err("the root helper's command is required".into());
        }
        if !(1..=3).contains(&self.dns.len()) || !self.dns.iter().all(public_dns) {
            return Err("one to three public DNS servers are required".into());
        }
        let (_, subnet) = self.network()?;
        let mut used = workloads::runner_and_cx_pools(cfg)?;
        for pool in cfg
            .workloads
            .iter()
            .flat_map(|cfg| cfg.app.iter().chain(&cfg.function))
        {
            let settings = &pool.settings;
            used.push((
                pool_tag(&pool.name),
                settings.uid_range,
                Subnet::parse(&settings.subnet)?,
            ));
        }
        if workloads::collides(&used, &pool_tag(&self.name), self.uid_range, subnet) {
            return Err("the pool's name, UID range and subnet must be its own".into());
        }
        Ok(())
    }
}

/// Whether the unit runs or is about to.
fn live(unit: &Status) -> bool {
    !matches!(unit.state, UnitState::Stopped | UnitState::Failed)
}

fn failure(unit: &Status) -> String {
    match (unit.result.as_deref(), unit.exit) {
        (Some("oom-kill"), _) => "it ran out of its memory limit".into(),
        (Some("signal" | "core-dump"), Some(signal)) => {
            format!("signal {signal} ended its program")
        }
        (_, Some(exit)) => format!("its program ended with {exit}"),
        _ if unit.restarts > 0 => {
            format!(
                "its program ended and was started again {} times",
                unit.restarts
            )
        }
        _ => "its program ended".into(),
    }
}

/// The most characters of a reason that a status shows.
const WHY_MAX: usize = 4096;

/// Why a start or a removal failed. The program's own last lines are apart: only who may read its log gets them.
#[derive(Debug, Clone)]
pub(crate) struct Why {
    said: String,
    lines: Option<String>,
}

impl From<String> for Why {
    fn from(said: String) -> Self {
        Self { said, lines: None }
    }
}

/// All of it, for Arca's own log.
impl std::fmt::Display for Why {
    fn fmt(&self, to: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        to.write_str(&self.said)?;
        match &self.lines {
            Some(lines) => write!(to, ". Its last lines: {lines}"),
            None => Ok(()),
        }
    }
}

impl Why {
    /// What the owner reads of a start that failed.
    pub(crate) fn not_started(self) -> Self {
        Self {
            said: format!("it did not start: {}", self.said),
            ..self
        }
    }

    /// What the owner reads of a removal that did not finish. The approval is spent, so nothing goes on by itself.
    fn removal(why: Option<&str>) -> Self {
        // Whatever the reason's length, what to do about it is not cut away.
        let why =
            why.map(|why| format!(" ({})", why.chars().take(WHY_MAX - 200).collect::<String>()));
        let why = why.unwrap_or_default();
        format!("its removal did not finish{why}: approve service_remove again").into()
    }

    /// The same, with one more sentence before the program's lines.
    pub(crate) fn and(self, more: &str) -> Self {
        Self {
            said: format!("{}. {more}", self.said),
            ..self
        }
    }

    /// What an answer says of it, with the program's lines if its reader may read the log (`logs`). The last line is the
    /// one that matters, so long ones lose their beginning.
    pub(crate) fn told(&self, logs: bool) -> String {
        let said = self.said.chars().take(WHY_MAX);
        match &self.lines {
            None => said.collect(),
            Some(_) if !logs => format!("{}. Its log says more: see service_logs", self.said),
            Some(lines) => {
                let mut told = format!("{}. Its last lines: ", self.said);
                let room = WHY_MAX.saturating_sub(told.chars().count());
                let cut = lines.chars().count().saturating_sub(room);
                told.extend(lines.chars().skip(cut));
                told
            }
        }
    }
}

/// What the last start or removal of a service left when it failed.
struct Failure {
    removal: bool,
    why: Why,
}

/// What a service is doing, in the words its status shows.
pub(crate) struct Seen {
    pub state: &'static str,
    pub note: Option<String>,
    pub cards: Vec<Card>,
    /// Why it does not run or is still there, when a start or a removal of it failed.
    pub why: Option<Why>,
}

/// A start that did not fail.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Started {
    Healthy,
    /// The program runs and does not answer yet: a large model may still be loading.
    Loading,
}

/// What an image may unpack to on a disk with `free` bytes left: its layers, their merged archive and the image made
/// from them are all there at once. One image is fetched at a time, so no other build counts on the same bytes.
fn image_limits(free: u64) -> Limits {
    Limits {
        bytes: MAX_UNPACKED.min(free.saturating_sub(KEPT_FREE) / 3),
        entries: 1_000_000,
        metadata: 256 << 20,
    }
}

/// Where an image comes from. The builder holds what fits on the disk, and ends the build when the service is stopped.
type Images = dyn Fn(String, PathBuf, FilesystemBuilder, Instant) -> ImageBuild + Send + Sync;

fn registry_image(
    reference: String,
    dir: PathBuf,
    builder: FilesystemBuilder,
    deadline: Instant,
) -> ImageBuild {
    Box::pin(async move {
        let platform = workloads::platform();
        crate::oci_image::build_registry_workload(&reference, platform, dir, builder, deadline)
            .await
            .map_err(|error| error.0)
    })
}

/// What a fetch of a pinned digest gave, kept beside the image so that the next start asks no registry.
#[derive(Clone, Serialize, Deserialize)]
struct Fetched {
    image: String,
    /// The size and SHA-256 of the image as the build left it.
    bytes: u64,
    sha256: String,
    config: ImageConfig,
}

/// The size and SHA-256 of a file.
fn fingerprint(path: &Path, cancel: &Cancel) -> std::io::Result<(u64, String)> {
    let mut file = std::fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut part = vec![0; 1 << 20];
    let mut bytes = 0;
    loop {
        cancel.check()?;
        let read = file.read(&mut part)?;
        if read == 0 {
            break;
        }
        bytes += read as u64;
        hash.update(&part[..read]);
    }
    let hex = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Ok((bytes, hex))
}

/// The image `fetched` names in `dir`, when its file looks as the build left it. What is in it is checked as root copies
/// it.
fn image_file(dir: &Path, fetched: &Fetched) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join(WorkloadImage::parse(&fetched.image).ok()?.name());
    std::fs::symlink_metadata(&path)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o7777 == 0o444)
        .then_some(path)
}

/// The name of the file that says what `reference` gave.
fn fetched_name(reference: &str) -> Option<String> {
    let (_, digest) = reference.rsplit_once("@sha256:")?;
    Some(format!("{digest}.json"))
}

type Probing = dyn Fn(SocketAddr, Option<&str>) -> bool + Send + Sync;
type Helper = dyn Fn(&[String], &Command, Input) -> Result<String, String> + Send + Sync;

/// What a command of the root helper reads.
pub(crate) enum Input {
    Nothing,
    Bytes(Vec<u8>),
    /// A file, until the start it is for is cancelled: the helper refuses what is not whole.
    File(std::fs::File, Cancel),
}

impl Input {
    /// Writes it all, or what there is until the reader has gone: a helper that refuses before it reads closes its end,
    /// and its own words say why.
    pub(crate) fn feed(self, to: &mut impl std::io::Write) {
        match self {
            Self::Nothing => {}
            Self::Bytes(bytes) => drop(to.write_all(&bytes)),
            Self::File(mut file, cancel) => {
                let mut part = vec![0; 1 << 20];
                while !cancel.is_cancelled() {
                    match file.read(&mut part) {
                        Ok(read) if read > 0 && to.write_all(&part[..read]).is_ok() => {}
                        _ => break,
                    }
                }
            }
        }
    }
}

/// Runs the root helper, and gives its answer or its own words for a refusal.
fn run_helper(program: &[String], command: &Command, input: Input) -> Result<String, String> {
    let failed = |error: std::io::Error| format!("the root helper: {error}");
    let stdin = match input {
        Input::Nothing => Stdio::null(),
        _ => Stdio::piped(),
    };
    let mut child = std::process::Command::new(&program[0])
        .args(&program[1..])
        .args(command.args())
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(failed)?;
    if let Some(mut stdin) = child.stdin.take() {
        input.feed(&mut stdin);
    }
    let output = child.wait_with_output().map_err(failed)?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    let error = String::from_utf8_lossy(&output.stderr);
    // `arca-fc-helper: gpu: <why>`: the owner needs the reason, not the program.
    let why = error
        .trim()
        .trim_start_matches("arca-fc-helper: ")
        .trim_start_matches("gpu: ");
    Err(if why.is_empty() {
        format!("the root helper failed ({})", output.status)
    } else {
        why.into()
    })
}

/// The node's edges, given so a test needs no registry, no card, no network and no root.
pub(crate) struct Edges {
    pub helper: Arc<Helper>,
    pub images: Arc<Images>,
    pub nvidia: Arc<dyn Nvidia>,
    pub answers: Arc<Probing>,
    /// How long a start waits for health, and between two looks.
    pub boot: Duration,
    pub pace: Duration,
    /// How long a stop or a removal waits for the start it ends.
    pub cancel: Duration,
    /// The first and the longest wait before what failed is tried again.
    pub retry: (Duration, Duration),
}

impl Default for Edges {
    fn default() -> Self {
        Self {
            helper: Arc::new(run_helper),
            images: Arc::new(registry_image),
            nvidia: Arc::new(arca_metrics::gpu::NvidiaSmi::new()),
            answers: Arc::new(|at, path| {
                let wait = Duration::from_secs(3);
                crate::handlers::service_update::probe_port(
                    &at.ip().to_string(),
                    at.port(),
                    false,
                    path,
                    wait,
                )
            }),
            boot: EXPLICIT_BOOT,
            pace: Duration::from_secs(2),
            cancel: CANCEL,
            retry: RETRY,
        }
    }
}

/// A start, stop or removal of a service while it runs.
#[derive(Default)]
struct Change {
    /// What a start is busy with, for the status.
    doing: &'static str,
    cancel: Cancel,
    /// The node's own look, which finishes no removal.
    settling: bool,
}

pub(crate) struct GpuServices {
    config: Config,
    subnet: Subnet,
    kernel: Weak<Mutex<Kernel>>,
    handle: Handle,
    state: PathBuf,
    edges: Edges,
    /// The services that are being changed now.
    changing: Mutex<BTreeMap<String, Change>>,
    /// Told when a change is over.
    changed: Condvar,
    /// Why a service does not run, or is still there, since its last start or removal failed.
    failed: Mutex<BTreeMap<String, Failure>>,
    /// Held by the one image that is being fetched: each may take a third of what the disk can spare.
    fetching: Mutex<()>,
    /// Whether something may not be as recorded, so that it has to be looked at again.
    unsettled: AtomicBool,
    /// Root had GPU services turned off when Arca started, so whatever runs has to end. What runs when root turns them off
    /// later goes on until the next start.
    ending: AtomicBool,
    /// Read from an image's publication until its service holds it, so that one long copy does not keep another service
    /// down. Written while unheld images are deleted.
    images: RwLock<()>,
    /// The cards the last look found, or `None` when the node cannot run a GPU service now.
    fleet: Mutex<Option<Vec<Gpu>>>,
}

/// One service's turn to be changed, given back when dropped.
pub(crate) struct Turn {
    node: Arc<GpuServices>,
    id: String,
    /// The change left the service other than it is recorded: the node tries again by itself.
    pub unsettled: bool,
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.node
            .changing
            .lock()
            .expect("GPU service turns")
            .remove(&self.id);
        self.node.changed.notify_all();
        // Only now: while the turn is held, the node passes the service over.
        if self.unsettled {
            self.node.unsettled.store(true, Ordering::SeqCst);
        }
    }
}

/// A service ready to start: everything that can fail without a card or a running program has been done.
pub(crate) struct Ready {
    /// Complete but for the cards that are in use when it starts.
    request: Request,
    image: Fetched,
    path: PathBuf,
}

impl GpuServices {
    /// Brings up the pool's network. Nothing is started here: [`GpuServices::resume`] does that.
    pub(crate) fn open(
        cfg: &NodeConfig,
        kernel: &Arc<Mutex<Kernel>>,
        handle: Handle,
        edges: Edges,
    ) -> Result<Option<Arc<Self>>, String> {
        let Some(config) = &cfg.gpu_services else {
            return Ok(None);
        };
        let (network, subnet) = config.network()?;
        let node = Arc::new(Self {
            config: config.clone(),
            subnet,
            kernel: Arc::downgrade(kernel),
            handle,
            state: cfg.state_dir.clone(),
            edges,
            changing: Mutex::default(),
            changed: Condvar::new(),
            failed: Mutex::default(),
            fetching: Mutex::default(),
            // What runs is as this start of Arca finds it.
            unsettled: AtomicBool::new(true),
            ending: AtomicBool::default(),
            images: RwLock::default(),
            fleet: Mutex::default(),
        });
        node.tidy_images()?;
        node.command(&network, Input::Nothing)?;
        node.ending.store(node.off(), Ordering::SeqCst);
        Ok(Some(node))
    }

    fn command(&self, command: &Command, input: Input) -> Result<String, String> {
        (self.edges.helper)(&self.config.helper, command, input)
    }

    fn gpu(&self, command: GpuCommand) -> Result<String, String> {
        self.command(&Command::Gpu(command), Input::Nothing)
    }

    fn unit(&self, config: &ServiceConfig) -> Result<String, String> {
        let id = config.id.as_deref().and_then(|id| id.strip_prefix("svc_"));
        Ok(format!(
            "{}-{}",
            self.config.name,
            id.ok_or("the service has no stable ID")?
        ))
    }

    fn named(&self, config: &ServiceConfig) -> Result<(String, String), String> {
        Ok((self.config.name.clone(), self.unit(config)?))
    }

    /// The service's turn, or a refusal while another change of it runs.
    pub(crate) fn turn(self: &Arc<Self>, config: &ServiceConfig) -> Result<Turn, String> {
        self.turn_after(config, Duration::ZERO, false)
    }

    /// The service's turn for a stop or a removal the owner approved. A fetch or a start that has it now is ended first:
    /// it may go on for two hours.
    pub(crate) fn take_turn(self: &Arc<Self>, config: &ServiceConfig) -> Result<Turn, String> {
        self.turn_after(config, self.edges.cancel, true)
    }

    fn turn_after(
        self: &Arc<Self>,
        config: &ServiceConfig,
        wait: Duration,
        cancel: bool,
    ) -> Result<Turn, String> {
        let id = config.entry_id();
        let changing = self.changing.lock().expect("GPU service turns");
        let (mut changing, waited) = self
            .changed
            .wait_timeout_while(changing, wait, |changing| {
                let holder = changing.get(&id);
                // Whoever has it now: the node's own retry may have come first.
                if let Some(holder) = holder.filter(|_| cancel) {
                    holder.cancel.cancel();
                }
                holder.is_some()
            })
            .expect("GPU service turns");
        if waited.timed_out() {
            return Err(format!(
                "another change of service {} is running",
                config.name
            ));
        }
        changing.insert(id.clone(), Change::default());
        Ok(Turn {
            node: Arc::clone(self),
            id,
            unsettled: false,
        })
    }

    /// Lets the status say what a start is busy with.
    fn busy_with(&self, config: &ServiceConfig, what: &'static str) {
        let mut changing = self.changing.lock().expect("GPU service turns");
        if let Some(now) = changing.get_mut(&config.entry_id()) {
            now.doing = what;
        }
    }

    /// Keeps why a start failed, for the status and Arca's log: whoever asked may have stopped waiting long before it
    /// ended.
    pub(crate) fn start_failed(&self, config: &ServiceConfig, why: Why) {
        let why = why.not_started();
        eprintln!("arca: GPU service {}: {why}", config.name);
        self.keep_why(config, false, why);
    }

    /// The same for a removal.
    pub(crate) fn removal_failed(&self, config: &ServiceConfig, why: &str) {
        let why = Why::removal(Some(why));
        eprintln!("arca: GPU service {}: {why}", config.name);
        self.keep_why(config, true, why);
    }

    fn keep_why(&self, config: &ServiceConfig, removal: bool, why: Why) {
        let mut failed = self.failed.lock().expect("GPU service failures");
        failed.insert(config.entry_id(), Failure { removal, why });
    }

    /// Forgets what an earlier start or removal left.
    pub(crate) fn forget_why(&self, config: &ServiceConfig) {
        let mut failed = self.failed.lock().expect("GPU service failures");
        failed.remove(&config.entry_id());
    }

    /// Why a service is as it is, when nobody changes it now. A failed start is told of one that does not run (`rests`).
    /// A removal that did not finish is told whatever the program does, also while the node tries to stop it.
    fn why(&self, config: &ServiceConfig, rests: bool) -> Option<Why> {
        let changing = self.changing.lock().expect("GPU service turns");
        let change = changing.get(&config.entry_id());
        if change.is_some_and(|change| !(config.removing && change.settling)) {
            return None;
        }
        drop(changing);
        let failed = self.failed.lock().expect("GPU service failures");
        let kept = failed
            .get(&config.entry_id())
            .filter(|kept| kept.removal == config.removing)
            .map(|kept| kept.why.clone());
        if config.removing {
            kept.or_else(|| Some(Why::removal(None)))
        } else {
            kept.filter(|_| rests)
        }
    }

    /// What ends the change of the service that runs now, if one does.
    pub(crate) fn cancel_of(&self, config: &ServiceConfig) -> Cancel {
        let changing = self.changing.lock().expect("GPU service turns");
        let change = changing.get(&config.entry_id());
        change.map(|now| now.cancel.clone()).unwrap_or_default()
    }

    /// Refuses to go on with a start that a stop or a removal has ended.
    fn go_on(&self, config: &ServiceConfig) -> Result<(), String> {
        if self.cancel_of(config).is_cancelled() {
            Err("a stop or a removal of the service ended it".into())
        } else {
            Ok(())
        }
    }

    /// The first address of the pool that no record holds.
    pub(crate) fn free_address(&self, records: &[ServiceConfig]) -> Result<Ipv4Addr, String> {
        (0..SLOTS)
            .map(|slot| self.subnet.guest(slot))
            .find(|address| {
                !records.iter().any(|record| {
                    record.runtime == Runtime::OciGpu && record.ipv4 == address.to_string()
                })
            })
            .ok_or_else(|| format!("the node already has {SLOTS} GPU services"))
    }

    fn slot(&self, config: &ServiceConfig) -> Result<u32, String> {
        (0..SLOTS)
            .find(|slot| self.subnet.guest(*slot).to_string() == config.ipv4)
            .ok_or_else(|| format!("{} is not an address of the pool", config.ipv4))
    }

    fn probe(&self) -> Result<Readiness, String> {
        serde_json::from_str(&self.gpu(GpuCommand::Probe)?)
            .map_err(|error| format!("the root helper: {error}"))
    }

    /// Whether the root helper starts GPU services: its own settings have to turn them on.
    pub(crate) fn allowed(&self) -> Result<(), String> {
        self.probe().map(drop)
    }

    /// Whether root has them turned off. A helper that fails in any other way says nothing about that.
    fn off(&self) -> bool {
        self.allowed().is_err_and(|why| why == OFF)
    }

    /// The cards some program that is not a GPU service computes on. Not being able to tell is a refusal: a card taken
    /// from under a running program would fail both.
    fn busy(&self) -> Result<Vec<String>, String> {
        let processes = self.edges.nvidia.processes().map_err(|error| {
            format!("it could not be checked whether another program uses the cards: {error}")
        })?;
        Ok(processes
            .iter()
            .map(|process| normalize_pci(&process.pci))
            .collect())
    }

    /// A refusal naming every part this node lacks.
    pub(crate) fn ready(&self) -> Result<(), String> {
        let probe = self.probe()?;
        if probe.ready {
            Ok(())
        } else {
            Err(probe.missing.join("; "))
        }
    }

    pub(crate) fn runs(&self, config: &ServiceConfig) -> Result<bool, String> {
        self.status(config).map(|unit| live(&unit))
    }

    /// Whether the node could give a service its cards now, before anything is approved, fetched or changed.
    pub(crate) fn could_start(&self, count: GpuCount) -> Result<Vec<String>, String> {
        let probe = self.probe()?;
        if !probe.ready {
            return Err(probe.missing.join("; "));
        }
        let busy = self.busy()?;
        let taken: BTreeMap<_, _> = probe
            .cards
            .iter()
            .filter_map(|held| Some((held.card.minor, held.held_by.clone()?)))
            .collect();
        let cards: Vec<_> = probe.cards.into_iter().map(|held| held.card).collect();
        choose(&cards, count, &taken, &busy).map_err(|why| self.in_names(why))?;
        Ok(busy)
    }

    /// `text` with the name of each service instead of that of its unit, which only the root helper knows it by.
    fn in_names(&self, mut text: String) -> String {
        for record in self.records().unwrap_or_default() {
            if let Ok(unit) = self.unit(&record) {
                text = text.replace(&unit, &record.name);
            }
        }
        text
    }

    fn images_dir(&self) -> PathBuf {
        self.state.join("gpu-images")
    }

    /// What Arca keeps of images: what each pinned digest gave, by the name of its file.
    fn fetched(&self) -> Result<BTreeMap<String, Fetched>, String> {
        let mut found = BTreeMap::new();
        for file in std::fs::read_dir(self.images_dir()).map_err(|error| error.to_string())? {
            let name = file.map_err(|error| error.to_string())?.file_name();
            let name = name.to_string_lossy().into_owned();
            if !name.ends_with(".json") {
                continue;
            }
            let bytes = std::fs::read(self.images_dir().join(&name)).unwrap_or_default();
            if let Ok(fetched) = serde_json::from_slice(&bytes) {
                found.insert(name, fetched);
            }
        }
        Ok(found)
    }

    /// Before anything is fetched: deletes what a build that was killed left behind.
    fn tidy_images(&self) -> Result<(), String> {
        let dir = self.images_dir();
        std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
        let fetched = self.fetched()?;
        let kept: BTreeSet<_> = fetched
            .iter()
            .flat_map(|(name, fetched)| [name.as_str(), fetched.image.as_str()])
            .collect();
        for file in std::fs::read_dir(&dir).map_err(|error| error.to_string())? {
            let file = file.map_err(|error| error.to_string())?;
            if !kept.contains(&*file.file_name().to_string_lossy()) {
                let path = file.path();
                let gone = if file.file_type().is_ok_and(|kind| kind.is_dir()) {
                    std::fs::remove_dir_all(&path)
                } else {
                    std::fs::remove_file(&path)
                };
                if let Err(error) = gone {
                    eprintln!("arca: {} could not be deleted: {error}", path.display());
                }
            }
        }
        Ok(())
    }

    /// Forgets what the pinned digest behind `name` gave, so that it is fetched again.
    fn forget(&self, name: &str) -> Result<(), String> {
        let Some(fetched) = self.fetched()?.remove(name) else {
            return Ok(());
        };
        self.discard(name, &fetched)
    }

    /// Deletes an image and what says that it is there: `name`, and every other reference that gave the same image.
    fn discard(&self, name: &str, fetched: &Fetched) -> Result<(), String> {
        self.delete(name)?;
        for (other, _) in self
            .fetched()?
            .iter()
            .filter(|(_, other)| other.image == fetched.image)
        {
            self.delete(other)?;
        }
        WorkloadImage::parse(&fetched.image).map_or(Ok(()), |image| self.delete(image.name()))
    }

    fn delete(&self, file: &str) -> Result<(), String> {
        match std::fs::remove_file(self.images_dir().join(file)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                Err(format!("{file}: {error}"))
            }
            _ => Ok(()),
        }
    }

    /// The image Arca keeps under this name, with what is known of it.
    fn kept(&self, name: &str) -> Result<Option<(PathBuf, Fetched)>, String> {
        let fetched = self.fetched()?.remove(name);
        Ok(fetched.and_then(|fetched| Some((image_file(&self.images_dir(), &fetched)?, fetched))))
    }

    /// Whether a start of the service has to fetch its image first, which may take hours.
    fn fetches(&self, config: &ServiceConfig) -> bool {
        let app = config.workload_app.as_ref();
        let name = app.and_then(|app| fetched_name(&app.image));
        !name.is_some_and(|name| matches!(self.kept(&name), Ok(Some(_))))
    }

    /// The image of a pinned reference. One that was fetched before needs no registry: the digest names its content.
    fn image(&self, config: &ServiceConfig, reference: &str) -> Result<(PathBuf, Fetched), String> {
        let dir = self.images_dir();
        let name = fetched_name(reference).ok_or("the image is not pinned by its digest")?;
        let _one = loop {
            let turn = self.fetching.try_lock();
            if let Some(kept) = self.kept(&name)? {
                return Ok(kept);
            }
            self.go_on(config)?;
            match turn {
                Ok(turn) => break turn,
                Err(TryLockError::Poisoned(turn)) => break turn.into_inner(),
                Err(TryLockError::WouldBlock) => {
                    self.busy_with(config, "it waits for the fetch of another service's image");
                    std::thread::sleep(self.edges.pace);
                }
            }
        };
        self.busy_with(config, "its image is being fetched");
        // A record without its whole file: the build would take a damaged file for its own work.
        self.forget(&name)?;
        let disk = rustix::fs::statvfs(&dir).map_err(|error| error.to_string())?;
        let limits = image_limits(disk.f_bavail.saturating_mul(disk.f_frsize));
        let cancel = self.cancel_of(config);
        let builder = FilesystemBuilder {
            limits,
            cancel: cancel.clone(),
            ..FilesystemBuilder::default()
        };
        let deadline = Instant::now() + IMAGE_BUILD;
        let build = (self.edges.images)(reference.into(), dir.clone(), builder, deadline);
        let (built, oci) = self
            .handle
            .block_on(build)
            .map_err(|why| {
                let ended = self.go_on(config).err();
                // A build that is out of time would go on in its thread, on the disk space of the next one.
                cancel.cancel();
                ended.unwrap_or(if Instant::now() < deadline {
                    why
                } else {
                    let hours = IMAGE_BUILD.as_secs() / 3600;
                    format!("the image was not fetched and built within {hours} hours")
                })
            })
            .map_err(|why| {
                if !why.contains("byte limit") {
                    return why;
                }
                format!(
                    "{why}. An image may unpack to {} MiB here: a third of what the disk of Arca's state has free after {} GiB, and never more than {} GiB",
                    limits.bytes >> 20,
                    KEPT_FREE >> 30,
                    MAX_UNPACKED >> 30
                )
            })?;
        let image = built.path.file_name().and_then(|name| name.to_str());
        let image = image.unwrap_or_default().to_string();
        // Two references may name one image. What its build left is known from the first.
        let known = self
            .fetched()?
            .into_values()
            .find(|other| other.image == image);
        let (bytes, sha256) = match known {
            Some(other) => (other.bytes, other.sha256),
            None => fingerprint(&built.path, &cancel)
                .map_err(|error| self.go_on(config).err().unwrap_or(error.to_string()))?,
        };
        let fetched = Fetched {
            image,
            bytes,
            sha256,
            config: oci,
        };
        let text = serde_json::to_vec(&fetched).map_err(|error| error.to_string())?;
        crate::local_onboard::atomic_private(&dir, &name, &text)
            .map_err(|error| error.to_string())?;
        Ok((built.path, fetched))
    }

    /// Gives root its own copy of the image, unless it has one. The caller holds the images.
    fn publish(&self, config: &ServiceConfig, image: &Fetched, path: &Path) -> Result<(), String> {
        let file = std::fs::File::open(path).map_err(|error| error.to_string())?;
        let publish = Command::Gpu(GpuCommand::Publish {
            image: WorkloadImage::parse(&image.image)?,
            bytes: image.bytes,
            sha256: image.sha256.clone(),
        });
        self.command(&publish, Input::File(file, self.cancel_of(config)))
            .map(drop)
            .map_err(|why| self.go_on(config).err().unwrap_or(why))
    }

    /// Whether Arca's copy is still what the build made. Root takes nothing else, and says no more than that.
    fn whole(&self, image: &Fetched, path: &Path) -> bool {
        fingerprint(path, &Cancel::default())
            .is_ok_and(|(bytes, sha256)| (bytes, &sha256) == (image.bytes, &image.sha256))
    }

    /// The approved cards of a service.
    pub(crate) fn asked(config: &ServiceConfig) -> Result<&GpuApp, String> {
        let app = config.workload_app.as_ref();
        app.and_then(|app| app.gpu.as_ref())
            .ok_or_else(|| "the service has no approved cards".into())
    }

    /// Everything a start needs that can fail while the service still runs: its secrets, its image, its settings.
    pub(crate) fn prepare(&self, config: &ServiceConfig) -> Result<Ready, String> {
        config.ensure_not_removing()?;
        self.ready()?;
        self.busy()?;
        let gpu = Self::asked(config)?;
        let app = config
            .workload_app
            .as_ref()
            .ok_or("the service has no approved settings")?;
        let secrets = workloads::read_secrets(
            &self.state,
            &config.entry_id(),
            &app.secrets,
            &app.optional_secrets,
        )?;
        let slot = self.slot(config)?;
        let (mut path, mut image) = self.image(config, &app.image)?;
        let oci = &image.config;
        let (program, args) = workloads::command(&app.command, oci)?;
        let address = self.subnet.guest(slot);
        let (mut env, secret_env) = workloads::environment(config, app, oci, &secrets, address);
        env.extend(
            secret_env
                .into_iter()
                .map(|(key, secret)| (key, secrets[&secret].clone())),
        );
        env.entry("PATH".into()).or_insert_with(|| {
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()
        });
        // The root is read-only, so a program that writes to its home needs one it can write to.
        let home = config
            .data
            .as_ref()
            .map_or("/tmp", |data| data.path.as_str());
        env.entry("HOME".into()).or_insert_with(|| home.into());
        let resources = workloads::resources(config);
        let data = config.data.as_ref().map(|data| {
            Ok::<_, String>(DataVolume {
                file: self.volume(config)?,
                path: data.path.clone(),
            })
        });
        let request = Request {
            image: image.image.clone(),
            args: std::iter::once(program).chain(args).collect(),
            env,
            cwd: workloads::workdir(oci),
            uid: gpu.uid,
            gid: gpu.gid,
            cards: gpu.nvidia,
            busy: Vec::new(),
            memory_bytes: resources.memory_mib << 20,
            cpus: resources.cpu,
            shm_bytes: gpu.shm_bytes().ok_or("invalid ociGpu.shmSize")?,
            data: data.transpose()?,
            subnet: self.config.subnet.clone(),
            slot,
            users: self.config.uid_range,
            dns: self.config.dns.clone(),
        };
        request.check()?;
        let copy = |image: &Fetched, path: &Path| {
            self.busy_with(config, "its image is being copied");
            let _images = self.images.read().expect("GPU images");
            self.publish(config, image, path)
        };
        if copy(&image, &path).is_err() {
            self.go_on(config)?;
            {
                // Nobody copies it now, and no other service puts a good one in its place.
                let _images = self.images.write().expect("GPU images");
                if !self.whole(&image, &path) {
                    eprintln!(
                        "arca: the image of {} was damaged on the disk: it is fetched again",
                        config.name
                    );
                    self.forget(&fetched_name(&app.image).unwrap_or_default())?;
                }
            }
            (path, image) = self.image(config, &app.image)?;
            copy(&image, &path)?;
        }
        Ok(Ready {
            request,
            image,
            path,
        })
    }

    /// Starts a service that is ready and stopped, whose turn the caller holds, and waits until it answers. A service
    /// whose program ends is stopped again and its last lines are beside the reason.
    pub(crate) fn launch(&self, config: &ServiceConfig, ready: &Ready) -> Result<Started, Why> {
        self.go_on(config)?;
        self.busy_with(config, "its program is being started");
        let (pool, name) = self.named(config)?;
        if let (Some(data), Some(bytes)) = (&ready.request.data, workloads::volume(config)?) {
            self.gpu(GpuCommand::Volume {
                pool: pool.clone(),
                name: data.file.clone(),
                bytes,
            })?;
        }
        let mut request = ready.request.clone();
        request.busy = self.busy()?;
        let request = serde_json::to_vec(&request).map_err(|error| error.to_string())?;
        {
            let _images = self.images.read().expect("GPU images");
            // Again: a removal of another service may have deleted the copy since.
            self.publish(config, &ready.image, &ready.path)?;
            self.command(
                &Command::Gpu(GpuCommand::Start { pool, name }),
                Input::Bytes(request),
            )
            .map_err(|why| self.in_names(why))?;
        }
        self.wait(config).inspect_err(|_| {
            if let Err(error) = self.stop(config) {
                eprintln!(
                    "arca: GPU service {} did not start and could not be stopped: {error}",
                    config.name
                );
            }
        })
    }

    /// Starts a service that does not run and is recorded as one that should.
    fn start(&self, config: &ServiceConfig) -> Result<Started, Why> {
        self.could_start(Self::asked(config)?.nvidia)?;
        let ready = self.prepare(config)?;
        self.launch(config, &ready)
    }

    fn wait(&self, config: &ServiceConfig) -> Result<Started, Why> {
        let until = Instant::now() + self.edges.boot;
        loop {
            std::thread::sleep(self.edges.pace);
            self.go_on(config)?;
            let unit = self.status(config)?;
            if unit.state != UnitState::Running || unit.restarts > 0 {
                let lines = self.logs(config, 20).unwrap_or_default();
                let lines = self.redacted(config, &lines).trim_end().to_string();
                return Err(Why {
                    said: failure(&unit),
                    lines: Some(lines).filter(|lines| !lines.is_empty()),
                });
            }
            if self.answers(config) {
                return Ok(Started::Healthy);
            }
            if Instant::now() >= until {
                return Ok(Started::Loading);
            }
        }
    }

    /// Whether the service's own health check answers. One that declares none is up while its program runs.
    fn answers(&self, config: &ServiceConfig) -> bool {
        config.health.as_ref().is_none_or(|health| {
            config.ipv4.parse().is_ok_and(|ip| {
                (self.edges.answers)(
                    SocketAddr::new(ip, health.port),
                    health.http_path.as_deref(),
                )
            })
        })
    }

    /// A service's output with every secret it holds taken out.
    pub(crate) fn redacted(&self, config: &ServiceConfig, text: &str) -> String {
        let names = config
            .workload_app
            .as_ref()
            .map(|app| app.secrets.as_slice())
            .unwrap_or_default();
        match workloads::read_secrets(&self.state, &config.entry_id(), names, names) {
            Ok(secrets) => crate::function_run::workload_output(
                text.as_bytes(),
                &secrets.into_values().collect::<Vec<_>>(),
            ),
            Err(_) => {
                "(not shown: its secrets could not be read, so they could not be taken out)".into()
            }
        }
    }

    pub(crate) fn logs(&self, config: &ServiceConfig, lines: u32) -> Result<String, String> {
        let (pool, name) = self.named(config)?;
        self.gpu(GpuCommand::Logs {
            pool,
            name,
            lines: lines.clamp(1, 1000),
        })
    }

    pub(crate) fn stop(&self, config: &ServiceConfig) -> Result<(), String> {
        let (pool, name) = self.named(config)?;
        self.gpu(GpuCommand::Stop { pool, name }).map(drop)
    }

    fn status(&self, config: &ServiceConfig) -> Result<Status, String> {
        let (pool, name) = self.named(config)?;
        serde_json::from_str(&self.gpu(GpuCommand::State { pool, name })?)
            .map_err(|error| format!("the root helper: {error}"))
    }

    pub(crate) fn seen(&self, config: &ServiceConfig) -> Seen {
        let unit = match self.status(config) {
            Ok(unit) => unit,
            Err(why) => {
                return Seen {
                    state: "unknown",
                    note: Some(why),
                    cards: Vec::new(),
                    why: self.why(config, false),
                };
            }
        };
        let busy_with = {
            let changing = self.changing.lock().expect("GPU service turns");
            let change = changing.get(&config.entry_id());
            change.map(|now| now.doing).unwrap_or_default()
        };
        let (state, note) = match unit.state {
            UnitState::Stopped | UnitState::Failed if !busy_with.is_empty() => ("starting", Some(busy_with.into())),
            UnitState::Running if self.answers(config) => ("running", None),
            UnitState::Running => (
                "starting",
                Some("its program runs and its health check does not answer yet".into()),
            ),
            UnitState::Starting => ("starting", None),
            UnitState::Stopping => ("running", Some("it is stopping".into())),
            UnitState::Restarting => (
                "failed",
                Some(format!("{}; it is started again", failure(&unit))),
            ),
            UnitState::Failed => ("failed", Some(failure(&unit))),
            UnitState::Stopped if config.start => (
                "failed",
                Some(self.allowed().err().unwrap_or_else(|| {
                    "it should run and does not. Arca tries a start that failed again by itself; instance_start starts it now".into()
                })),
            ),
            UnitState::Stopped => ("stopped", None),
        };
        // A unit that ended keeps the record of its last cards and holds none.
        let live = live(&unit);
        let cards = if live { unit.cards } else { Vec::new() };
        Seen {
            state,
            note,
            cards,
            why: self.why(config, !live),
        }
    }

    fn volume(&self, config: &ServiceConfig) -> Result<String, String> {
        Ok(format!(
            "{}.ext4",
            config.id.as_ref().ok_or("the service has no stable ID")?
        ))
    }

    /// Deletes the volume of a service that is stopped, then the images no service holds.
    pub(crate) fn delete_data(&self, config: &ServiceConfig) -> Result<(), String> {
        if config.data.is_some() {
            self.gpu(GpuCommand::VolumeRemove {
                pool: self.config.name.clone(),
                name: self.volume(config)?,
            })?;
        }
        let _images = self.images.write().expect("GPU images");
        self.gpu(GpuCommand::Prune)?;
        // Arca's own copies, and only those a fetch has finished: another service's may be under way.
        let records = self.records().ok_or("the node is shutting down")?;
        let held: BTreeSet<_> = records
            .iter()
            .filter(|record| record.id != config.id)
            .filter_map(|record| fetched_name(&record.workload_app.as_ref()?.image))
            .collect();
        let (kept, gone): (Vec<_>, Vec<_>) = self
            .fetched()?
            .into_iter()
            .partition(|(name, _)| held.contains(name));
        for (name, fetched) in gone {
            if kept.iter().any(|(_, kept)| kept.image == fetched.image) {
                self.delete(&name)?;
            } else {
                self.discard(&name, &fetched)?;
            }
        }
        Ok(())
    }

    pub(crate) fn state_dir(&self) -> &std::path::Path {
        &self.state
    }

    fn records(&self) -> Option<Vec<ServiceConfig>> {
        let kernel = self.kernel.upgrade()?;
        let kernel = kernel.lock().ok()?;
        Some(
            crate::handlers::service_entries(kernel.entries())
                .into_iter()
                .map(|(_, record)| record)
                .filter(|record| record.runtime == Runtime::OciGpu)
                .collect(),
        )
    }

    /// Makes what runs match the records, once: a service that should run and does is left alone, one that does not is
    /// started, and one of this pool that should not run is stopped. The names of those that are still not as recorded.
    /// While root has GPU services turned off nothing is started, and the answer says so.
    ///
    /// One whose turn somebody holds is passed over: whoever holds it says when it has to be looked at again.
    pub(crate) fn settle(self: &Arc<Self>) -> Result<Vec<(String, String)>, String> {
        let gone = "the node is shutting down";
        // Before the records: a unit always has its record first, so one without a record is nobody's.
        let list = self.gpu(GpuCommand::List {
            pool: self.config.name.clone(),
        })?;
        let units: Vec<Status> =
            serde_json::from_str(&list).map_err(|error| format!("the root helper: {error}"))?;
        let mut records = self.records().ok_or(gone)?;
        // A fetch may take hours. What can start without one does not wait for it.
        records.sort_by_key(|record| self.fetches(record));
        let of = |unit: &Status, record: &ServiceConfig| {
            self.unit(record).is_ok_and(|name| name == unit.name)
        };
        let off = self.off();
        if !off {
            self.ending.store(false, Ordering::SeqCst);
        }
        let ending = self.ending.load(Ordering::SeqCst);
        let mut unsettled = Vec::new();
        for unit in &units {
            if records.iter().any(|record| of(unit, record)) {
                continue;
            }
            let (pool, name) = (self.config.name.clone(), unit.name.clone());
            if let Err(why) = self.gpu(GpuCommand::Stop { pool, name }) {
                unsettled.push((unit.name.clone(), why));
            }
        }
        for record in &records {
            let Ok(_turn) = self.turn(record) else {
                continue;
            };
            if let Some(change) = self
                .changing
                .lock()
                .expect("GPU service turns")
                .get_mut(&record.entry_id())
            {
                change.settling = true;
            }
            // As it is now that nobody else can change it.
            let now = self.records().ok_or(gone)?;
            let Some(record) = now.iter().find(|now| now.id == record.id) else {
                continue;
            };
            let settled = self.status(record).and_then(|unit| {
                // The retry itself writes the log.
                match (live(&unit), record.start && !record.removing) {
                    (true, wished) if !wished || ending => self.stop(record).inspect_err(|why| {
                        if record.removing {
                            self.keep_why(record, true, Why::removal(Some(why)));
                        }
                    }),
                    (false, true) if !off => match self.start(record) {
                        Ok(_) => {
                            self.forget_why(record);
                            Ok(())
                        }
                        Err(why) => {
                            self.keep_why(record, false, why.clone().not_started());
                            Err(why.to_string())
                        }
                    },
                    (true, true) if unit.state == UnitState::Running => {
                        // It came up after all, so whatever ends it later is not what failed then.
                        self.forget_why(record);
                        Ok(())
                    }
                    _ => Ok(()),
                }
            });
            if let Err(why) = settled {
                unsettled.push((record.name.clone(), why));
            }
        }
        if off {
            unsettled.push(("GPU services".into(), OFF.into()));
        }
        Ok(unsettled)
    }

    /// Settles what may not be as recorded, and says how long to wait before the next look. `failed` counts the tries in
    /// a row that left something undone.
    pub(crate) fn retry(self: &Arc<Self>, failed: &mut u32) -> Duration {
        let (first, longest) = self.edges.retry;
        // Cleared before the look, so that what goes wrong meanwhile is seen by the next one.
        if !self.unsettled.swap(false, Ordering::SeqCst) {
            return first;
        }
        let left = match self.settle() {
            Ok(left) => left,
            Err(why) => vec![("GPU services".into(), why)],
        };
        if left.is_empty() {
            *failed = 0;
            return first;
        }
        self.unsettled.store(true, Ordering::SeqCst);
        let pause = first.saturating_mul(1 << (*failed).min(16)).min(longest);
        *failed = failed.saturating_add(1);
        for (name, why) in left {
            eprintln!(
                "arca: {name}: {why}. Try {failed}; the next is in {} s",
                pause.as_secs()
            );
        }
        pause
    }

    /// From the node's start on: one thread makes what runs match the records, for as long as something does not, and
    /// one watches the cards for the fleet.
    pub(crate) fn resume(self: &Arc<Self>) -> std::io::Result<()> {
        let mut failed = 0;
        self.keep("gpu-services", move |node| node.retry(&mut failed))?;
        self.keep("gpu-cards", |node| {
            node.look();
            WATCH
        })
    }

    /// Repeats `work` on a thread of its own, after the pause it answers, until the node is gone.
    fn keep(
        self: &Arc<Self>,
        name: &str,
        mut work: impl FnMut(&Arc<Self>) -> Duration + Send + 'static,
    ) -> std::io::Result<()> {
        let weak = Arc::downgrade(self);
        let thread = std::thread::Builder::new().name(name.into());
        let run = move || {
            while let Some(node) = weak.upgrade() {
                let pause = work(&node);
                drop(node);
                std::thread::sleep(pause);
            }
        };
        thread.spawn(run).map(drop)
    }

    /// Reads the cards for the fleet. A node that lacks any part, or whose driver does not answer, has none to offer.
    pub(crate) fn look(&self) {
        let rows = (|| {
            let probe = self.probe().ok().filter(|probe| probe.ready)?;
            let readings = self.edges.nvidia.readings().ok()?;
            let busy = self.busy().ok()?;
            probe
                .cards
                .iter()
                .map(|held| {
                    let pci = normalize_pci(&held.card.pci);
                    let seen = &readings
                        .iter()
                        .find(|reading| normalize_pci(&reading.pci) == pci)?
                        .telemetry;
                    let total = seen.memory_total_bytes?;
                    let holders = u32::from(held.held_by.is_some() || busy.contains(&pci));
                    Some(Gpu {
                        id: if held.card.uuid.is_empty() {
                            pci
                        } else {
                            held.card.uuid.clone()
                        },
                        vendor: Vendor::Nvidia,
                        model: held.card.model.clone(),
                        mode: GpuMode::Oci,
                        vram_mib: total >> 20,
                        vram_free_mib: total.saturating_sub(seen.memory_used_bytes?) >> 20,
                        holders,
                    })
                })
                .collect::<Option<Vec<_>>>()
        })();
        *self.fleet.lock().expect("GPU fleet rows") = rows;
    }

    /// The node's cards as the fleet hears of them, or `None` when it cannot run a GPU service.
    pub(crate) fn fleet_rows(&self) -> Option<Vec<Gpu>> {
        self.fleet.lock().expect("GPU fleet rows").clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_image_may_unpack_to_a_third_of_what_the_disk_can_spare() {
        let gib = |free: u64| image_limits(free << 30).bytes >> 30;
        assert_eq!((gib(1000), gib(130), gib(70), gib(9)), (40, 40, 20, 0));
        // Arca OS 2 keeps Arca's state on a volume of 64 GiB, of which its file system takes some.
        assert_eq!((gib(64), gib(58)), (18, 16));
        let default = Limits::default();
        let own = image_limits(1 << 40);
        assert!(own.entries > default.entries && own.metadata > default.metadata);
    }

    #[tokio::test]
    #[ignore = "downloads a CUDA model server into ARCA_GPU_IMAGE_DIR: needs mkfs.erofs and 25 GB of disk"]
    async fn a_published_model_server_is_built_within_the_limits() {
        let dir = PathBuf::from(std::env::var_os("ARCA_GPU_IMAGE_DIR").unwrap());
        let reference = "ghcr.io/ggml-org/llama.cpp@sha256:8ea427ae20c168110d9c6cbbcb0bc9f0d4578ca9223d402906aa1910103e69e5";
        let began = Instant::now();
        let builder = FilesystemBuilder {
            limits: image_limits(u64::MAX),
            ..FilesystemBuilder::default()
        };
        let build = registry_image(reference.into(), dir.clone(), builder, began + IMAGE_BUILD);
        let (image, config) = build.await.unwrap();
        let bytes = image.path.metadata().unwrap().len();
        println!("{bytes} bytes in {:?}: {config:?}", began.elapsed());
        // More than any other image may unpack to.
        assert!(bytes > Limits::default().bytes);
        assert_eq!(std::fs::read_dir(dir).unwrap().count(), 1);
    }

    #[test]
    fn the_root_helper_gets_its_input_and_is_heard_when_it_refuses() {
        let run = |script: &str, input| {
            let program = ["sh", "-c", script, "helper"].map(String::from);
            run_helper(&program, &Command::Gpu(GpuCommand::Probe), input)
        };
        assert_eq!(run("echo $*", Input::Nothing).unwrap(), "gpu probe\n");
        assert_eq!(
            run("cat", Input::Bytes(b"a request".into())).unwrap(),
            "a request"
        );
        let manifest =
            || std::fs::File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
        let cancel = Cancel::default();
        let read = run("cat", Input::File(manifest(), cancel.clone())).unwrap();
        assert!(read.contains("name = \"arca\""));
        cancel.cancel();
        assert_eq!(run("cat", Input::File(manifest(), cancel)).unwrap(), "");
        let large = Input::Bytes(vec![b' '; 1 << 20]);
        let refused = "echo 'arca-fc-helper: gpu: the cards are taken' >&2; exit 1";
        assert_eq!(run(refused, large).unwrap_err(), "the cards are taken");
        assert!(
            run("exit 3", Input::Nothing)
                .unwrap_err()
                .contains("the root helper failed")
        );
    }
}
