//! GPU services: the owner's containers with NVIDIA cards, on a node without Incus. The root helper
//! (`arca-fc-helper gpu`) runs each under its own systemd unit, so a service outlives a restart of Arca; this module
//! decides what runs, builds the image, and watches.
//!
//! A service shares the host's kernel and NVIDIA driver, so it is never a tenant's. It starts cold: there is no snapshot
//! of a card's memory, and it does not move to another node.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use arca_metrics::gpu::{Nvidia, normalize_pci};
use arca_mvm_engine::helper::gpu::spec::{DataVolume, GpuCount, Request};
use arca_mvm_engine::helper::gpu::{Card, GpuCommand, Readiness, SLOTS, Status, UnitState, choose};
use arca_mvm_engine::helper::{Command, Subnet, WorkloadImage, pool_tag};
use arca_mvm_engine::workload::public_dns;
use serde::Deserialize;
use tokio::runtime::Handle;

use crate::config::NodeConfig;
use crate::fleet::heartbeat::{Gpu, GpuMode, Vendor};
use crate::kernel::Kernel;
use crate::service::{Runtime, ServiceConfig};
use crate::workloads::{self, EXPLICIT_BOOT, IMAGE_BUILD, ImageSource};

/// How often the node looks at its cards for the fleet.
const WATCH: Duration = Duration::from_secs(60);
/// How long a node that just started tries again: the driver may load after Arca does.
const RESUME_TRIES: u32 = 20;
const RESUME_PAUSE: Duration = Duration::from_secs(15);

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

/// What a service is doing, in the words its status shows.
pub(crate) struct Seen {
    pub state: &'static str,
    pub note: Option<String>,
    pub cards: Vec<Card>,
}

/// A start that did not fail.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Started {
    Healthy,
    /// The program runs and does not answer yet: a large model may still be loading.
    Loading,
}

type Probing = dyn Fn(SocketAddr, Option<&str>) -> bool + Send + Sync;
type Helper = dyn Fn(&[String], &Command, Input) -> Result<String, String> + Send + Sync;

/// What a command of the root helper reads.
pub(crate) enum Input {
    Nothing,
    Bytes(Vec<u8>),
    File(std::fs::File),
}

/// Runs the root helper, and gives its answer or its own words for a refusal.
fn run_helper(program: &[String], command: &Command, input: Input) -> Result<String, String> {
    let failed = |error: std::io::Error| format!("the root helper: {error}");
    let (stdin, bytes) = match input {
        Input::Nothing => (Stdio::null(), Vec::new()),
        Input::Bytes(bytes) => (Stdio::piped(), bytes),
        Input::File(file) => (file.into(), Vec::new()),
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
        // A helper that refuses before it reads closes its end; its own words say why.
        let _ = stdin.write_all(&bytes);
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
    pub images: ImageSource,
    pub nvidia: Arc<dyn Nvidia>,
    pub answers: Arc<Probing>,
    /// How long a start waits for health, and between two looks.
    pub boot: Duration,
    pub pace: Duration,
}

impl Default for Edges {
    fn default() -> Self {
        Self {
            helper: Arc::new(run_helper),
            images: workloads::registry_images(),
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
        }
    }
}

pub(crate) struct GpuServices {
    config: Config,
    subnet: Subnet,
    kernel: Weak<Mutex<Kernel>>,
    handle: Handle,
    state: PathBuf,
    edges: Edges,
    /// The services a start, stop or removal is changing now.
    changing: Mutex<BTreeSet<String>>,
    /// Held from an image's publication until its service holds it, and while unheld images are deleted.
    images: Mutex<()>,
    /// The cards the last look found, or `None` when the node cannot run a GPU service now.
    fleet: Mutex<Option<Vec<Gpu>>>,
}

/// One service's turn to be changed, given back when dropped.
pub(crate) struct Turn {
    node: Arc<GpuServices>,
    id: String,
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.node
            .changing
            .lock()
            .expect("GPU service turns")
            .remove(&self.id);
    }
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
            images: Mutex::default(),
            fleet: Mutex::default(),
        });
        node.command(&network, Input::Nothing)?;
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
        let id = config.entry_id();
        if !self
            .changing
            .lock()
            .expect("GPU service turns")
            .insert(id.clone())
        {
            return Err(format!(
                "another change of service {} is running",
                config.name
            ));
        }
        Ok(Turn {
            node: Arc::clone(self),
            id,
        })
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
        choose(&cards, count, &taken, &busy)?;
        Ok(busy)
    }

    /// Starts the service, whose turn the caller holds, and waits until it answers. A service whose program ends is
    /// stopped again and its last lines are in the refusal.
    pub(crate) fn start(&self, config: &ServiceConfig) -> Result<Started, String> {
        config.ensure_not_removing()?;
        let app = config
            .workload_app
            .as_ref()
            .ok_or("the service has no approved settings")?;
        let gpu = app
            .gpu
            .as_ref()
            .ok_or("the service has no approved cards")?;
        let secrets = workloads::read_secrets(
            &self.state,
            &config.entry_id(),
            &app.secrets,
            &app.optional_secrets,
        )?;
        let slot = self.slot(config)?;
        let busy = self.could_start(gpu.nvidia)?;
        let deadline = Instant::now() + IMAGE_BUILD;
        let build = (self.edges.images)(
            app.image.clone(),
            self.state.join("workload-images"),
            deadline,
        );
        let (built, oci) = self
            .handle
            .block_on(async { tokio::time::timeout_at(deadline.into(), build).await })
            .map_err(|_| "the image build deadline expired")??;
        let image = built
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        let image = WorkloadImage::parse(image)?;
        let (program, args) = workloads::command(&app.command, &oci)?;
        let address = self.subnet.guest(slot);
        let (mut env, secret_env) = workloads::environment(config, app, &oci, &secrets, address);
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
        let pool = self.config.name.clone();
        let data = match (&config.data, workloads::volume(config)?) {
            (Some(data), Some(bytes)) => {
                let file = self.volume(config)?;
                self.command(
                    &Command::WorkloadVolume {
                        pool,
                        name: file.clone(),
                        bytes,
                    },
                    Input::Nothing,
                )?;
                Some(DataVolume {
                    file,
                    path: data.path.clone(),
                })
            }
            _ => None,
        };
        let request = Request {
            image: image.name().into(),
            args: std::iter::once(program).chain(args).collect(),
            env,
            cwd: workloads::workdir(&oci),
            uid: gpu.uid,
            gid: gpu.gid,
            cards: gpu.nvidia,
            busy,
            memory_bytes: resources.memory_mib << 20,
            cpus: resources.cpu,
            shm_bytes: gpu.shm_bytes().ok_or("invalid ociGpu.shmSize")?,
            data,
            subnet: self.config.subnet.clone(),
            slot,
            users: self.config.uid_range,
            dns: self.config.dns.clone(),
        };
        request.check()?;
        let request = serde_json::to_vec(&request).map_err(|error| error.to_string())?;
        let (pool, name) = self.named(config)?;
        {
            let _images = self.images.lock().expect("GPU images");
            let file = std::fs::File::open(&built.path).map_err(|error| error.to_string())?;
            self.command(&Command::Gpu(GpuCommand::Publish(image)), Input::File(file))?;
            self.command(
                &Command::Gpu(GpuCommand::Start { pool, name }),
                Input::Bytes(request),
            )?;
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

    fn wait(&self, config: &ServiceConfig) -> Result<Started, String> {
        let until = Instant::now() + self.edges.boot;
        loop {
            std::thread::sleep(self.edges.pace);
            let unit = self.status(config)?;
            if unit.state != UnitState::Running || unit.restarts > 0 {
                let lines = self.logs(config, 20).unwrap_or_default();
                return Err(format!(
                    "{}. Its last lines: {}",
                    failure(&unit),
                    self.redacted(config, &lines)
                ));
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
                };
            }
        };
        let (state, note) = match unit.state {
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
                Some("it should run and does not; instance_start starts it".into()),
            ),
            UnitState::Stopped => ("stopped", None),
        };
        // A unit that ended keeps the record of its last cards and holds none.
        let cards = if live(&unit) { unit.cards } else { Vec::new() };
        Seen { state, note, cards }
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
            let command = Command::WorkloadVolumeRemove {
                pool: self.config.name.clone(),
                name: self.volume(config)?,
            };
            self.command(&command, Input::Nothing)?;
        }
        let _images = self.images.lock().expect("GPU images");
        self.gpu(GpuCommand::Prune).map(drop)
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

    /// Makes what runs match the records once: a service that should run and does is left alone, one that does not is
    /// started, and one of this pool that should not run is stopped. The names of those that are still not as recorded.
    ///
    /// A service is recorded stopped until its start is over, so one whose turn somebody holds is passed over: a model
    /// the owner has just started and that still loads is not taken for a stray.
    pub(crate) fn settle(self: &Arc<Self>) -> Result<Vec<(String, String)>, String> {
        let gone = "the node is shutting down";
        // Before the records: a unit always has its record first, so one without a record is nobody's.
        let list = self.gpu(GpuCommand::List {
            pool: self.config.name.clone(),
        })?;
        let units: Vec<Status> =
            serde_json::from_str(&list).map_err(|error| format!("the root helper: {error}"))?;
        let records = self.records().ok_or(gone)?;
        let of = |unit: &Status, record: &ServiceConfig| {
            self.unit(record).is_ok_and(|name| name == unit.name)
        };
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
            // As it is now that nobody else can change it.
            let now = self.records().ok_or(gone)?;
            let Some(record) = now.iter().find(|now| now.id == record.id) else {
                continue;
            };
            let settled =
                self.runs(record)
                    .and_then(|runs| match (runs, record.start && !record.removing) {
                        (true, false) => self.stop(record),
                        (false, true) => self.start(record).map(drop),
                        _ => Ok(()),
                    });
            if let Err(why) = settled {
                unsettled.push((record.name.clone(), why));
            }
        }
        Ok(unsettled)
    }

    /// At the node's start, on a thread of its own: settles, trying again while the driver may still be loading, and
    /// then watches the cards for the fleet.
    pub(crate) fn resume(self: &Arc<Self>) -> std::io::Result<()> {
        let weak = Arc::downgrade(self);
        std::thread::Builder::new()
            .name("gpu-services".into())
            .spawn(move || {
                for attempt in 1..=RESUME_TRIES {
                    let Some(node) = weak.upgrade() else { return };
                    node.look();
                    let left = match node.settle() {
                        Ok(left) => left,
                        Err(why) => vec![("GPU services".into(), why)],
                    };
                    drop(node);
                    if left.is_empty() {
                        break;
                    }
                    for (name, why) in left {
                        eprintln!("arca: {name}: attempt {attempt} of {RESUME_TRIES}: {why}");
                    }
                    std::thread::sleep(RESUME_PAUSE);
                }
                while let Some(node) = weak.upgrade() {
                    node.look();
                    drop(node);
                    std::thread::sleep(WATCH);
                }
            })?;
        Ok(())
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
        let file = std::fs::File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
        assert!(
            run("cat", Input::File(file))
                .unwrap()
                .contains("name = \"arca\"")
        );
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
