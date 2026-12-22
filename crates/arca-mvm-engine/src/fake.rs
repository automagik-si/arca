//! A fake root helper whose jails run a fake Firecracker and a fake guest agent, for the launcher's tests.
//!
//! [`FakeHelper`] keeps its jails and its snapshot store in a scratch folder, as the real helper does. A jail's fake
//! Firecracker serves the API calls the launcher makes on the jail's `api.sock` (the boot settings, `InstanceStart`,
//! pause, snapshot create and load) and, once booted or restored, a fake vsock socket `v.sock` that answers
//! `CONNECT 52` and hands the connection to a fake agent speaking the real protocol ([`arca_fc_agent::serve`]).
//!
//! A job's disk is the jail's `rootfs.ext4`, a copy of the class's frozen root file: the fake agent writes a job's
//! `writes` there and fails a job whose `absent` paths it finds, so the state-leak test reads real copies. With a
//! [`FakeGitHub`], the agent's runner registers with the configuration it was handed and runs the job GitHub gives it.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use arca_fc_agent::{
    AppStart, CxStart, Guest, Identity, Role, Start, WorkspaceStart, WorkspaceStartError,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::helper::{
    API_SOCKET, Command, FIRECRACKER_LOG, Helper, ROOT_DISK, SNAPSHOT_FILES, SNAPSHOT_MEMORY,
    SNAPSHOT_STATE, VSOCK_SOCKET, WorkspaceCommand, WorkspaceStorage, class_snapshot_present,
    seal_class_snapshot,
};
use crate::LaunchError;

/// One API call a fake Firecracker took.
#[derive(Debug, Clone, PartialEq)]
pub struct ApiCall {
    pub jail: String,
    pub method: String,
    pub path: String,
    pub body: Value,
}

#[derive(Default)]
struct World {
    commands: Vec<Command>,
    api: Vec<ApiCall>,
    identities: Vec<(String, Identity)>,
    starts: Vec<(String, Start)>,
    cx_calls: Vec<(String, &'static str)>,
    fail_cx_starts: u32,
    fail_restores: u32,
    fail_boots: u32,
    fail_ends: u32,
    not_ready: u32,
    fail_app_starts: u32,
    drain_gate: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
    app_unready: bool,
    app_starts: Vec<(String, AppStart)>,
    workspace_starts: Vec<WorkspaceStart>,
    workspace_update_checks: Vec<String>,
    workspace_storage: WorkspaceStorage,
    refuse_workspace_network: bool,
    exit_code: i64,
    jails: BTreeMap<String, Arc<FakeVm>>,
    gate: Option<(String, mpsc::Sender<Command>, mpsc::Receiver<()>)>,
    panic_end: Option<mpsc::Sender<()>>,
}

/// A panic's payload that says when it is dropped: once the thread that caught it is done with it.
struct Unwound(mpsc::Sender<()>);

impl Drop for Unwound {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

struct FakeVm {
    name: String,
    root: PathBuf,
    slot: u32,
    workspace: bool,
    stopped: AtomicBool,
    cx: AtomicBool,
    app: AtomicBool,
    /// The memory its machine settings gave it.
    mib: AtomicU64,
    agent: Mutex<Option<Arc<FakeAgent>>>,
}

impl FakeVm {
    /// The process ends: its sockets stop answering.
    fn stop(&self) {
        if !self.stopped.swap(true, Ordering::SeqCst) {
            for socket in [API_SOCKET, VSOCK_SOCKET] {
                let path = self.root.join(socket);
                let _ = UnixStream::connect(&path);
                let _ = fs::remove_file(&path);
            }
        }
    }
}

/// The fake helper. Clones share it.
#[derive(Clone)]
pub struct FakeHelper {
    world: Arc<Mutex<World>>,
    dir: PathBuf,
    runner_jobs: Option<Arc<dyn RunnerJobs>>,
}

fn lock(world: &Mutex<World>) -> std::sync::MutexGuard<'_, World> {
    world
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Runner simulation used by a fake guest.
pub trait RunnerJobs: Send + Sync + 'static {
    /// Registers a runner using its one-time configuration.
    fn register(&self, jit: &str) -> Option<String>;
    /// Runs an assigned job once it is due to finish and returns whether it finished.
    fn run_if_finished(&self, runner: &str, disk: &Path) -> bool;
}

impl FakeHelper {
    /// A fake helper keeping its jails and store under `dir`; its agents' runners exit 0 at once.
    pub fn new(dir: &Path) -> Self {
        Self::make(dir, None)
    }

    /// A fake helper whose agents' runners register and execute jobs.
    pub fn with_runner_jobs(dir: &Path, runner_jobs: impl RunnerJobs) -> Self {
        Self::make(dir, Some(Arc::new(runner_jobs)))
    }

    fn make(dir: &Path, runner_jobs: Option<Arc<dyn RunnerJobs>>) -> Self {
        let _ = fs::create_dir_all(dir.join("jails"));
        let _ = fs::create_dir_all(dir.join("store"));
        Self {
            world: Arc::new(Mutex::new(World::default())),
            dir: dir.to_path_buf(),
            runner_jobs,
        }
    }

    /// Every command the helper was given, in order.
    pub fn commands(&self) -> Vec<Command> {
        lock(&self.world).commands.clone()
    }

    /// Every API call the fake Firecrackers took, in order.
    pub fn api_calls(&self) -> Vec<ApiCall> {
        lock(&self.world).api.clone()
    }

    /// Every identity a fake agent was given, with its jail.
    pub fn identities(&self) -> Vec<(String, Identity)> {
        lock(&self.world).identities.clone()
    }

    /// Every runner start a fake agent was given, with its jail.
    pub fn starts(&self) -> Vec<(String, Start)> {
        lock(&self.world).starts.clone()
    }

    pub fn cx_calls(&self) -> Vec<(String, &'static str)> {
        lock(&self.world).cx_calls.clone()
    }

    pub fn fail_cx_starts(&self, count: u32) {
        lock(&self.world).fail_cx_starts = count;
    }

    /// The next `count` snapshot loads fail, and their Firecracker ends, as the real one does.
    pub fn fail_restores(&self, count: u32) {
        lock(&self.world).fail_restores = count;
    }

    /// The next `count` class boots fail at the jail.
    pub fn fail_boots(&self, count: u32) {
        lock(&self.world).fail_boots = count;
    }

    /// The next `count` ends fail.
    pub fn fail_ends(&self, count: u32) {
        lock(&self.world).fail_ends = count;
    }

    /// A new agent answers "not ready" to this many `hello`s first.
    pub fn not_ready(&self, hellos: u32) {
        lock(&self.world).not_ready = hellos;
    }

    /// The next `count` app starts fail in the guest, as an app whose new version does not come up.
    pub fn fail_app_starts(&self, count: u32) {
        lock(&self.world).fail_app_starts = count;
    }

    /// While `unready`, a started app does not pass its health check, as one that is still coming up.
    pub fn app_unready(&self, unready: bool) {
        lock(&self.world).app_unready = unready;
    }

    /// Hold the next guest Drain reply until the sender is dropped.
    pub fn pause_app_drain(&self) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (reached, draining) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        lock(&self.world).drain_gate = Some((reached, paused));
        (draining, resume)
    }

    /// Every app start a fake app guest took, by jail.
    pub fn app_starts(&self) -> Vec<(String, AppStart)> {
        lock(&self.world).app_starts.clone()
    }

    pub fn workspace_starts(&self) -> Vec<WorkspaceStart> {
        lock(&self.world).workspace_starts.clone()
    }

    pub fn set_workspace_storage(&self, storage: WorkspaceStorage) {
        lock(&self.world).workspace_storage = storage;
    }

    pub fn refuse_workspace_network(&self, refuse: bool) {
        lock(&self.world).refuse_workspace_network = refuse;
    }

    pub fn workspace_update_checks(&self) -> Vec<String> {
        lock(&self.world).workspace_update_checks.clone()
    }

    /// The exit code of a runner with no fake GitHub.
    pub fn exit_code(&self, code: i64) {
        lock(&self.world).exit_code = code;
    }

    /// The jail's Firecracker process ends, as in a crash.
    pub fn crash(&self, name: &str) {
        if let Some(vm) = lock(&self.world).jails.get(name) {
            vm.stop();
        }
    }

    /// The next command whose first word is `word` (`end`, `keep`, …) takes effect, then its reply waits: the command
    /// goes to the returned receiver, and the reply goes back once the returned sender sends or is dropped.
    pub fn gate(&self, word: &str) -> (mpsc::Receiver<Command>, mpsc::Sender<()>) {
        let ((reached, on_reached), (go, on_go)) = (mpsc::channel(), mpsc::channel());
        lock(&self.world).gate = Some((word.to_string(), reached, on_go));
        (on_reached, go)
    }

    /// The next end panics before it takes effect. The returned receiver hears when the panic is dropped: for a
    /// thread of its own, once that thread has unwound.
    pub fn panic_on_end(&self) -> mpsc::Receiver<()> {
        let (unwound, on_unwound) = mpsc::channel();
        lock(&self.world).panic_end = Some(unwound);
        on_unwound
    }

    /// Every failure, gate and panic armed and not yet taken is dropped: a reply paused already waits for its own
    /// sender.
    pub fn disarm(&self) {
        let mut world = lock(&self.world);
        world.fail_restores = 0;
        world.fail_boots = 0;
        world.fail_ends = 0;
        world.gate = None;
        world.drain_gate = None;
        world.panic_end = None;
    }

    /// The jails that exist now.
    pub fn jails(&self) -> Vec<String> {
        lock(&self.world).jails.keys().cloned().collect()
    }

    /// Each jail that exists now, with the slot of the boot or restore that made it.
    pub fn jail_slots(&self) -> BTreeMap<String, u32> {
        let world = lock(&self.world);
        world
            .jails
            .iter()
            .map(|(name, vm)| (name.clone(), vm.slot))
            .collect()
    }

    /// The store's snapshot folders, `<pool>/<key>`.
    pub fn snapshots(&self) -> Vec<String> {
        let mut found = Vec::new();
        for pool in fs::read_dir(self.dir.join("store"))
            .into_iter()
            .flatten()
            .flatten()
        {
            for key in fs::read_dir(pool.path()).into_iter().flatten().flatten() {
                found.push(format!(
                    "{}/{}",
                    pool.file_name().to_string_lossy(),
                    key.file_name().to_string_lossy()
                ));
            }
        }
        found.sort();
        found
    }

    /// The folder the fake keeps the class's frozen root file in.
    pub fn store(&self) -> PathBuf {
        self.dir.join("store")
    }

    fn jail_root(&self, name: &str) -> PathBuf {
        self.dir.join("jails").join(name).join("root")
    }

    fn spawn(&self, name: &str, root: &Path, slot: u32, workspace: bool) -> Result<(), String> {
        let vm = Arc::new(FakeVm {
            name: name.to_string(),
            root: root.to_path_buf(),
            slot,
            workspace,
            stopped: AtomicBool::new(false),
            cx: AtomicBool::new(false),
            app: AtomicBool::new(false),
            mib: AtomicU64::new(0),
            agent: Mutex::new(None),
        });
        let listener =
            UnixListener::bind(root.join(API_SOCKET)).map_err(|error| error.to_string())?;
        lock(&self.world)
            .jails
            .insert(name.to_string(), Arc::clone(&vm));
        let helper = self.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if vm.stopped.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                let helper = helper.clone();
                let vm = Arc::clone(&vm);
                std::thread::spawn(move || helper.api(&vm, stream));
            }
        });
        Ok(())
    }

    /// One API request to a fake Firecracker.
    fn api(&self, vm: &Arc<FakeVm>, stream: UnixStream) {
        let mut reader = BufReader::new(match stream.try_clone() {
            Ok(stream) => stream,
            Err(_) => return,
        });
        let mut line = String::new();
        // A connection closed without a request is a probe of the socket.
        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
            return;
        }
        let mut parts = line.split_whitespace();
        let (method, path) = (
            parts.next().unwrap_or_default().to_string(),
            parts.next().unwrap_or_default().to_string(),
        );
        let mut length = 0;
        loop {
            let mut header = String::new();
            if reader.read_line(&mut header).is_err() {
                return;
            }
            let header = header.trim_end();
            if header.is_empty() {
                break;
            }
            if let Some((name, value)) = header.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0u8; length];
        if reader.read_exact(&mut body).is_err() {
            return;
        }
        let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        lock(&self.world).api.push(ApiCall {
            jail: vm.name.clone(),
            method: method.clone(),
            path: path.clone(),
            body: body.clone(),
        });
        let (status, answer, then_stop) = match (method.as_str(), path.as_str()) {
            ("GET", "/") => (200, json!({ "state": "Running" }).to_string(), false),
            ("PUT", "/machine-config") => {
                let mib = body["mem_size_mib"].as_u64().unwrap_or_default();
                vm.mib.store(mib, Ordering::SeqCst);
                (204, String::new(), false)
            }
            ("PUT", "/boot-source") => {
                if let Some(args) = body["boot_args"].as_str() {
                    let role = Role::from_kernel(Ok(args.as_bytes().to_vec()));
                    vm.cx.store(role == Ok(Role::Cx), Ordering::SeqCst);
                    vm.app.store(role == Ok(Role::App), Ordering::SeqCst);
                }
                (204, String::new(), false)
            }
            ("PUT", "/actions") if vm.workspace && body["action_type"] == "SendCtrlAltDel" => {
                vm.stop();
                (204, String::new(), false)
            }
            ("PUT", "/actions") => {
                self.start_agent(vm);
                (204, String::new(), false)
            }
            ("PUT", "/snapshot/create") => {
                let state = if vm.cx.load(Ordering::SeqCst) {
                    "cx"
                } else if vm.app.load(Ordering::SeqCst) {
                    "app"
                } else {
                    "state"
                };
                let _ = fs::write(vm.root.join(SNAPSHOT_STATE), state);
                // As large as the machine's memory, as the real one is, and all of it a hole.
                let _ = fs::File::create(vm.root.join(SNAPSHOT_MEMORY))
                    .and_then(|memory| memory.set_len(vm.mib.load(Ordering::SeqCst) << 20));
                (204, String::new(), false)
            }
            ("PUT", "/snapshot/load") => {
                let failing = {
                    let mut world = lock(&self.world);
                    let failing = world.fail_restores > 0;
                    world.fail_restores = world.fail_restores.saturating_sub(1);
                    failing
                };
                if failing || !vm.root.join(SNAPSHOT_MEMORY).exists() {
                    // The real one logs why before it answers; its log is the jail's bounded `fc.log`.
                    let _ = fs::write(
                        vm.root.join(FIRECRACKER_LOG),
                        "fake firecracker: the memory file does not match the state file\n",
                    );
                    (
                        400,
                        json!({ "fault_message": "Load snapshot error" }).to_string(),
                        true,
                    )
                } else {
                    let state =
                        fs::read_to_string(vm.root.join(SNAPSHOT_STATE)).unwrap_or_default();
                    vm.cx.store(state == "cx", Ordering::SeqCst);
                    vm.app.store(state == "app", Ordering::SeqCst);
                    self.start_agent(vm);
                    (204, String::new(), false)
                }
            }
            ("PUT" | "PATCH", _) => (204, String::new(), false),
            _ => (
                400,
                json!({ "fault_message": "unknown" }).to_string(),
                false,
            ),
        };
        let reason = match status {
            200 => "OK",
            204 => "No Content",
            _ => "Bad Request",
        };
        let mut stream = reader.into_inner();
        let _ = stream.write_all(
            format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{answer}",
                answer.len()
            )
            .as_bytes(),
        );
        if then_stop {
            vm.stop();
        }
    }

    fn start_agent(&self, vm: &Arc<FakeVm>) {
        let not_ready = lock(&self.world).not_ready;
        let agent = Arc::new(FakeAgent {
            role: if vm.workspace {
                Role::Workspace
            } else if vm.cx.load(Ordering::SeqCst) {
                Role::Cx
            } else if vm.app.load(Ordering::SeqCst) {
                Role::App
            } else {
                Role::Runner
            },
            name: vm.name.clone(),
            root: vm.root.clone(),
            world: Arc::clone(&self.world),
            runner_jobs: self.runner_jobs.clone(),
            not_ready: Mutex::new(not_ready),
            state: Mutex::new(AgentState::default()),
        });
        *vm.agent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::clone(&agent));
        let Ok(listener) = UnixListener::bind(vm.root.join(VSOCK_SOCKET)) else {
            return;
        };
        let vm = Arc::clone(vm);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if vm.stopped.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else { continue };
                let agent = Arc::clone(&agent);
                std::thread::spawn(move || {
                    let mut line = Vec::new();
                    let mut byte = [0u8; 1];
                    while stream.read(&mut byte).is_ok_and(|read| read == 1) && byte[0] != b'\n' {
                        line.push(byte[0]);
                    }
                    if line != format!("CONNECT {}", arca_fc_agent::PORT).as_bytes() {
                        return;
                    }
                    if stream.write_all(b"OK 1073741824\n").is_ok() {
                        let _ = arca_fc_agent::serve(stream, agent.as_ref());
                    }
                });
            }
        });
    }
}

#[derive(Default)]
struct AgentState {
    runner: Option<String>,
    identified: bool,
    started: bool,
    exit: Option<i64>,
}

/// A fake guest agent: the real protocol, the machine's state in memory and on the jail's disk file.
struct FakeAgent {
    role: Role,
    name: String,
    root: PathBuf,
    world: Arc<Mutex<World>>,
    runner_jobs: Option<Arc<dyn RunnerJobs>>,
    not_ready: Mutex<u32>,
    state: Mutex<AgentState>,
}

impl FakeAgent {
    fn state(&self) -> std::sync::MutexGuard<'_, AgentState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Guest for FakeAgent {
    fn role(&self) -> Role {
        self.role
    }

    fn workspace_start(&self, start: &WorkspaceStart) -> Result<(), WorkspaceStartError> {
        lock(&self.world).workspace_starts.push(start.clone());
        self.state().started = true;
        Ok(())
    }

    fn workspace_ready(&self) -> bool {
        self.state().started
    }

    fn workspace_update_now(&self) -> Result<(), String> {
        lock(&self.world)
            .workspace_update_checks
            .push(self.name.clone());
        Ok(())
    }

    fn cx_identified(&self) -> bool {
        self.state().identified
    }

    fn cx_start(&self, start: &CxStart) -> Result<(), String> {
        let mut state = self.state();
        let mut world = lock(&self.world);
        world.cx_calls.push((self.name.clone(), "start"));
        if world.fail_cx_starts > 0 {
            world.fail_cx_starts -= 1;
            return Err("fixture refused CX start".into());
        }
        if !start.secrets.contains_key("ALEX_DAEMON_TOKEN") {
            return Err("fixture saw no daemon token".into());
        }
        state.started = true;
        Ok(())
    }

    fn cx_health(&self) -> bool {
        self.state().started
    }

    fn cx_stop(&self) -> Result<(), String> {
        self.state().started = false;
        Ok(())
    }

    fn ready(&self) -> bool {
        let mut left = self
            .not_ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *left > 0 {
            *left -= 1;
            return false;
        }
        true
    }

    fn workload_identified(&self) -> bool {
        self.role == Role::App && self.state().identified
    }

    fn app_start(&self, start: &AppStart) -> Result<(), String> {
        let mut state = self.state();
        let mut world = lock(&self.world);
        if world.fail_app_starts > 0 {
            world.fail_app_starts -= 1;
            return Err("fixture refused app start".into());
        }
        world.app_starts.push((self.name.clone(), start.clone()));
        state.started = true;
        Ok(())
    }

    fn app_health(&self) -> bool {
        self.state().started && !lock(&self.world).app_unready
    }

    fn app_drain(&self) -> Result<(), String> {
        let gate = lock(&self.world).drain_gate.take();
        if let Some((reached, paused)) = gate {
            let _ = reached.send(());
            let _ = paused.recv();
        }
        self.state().started = false;
        Ok(())
    }

    fn identity(&self, identity: &Identity) -> Result<(), String> {
        if self.role() == Role::App {
            self.state().identified = true;
        }
        if self.role() == Role::Cx {
            self.state().identified = true;
            lock(&self.world)
                .cx_calls
                .push((self.name.clone(), "identity"));
        }
        lock(&self.world)
            .identities
            .push((self.name.clone(), identity.clone()));
        Ok(())
    }

    fn start(&self, start: &Start) -> Result<(), String> {
        let mut state = self.state();
        if state.started {
            return Err("the runner was started already".to_string());
        }
        state.started = true;
        lock(&self.world)
            .starts
            .push((self.name.clone(), start.clone()));
        match &self.runner_jobs {
            Some(jobs) => match jobs.register(&start.jit) {
                Some(runner) => state.runner = Some(runner),
                None => state.exit = Some(2),
            },
            None => state.exit = Some(lock(&self.world).exit_code),
        }
        Ok(())
    }

    fn wait(&self, wait: Duration) -> Result<Option<i64>, String> {
        let until = Instant::now() + wait.min(Duration::from_millis(200));
        loop {
            {
                let mut state = self.state();
                if let Some(code) = state.exit {
                    return Ok(Some(code));
                }
                if let (Some(runner), Some(jobs)) = (&state.runner, &self.runner_jobs)
                    && jobs.run_if_finished(runner, &self.root.join(ROOT_DISK))
                {
                    state.exit = Some(0);
                    return Ok(Some(0));
                }
            }
            if Instant::now() >= until {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn log_bytes(&self) -> u64 {
        0
    }

    fn logs(&self) -> Result<Option<Vec<u8>>, String> {
        Ok(self
            .state()
            .exit
            .map(|_| format!("logs of {}", self.name).into_bytes()))
    }
}

fn fake_digest(command: &Command) -> String {
    let digest = Sha256::digest(command.args().join(" ").as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl Helper for FakeHelper {
    fn run(&self, command: &Command) -> Result<String, LaunchError> {
        let answer = self.answer(command);
        let gate = lock(&self.world)
            .gate
            .take_if(|(word, ..)| command.args().first() == Some(word));
        if let Some((_, reached, go)) = gate {
            let _ = reached.send(command.clone());
            let _ = go.recv();
        }
        answer
    }
}

impl FakeHelper {
    fn workspace(&self, command: &WorkspaceCommand) -> Result<String, LaunchError> {
        let id = match command {
            WorkspaceCommand::ImageSize(name) => {
                let image = self.dir.join("store/.vm-imports").join(name);
                return fs::File::open(image)
                    .and_then(|f| arca_fc_helper::raw_image::validate(&f))
                    .map(|n| n.to_string())
                    .map_err(|e| LaunchError(e.to_string()));
            }
            WorkspaceCommand::Console(_) => return Ok("booting\nready\n".into()),
            WorkspaceCommand::RootfsExists(_) => return Ok("true".into()),
            WorkspaceCommand::Storage => {
                return Ok(json!(lock(&self.world).workspace_storage).to_string());
            }
            WorkspaceCommand::AdoptImage { id, .. }
            | WorkspaceCommand::BootImported { id, .. }
            | WorkspaceCommand::Create(id, _)
            | WorkspaceCommand::Inspect(id)
            | WorkspaceCommand::Network(id, _)
            | WorkspaceCommand::Boot { id, .. }
            | WorkspaceCommand::Clean(id, _)
            | WorkspaceCommand::WaitImported(id)
            | WorkspaceCommand::Wait(id)
            | WorkspaceCommand::Kill(id)
            | WorkspaceCommand::Remove(id, _) => id,
            _ => return Err(LaunchError("unsupported fake workspace command".into())),
        };
        let name = format!("ws-{id}");
        let root = self.jail_root(&name);
        let jail = root.parent().expect("a jail root has a parent");
        let disks = match command {
            WorkspaceCommand::AdoptImage { .. }
            | WorkspaceCommand::BootImported { .. }
            | WorkspaceCommand::Create(_, WorkspaceStorage::Local)
            | WorkspaceCommand::Boot {
                storage: WorkspaceStorage::Local,
                ..
            }
            | WorkspaceCommand::Remove(_, WorkspaceStorage::Local) => "local-workspace-disks",
            _ => "workspace-disks",
        };
        let disk = self.dir.join(disks).join(&name);
        let running = lock(&self.world)
            .jails
            .get(&name)
            .is_some_and(|vm| !vm.stopped.load(Ordering::SeqCst));
        let io = |error: std::io::Error| LaunchError(error.to_string());
        match command {
            WorkspaceCommand::AdoptImage { image, .. } => {
                fs::create_dir_all(disk.parent().expect("disk parent")).map_err(io)?;
                let mut dest = fs::File::create_new(disk).map_err(io)?;
                std::io::copy(
                    &mut fs::File::open(self.dir.join("store/.vm-imports").join(image))
                        .map_err(io)?,
                    &mut dest,
                )
                .map_err(io)?;
            }
            WorkspaceCommand::Create(..) => {
                fs::create_dir_all(disk.parent().expect("a workspace disk has a parent"))
                    .map_err(io)?;
                fs::File::create_new(disk).map_err(io)?;
            }
            WorkspaceCommand::Inspect(_) => {
                return Ok(json!({ "root": root, "running": running }).to_string());
            }
            WorkspaceCommand::Network(_, _) if lock(&self.world).refuse_workspace_network => {
                return Err(LaunchError("the workspace firewall update failed".into()));
            }
            WorkspaceCommand::Network(_, _) => {}
            WorkspaceCommand::WaitImported(_) => return Ok((!running).to_string()),
            WorkspaceCommand::Wait(_) => {
                return if running {
                    Err(LaunchError("the fake workspace is still running".into()))
                } else {
                    Ok(String::new())
                };
            }
            WorkspaceCommand::Kill(_) => {
                self.crash(&name);
                return Ok(running.to_string());
            }
            WorkspaceCommand::Boot { .. } | WorkspaceCommand::BootImported { .. } => {
                match fs::create_dir(jail) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        return Err(LaunchError(format!("the jail {name} exists already")));
                    }
                    Err(error) => return Err(io(error)),
                }
                fs::File::open(disk).map_err(io)?;
                fs::create_dir(&root).map_err(io)?;
                self.spawn(&name, &root, 0, true).map_err(LaunchError)?;
                return Ok(json!({ "root": root }).to_string());
            }
            WorkspaceCommand::Clean(..) | WorkspaceCommand::Remove(..) => {
                if running {
                    return Err(LaunchError(format!("the jail {name} is still running")));
                }
                match fs::remove_dir_all(jail) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(io(error)),
                }
                lock(&self.world).jails.remove(&name);
                if matches!(command, WorkspaceCommand::Remove(..)) {
                    match fs::remove_file(disk) {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => return Err(io(error)),
                    }
                }
            }
            _ => unreachable!(),
        }
        Ok(String::new())
    }

    fn answer(&self, command: &Command) -> Result<String, LaunchError> {
        lock(&self.world).commands.push(command.clone());
        let refused = |why: String| LaunchError(format!("the fake helper: {why}"));
        match command {
            Command::Store => {
                serde_json::to_string(&arca_fc_helper::HelperStore::Store(self.store()))
                    .map_err(|error| refused(error.to_string()))
            }
            Command::Workspace(command) => self.workspace(command),
            Command::NetUp { .. }
            | Command::AppNetUp { .. }
            | Command::CxNetUp { .. }
            | Command::NetDown { .. }
            | Command::Reconcile { .. } => Ok(String::new()),
            Command::Key { pool, mib, .. } => {
                let digest = fake_digest(command);
                let key = &digest[..16];
                let class = self.store().join(pool).join(key);
                let present = class_snapshot_present(&class, key, Some(*mib));
                Ok(json!({ "key": key, "digest": digest, "present": present }).to_string())
            }
            Command::JailBoot { name, slot, .. } => {
                {
                    let mut world = lock(&self.world);
                    if world.fail_boots > 0 {
                        world.fail_boots -= 1;
                        return Err(refused("the boot's jail failed".to_string()));
                    }
                }
                let root = self.jail_root(name);
                fs::create_dir_all(&root).map_err(|error| refused(error.to_string()))?;
                fs::write(root.join(ROOT_DISK), "").map_err(|error| refused(error.to_string()))?;
                self.spawn(name, &root, *slot, false).map_err(refused)?;
                Ok(json!({ "root": root, "reflink": true }).to_string())
            }
            Command::JailRestore {
                pool,
                name,
                key,
                slot,
                ..
            } => {
                let class = self.store().join(pool).join(key);
                if !class_snapshot_present(&class, key, None) {
                    return Err(refused(format!("pool {pool} has no snapshot {key}")));
                }
                let root = self.jail_root(name);
                if root.exists() {
                    return Err(refused(format!("the jail {name} exists already")));
                }
                fs::create_dir_all(&root).map_err(|error| refused(error.to_string()))?;
                fs::copy(class.join(ROOT_DISK), root.join(ROOT_DISK))
                    .map_err(|error| refused(error.to_string()))?;
                for file in [SNAPSHOT_STATE, SNAPSHOT_MEMORY] {
                    fs::hard_link(class.join(file), root.join(file))
                        .map_err(|error| refused(error.to_string()))?;
                }
                self.spawn(name, &root, *slot, false).map_err(refused)?;
                Ok(json!({ "root": root, "reflink": true }).to_string())
            }
            Command::JailImage { name, image, .. } => {
                let root = self.jail_root(name);
                for path in [image.name(), arca_fc_helper::WORKLOAD_DATA_DISK] {
                    fs::write(root.join(path), "").map_err(|error| refused(error.to_string()))?;
                }
                Ok(String::new())
            }
            Command::Keep { pool, name, key } => {
                let root = self.jail_root(name);
                let class = self.store().join(pool).join(key);
                fs::create_dir_all(&class).map_err(|error| refused(error.to_string()))?;
                for file in SNAPSHOT_FILES {
                    fs::rename(root.join(file), class.join(file))
                        .map_err(|error| refused(format!("{file}: {error}")))?;
                }
                let store =
                    fs::metadata(self.store()).map_err(|error| refused(error.to_string()))?;
                seal_class_snapshot(&class, key, (store.uid(), store.gid())).map_err(refused)?;
                Ok(String::new())
            }
            Command::Prune { pool, keys } => {
                for entry in fs::read_dir(self.store().join(pool))
                    .into_iter()
                    .flatten()
                    .flatten()
                {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !keys.contains(&name) {
                        let _ = fs::remove_dir_all(entry.path());
                    }
                }
                Ok(String::new())
            }
            Command::End { name, .. } => {
                {
                    let mut world = lock(&self.world);
                    if let Some(unwound) = world.panic_end.take() {
                        drop(world);
                        std::panic::resume_unwind(Box::new(Unwound(unwound)));
                    }
                    if world.fail_ends > 0 {
                        world.fail_ends -= 1;
                        return Err(refused("the end failed".to_string()));
                    }
                }
                if let Some(vm) = lock(&self.world).jails.remove(name) {
                    vm.stop();
                }
                let _ = fs::remove_dir_all(self.dir.join("jails").join(name));
                Ok(String::new())
            }
            Command::List { .. } => Ok(json!(self.jails()).to_string()),
            Command::PublishWorkloadImage(_) => Ok(String::new()),
            Command::Gpu(_) => Err(LaunchError("this fake runs no GPU service".into())),
            Command::WorkloadVolume { pool, name, .. } => {
                let dir = self.store().join(".workload-data").join(pool);
                fs::create_dir_all(&dir).map_err(|err| refused(err.to_string()))?;
                fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(false)
                    .open(dir.join(name))
                    .map_err(|err| refused(err.to_string()))?;
                Ok(String::new())
            }
            Command::WorkloadVolumeRemove { pool, name } => {
                match fs::remove_file(self.store().join(".workload-data").join(pool).join(name)) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(refused(err.to_string())),
                }
                Ok(String::new())
            }
        }
    }
}
