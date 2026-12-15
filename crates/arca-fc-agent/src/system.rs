//! The agent's actions on the machine it runs in.
//!
//! - `ready`: Docker's service is active. Once it is, the answer stays yes: a restored machine answers at once.
//! - `identity`: the host seed is credited to the kernel's entropy pool and the CRNG is reseeded, then the clock,
//!   hostname, `/etc/machine-id`, the address and default route of the machine's one card, and `/etc/resolv.conf`
//!   are set.
//! - `start`: the script goes to `/usr/local/sbin/arca-job` (0755) and the configuration to `/run/arca-job-jit` (memory,
//!   0600), and the script runs as root with the runner's folders in its environment.
//! - `wait`, `logs`: the script's exit code, and `/var/log/arca-job/logs.tar.gz`, which it writes when the runner exits.
//!
//! In a workspace (`arca.role=workspace` on the kernel command line), `ready` asks each time whether
//! `multi-user.target` is active. Cold boots check the machine ID installed by PID 1. A restored template installs
//! its tenant machine ID over the transient one. Hostname, hosts and DNS are written into [`RUN_ETC`], which the
//! read-only root links to from `/etc`. A `/32` address gets an on-link default route.

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _, symlink,
};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::workload::{self, ImageDevice, Workload};

use crate::{
    AllowedSignal, AppStart, CxStart, Guest, Identity, Release, Role, RunningRelease, Start,
    WorkspaceStart, WorkspaceStartError, cx_secret_name, is_digest, unhex,
};

pub const SCRIPT_PATH: &str = "/usr/local/sbin/arca-job";
pub const JIT_PATH: &str = "/run/arca-job-jit";
pub const LOGS_PATH: &str = "/var/log/arca-job/logs.tar.gz";
pub const EXIT_PATH: &str = "/var/log/arca-job/exit";
pub const RUNNER_LOG_PATH: &str = "/var/log/arca-job/runner.log";
/// Where a workspace's identity files live: its read-only root links `/etc/{hostname,hosts,resolv.conf}` here.
pub const RUN_ETC: &str = "/run/arca-etc";
const FOLLOW_RECORD: &str = "/data/arca-automagik/follow.json";
const DATA_SIZE: &str = "/sys/block/vdb/size";
const PLACEHOLDER_SECTORS: u64 = 8;
const CX_SUPERVISOR: &str = "arca-cx-supervisor.service";
const CX_WORKLOAD: &str = "arca-cx.service";
const CX_RUNTIME: &str = "/run/arca-cx";
const CX_SECRETS: &str = "/run/arca-secrets";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FollowRecord {
    schema: u64,
    current: FollowRelease,
    previous: Option<FollowRelease>,
    pending: Option<FollowRelease>,
    refused: Option<String>,
    retry_after: Option<u64>,
}

#[derive(Deserialize)]
struct FollowRelease {
    version: String,
    #[serde(rename = "ref")]
    reference: String,
}

impl FollowRelease {
    fn into_release(self) -> Result<Release, String> {
        Ok(Release {
            version: self.version,
            digest: release_digest(&self.reference)?,
        })
    }
}

fn release_digest(reference: &str) -> Result<String, String> {
    reference
        .split_once('@')
        .map(|(_, digest)| digest)
        .filter(|digest| is_digest(digest))
        .map(str::to_owned)
        .ok_or_else(|| "the release record has an invalid image digest".into())
}

/// The largest follow record the agent reads; the follower's own record is a few hundred bytes.
const FOLLOW_RECORD_LIMIT: u64 = 64 << 10;

/// A regular file's text when it is at most `limit` bytes; `None` when it is missing, is not a regular file, is larger or
/// is not text. The file is opened without blocking, so a FIFO in its place cannot hold the agent.
fn read_regular(path: &str, limit: u64) -> Option<String> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > limit {
        return None;
    }
    let mut text = String::new();
    file.take(limit + 1).read_to_string(&mut text).ok()?;
    (text.len() as u64 <= limit).then_some(text)
}

/// The machine the agent runs in.
pub struct SystemGuest {
    role: Role,
    machine: Box<dyn Machine>,
    ready: AtomicBool,
    template: bool,
    has_boot_machine_id: bool,
    resize_wait: Duration,
    identified: Mutex<bool>,
    cx_started: Mutex<bool>,
    image: Option<ImageDevice>,
    workload: Mutex<Workload>,
    child: Mutex<Option<Child>>,
}

impl Default for SystemGuest {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemGuest {
    /// The agent of the machine it runs in, in the role its kernel command line names. When the line names no role,
    /// the agent serves nothing: it ends the process rather than guess one.
    pub fn new() -> Self {
        let guest = fs::read_to_string("/proc/cmdline")
            .map_err(|error| format!("the kernel command line: {error}"))
            .and_then(|cmdline| {
                let role = Role::from_kernel(Ok(cmdline.as_bytes().to_vec()))?;
                Ok(Self::from_cmdline(role, Box::new(Host), &cmdline))
            });
        match guest {
            Ok(guest) => guest,
            Err(error) => {
                eprintln!("arca-fc-agent: no role, serving nothing: {error}");
                std::process::exit(1);
            }
        }
    }

    /// The agent in `role`, acting through `machine`.
    pub fn with(role: Role, machine: Box<dyn Machine>) -> Self {
        Self {
            role,
            machine,
            ready: AtomicBool::new(false),
            template: false,
            has_boot_machine_id: true,
            resize_wait: Duration::from_secs(10),
            identified: Mutex::new(false),
            cx_started: Mutex::new(false),
            image: None,
            workload: Mutex::new(Workload::default()),
            child: Mutex::new(None),
        }
    }

    fn from_cmdline(role: Role, machine: Box<dyn Machine>, cmdline: &str) -> Self {
        let mut args = cmdline.split_ascii_whitespace();
        let machine_id = args
            .clone()
            .filter_map(|arg| arg.strip_prefix("systemd.machine_id="))
            .next_back();
        let mut guest = Self::with(role, machine);
        guest.template = role == Role::Workspace
            && machine_id.is_none()
            && args.any(|arg| arg == "arca.snapshot=template");
        guest.has_boot_machine_id = machine_id.is_some_and(|id| !id.is_empty());
        guest.image = ImageDevice::from_cmdline(cmdline);
        guest
    }

    fn refresh_restored_data(&self) -> Result<(), String> {
        let deadline = Instant::now() + self.resize_wait;
        loop {
            let size = self
                .machine
                .read(DATA_SIZE)
                .ok_or("could not read /sys/block/vdb/size")?;
            let sectors: u64 = size
                .trim()
                .parse()
                .map_err(|_| "invalid /sys/block/vdb/size")?;
            if sectors > PLACEHOLDER_SECTORS {
                // Capacity changes asynchronously and do not invalidate the placeholder's cached blocks.
                return self.machine.run("blockdev", &["--flushbufs", "/dev/vdb"]);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("timed out waiting for /dev/vdb to resize".into());
            }
            std::thread::sleep(remaining.min(Duration::from_millis(50)));
        }
    }
}

/// The actions `ready` and `identity` take on the machine: the real one, or a test's record.
pub trait Machine: Send + Sync {
    /// Credits host entropy to the kernel's pool and reseeds the CRNG.
    fn seed(&self, bytes: &[u8]) -> Result<(), String>;
    fn run(&self, program: &str, args: &[&str]) -> Result<(), String>;
    /// A file's text; `None` when it cannot be read.
    fn read(&self, path: &str) -> Option<String>;
    /// A regular file's text of at most `limit` bytes; `None` otherwise.
    fn read_small(&self, path: &str, limit: u64) -> Option<String>;
    /// Writes `<path>.part` and renames it to `path`.
    fn write(&self, path: &str, bytes: &[u8], mode: u32) -> Result<(), String>;
    /// Makes a folder and its parents, and gives the folder `mode`.
    fn create_dir(&self, path: &str, mode: u32) -> Result<(), String>;
    /// Publishes a named systemd userdb record and its numeric lookup alias.
    fn install_userdb_record(&self, name: &str, alias: &str, data: &[u8]) -> Result<(), String>;
    fn remove_userdb_record(&self, name: &str, alias: &str) -> Result<(), String>;
    /// The machine's one network card.
    fn card(&self) -> Result<String, String>;
    fn workload_target(&self, _path: &str, _file: bool) -> Result<(), String> {
        Err("workload mount is unavailable".into())
    }
    fn workload_output(
        &self,
        _program: &str,
        _args: &[&str],
        _limit: u64,
    ) -> Result<Vec<u8>, String> {
        Err("workload output is unavailable".into())
    }
}

/// The machine the agent runs in.
pub struct Host;

impl Machine for Host {
    fn seed(&self, bytes: &[u8]) -> Result<(), String> {
        crate::rng::seed(bytes)
    }

    fn run(&self, program: &str, args: &[&str]) -> Result<(), String> {
        run(program, args)
    }

    fn read(&self, path: &str) -> Option<String> {
        fs::read_to_string(path).ok()
    }

    fn read_small(&self, path: &str, limit: u64) -> Option<String> {
        read_regular(path, limit)
    }

    fn write(&self, path: &str, bytes: &[u8], mode: u32) -> Result<(), String> {
        write(path, bytes, mode)
    }

    fn create_dir(&self, path: &str, mode: u32) -> Result<(), String> {
        fs::create_dir_all(path)
            .and_then(|()| fs::set_permissions(path, fs::Permissions::from_mode(mode)))
            .map_err(|error| format!("{path}: {error}"))
    }

    fn install_userdb_record(&self, name: &str, alias: &str, data: &[u8]) -> Result<(), String> {
        trusted_directory(Path::new("/run"))?;
        let directory = Path::new(USERDB);
        match fs::DirBuilder::new().mode(0o755).create(directory) {
            Ok(()) => fs::set_permissions(directory, fs::Permissions::from_mode(0o755))
                .map_err(|error| format!("{USERDB}: {error}"))?,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(format!("{USERDB}: {error}")),
        }
        trusted_directory(directory)?;
        install_userdb_record(directory, name, alias, data)
    }

    fn remove_userdb_record(&self, name: &str, alias: &str) -> Result<(), String> {
        trusted_directory(Path::new("/run"))?;
        let directory = Path::new(USERDB);
        trusted_directory(directory)?;
        remove_userdb_record(directory, name, alias)
    }

    fn card(&self) -> Result<String, String> {
        card()
    }

    fn workload_target(&self, path: &str, file: bool) -> Result<(), String> {
        workload::prepare_target(path, file)
    }

    fn workload_output(&self, program: &str, args: &[&str], limit: u64) -> Result<Vec<u8>, String> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| format!("{program}: {error}"))?;
        let mut output = Vec::new();
        let read = child
            .stdout
            .take()
            .expect("piped stdout")
            .take(limit + 1)
            .read_to_end(&mut output);
        if read.is_err() || output.len() as u64 > limit {
            let _ = child.kill();
        }
        let status = child
            .wait()
            .map_err(|error| format!("{program}: {error}"))?;
        read.map_err(|error| format!("{program}: {error}"))?;
        if output.len() as u64 > limit {
            return Err(format!("{program}: output exceeds its limit"));
        }
        if status.success() {
            Ok(output)
        } else {
            Err(format!("{program} failed: {status}"))
        }
    }
}

fn run(program: &str, args: &[&str]) -> Result<(), String> {
    let status = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|error| format!("{program}: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{program} {} failed: {status}", args.join(" ")))
    }
}

/// The machine's one card: the interface with a device behind it (not `lo`, `docker0` or a veth).
fn card() -> Result<String, String> {
    let mut names: Vec<String> = fs::read_dir("/sys/class/net")
        .map_err(|error| format!("/sys/class/net: {error}"))?
        .filter_map(Result::ok)
        .filter(|entry| entry.path().join("device").exists())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    names.sort();
    names
        .into_iter()
        .next()
        .ok_or_else(|| "the machine has no network card".to_string())
}

fn write(path: &str, bytes: &[u8], mode: u32) -> Result<(), String> {
    let part = format!("{path}.part");
    let _ = fs::remove_file(&part);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&part)
        .map_err(|error| format!("{part}: {error}"))?;
    file.write_all(bytes)
        .map_err(|error| format!("{part}: {error}"))?;
    file.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|error| format!("{part}: {error}"))?;
    fs::rename(&part, path).map_err(|error| format!("{path}: {error}"))
}

const USERDB: &str = "/run/userdb";

fn trusted_directory(directory: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(directory)
        .map_err(|error| format!("{}: {error}", directory.display()))?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(format!(
            "{} is not a trusted userdb directory",
            directory.display()
        ));
    }
    Ok(())
}

fn install_userdb_record(
    directory: &Path,
    name: &str,
    alias: &str,
    data: &[u8],
) -> Result<(), String> {
    // The supervisor owns this directory and serializes launches. Reserve the
    // arca-u*/arca-g* names and leave preexisting userdb records alone.
    let path = directory.join(name);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{}: {error}", path.display())),
        Ok(_) => return Err(format!("{} already exists", path.display())),
    }
    let path_text = path.to_str().ok_or("invalid userdb record path")?;
    if let Err(error) = write(path_text, data, 0o644) {
        let _ = fs::remove_file(format!("{path_text}.part"));
        return Err(error);
    }
    let alias = directory.join(alias);
    if let Err(error) = symlink(name, &alias) {
        let _ = fs::remove_file(path);
        return Err(format!("{}: {error}", alias.display()));
    }
    Ok(())
}

fn remove_userdb_record(directory: &Path, name: &str, alias: &str) -> Result<(), String> {
    let remove = |file| {
        let path = directory.join(file);
        fs::remove_file(&path).map_err(|error| format!("{}: {error}", path.display()))
    };
    let alias_result = remove(alias);
    alias_result.and(remove(name))
}

/// The unit whose activity means the machine can take its work.
fn ready_unit(role: Role) -> &'static str {
    match role {
        Role::Runner => "docker.service",
        Role::Workspace => "multi-user.target",
        Role::Cx => CX_SUPERVISOR,
        Role::App | Role::Function => "multi-user.target",
    }
}

impl Guest for SystemGuest {
    fn role(&self) -> Role {
        self.role
    }

    fn ready(&self) -> bool {
        if matches!(self.role, Role::App | Role::Function) {
            return Workload::ready(self.image);
        }
        if self.role == Role::Runner && self.ready.load(Ordering::SeqCst) {
            return true;
        }
        let ready = self
            .machine
            .run(
                "systemctl",
                &["is-active", "--quiet", ready_unit(self.role)],
            )
            .is_ok();
        if ready {
            self.ready.store(true, Ordering::SeqCst);
        }
        ready
    }

    fn workspace_start(&self, start: &WorkspaceStart) -> Result<(), WorkspaceStartError> {
        use WorkspaceStartError::{BeforeMount, Unclassified};
        if self.template
            && !*self
                .identified
                .lock()
                .map_err(|_| BeforeMount("workspace identity lock".into()))?
        {
            return Err(BeforeMount(
                "a restored workspace must receive its identity before start".into(),
            ));
        }
        if self.template {
            self.refresh_restored_data().map_err(BeforeMount)?;
        }
        let machine = self.machine.as_ref();
        machine
            .create_dir("/run/arca", 0o700)
            .map_err(Unclassified)?;
        machine
            .write(
                "/run/arca/workspace.json",
                &serde_json::to_vec(start).map_err(|error| Unclassified(error.to_string()))?,
                0o600,
            )
            .map_err(Unclassified)?;
        // The script can fail after mounting /data.
        machine
            .run("/usr/lib/arca/workspace", &["start"])
            .map_err(Unclassified)
    }

    fn workspace_ready(&self) -> bool {
        self.machine
            .run("/usr/lib/arca/workspace", &["ready"])
            .is_ok()
    }

    fn workspace_release(&self) -> Result<RunningRelease, String> {
        let text = self
            .machine
            .read_small(FOLLOW_RECORD, FOLLOW_RECORD_LIMIT)
            .ok_or("the release record could not be read")?;
        let record: FollowRecord =
            serde_json::from_str(&text).map_err(|_| "the release record is invalid")?;
        if record.schema != 1 {
            return Err("the release record has an unsupported schema".into());
        }
        let release = RunningRelease {
            current: record.current.into_release()?,
            previous: record
                .previous
                .map(FollowRelease::into_release)
                .transpose()?,
            pending: record
                .pending
                .map(FollowRelease::into_release)
                .transpose()?,
            refused: record.refused.as_deref().map(release_digest).transpose()?,
            retry_after: record.retry_after,
        };
        release.check()?;
        Ok(release)
    }

    fn workspace_update_now(&self) -> Result<(), String> {
        self.machine.run("/usr/lib/arca/workspace", &["update-now"])
    }

    fn workspace_stop(&self) -> Result<(), String> {
        self.machine.run("/usr/lib/arca/workspace", &["stop"])
    }

    fn workspace_reboot(&self) -> Result<(), String> {
        self.machine.run("systemctl", &["--no-block", "reboot"])
    }

    fn cx_identified(&self) -> bool {
        self.identified.lock().is_ok_and(|identified| *identified)
    }

    fn cx_start(&self, start: &CxStart) -> Result<(), String> {
        let mut started = self.cx_started.lock().map_err(|_| "CX start lock")?;
        if *started
            || start.policy.scratch_mib == 0
            || !start.secrets.keys().all(|name| cx_secret_name(name))
        {
            return Err("invalid or repeated CX start".into());
        }
        // A partial start is terminal. The host destroys the jail on failure.
        *started = true;
        let machine = self.machine.as_ref();
        machine.create_dir(CX_RUNTIME, 0o700)?;
        machine.create_dir(CX_SECRETS, 0o700)?;
        machine.run(
            "mount",
            &[
                "-t",
                "tmpfs",
                "-o",
                &format!(
                    "nosuid,nodev,noexec,mode=0700,size={}M",
                    start.policy.scratch_mib
                ),
                "tmpfs",
                "/data",
            ],
        )?;
        let policy = serde_json::to_vec(&start.policy).map_err(|e| e.to_string())?;
        machine.write(&format!("{CX_RUNTIME}/policy.json"), &policy, 0o600)?;
        for (name, value) in &start.secrets {
            machine.write(&format!("{CX_SECRETS}/{name}"), value.as_bytes(), 0o600)?;
        }
        machine.run("systemctl", &["start", CX_WORKLOAD])
    }

    fn cx_health(&self) -> bool {
        self.cx_started.lock().is_ok_and(|started| {
            *started
                && self
                    .machine
                    .run("systemctl", &["is-active", "--quiet", CX_WORKLOAD])
                    .is_ok()
        })
    }

    fn cx_stop(&self) -> Result<(), String> {
        let _start = self.cx_started.lock().map_err(|_| "CX start lock")?;
        self.machine.run("systemctl", &["stop", CX_WORKLOAD])
    }

    fn workload_identified(&self) -> bool {
        self.identified.lock().is_ok_and(|identified| *identified)
    }

    fn app_start(&self, start: &AppStart) -> Result<(), String> {
        if self.role != Role::App || !self.workload_identified() {
            return Err("app start requires app identity".into());
        }
        self.workload.lock().map_err(|_| "workload lock")?.start(
            self.machine.as_ref(),
            self.image.ok_or("OCI image device is unavailable")?,
            start,
        )
    }

    fn app_health(&self) -> bool {
        let endpoint = self
            .workload
            .lock()
            .ok()
            .and_then(|workload| workload.health_endpoint());
        endpoint.is_some_and(|(path, port)| {
            if port == 0 {
                self.machine
                    .workload_output(
                        "systemctl",
                        &["show", "--property=MainPID", "--value", "arca-app.service"],
                        64,
                    )
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes).ok())
                    .and_then(|pid| pid.trim().parse::<u32>().ok())
                    .is_some_and(|pid| pid != 0)
            } else if path.is_empty() {
                std::net::TcpStream::connect_timeout(
                    &std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
                    Duration::from_secs(1),
                )
                .is_ok()
            } else {
                workload::http_ok(&path, port)
            }
        })
    }

    fn app_drain(&self) -> Result<(), String> {
        self.workload
            .lock()
            .map_err(|_| "workload lock")?
            .drain(self.machine.as_ref())
    }

    fn app_signal(&self, signal: AllowedSignal) -> Result<(), String> {
        self.workload
            .lock()
            .map_err(|_| "workload lock")?
            .signal(self.machine.as_ref(), signal)
    }

    fn app_exec(&self, id: &str) -> Result<(), String> {
        self.workload
            .lock()
            .map_err(|_| "workload lock")?
            .exec(self.machine.as_ref(), id)
    }

    fn invoke(
        &self,
        payload: &[u8],
        settings: Option<&crate::FunctionStart>,
    ) -> Result<(), String> {
        if self.role != Role::Function || !self.workload_identified() {
            return Err("invoke requires function identity".into());
        }
        self.workload.lock().map_err(|_| "workload lock")?.invoke(
            self.machine.as_ref(),
            self.image.ok_or("OCI image device is unavailable")?,
            payload,
            settings,
        )
    }

    fn identity(&self, identity: &Identity) -> Result<(), String> {
        let machine = self.machine.as_ref();
        if identity.machine_id.trim().is_empty() {
            return Err("the identity has no machine-id".to_string());
        }
        let mut identified = self
            .identified
            .lock()
            .map_err(|_| "workspace identity lock")?;
        if matches!(self.role, Role::Cx | Role::App | Role::Function) && *identified {
            return Err("guest already has an identity".into());
        }
        if self.role == Role::Workspace && !self.template && !self.has_boot_machine_id {
            return Err("the workspace booted without its systemd.machine_id=".into());
        }
        if self.role == Role::Workspace && (!self.template || *identified) {
            let installed = machine.read("/etc/machine-id").unwrap_or_default();
            if !installed.trim().eq_ignore_ascii_case(&identity.machine_id) {
                return Err(format!(
                    "the machine-id PID 1 installed ({:?}) is not the identity's: the machine booted without its systemd.machine_id=",
                    installed.trim()
                ));
            }
        }
        let seed = unhex(&identity.seed).ok_or("the seed is not hex")?;
        machine.seed(&seed)?;
        let seconds = identity.unix_ms / 1000;
        let millis = identity.unix_ms % 1000;
        machine.run("date", &["-u", "-s", &format!("@{seconds}.{millis:03}")])?;
        machine.run("hostname", &[&identity.hostname])?;
        let hostname = format!("{}\n", identity.hostname);
        let etc = match self.role {
            Role::Runner => {
                machine.write("/etc/hostname", hostname.as_bytes(), 0o644)?;
                let hosts = machine.read("/etc/hosts").unwrap_or_default();
                let mut kept: String = hosts
                    .lines()
                    .filter(|line| !line.starts_with("127.0.1.1"))
                    .map(|line| format!("{line}\n"))
                    .collect();
                kept.push_str(&format!("127.0.1.1 {}\n", identity.hostname));
                machine.write("/etc/hosts", kept.as_bytes(), 0o644)?;
                machine.write(
                    "/etc/machine-id",
                    format!("{}\n", identity.machine_id).as_bytes(),
                    0o444,
                )?;
                "/etc"
            }
            Role::Workspace | Role::Cx | Role::App | Role::Function => {
                machine.create_dir(RUN_ETC, 0o755)?;
                if (self.template || self.role != Role::Workspace) && !*identified {
                    let path = format!("{RUN_ETC}/machine-id");
                    let machine_id = format!("{}\n", identity.machine_id.to_ascii_lowercase());
                    machine.write(&path, machine_id.as_bytes(), 0o444)?;
                    // PID 1 uses a transient machine ID on this read-only root. A bind
                    // mount lets processes started for this tenant see its own ID.
                    if matches!(self.role, Role::Workspace | Role::Cx) {
                        machine.run("mount", &["--bind", &path, "/etc/machine-id"])?;
                    }
                }
                machine.write(&format!("{RUN_ETC}/hostname"), hostname.as_bytes(), 0o644)?;
                let hosts = format!(
                    "127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n127.0.1.1 {}\n",
                    identity.hostname
                );
                machine.write(&format!("{RUN_ETC}/hosts"), hosts.as_bytes(), 0o644)?;
                RUN_ETC
            }
        };
        let card = machine.card()?;
        machine.run("ip", &["addr", "flush", "dev", &card])?;
        machine.run("ip", &["addr", "add", &identity.address, "dev", &card])?;
        machine.run("ip", &["link", "set", &card, "up"])?;
        let mut route = vec![
            "route",
            "replace",
            "default",
            "via",
            &identity.gateway,
            "dev",
            &card,
        ];
        if self.role == Role::Workspace && identity.address.ends_with("/32") {
            route.push("onlink");
        }
        machine.run("ip", &route)?;
        let resolv: String = identity
            .dns
            .iter()
            .map(|server| format!("nameserver {server}\n"))
            .collect();
        machine.write(&format!("{etc}/resolv.conf"), resolv.as_bytes(), 0o644)?;
        if self.role == Role::Cx {
            for file in ["hostname", "hosts", "resolv.conf"] {
                machine.run(
                    "mount",
                    &["--bind", &format!("{etc}/{file}"), &format!("/etc/{file}")],
                )?;
            }
        }
        *identified = true;
        Ok(())
    }

    fn start(&self, start: &Start) -> Result<(), String> {
        let mut child = self.child.lock().map_err(|_| "the agent's lock")?;
        if child.is_some() {
            return Err("the runner was started already".to_string());
        }
        let _ = fs::remove_file(EXIT_PATH);
        write(SCRIPT_PATH, start.script.as_bytes(), 0o755)?;
        write(JIT_PATH, start.jit.as_bytes(), 0o600)?;
        let spawned = Command::new(SCRIPT_PATH)
            .env("ARCA_RUNNER_DIR", &start.runner_dir)
            .env("ARCA_WORK_FOLDER", &start.work_folder)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| format!("{SCRIPT_PATH}: {error}"))?;
        *child = Some(spawned);
        Ok(())
    }

    fn wait(&self, wait: Duration) -> Result<Option<i64>, String> {
        if self.role == Role::Function {
            let invoked = self.workload.lock().map_err(|_| "workload lock")?.invoked();
            return if invoked {
                workload::wait(self.machine.as_ref(), wait)
            } else {
                Ok(None)
            };
        }
        let until = Instant::now() + wait;
        loop {
            {
                let mut child = self.child.lock().map_err(|_| "the agent's lock")?;
                match child.as_mut() {
                    Some(running) => {
                        if let Some(status) = running
                            .try_wait()
                            .map_err(|error| format!("the runner's script: {error}"))?
                        {
                            return Ok(Some(i64::from(status.code().unwrap_or(-1))));
                        }
                    }
                    // No script started by this agent: only the script's own record can say.
                    None => {
                        return Ok(fs::read_to_string(EXIT_PATH)
                            .ok()
                            .and_then(|text| text.trim().parse().ok()));
                    }
                }
            }
            if Instant::now() >= until {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn log_bytes(&self) -> u64 {
        fs::metadata(RUNNER_LOG_PATH).map_or(0, |meta| meta.len())
    }

    fn logs(&self) -> Result<Option<Vec<u8>>, String> {
        if matches!(self.role, Role::App | Role::Function) {
            return workload::logs(self.machine.as_ref(), self.role);
        }
        if self.role == Role::Cx {
            return Ok(self
                .machine
                .read_small(&format!("{CX_RUNTIME}/output.log"), crate::MAX_LOGS)
                .map(String::into_bytes));
        }
        if !Path::new(LOGS_PATH).exists() {
            return Ok(None);
        }
        fs::read(LOGS_PATH)
            .map(Some)
            .map_err(|error| format!("{LOGS_PATH}: {error}"))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{Request, Response};
    use std::collections::VecDeque;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;

    /// A machine that records every action and changes nothing.
    #[derive(Clone, Default)]
    pub(crate) struct Record {
        files: Vec<(&'static str, String)>,
        steps: Arc<Mutex<Vec<String>>>,
        /// Units `systemctl is-active` finds inactive; every other unit is active.
        inactive: Arc<Mutex<Vec<&'static str>>>,
        fail_flush: bool,
        fail_programs: Vec<&'static str>,
        data_sizes: Arc<Mutex<VecDeque<&'static str>>>,
    }

    impl Record {
        fn with_file(path: &'static str, text: &str) -> Self {
            Self {
                files: vec![(path, text.to_string())],
                ..Self::default()
            }
        }

        pub(crate) fn failing(programs: &[&'static str]) -> Self {
            Self {
                fail_programs: programs.to_vec(),
                ..Self::default()
            }
        }

        pub(crate) fn steps(&self) -> Vec<String> {
            self.steps.lock().expect("lock").clone()
        }

        fn step(&self, step: String) {
            self.steps.lock().expect("lock").push(step);
        }

        fn set_inactive(&self, units: &[&'static str]) {
            *self.inactive.lock().expect("lock") = units.to_vec();
        }
    }

    impl Machine for Record {
        fn seed(&self, bytes: &[u8]) -> Result<(), String> {
            self.step(format!("seed {}", bytes.len()));
            Ok(())
        }
        fn run(&self, program: &str, args: &[&str]) -> Result<(), String> {
            self.step(
                format!("run {program} {}", args.join(" "))
                    .trim_end()
                    .to_owned(),
            );
            if self.fail_programs.contains(&program) {
                return Err(format!("{program} failed"));
            }
            if self.fail_flush && program == "blockdev" {
                return Err("flush failed".into());
            }
            match args.last() {
                Some(unit)
                    if program == "systemctl"
                        && self.inactive.lock().expect("lock").contains(unit) =>
                {
                    Err(format!("{unit} is inactive"))
                }
                _ => Ok(()),
            }
        }
        fn read(&self, path: &str) -> Option<String> {
            if path == DATA_SIZE {
                self.step(format!("read {path}"));
                if let Some(size) = self.data_sizes.lock().unwrap().pop_front() {
                    return Some(size.into());
                }
            }
            self.files
                .iter()
                .find(|(name, _)| *name == path)
                .map(|(_, text)| text.clone())
        }
        fn read_small(&self, path: &str, limit: u64) -> Option<String> {
            self.read(path).filter(|text| text.len() as u64 <= limit)
        }
        fn write(&self, path: &str, bytes: &[u8], mode: u32) -> Result<(), String> {
            self.step(format!(
                "write {path} {mode:o} {:?}",
                String::from_utf8_lossy(bytes)
            ));
            Ok(())
        }
        fn create_dir(&self, path: &str, mode: u32) -> Result<(), String> {
            self.step(format!("mkdir {path} {mode:o}"));
            Ok(())
        }
        fn install_userdb_record(
            &self,
            name: &str,
            alias: &str,
            bytes: &[u8],
        ) -> Result<(), String> {
            self.write(&format!("{USERDB}/{name}"), bytes, 0o644)?;
            self.step(format!("symlink {USERDB}/{alias} {name}"));
            Ok(())
        }

        fn remove_userdb_record(&self, name: &str, alias: &str) -> Result<(), String> {
            self.step(format!("unlink {USERDB}/{alias}"));
            self.step(format!("unlink {USERDB}/{name}"));
            Ok(())
        }

        fn workload_target(&self, path: &str, file: bool) -> Result<(), String> {
            self.step(format!("mount target {path} file={file}"));
            Ok(())
        }

        fn workload_output(&self, program: &str, args: &[&str], _: u64) -> Result<Vec<u8>, String> {
            self.step(format!("output {program} {}", args.join(" ")));
            if program == "systemctl" {
                Ok(b"ExecMainCode=1\nExecMainStatus=7\n".to_vec())
            } else {
                Ok(b"fixture output\n".to_vec())
            }
        }

        fn card(&self) -> Result<String, String> {
            self.step("card".to_string());
            Ok("eth0".to_string())
        }
    }

    fn guest(role: Role, machine: &Record) -> SystemGuest {
        SystemGuest::with(role, Box::new(machine.clone()))
    }

    /// One request to `guest` through the protocol, as the host sends it.
    fn round(guest: &SystemGuest, request: &Request) -> Response {
        let (host, agent) = UnixStream::pair().expect("pair");
        std::thread::scope(|scope| {
            scope.spawn(|| crate::serve(agent, guest).expect("serve"));
            crate::call(host, request).expect("call").0
        })
    }

    fn assert_userdb_launch(steps: &[String], uid: u32, gid: u32) -> usize {
        let spawn = steps
            .iter()
            .position(|step| step.starts_with("run systemd-run "))
            .unwrap();
        assert!(steps[spawn].contains(&format!("User=arca-u{uid} ")));
        assert!(steps[spawn].contains(&format!("Group=arca-g{gid} ")));
        assert!(steps[spawn].contains("SupplementaryGroups= "));
        for (name, alias, expected) in [
            (
                format!("arca-g{gid}.group"),
                format!("{gid}.group"),
                serde_json::json!({
                    "groupName": format!("arca-g{gid}"), "gid": gid,
                    "members": [], "disposition": "regular",
                }),
            ),
            (
                format!("arca-u{uid}.user"),
                format!("{uid}.user"),
                serde_json::json!({
                    "userName": format!("arca-u{uid}"), "uid": uid, "gid": gid,
                    "homeDirectory": "/", "shell": "/sbin/nologin", "disposition": "regular",
                }),
            ),
        ] {
            let prefix = format!("write {USERDB}/{name} 644 ");
            let record = steps[..spawn]
                .iter()
                .find_map(|step| step.strip_prefix(&prefix))
                .unwrap();
            let data: String = serde_json::from_str(record).unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&data).unwrap(),
                expected
            );
            assert!(steps[..spawn].contains(&format!("symlink {USERDB}/{alias} {name}")));
            assert!(steps[spawn + 1..].contains(&format!("unlink {USERDB}/{alias}")));
            assert!(steps[spawn + 1..].contains(&format!("unlink {USERDB}/{name}")));
        }
        spawn
    }

    #[test]
    fn userdb_record_is_atomic_and_preserves_existing_links() {
        let directory =
            std::env::temp_dir().join(format!("arca-userdb-test-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        struct Cleanup<'a>(&'a Path);
        impl Drop for Cleanup<'_> {
            fn drop(&mut self) {
                fs::remove_dir_all(self.0).unwrap();
            }
        }
        let _cleanup = Cleanup(&directory);
        let name = "arca-u10001.user";
        let alias = "10001.user";
        let record = directory.join(name);
        let numeric = directory.join(alias);
        let unrelated = directory.join("unrelated");
        fs::write(&unrelated, b"fixture").unwrap();

        symlink(&unrelated, &record).unwrap();
        assert!(install_userdb_record(&directory, name, alias, b"new").is_err());
        assert_eq!(fs::read_link(&record).unwrap(), unrelated);
        fs::remove_file(&record).unwrap();
        symlink(&unrelated, &numeric).unwrap();
        assert!(install_userdb_record(&directory, name, alias, b"new").is_err());
        assert!(!record.exists());
        assert_eq!(fs::read_link(&numeric).unwrap(), unrelated);
        assert_eq!(fs::read(&unrelated).unwrap(), b"fixture");
        fs::remove_file(&numeric).unwrap();

        let part = directory.join(format!("{name}.part"));
        symlink(&unrelated, &part).unwrap();
        install_userdb_record(&directory, name, alias, b"record").unwrap();
        assert_eq!(fs::read_link(&numeric).unwrap(), Path::new(name));
        assert_eq!(fs::read(&numeric).unwrap(), b"record");
        assert_eq!(fs::read(&unrelated).unwrap(), b"fixture");
        assert_eq!(fs::symlink_metadata(&record).unwrap().mode() & 0o777, 0o644);
        assert!(fs::symlink_metadata(&part).is_err());
        remove_userdb_record(&directory, name, alias).unwrap();
        assert!(fs::symlink_metadata(&numeric).is_err());
        assert!(fs::symlink_metadata(&record).is_err());
    }

    #[test]
    fn ephemeral_mount_is_owned_before_secrets_and_root_seal() {
        let machine = Record::default();
        let mut app = Workload::default();
        let mut start = workload::app_fixture();
        start.uid = 10001;
        start.gid = 10001;
        start.ephemeral_mounts.push(workload::EphemeralMount {
            path: "/run/arca-secrets".into(),
            size_mib: 128,
            mode: "0700".into(),
        });
        assert!(app.start(&machine, ImageDevice::Erofs, &start).is_err());
        assert!(machine.steps().is_empty());
        start.ephemeral_mounts[0].path = "/run/workit-artifacts".into();
        app.start(&machine, ImageDevice::Erofs, &start).unwrap();
        let steps = machine.steps();
        let root = "/run/arca-workload/root";
        let target = format!("{root}/run/workit-artifacts");
        let i = steps
            .iter()
            .position(|s| s == &format!("mount target {target} file=false"))
            .unwrap();
        assert_eq!(
            steps[i - 1],
            format!("run chown --no-dereference 10001:10001 {root}/data")
        );
        assert_eq!(
            steps[i + 1],
            format!(
                "run mount -t tmpfs -o rw,nodev,nosuid,noexec,size=128m,mode=0700 tmpfs {target}"
            )
        );
        assert_eq!(
            steps[i + 2],
            format!("run chown --no-dereference 10001:10001 {target}")
        );
        assert_eq!(steps[i + 3], "mkdir /run/arca-secrets 700");
        assert!(
            steps[i + 4..].contains(&format!("run mount -o remount,bind,ro,nodev,nosuid {root}"))
        );
    }

    #[test]
    fn app_start_transcript_seals_root_and_materializes_owned_secrets_before_spawn() {
        let machine = Record::with_file(
            "/etc/arca/workload.json",
            r#"{"exec":{"rotate":["/bin/tool","rotate"]}}"#,
        );
        let app = SystemGuest::from_cmdline(
            Role::App,
            Box::new(machine.clone()),
            "arca.role=app arca.image=erofs",
        );
        let mut start = workload::app_fixture();
        assert!(!round(&app, &Request::AppStart(start.clone())).ok);
        assert!(machine.steps().is_empty());
        assert!(
            round(
                &app,
                &Request::Identity(identity("192.0.2.2/30", "192.0.2.1"))
            )
            .ok
        );
        machine.steps.lock().unwrap().clear();

        for invalid in ["/escape", "..", "bad/path", "", "a.b"] {
            start.secrets.insert(invalid.into(), "fixture".into());
            assert!(app.app_start(&start).is_err(), "accepted {invalid:?}");
            start.secrets.remove(invalid);
        }
        for invalid in ["/health\r", "/health\n"] {
            let mut malformed = start.clone();
            malformed.health_path = invalid.into();
            assert!(!round(&app, &Request::AppStart(malformed)).ok);
            assert_eq!(round(&app, &Request::Health {}).ready, Some(false));
        }
        assert!(machine.steps().is_empty());
        assert!(round(&app, &Request::AppStart(start.clone())).ok);
        let steps = machine.steps();
        let spawn_at = assert_userdb_launch(&steps, start.uid, start.gid);
        let spawn = &steps[spawn_at];
        assert!(spawn.ends_with("-- /bin/workit serve"));
        assert!(!spawn.contains("fixture-secret"));
        let root = "/run/arca-workload/root";
        let expected = [
            "run mount -t erofs -o ro,dax,nodev,nosuid /dev/pmem0 /run/arca-workload/lower"
                .to_string(),
            format!("run mount -t ext4 -o rw,nodev,nosuid /dev/vdb {root}/data"),
            "mkdir /run/arca-secrets 700".into(),
            "write /run/arca-secrets/API_KEY 400 \"fixture-secret\"".into(),
            "run chown --no-dereference 1000:1001 /run/arca-secrets/API_KEY".into(),
            "run chown --no-dereference 1000:1001 /run/arca-secrets".into(),
            format!("run mount -o remount,bind,ro,nodev,nosuid {root}/run/arca-secrets"),
            format!("run mount -o remount,bind,ro,nodev,nosuid {root}"),
        ];
        let mut remaining = &steps[..spawn_at];
        for step in expected {
            let index = remaining
                .iter()
                .position(|actual| actual == &step)
                .unwrap_or_else(|| panic!("missing app start step: {step}\n{steps:#?}"));
            remaining = &remaining[index + 1..];
        }
        assert!(!round(&app, &Request::AppStart(start.clone())).ok);
        assert!(
            !round(
                &app,
                &Request::Exec {
                    id: "/bin/sh".into()
                }
            )
            .ok
        );
        assert!(
            round(
                &app,
                &Request::Exec {
                    id: "rotate".into()
                }
            )
            .ok
        );
        let exec = machine.steps();
        let exec = &exec[steps.len()..];
        let spawn = assert_userdb_launch(exec, start.uid, start.gid);
        assert!(exec[spawn].ends_with("-- /bin/tool rotate"));
        assert!(
            round(
                &app,
                &Request::Signal {
                    signal: AllowedSignal::Usr1
                }
            )
            .ok
        );
        assert!(
            machine
                .steps()
                .last()
                .unwrap()
                .ends_with("--signal USR1 arca-app.service")
        );
        assert!(round(&app, &Request::Drain {}).ok);
        assert!(
            !round(
                &app,
                &Request::Exec {
                    id: "rotate".into()
                }
            )
            .ok
        );
    }

    #[test]
    fn workit_secrets_are_private_and_owned_by_its_oci_user() {
        assert_app_secret_files(include_str!("../../../templates/workit.json"), 10001);
    }

    #[test]
    fn alex_secrets_are_private_and_owned_by_its_oci_user() {
        assert_app_secret_files(include_str!("../../../templates/alex.json"), 1000);
    }

    fn assert_app_secret_files(json: &str, id: u32) {
        let machine = Record::default();
        let app = SystemGuest::from_cmdline(
            Role::App,
            Box::new(machine.clone()),
            "arca.role=app arca.image=erofs",
        );
        let mut start = workload::app_fixture();
        let template: serde_json::Value = serde_json::from_str(json).unwrap();
        start.uid = id;
        start.gid = id;
        start.secrets = template["secrets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|key| (key.as_str().unwrap().into(), "fixture".into()))
            .collect();
        assert!(
            round(
                &app,
                &Request::Identity(identity("192.0.2.2/30", "192.0.2.1"))
            )
            .ok
        );
        assert!(round(&app, &Request::AppStart(start.clone())).ok);
        let steps = machine.steps();
        let launch = assert_userdb_launch(&steps, id, id);
        for key in start.secrets.keys() {
            let path = format!("/run/arca-secrets/{key}");
            assert!(steps[..launch].contains(&format!("write {path} 400 \"fixture\"")));
            assert!(
                steps[..launch].contains(&format!("run chown --no-dereference {id}:{id} {path}"))
            );
        }
    }

    #[test]
    fn function_delivers_payload_on_stdin_once_and_reports_exit_status_and_output() {
        let machine = Record::with_file(
            "/etc/arca/workload.json",
            r#"{
            "function":{"entrypoint":"/bin/handler","args":[],"env":{},"workdir":"/","uid":10001,"gid":10001}
        }"#,
        );
        let function = SystemGuest::from_cmdline(
            Role::Function,
            Box::new(machine.clone()),
            "arca.role=function arca.image=squashfs",
        );
        assert!(function.ready());
        assert!(
            round(
                &function,
                &Request::Identity(identity("192.0.2.2/30", "192.0.2.1"))
            )
            .ok
        );
        let invoke = Request::Invoke {
            payload: b"fixture".to_vec(),
            settings: None,
        };
        assert!(round(&function, &invoke).ok);
        assert!(!round(&function, &invoke).ok);
        let steps = machine.steps();
        assert!(steps.contains(&"write /run/arca-workload/payload 600 \"fixture\"".into()));
        let spawn = assert_userdb_launch(&steps, 10001, 10001);
        assert!(steps[spawn].contains("StandardInput=file:/run/arca-workload/payload"));
        assert!(steps[..spawn].contains(&r#"write /run/arca-workload/function.log 600 """#.into()));
        assert!(steps[spawn].contains("StandardOutput=append:/run/arca-workload/function.log"));
        assert!(steps[spawn].contains("StandardError=append:/run/arca-workload/function.log"));
        assert!(
            steps
                .iter()
                .any(|step| step.starts_with("run mount -t squashfs -o ro,nodev,nosuid /dev/vdb"))
        );
        assert_eq!(round(&function, &Request::Wait { ms: 0 }).exit, Some(7));
        assert_eq!(function.logs().unwrap().unwrap(), b"fixture output\n");
        assert_eq!(
            machine.steps().last().unwrap(),
            "output tail -c 1048576 -- /run/arca-workload/function.log"
        );
    }

    #[test]
    fn cx_start_materializes_private_secrets_before_starting_once() {
        let machine = Record::default();
        let cx = guest(Role::Cx, &machine);
        let mut start = CxStart {
            policy: crate::CxPolicy {
                network: crate::CxNetwork::Airgapped,
                scratch_mib: 24,
            },
            secrets: Default::default(),
        };
        for name in ["/", "..", "bad\0name", ""] {
            start.secrets.insert(name.into(), "fixture".into());
            assert!(cx.cx_start(&start).is_err(), "accepted {name:?}");
            assert!(machine.steps().is_empty());
            start.secrets.clear();
        }

        start.secrets = [
            ("FIRST".into(), "first-value".into()),
            ("SECOND".into(), "second-value".into()),
        ]
        .into();
        cx.cx_start(&start).unwrap();
        let steps = machine.steps();
        assert_eq!(
            steps,
            [
                "mkdir /run/arca-cx 700",
                "mkdir /run/arca-secrets 700",
                "run mount -t tmpfs -o nosuid,nodev,noexec,mode=0700,size=24M tmpfs /data",
                r#"write /run/arca-cx/policy.json 600 "{\"network\":\"airgapped\",\"scratchMib\":24}""#,
                r#"write /run/arca-secrets/FIRST 600 "first-value""#,
                r#"write /run/arca-secrets/SECOND 600 "second-value""#,
                "run systemctl start arca-cx.service",
            ]
        );
        assert!(cx.cx_start(&start).is_err());
        assert_eq!(machine.steps(), steps);
    }

    #[test]
    fn workspace_release_reads_the_follow_record() {
        use std::io::{BufRead as _, BufReader};

        let image = "example/server";
        let digest = |digit: &str| format!("sha256:{}", digit.repeat(64));
        let release = |version, digit| {
            serde_json::json!({
                "version": version,
                "ref": format!("{image}@{}", digest(digit)),
            })
        };
        let record = serde_json::json!({
            "schema": 1,
            "current": release("3.2.0", "a"),
            "previous": release("3.1.0", "b"),
            "pending": release("3.4.0", "c"),
            "refused": format!("{image}@{}", digest("d")),
            "retryAfter": 3600,
        });
        let machine = Record::with_file(FOLLOW_RECORD, &record.to_string());
        let workspace = guest(Role::Workspace, &machine);
        let (mut host, agent) = UnixStream::pair().expect("pair");
        host.write_all(b"{\"op\":\"workspaceRelease\"}\n").unwrap();
        crate::serve(agent, &workspace).unwrap();
        let mut line = String::new();
        BufReader::new(host).read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).unwrap(),
            serde_json::json!({
                "ok": true,
                "runningRelease": {
                    "current": { "version": "3.2.0", "digest": digest("a") },
                    "previous": { "version": "3.1.0", "digest": digest("b") },
                    "pending": { "version": "3.4.0", "digest": digest("c") },
                    "refused": digest("d"),
                    "retryAfter": 3600,
                }
            })
        );
        assert!(machine.steps().is_empty());
    }

    #[test]
    fn workspace_release_refuses_a_missing_or_wrong_shaped_follow_record() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let current =
            serde_json::json!({ "version": "3.2.0", "ref": format!("example/server@{digest}") });
        let cases = [
            (None, "the release record could not be read"),
            (Some("not json".to_string()), "the release record is invalid"),
            (Some("[]".to_string()), "the release record is invalid"),
            (
                Some(serde_json::json!({ "schema": 2, "current": current }).to_string()),
                "the release record has an unsupported schema",
            ),
            (
                Some(
                    serde_json::json!({ "schema": 1, "current": { "version": "3.2", "ref": format!("example/server@{digest}") } })
                        .to_string(),
                ),
                "the release record has an invalid version",
            ),
            (
                Some(serde_json::json!({ "schema": 1, "current": current, "retryAfter": 60 }).to_string()),
                "the release record has a retry time without a refused release",
            ),
        ];
        for (text, error) in cases {
            let machine = match &text {
                Some(text) => Record::with_file(FOLLOW_RECORD, text),
                None => Record::default(),
            };
            let workspace = guest(Role::Workspace, &machine);
            assert_eq!(
                workspace.workspace_release().unwrap_err(),
                error,
                "{text:?}"
            );
        }
    }

    #[test]
    fn a_small_file_is_read_only_when_it_is_regular_and_within_its_limit() {
        let dir = std::env::temp_dir().join(format!("arca-fc-agent-small-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let path = |name: &str| dir.join(name).to_str().unwrap().to_string();

        fs::write(dir.join("record"), "{}").unwrap();
        assert_eq!(read_regular(&path("record"), 2).as_deref(), Some("{}"));
        assert_eq!(read_regular(&path("record"), 1), None);
        assert_eq!(read_regular(&path("missing"), 64), None);
        // The folder itself is not a regular file.
        assert_eq!(read_regular(&path(""), 64), None);
        assert!(
            Command::new("mkfifo")
                .arg(dir.join("fifo"))
                .status()
                .unwrap()
                .success()
        );
        // A FIFO with no writer would park a blocking open; this one is refused at once.
        assert_eq!(read_regular(&path("fifo"), 64), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    fn identity(address: &str, gateway: &str) -> Identity {
        Identity {
            hostname: "ws-0123abcd".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            seed: "ab".repeat(64),
            unix_ms: 1_700_000_000_123,
            address: address.to_string(),
            gateway: gateway.to_string(),
            dns: vec!["192.0.2.53".to_string()],
        }
    }

    #[test]
    fn characterize_the_runner_identity_steps_and_their_order() {
        let machine = Record::with_file("/etc/hosts", "127.0.0.1 localhost\n127.0.1.1 old\n");
        guest(Role::Runner, &machine)
            .identity(&identity("192.0.2.10/30", "192.0.2.9"))
            .expect("applied");
        assert_eq!(
            machine.steps(),
            [
                "seed 64",
                "run date -u -s @1700000000.123",
                "run hostname ws-0123abcd",
                r#"write /etc/hostname 644 "ws-0123abcd\n""#,
                r#"write /etc/hosts 644 "127.0.0.1 localhost\n127.0.1.1 ws-0123abcd\n""#,
                r#"write /etc/machine-id 444 "0123456789abcdef0123456789abcdef\n""#,
                "card",
                "run ip addr flush dev eth0",
                "run ip addr add 192.0.2.10/30 dev eth0",
                "run ip link set eth0 up",
                "run ip route replace default via 192.0.2.9 dev eth0",
                r#"write /etc/resolv.conf 644 "nameserver 192.0.2.53\n""#,
            ]
        );
    }

    #[test]
    fn characterize_a_runner_hello_asks_for_docker_and_keeps_its_first_yes() {
        let machine = Record::default();
        machine.set_inactive(&["docker.service"]);
        let runner = guest(Role::Runner, &machine);
        assert_eq!(round(&runner, &Request::Hello).ready, Some(false));
        machine.set_inactive(&[]);
        assert_eq!(round(&runner, &Request::Hello).ready, Some(true));
        machine.set_inactive(&["docker.service", "multi-user.target"]);
        assert_eq!(round(&runner, &Request::Hello).ready, Some(true));
        assert_eq!(
            machine.steps(),
            ["run systemctl is-active --quiet docker.service"; 2]
        );
    }

    #[test]
    fn a_workspace_is_ready_once_multi_user_is_active_without_docker() {
        let machine = Record::default();
        machine.set_inactive(&["docker.service"]);
        assert!(guest(Role::Workspace, &machine).ready());
    }

    #[test]
    fn a_workspace_is_not_ready_while_multi_user_is_inactive() {
        let machine = Record::default();
        machine.set_inactive(&["multi-user.target"]);
        assert!(!guest(Role::Workspace, &machine).ready());
    }

    #[test]
    fn a_workspace_hello_asks_each_time_and_says_no_once_multi_user_is_inactive() {
        let machine = Record::default();
        let workspace = guest(Role::Workspace, &machine);
        assert_eq!(round(&workspace, &Request::Hello).ready, Some(true));
        machine.set_inactive(&["docker.service", "multi-user.target"]);
        assert_eq!(
            round(&workspace, &Request::Hello).ready,
            Some(false),
            "multi-user.target went inactive"
        );
    }

    const PID1_ID: &str = "0123456789abcdef0123456789abcdef\n";

    #[test]
    fn update_now_reaches_only_the_workspace_launcher() {
        let machine = Record::default();
        let request = Request::WorkspaceUpdateNow;
        assert!(!round(&guest(Role::Runner, &machine), &request).ok);
        assert!(machine.steps().is_empty());
        assert!(round(&guest(Role::Workspace, &machine), &request).ok);
        assert_eq!(machine.steps(), ["run /usr/lib/arca/workspace update-now"]);
    }

    #[test]
    fn a_workspace_identity_writes_into_run_arca_etc_and_nothing_under_etc() {
        let machine = Record::with_file("/etc/machine-id", PID1_ID);
        guest(Role::Workspace, &machine)
            .identity(&identity("192.0.2.10/32", "198.51.100.1"))
            .expect("applied");
        let steps = machine.steps();
        let writes: Vec<&String> = steps
            .iter()
            .filter(|step| step.starts_with("write ") || step.starts_with("mkdir "))
            .collect();
        assert_eq!(
            writes,
            [
                "mkdir /run/arca-etc 755",
                r#"write /run/arca-etc/hostname 644 "ws-0123abcd\n""#,
                r#"write /run/arca-etc/hosts 644 "127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n127.0.1.1 ws-0123abcd\n""#,
                r#"write /run/arca-etc/resolv.conf 644 "nameserver 192.0.2.53\n""#,
            ]
        );
        assert!(
            !steps.iter().any(|step| step.contains(" /etc/")),
            "{steps:?}"
        );
    }

    #[test]
    fn a_restored_workspace_installs_its_machine_id_before_starting() {
        let machine = Record {
            data_sizes: Arc::new(Mutex::new(VecDeque::from(["8\n", "9\n"]))),
            ..Record::default()
        };
        let guest = SystemGuest::from_cmdline(
            Role::Workspace,
            Box::new(machine.clone()),
            "arca.role=workspace arca.snapshot=template",
        );
        let start = Request::WorkspaceStart(WorkspaceStart {
            settings: serde_json::json!({}),
            secrets: Default::default(),
        });
        assert!(!round(&guest, &start).ok);
        assert!(machine.steps().is_empty());
        let request = Request::Identity(identity("192.0.2.10/32", "192.0.2.1"));
        assert!(round(&guest, &request).ok);
        assert!(round(&guest, &start).ok);
        let steps = machine.steps();
        let find = |step: &str| {
            steps
                .iter()
                .position(|entry| entry.starts_with(step))
                .unwrap()
        };
        assert!(
            find("write /run/arca-etc/machine-id 444 ")
                < find("run mount --bind /run/arca-etc/machine-id /etc/machine-id")
        );
        assert!(
            find("run mount --bind /run/arca-etc/machine-id /etc/machine-id")
                < find("read /sys/block/vdb/size")
        );
        let resize = find("read /sys/block/vdb/size");
        assert_eq!(
            &steps[resize..resize + 3],
            [
                "read /sys/block/vdb/size",
                "read /sys/block/vdb/size",
                "run blockdev --flushbufs /dev/vdb",
            ]
        );
        assert!(
            find("run blockdev --flushbufs /dev/vdb") < find("run /usr/lib/arca/workspace start")
        );
    }

    #[test]
    fn restored_workspace_refuses_to_start_if_the_data_disk_cannot_be_refreshed() {
        for (size, fail_flush, error) in [
            (None, false, "could not read /sys/block/vdb/size"),
            (Some("invalid"), false, "invalid /sys/block/vdb/size"),
            (Some("8"), false, "timed out waiting for /dev/vdb to resize"),
            (Some("9"), true, "flush failed"),
        ] {
            let machine = Record {
                files: size
                    .into_iter()
                    .map(|size| (DATA_SIZE, size.into()))
                    .collect(),
                fail_flush,
                ..Record::default()
            };
            let mut guest = SystemGuest::from_cmdline(
                Role::Workspace,
                Box::new(machine.clone()),
                "arca.snapshot=template",
            );
            guest.resize_wait = Duration::ZERO;
            *guest.identified.get_mut().unwrap() = true;
            let reply = round(
                &guest,
                &Request::WorkspaceStart(WorkspaceStart {
                    settings: serde_json::json!({}),
                    secrets: Default::default(),
                }),
            );
            assert!(!reply.ok);
            assert_eq!(reply.error.as_deref(), Some(error));
            assert_eq!(
                reply.workspace_start_failure,
                Some(crate::WorkspaceStartFailure::BeforeMount)
            );
            let mut expected = vec!["read /sys/block/vdb/size"];
            if fail_flush {
                expected.push("run blockdev --flushbufs /dev/vdb");
            }
            assert_eq!(machine.steps(), expected);
        }
    }

    #[test]
    fn a_cold_workspace_requires_a_machine_id_argument() {
        let machine = Record::with_file("/etc/machine-id", PID1_ID);
        for cmdline in [
            "arca.role=workspace",
            "arca.snapshot=template systemd.machine_id=",
        ] {
            let guest =
                SystemGuest::from_cmdline(Role::Workspace, Box::new(machine.clone()), cmdline);
            assert!(!guest.template);
            let refused = guest
                .identity(&identity("192.0.2.10/32", "192.0.2.1"))
                .unwrap_err();
            assert!(refused.contains("systemd.machine_id="), "{refused}");
            assert!(machine.steps().is_empty());
        }
    }

    #[test]
    fn a_workspace_refuses_a_machine_id_its_pid_1_did_not_install_before_any_step() {
        for installed in [None, Some(""), Some("ffffffffffffffffffffffffffffffff\n")] {
            let machine = installed.map_or_else(Record::default, |text| {
                Record::with_file("/etc/machine-id", text)
            });
            let refused = guest(Role::Workspace, &machine)
                .identity(&identity("192.0.2.10/32", "198.51.100.1"))
                .expect_err("refused");
            assert!(refused.contains("machine-id"), "{refused}");
            assert_eq!(machine.steps(), Vec::<String>::new(), "{installed:?}");
        }
    }

    #[test]
    fn a_workspace_takes_its_machine_id_in_capitals_as_pid_1_installs_it_in_lowercase() {
        let machine = Record::with_file("/etc/machine-id", PID1_ID);
        let capitals = Identity {
            machine_id: PID1_ID.trim().to_uppercase(),
            ..identity("192.0.2.10/32", "198.51.100.1")
        };
        guest(Role::Workspace, &machine)
            .identity(&capitals)
            .expect("the same machine-id");
    }

    #[test]
    fn an_identity_without_a_machine_id_is_refused_by_the_guest_itself_before_any_step() {
        let empty = Identity {
            machine_id: String::new(),
            ..identity("192.0.2.10/30", "192.0.2.9")
        };
        for (role, machine) in [
            (Role::Workspace, Record::default()),
            (Role::Workspace, Record::with_file("/etc/machine-id", "\n")),
            (Role::Runner, Record::default()),
        ] {
            let refused = guest(role, &machine).identity(&empty).expect_err("refused");
            assert!(refused.contains("machine-id"), "{refused}");
            assert_eq!(machine.steps(), Vec::<String>::new(), "{role:?}");
        }
    }

    #[test]
    fn a_workspace_takes_a_32_address_and_routes_it_through_an_onlink_gateway() {
        let machine = Record::with_file("/etc/machine-id", PID1_ID);
        let request = Request::Identity(identity("192.0.2.10/32", "198.51.100.1"));
        let answer = round(&guest(Role::Workspace, &machine), &request);
        assert!(answer.ok, "{:?}", answer.error);
        let steps = machine.steps();
        assert!(
            steps.contains(
                &"run ip route replace default via 198.51.100.1 dev eth0 onlink".to_string()
            ),
            "{steps:?}"
        );
    }

    #[test]
    fn a_workspace_refuses_a_32_prefix_spelled_any_other_way_before_any_step() {
        for spelling in ["192.0.2.10/032", "192.0.2.10/+32"] {
            let machine = Record::with_file("/etc/machine-id", PID1_ID);
            let request = Request::Identity(identity(spelling, "198.51.100.1"));
            let answer = round(&guest(Role::Workspace, &machine), &request);
            assert!(!answer.ok, "{spelling} was taken");
            assert_eq!(machine.steps(), Vec::<String>::new(), "{spelling}");
        }
    }
}
