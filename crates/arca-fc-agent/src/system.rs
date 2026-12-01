//! The agent's actions on the machine it runs in.
//!
//! - `ready`: Docker's service is active. Once it is, the answer stays yes: a restored machine answers at once.
//! - `identity`: the seed is written to `/dev/urandom` (mixed into the kernel's pool; the kernel has already reseeded
//!   itself from VMGenID at the restore), the clock is set, then the hostname, `/etc/machine-id`, the address and
//!   default route of the machine's one card, and `/etc/resolv.conf`.
//! - `start`: the script goes to `/usr/local/sbin/arca-job` (0755) and the configuration to `/run/arca-job-jit` (memory,
//!   0600), and the script runs as root with the runner's folders in its environment.
//! - `wait`, `logs`: the script's exit code, and `/var/log/arca-job/logs.tar.gz`, which it writes when the runner exits.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::{Guest, Identity, Role, Start, unhex};

pub const SCRIPT_PATH: &str = "/usr/local/sbin/arca-job";
pub const JIT_PATH: &str = "/run/arca-job-jit";
pub const LOGS_PATH: &str = "/var/log/arca-job/logs.tar.gz";
pub const EXIT_PATH: &str = "/var/log/arca-job/exit";
pub const RUNNER_LOG_PATH: &str = "/var/log/arca-job/runner.log";

/// The machine the agent runs in.
pub struct SystemGuest {
    role: Role,
    machine: Box<dyn Machine>,
    ready: AtomicBool,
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
        match Role::from_kernel(fs::read("/proc/cmdline")) {
            Ok(role) => Self::with(role, Box::new(Host)),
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
            child: Mutex::new(None),
        }
    }
}

/// The actions `ready` and `identity` take on the machine: the real one, or a test's record.
pub trait Machine: Send + Sync {
    /// Mixes bytes into the kernel's random pool.
    fn seed(&self, bytes: &[u8]) -> Result<(), String>;
    fn run(&self, program: &str, args: &[&str]) -> Result<(), String>;
    /// A file's text; `None` when it cannot be read.
    fn read(&self, path: &str) -> Option<String>;
    /// Writes `<path>.part` and renames it to `path`.
    fn write(&self, path: &str, bytes: &[u8], mode: u32) -> Result<(), String>;
    /// The machine's one network card.
    fn card(&self) -> Result<String, String>;
}

/// The machine the agent runs in.
pub struct Host;

impl Machine for Host {
    fn seed(&self, bytes: &[u8]) -> Result<(), String> {
        fs::OpenOptions::new()
            .write(true)
            .open("/dev/urandom")
            .and_then(|mut random| random.write_all(bytes))
            .map_err(|error| format!("/dev/urandom: {error}"))
    }

    fn run(&self, program: &str, args: &[&str]) -> Result<(), String> {
        run(program, args)
    }

    fn read(&self, path: &str) -> Option<String> {
        fs::read_to_string(path).ok()
    }

    fn write(&self, path: &str, bytes: &[u8], mode: u32) -> Result<(), String> {
        write(path, bytes, mode)
    }

    fn card(&self) -> Result<String, String> {
        card()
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
    fs::set_permissions(&part, fs::Permissions::from_mode(mode))
        .map_err(|error| format!("{part}: {error}"))?;
    fs::rename(&part, path).map_err(|error| format!("{path}: {error}"))
}

impl Guest for SystemGuest {
    fn role(&self) -> Role {
        self.role
    }

    fn ready(&self) -> bool {
        if self.ready.load(Ordering::SeqCst) {
            return true;
        }
        let ready = self
            .machine
            .run("systemctl", &["is-active", "--quiet", "docker.service"])
            .is_ok();
        if ready {
            self.ready.store(true, Ordering::SeqCst);
        }
        ready
    }

    fn identity(&self, identity: &Identity) -> Result<(), String> {
        let machine = self.machine.as_ref();
        let seed = unhex(&identity.seed).ok_or("the seed is not hex")?;
        machine.seed(&seed)?;
        let seconds = identity.unix_ms / 1000;
        let millis = identity.unix_ms % 1000;
        machine.run("date", &["-u", "-s", &format!("@{seconds}.{millis:03}")])?;
        machine.run("hostname", &[&identity.hostname])?;
        machine.write(
            "/etc/hostname",
            format!("{}\n", identity.hostname).as_bytes(),
            0o644,
        )?;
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
        let card = machine.card()?;
        machine.run("ip", &["addr", "flush", "dev", &card])?;
        machine.run("ip", &["addr", "add", &identity.address, "dev", &card])?;
        machine.run("ip", &["link", "set", &card, "up"])?;
        machine.run(
            "ip",
            &[
                "route",
                "replace",
                "default",
                "via",
                &identity.gateway,
                "dev",
                &card,
            ],
        )?;
        let resolv: String = identity
            .dns
            .iter()
            .map(|server| format!("nameserver {server}\n"))
            .collect();
        machine.write("/etc/resolv.conf", resolv.as_bytes(), 0o644)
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
        if !Path::new(LOGS_PATH).exists() {
            return Ok(None);
        }
        fs::read(LOGS_PATH)
            .map(Some)
            .map_err(|error| format!("{LOGS_PATH}: {error}"))
    }
}
