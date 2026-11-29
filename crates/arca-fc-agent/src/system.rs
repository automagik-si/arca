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

use crate::{Guest, Identity, Start, unhex};

pub const SCRIPT_PATH: &str = "/usr/local/sbin/arca-job";
pub const JIT_PATH: &str = "/run/arca-job-jit";
pub const LOGS_PATH: &str = "/var/log/arca-job/logs.tar.gz";
pub const EXIT_PATH: &str = "/var/log/arca-job/exit";
pub const RUNNER_LOG_PATH: &str = "/var/log/arca-job/runner.log";

/// The machine the agent runs in.
#[derive(Default)]
pub struct SystemGuest {
    ready: AtomicBool,
    child: Mutex<Option<Child>>,
}

impl SystemGuest {
    pub fn new() -> Self {
        Self::default()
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
    fn ready(&self) -> bool {
        if self.ready.load(Ordering::SeqCst) {
            return true;
        }
        let ready = run("systemctl", &["is-active", "--quiet", "docker.service"]).is_ok();
        if ready {
            self.ready.store(true, Ordering::SeqCst);
        }
        ready
    }

    fn identity(&self, identity: &Identity) -> Result<(), String> {
        let seed = unhex(&identity.seed).ok_or("the seed is not hex")?;
        fs::OpenOptions::new()
            .write(true)
            .open("/dev/urandom")
            .and_then(|mut random| random.write_all(&seed))
            .map_err(|error| format!("/dev/urandom: {error}"))?;
        let seconds = identity.unix_ms / 1000;
        let millis = identity.unix_ms % 1000;
        run("date", &["-u", "-s", &format!("@{seconds}.{millis:03}")])?;
        run("hostname", &[&identity.hostname])?;
        write(
            "/etc/hostname",
            format!("{}\n", identity.hostname).as_bytes(),
            0o644,
        )?;
        let hosts = fs::read_to_string("/etc/hosts").unwrap_or_default();
        let mut kept: String = hosts
            .lines()
            .filter(|line| !line.starts_with("127.0.1.1"))
            .map(|line| format!("{line}\n"))
            .collect();
        kept.push_str(&format!("127.0.1.1 {}\n", identity.hostname));
        write("/etc/hosts", kept.as_bytes(), 0o644)?;
        write(
            "/etc/machine-id",
            format!("{}\n", identity.machine_id).as_bytes(),
            0o444,
        )?;
        let card = card()?;
        run("ip", &["addr", "flush", "dev", &card])?;
        run("ip", &["addr", "add", &identity.address, "dev", &card])?;
        run("ip", &["link", "set", &card, "up"])?;
        run(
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
        write("/etc/resolv.conf", resolv.as_bytes(), 0o644)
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
