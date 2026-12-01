//! The agent's actions on the machine it runs in.
//!
//! - `ready`: Docker's service is active. Once it is, the answer stays yes: a restored machine answers at once.
//! - `identity`: the seed is written to `/dev/urandom` (mixed into the kernel's pool; the kernel has already reseeded
//!   itself from VMGenID at the restore), the clock is set, then the hostname, `/etc/machine-id`, the address and
//!   default route of the machine's one card, and `/etc/resolv.conf`.
//! - `start`: the script goes to `/usr/local/sbin/arca-job` (0755) and the configuration to `/run/arca-job-jit` (memory,
//!   0600), and the script runs as root with the runner's folders in its environment.
//! - `wait`, `logs`: the script's exit code, and `/var/log/arca-job/logs.tar.gz`, which it writes when the runner exits.
//!
//! In a workspace (`arca.role=workspace` on the kernel command line), `ready` asks each time whether
//! `multi-user.target` is active, and `identity` first checks that `/etc/machine-id` is the one PID 1 installed from
//! `systemd.machine_id=`, then writes the hostname, hosts and DNS into `/run/arca-etc` (the read-only root links its
//! `/etc` files there) and never into `/etc`; a `/32` address gets an on-link default route.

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
    /// The agent of the machine it runs in, in the role its kernel command line names. When that line cannot be read,
    /// the agent serves nothing: it ends the process rather than guess a role.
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

/// The few actions `ready` and `identity` take on the machine: the real one, or a test's record.
pub trait Machine: Send + Sync {
    /// Mixes bytes into the kernel's random pool.
    fn seed(&self, bytes: &[u8]) -> Result<(), String>;
    fn run(&self, program: &str, args: &[&str]) -> Result<(), String>;
    /// A file's text; `None` when it cannot be read.
    fn read(&self, path: &str) -> Option<String>;
    /// Writes a file by writing `<path>.part` and renaming it.
    fn write(&self, path: &str, bytes: &[u8], mode: u32) -> Result<(), String>;
    /// Makes a folder and its parents.
    fn create_dir(&self, path: &str, mode: u32) -> Result<(), String>;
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

    fn create_dir(&self, path: &str, mode: u32) -> Result<(), String> {
        fs::create_dir_all(path)
            .and_then(|()| fs::set_permissions(path, fs::Permissions::from_mode(mode)))
            .map_err(|error| format!("{path}: {error}"))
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

/// The unit whose activity means the machine can take its work.
pub fn ready_unit(role: Role) -> &'static str {
    match role {
        Role::Runner => "docker.service",
        Role::Workspace => "multi-user.target",
    }
}

/// Where a workspace's identity files live: its read-only root links `/etc/{hostname,hosts,resolv.conf}` here.
pub const RUN_ETC: &str = "/run/arca-etc";

/// Applies an identity: the seed, the clock, the hostname, the machine-id, the card's address and route, the DNS.
/// An identity without a machine-id changes nothing. A workspace writes its files in [`RUN_ETC`], never in `/etc`, and
/// changes nothing unless its PID 1 installed the identity's machine-id from `systemd.machine_id=` on the kernel
/// command line.
pub fn apply_identity(
    role: Role,
    identity: &Identity,
    machine: &dyn Machine,
) -> Result<(), String> {
    if identity.machine_id.trim().is_empty() {
        return Err("the identity has no machine-id".to_string());
    }
    if role == Role::Workspace {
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
    let etc = match role {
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
        Role::Workspace => {
            machine.create_dir(RUN_ETC, 0o755)?;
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
    if role == Role::Workspace && identity.address.ends_with("/32") {
        route.push("onlink");
    }
    machine.run("ip", &route)?;
    let resolv: String = identity
        .dns
        .iter()
        .map(|server| format!("nameserver {server}\n"))
        .collect();
    machine.write(&format!("{etc}/resolv.conf"), resolv.as_bytes(), 0o644)
}

impl Guest for SystemGuest {
    fn role(&self) -> Role {
        self.role
    }

    fn ready(&self) -> bool {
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

    fn identity(&self, identity: &Identity) -> Result<(), String> {
        apply_identity(self.role, identity, self.machine.as_ref())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Request, Response};
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;

    /// A machine that records every action and changes nothing.
    #[derive(Default)]
    struct Record {
        files: Vec<(&'static str, String)>,
        steps: Mutex<Vec<String>>,
        /// Units `systemctl is-active` reports inactive; every other unit is active.
        inactive: Arc<Mutex<Vec<&'static str>>>,
    }

    impl Record {
        fn with_file(path: &'static str, text: &str) -> Self {
            Self {
                files: vec![(path, text.to_string())],
                ..Self::default()
            }
        }

        fn steps(&self) -> Vec<String> {
            self.steps.lock().expect("lock").clone()
        }

        fn step(&self, step: String) {
            self.steps.lock().expect("lock").push(step);
        }
    }

    impl Machine for Record {
        fn seed(&self, bytes: &[u8]) -> Result<(), String> {
            self.step(format!("seed {}", bytes.len()));
            Ok(())
        }
        fn run(&self, program: &str, args: &[&str]) -> Result<(), String> {
            self.step(format!("run {program} {}", args.join(" ")));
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
            self.files
                .iter()
                .find(|(name, _)| *name == path)
                .map(|(_, text)| text.clone())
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
        fn card(&self) -> Result<String, String> {
            self.step("card".to_string());
            Ok("eth0".to_string())
        }
    }

    fn identity(address: &str) -> Identity {
        Identity {
            hostname: "ws-0123abcd".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            seed: "ab".repeat(64),
            unix_ms: 1_700_000_000_123,
            address: address.to_string(),
            gateway: "169.254.1.1".to_string(),
            dns: vec!["192.0.2.53".to_string()],
        }
    }

    #[test]
    fn the_runner_identity_is_the_same_steps_in_the_same_order_as_before_roles() {
        let machine = Record::with_file("/etc/hosts", "127.0.0.1 localhost\n127.0.1.1 old\n");
        let mut runner = identity("10.217.0.2/30");
        runner.gateway = "10.217.0.1".to_string();
        apply_identity(Role::Runner, &runner, &machine).expect("applied");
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
                "run ip addr add 10.217.0.2/30 dev eth0",
                "run ip link set eth0 up",
                "run ip route replace default via 10.217.0.1 dev eth0",
                r#"write /etc/resolv.conf 644 "nameserver 192.0.2.53\n""#,
            ]
        );
        let guest = SystemGuest::with(Role::Runner, Box::new(Record::default()));
        assert!(guest.ready());
        assert_eq!(ready_unit(Role::Runner), "docker.service");
    }

    #[test]
    fn the_workspace_is_ready_once_multi_user_is_active_and_never_waits_for_docker() {
        let ready = |role, inactive| {
            let machine = Record {
                inactive: Arc::new(Mutex::new(inactive)),
                ..Record::default()
            };
            SystemGuest::with(role, Box::new(machine)).ready()
        };
        assert!(ready(Role::Workspace, vec!["docker.service"]));
        assert!(!ready(Role::Workspace, vec!["multi-user.target"]));
        assert!(!ready(Role::Runner, vec!["docker.service"]));
        assert!(ready(Role::Runner, vec!["multi-user.target"]));
    }

    /// One request to `guest` through the protocol, as the host sends it.
    fn round(guest: &SystemGuest, request: &Request) -> Response {
        let (host, agent) = UnixStream::pair().expect("pair");
        std::thread::scope(|scope| {
            scope.spawn(|| crate::serve(agent, guest).expect("serve"));
            crate::call(host, request).expect("call").0
        })
    }

    #[test]
    fn a_workspace_hello_asks_for_multi_user_each_time_and_a_runner_keeps_its_first_yes() {
        let inactive = Arc::new(Mutex::new(Vec::new()));
        let machine = Record {
            inactive: Arc::clone(&inactive),
            ..Record::default()
        };
        let workspace = SystemGuest::with(Role::Workspace, Box::new(machine));
        assert_eq!(round(&workspace, &Request::Hello).ready, Some(true));
        inactive.lock().expect("lock").push("multi-user.target");
        assert_eq!(
            round(&workspace, &Request::Hello).ready,
            Some(false),
            "multi-user.target went inactive"
        );
        inactive.lock().expect("lock").clear();
        assert_eq!(round(&workspace, &Request::Hello).ready, Some(true));

        let inactive = Arc::new(Mutex::new(Vec::new()));
        let machine = Record {
            inactive: Arc::clone(&inactive),
            ..Record::default()
        };
        let runner = SystemGuest::with(Role::Runner, Box::new(machine));
        assert_eq!(round(&runner, &Request::Hello).ready, Some(true));
        inactive.lock().expect("lock").push("docker.service");
        assert_eq!(
            round(&runner, &Request::Hello).ready,
            Some(true),
            "a runner's first yes stays"
        );
    }

    const PID1_ID: &str = "0123456789abcdef0123456789abcdef\n";

    #[test]
    fn the_workspace_identity_writes_into_run_arca_etc_and_nothing_under_etc() {
        let machine = Record::with_file("/etc/machine-id", PID1_ID);
        apply_identity(Role::Workspace, &identity("192.0.2.10/32"), &machine).expect("applied");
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
    fn the_workspace_refuses_a_machine_id_pid_1_did_not_install_before_it_changes_anything() {
        for installed in [None, Some(""), Some("ffffffffffffffffffffffffffffffff\n")] {
            let machine = installed.map_or_else(Record::default, |text| {
                Record::with_file("/etc/machine-id", text)
            });
            let refused = apply_identity(Role::Workspace, &identity("192.0.2.10/32"), &machine)
                .expect_err("refused");
            assert!(refused.contains("machine-id"), "{refused}");
            assert_eq!(machine.steps(), Vec::<String>::new(), "{installed:?}");
        }
        let upper = Record::with_file("/etc/machine-id", &PID1_ID.to_uppercase());
        apply_identity(Role::Workspace, &identity("192.0.2.10/32"), &upper).expect("same id");
    }

    #[test]
    fn an_identity_without_a_machine_id_is_refused_by_the_apply_itself() {
        let empty = Identity {
            machine_id: String::new(),
            ..identity("192.0.2.10/32")
        };
        for (role, machine) in [
            (Role::Workspace, Record::default()),
            (Role::Workspace, Record::with_file("/etc/machine-id", "\n")),
            (Role::Runner, Record::default()),
        ] {
            let refused = apply_identity(role, &empty, &machine).expect_err("refused");
            assert!(refused.contains("machine-id"), "{refused}");
            assert_eq!(machine.steps(), Vec::<String>::new(), "{role:?}");
        }
    }

    #[test]
    fn the_workspace_routes_a_32_address_through_an_onlink_gateway() {
        let route = |address| {
            let machine = Record::with_file("/etc/machine-id", PID1_ID);
            apply_identity(Role::Workspace, &identity(address), &machine).expect("applied");
            machine
                .steps()
                .into_iter()
                .find(|step| step.starts_with("run ip route"))
                .expect("a route")
        };
        assert_eq!(
            route("192.0.2.10/32"),
            "run ip route replace default via 169.254.1.1 dev eth0 onlink"
        );
        assert_eq!(
            route("192.0.2.10/30"),
            "run ip route replace default via 169.254.1.1 dev eth0"
        );
    }

    #[test]
    fn a_workspace_takes_32_in_its_one_spelling_and_routes_it_onlink() {
        for spelling in ["192.0.2.10/032", "192.0.2.10/+32"] {
            let refused = crate::check_identity(&identity(spelling), Role::Workspace);
            assert!(refused.is_err(), "{spelling} was taken");
        }
        let canonical = identity("192.0.2.10/32");
        crate::check_identity(&canonical, Role::Workspace).expect("/32 taken");
        let machine = Record::with_file("/etc/machine-id", PID1_ID);
        apply_identity(Role::Workspace, &canonical, &machine).expect("applied");
        assert!(
            machine.steps().contains(
                &"run ip route replace default via 169.254.1.1 dev eth0 onlink".to_string()
            ),
            "{:?}",
            machine.steps()
        );
    }
}
