//! App and function commands run in a read-only OCI root. The supervisor
//! stays on its own boot filesystem, with tenant mounts made after identity.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::system::{Machine, RUN_ETC};
use crate::{MAX_LOGS, Role, cx_secret_name};

pub const MAX_INVOKE_PAYLOAD: usize = 64 << 10;
pub(crate) const INVALID_ACCOUNT: &str = "workload UID and GID cannot use reserved ID 65535";
const SECRETS: &str = "/run/arca-secrets";
const RUNTIME: &str = "/run/arca-workload";
const ROOT: &str = "/run/arca-workload/root";
const LOWER: &str = "/run/arca-workload/lower";
const PAYLOAD: &str = "/run/arca-workload/payload";
const FUNCTION_LOG: &str = "/run/arca-workload/function.log";
// Same capture budget as the Incus function console.
const FUNCTION_LOG_LIMIT: u64 = 1 << 20;
const TEMPLATE: &str = "/etc/arca/workload.json";
const APP: &str = "arca-app.service";
const FUNCTION: &str = "arca-function.service";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EphemeralMount {
    pub path: String,
    pub size_mib: u32,
    pub mode: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppStart {
    pub entrypoint: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub workdir: String,
    pub uid: u32,
    pub gid: u32,
    pub secrets: BTreeMap<String, String>,
    pub health_path: String,
    pub health_port: u16,
    pub data_mount: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ephemeral_mounts: Vec<EphemeralMount>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub exec: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secret_env: BTreeMap<String, String>,
}

impl std::fmt::Debug for AppStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppStart").finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AllowedSignal {
    Hup,
    Term,
    Usr1,
    Usr2,
}

impl AllowedSignal {
    fn name(self) -> &'static str {
        match self {
            Self::Hup => "HUP",
            Self::Term => "TERM",
            Self::Usr1 => "USR1",
            Self::Usr2 => "USR2",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Template {
    #[serde(default)]
    exec: BTreeMap<String, Vec<String>>,
    function: Option<FunctionStart>,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionStart {
    pub entrypoint: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub workdir: String,
    pub uid: u32,
    pub gid: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secrets: BTreeMap<String, String>,
}

impl std::fmt::Debug for FunctionStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FunctionStart").finish_non_exhaustive()
    }
}

fn template(machine: &dyn Machine) -> Result<Template, String> {
    let text = machine
        .read_small(TEMPLATE, 64 << 10)
        .ok_or("workload template is unavailable")?;
    serde_json::from_str(&text).map_err(|_| "invalid workload template".into())
}

#[derive(Clone, Copy)]
pub(crate) enum ImageDevice {
    Erofs,
    Squashfs,
}

impl ImageDevice {
    pub(crate) fn from_cmdline(cmdline: &str) -> Option<Self> {
        cmdline
            .split_whitespace()
            .filter_map(|arg| arg.strip_prefix("arca.image="))
            .next_back()
            .and_then(|value| match value {
                "erofs" => Some(Self::Erofs),
                "squashfs" => Some(Self::Squashfs),
                _ => None,
            })
    }
}

#[derive(Default)]
pub(crate) struct Workload {
    attempted: bool,
    running: Option<RunningApp>,
    mounted_data: Option<String>,
    invoked: bool,
}

struct RunningApp {
    health_path: String,
    health_port: u16,
    launch: Launch,
    exec: BTreeMap<String, Vec<String>>,
}

struct Launch {
    env: BTreeMap<String, String>,
    workdir: String,
    uid: u32,
    gid: u32,
}

fn absolute(path: &str) -> bool {
    path == "/"
        || path.strip_prefix('/').is_some_and(|path| {
            path.split('/')
                .all(|part| !matches!(part, "" | "." | "..") && !part.contains('\0'))
        })
}

fn command_ok(command: &[&str]) -> bool {
    command
        .first()
        .is_some_and(|path| absolute(path) && *path != "/")
        && command.iter().all(|arg| !arg.contains('\0'))
}

struct AccountRecord {
    name: String,
    alias: String,
    data: serde_json::Value,
}

impl AccountRecord {
    fn new(name: &str, id: u32, kind: &str, data: serde_json::Value) -> Self {
        Self {
            name: format!("{name}.{kind}"),
            alias: format!("{id}.{kind}"),
            data,
        }
    }
}

impl Launch {
    fn valid(&self) -> Result<(), String> {
        if self.uid == 65535 || self.gid == 65535 {
            return Err(INVALID_ACCOUNT.into());
        }
        if absolute(&self.workdir)
            && self.uid != u32::MAX
            && self.gid != u32::MAX
            && self.env.iter().all(|(name, value)| {
                name.as_bytes()
                    .first()
                    .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                    && !value.contains('\0')
            })
        {
            Ok(())
        } else {
            Err("invalid workload working directory, credentials or environment".into())
        }
    }

    fn run(
        &self,
        machine: &dyn Machine,
        unit: Option<&str>,
        command: &[&str],
    ) -> Result<(), String> {
        let user = format!("arca-u{}", self.uid);
        let group = format!("arca-g{}", self.gid);
        let records = [
            (self.gid != 0).then(|| {
                AccountRecord::new(
                    &group,
                    self.gid,
                    "group",
                    serde_json::json!({
                        "groupName": group,
                        "gid": self.gid,
                        "members": [],
                        "disposition": "regular",
                    }),
                )
            }),
            (self.uid != 0).then(|| {
                AccountRecord::new(
                    &user,
                    self.uid,
                    "user",
                    serde_json::json!({
                        "userName": user,
                        "uid": self.uid,
                        "gid": self.gid,
                        "homeDirectory": "/",
                        "shell": "/sbin/nologin",
                        "disposition": "regular",
                    }),
                )
            }),
        ];
        let mut properties = vec![
            format!("RootDirectory={ROOT}"),
            format!("WorkingDirectory={}", self.workdir),
            "SupplementaryGroups=".into(),
            "NoNewPrivileges=yes".into(),
            "CapabilityBoundingSet=".into(),
            "PrivateDevices=yes".into(),
            "MountAPIVFS=yes".into(),
            "ProtectProc=invisible".into(),
            "TimeoutStartSec=10s".into(),
            "TimeoutStopSec=10s".into(),
            "KillSignal=SIGTERM".into(),
            // As a container engine stops an image: the entrypoint alone hears of it, and ends its own processes in the
            // order they need. What is left when it has ended is killed.
            "KillMode=mixed".into(),
        ];
        // PID 1 already runs as root. Leaving User= unset for UID 0 also
        // avoids initgroups("root", gid) when the OCI primary group differs.
        if self.uid != 0 {
            properties.push(format!("User={user}"));
        }
        let group = if self.gid == 0 { "root" } else { &group };
        properties.push(format!("Group={group}"));
        let mut args = vec!["--quiet", "--service-type=exec", "--expand-environment=no"];
        args.extend(
            properties
                .iter()
                .flat_map(|property| ["--property", property.as_str()]),
        );
        let function_io = [
            format!("StandardInput=file:{PAYLOAD}"),
            format!("StandardOutput=append:{FUNCTION_LOG}"),
            format!("StandardError=append:{FUNCTION_LOG}"),
        ];
        match unit {
            Some(unit) => {
                args.extend(["--unit", unit, "--property", "RemainAfterExit=yes"]);
                if unit == FUNCTION {
                    args.extend(
                        function_io
                            .iter()
                            .flat_map(|value| ["--property", value.as_str()]),
                    );
                }
            }
            None => args.extend(["--wait", "--collect", "--property", "RuntimeMaxSec=10s"]),
        }
        let env: Vec<_> = self
            .env
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        args.extend(env.iter().flat_map(|value| ["--setenv", value.as_str()]));
        args.push("--");
        args.extend(command);
        // S4b's supervisor rootfs needs systemd >= 254 and nss-systemd in
        // both passwd: files systemd and group: files systemd. Reserve the
        // arca-u* and arca-g* names in that rootfs. PID 1 resolves credentials
        // before RootDirectory=, and the synthetic name keeps initgroups
        // from picking up a supervisor account's memberships.
        let mut installed = Vec::new();
        let launch = (|| {
            for record in records.iter().flatten() {
                machine.install_userdb_record(
                    &record.name,
                    &record.alias,
                    record.data.to_string().as_bytes(),
                )?;
                installed.push(record);
            }
            machine
                .run("systemd-run", &args)
                .map_err(|_| "workload command failed".into())
        })();

        // Type=exec waits for credential setup and exec; Exec also waits for
        // exit. There are no restart or stop commands that need the records.
        // Remove them while the workload lock still serializes launches.
        let mut cleanup = Ok(());
        for record in installed.into_iter().rev() {
            cleanup = cleanup.and(machine.remove_userdb_record(&record.name, &record.alias));
        }
        launch.and(cleanup)
    }
}

fn mount_root(machine: &dyn Machine, device: ImageDevice) -> Result<(), String> {
    let (kind, opts, block) = match device {
        ImageDevice::Erofs => ("erofs", "ro,dax,nodev,nosuid", "/dev/pmem0"),
        ImageDevice::Squashfs => ("squashfs", "ro,nodev,nosuid", "/dev/vdb"),
    };
    machine.create_dir(RUNTIME, 0o700)?;
    machine.run(
        "mount",
        &[
            "-t",
            "tmpfs",
            "-o",
            "mode=0700,nodev,nosuid",
            "tmpfs",
            RUNTIME,
        ],
    )?;
    for dir in [
        LOWER,
        ROOT,
        "/run/arca-workload/upper",
        "/run/arca-workload/work",
    ] {
        machine.create_dir(dir, 0o755)?;
    }
    machine.run("mount", &["-t", kind, "-o", opts, block, LOWER])?;
    machine.run("mount", &[
        "-t", "overlay", "-o",
        "nodev,nosuid,lowerdir=/run/arca-workload/lower,upperdir=/run/arca-workload/upper,workdir=/run/arca-workload/work",
        "overlay", ROOT,
    ])?;

    // systemd mounts the API filesystems under RootDirectory. Supply a
    // /run tmpfs first so its automatic mount will leave the secret bind visible.
    for dir in ["dev", "proc", "sys", "run"] {
        machine.workload_target(&format!("{ROOT}/{dir}"), false)?;
    }
    machine.run(
        "mount",
        &[
            "-t",
            "tmpfs",
            "-o",
            "nodev,nosuid,noexec,mode=0755",
            "tmpfs",
            &format!("{ROOT}/run"),
        ],
    )?;
    for file in ["machine-id", "hostname", "hosts", "resolv.conf"] {
        bind(
            machine,
            &format!("{RUN_ETC}/{file}"),
            &format!("/etc/{file}"),
            true,
        )?;
    }
    let tmp = format!("{ROOT}/tmp");
    machine.workload_target(&tmp, false)?;
    machine.run(
        "mount",
        &["-t", "tmpfs", "-o", "nodev,nosuid,mode=1777", "tmpfs", &tmp],
    )
}

fn bind(machine: &dyn Machine, source: &str, path: &str, file: bool) -> Result<(), String> {
    let target = format!("{ROOT}{path}");
    machine.workload_target(&target, file)?;
    machine.run("mount", &["--bind", source, &target])?;
    machine.run("mount", &["-o", "remount,bind,ro,nodev,nosuid", &target])
}

fn data_mount_ok(path: &str) -> bool {
    absolute(path)
        && path != "/"
        && !["/run", "/dev", "/sys", "/proc", "/etc", "/tmp"]
            .iter()
            .any(|reserved| {
                path == *reserved
                    || path
                        .strip_prefix(reserved)
                        .is_some_and(|tail| tail.starts_with('/'))
            })
}

/// The host and guest validate the same paths and bounds before preparing any mounts.
pub fn ephemeral_mounts_ok(mounts: &[EphemeralMount], data_mount: &str) -> bool {
    if mounts.is_empty() {
        return true;
    }
    if mounts.len() > 8 || (!data_mount.is_empty() && !data_mount_ok(data_mount)) {
        return false;
    }
    let mut total = 0;
    for (index, mount) in mounts.iter().enumerate() {
        let path = Path::new(&mount.path);
        let overlaps = |other: &str| path.starts_with(other) || Path::new(other).starts_with(path);
        if mount.path.len() > 255
            || !absolute(&mount.path)
            || mount
                .path
                .chars()
                .any(|c| c == ',' || c.is_whitespace() || c.is_control())
            || matches!(mount.path.as_str(), "/" | "/run")
            || ["/dev", "/proc", "/sys", "/etc", "/tmp", SECRETS, RUNTIME]
                .iter()
                .any(|reserved| path.starts_with(reserved))
            || (!data_mount.is_empty() && overlaps(data_mount))
            || mounts[..index].iter().any(|other| overlaps(&other.path))
            || !matches!(mount.mode.as_str(), "0700" | "0750" | "0755")
            || !(1..=512).contains(&mount.size_mib)
        {
            return false;
        }
        total += mount.size_mib;
    }
    total <= 512
}

fn mount_ephemeral(
    machine: &dyn Machine,
    mount: &EphemeralMount,
    launch: &Launch,
) -> Result<(), String> {
    let target = format!("{ROOT}{}", mount.path);
    machine.workload_target(&target, false)?;
    let options = format!(
        "rw,nodev,nosuid,noexec,size={}m,mode={}",
        mount.size_mib, mount.mode
    );
    machine.run("mount", &["-t", "tmpfs", "-o", &options, "tmpfs", &target])?;
    chown(machine, &target, launch)
}

fn mount_data(
    machine: &dyn Machine,
    device: ImageDevice,
    persistent: bool,
    mount: &str,
    launch: &Launch,
) -> Result<(), String> {
    let target = format!("{ROOT}{mount}");
    machine.workload_target(&target, false)?;
    if persistent {
        let block = match device {
            ImageDevice::Erofs => "/dev/vdb",
            ImageDevice::Squashfs => "/dev/vdc",
        };
        // Drop any blocks probed on the class's scratch disk before the snapshot.
        machine.run("blockdev", &["--flushbufs", block])?;
        machine.run(
            "mount",
            &["-t", "ext4", "-o", "rw,nodev,nosuid", block, &target],
        )?;
    } else {
        machine.run(
            "mount",
            &[
                "-t",
                "tmpfs",
                "-o",
                "rw,nodev,nosuid,mode=0700",
                "tmpfs",
                &target,
            ],
        )?;
    }
    chown(machine, &target, launch)
}

fn chown(machine: &dyn Machine, path: &str, launch: &Launch) -> Result<(), String> {
    machine.run(
        "chown",
        &[
            "--no-dereference",
            &format!("{}:{}", launch.uid, launch.gid),
            path,
        ],
    )
}

fn mount_secrets(
    machine: &dyn Machine,
    secrets: &BTreeMap<String, String>,
    launch: &Launch,
) -> Result<(), String> {
    machine.create_dir(SECRETS, 0o700)?;
    for (key, value) in secrets {
        let path = format!("{SECRETS}/{key}");
        machine.write(&path, value.as_bytes(), 0o400)?;
        chown(machine, &path, launch)?;
    }
    chown(machine, SECRETS, launch)?;
    bind(machine, SECRETS, SECRETS, false)
}

fn seal_root(machine: &dyn Machine) -> Result<(), String> {
    machine.run("mount", &["-o", "remount,bind,ro,nodev,nosuid", ROOT])
}

impl Workload {
    pub(crate) fn ready(image: Option<ImageDevice>) -> bool {
        // The tenant settings are intentionally absent from the class snapshot.
        image.is_some()
    }

    pub(crate) fn start(
        &mut self,
        machine: &dyn Machine,
        device: ImageDevice,
        start: &AppStart,
    ) -> Result<(), String> {
        let mut env = start.env.clone();
        for (variable, secret) in &start.secret_env {
            let value = start
                .secrets
                .get(secret)
                .ok_or("unknown environment secret")?;
            env.insert(variable.clone(), value.clone());
        }
        let launch = Launch {
            env,
            workdir: start.workdir.clone(),
            uid: start.uid,
            gid: start.gid,
        };
        let mut command = vec![start.entrypoint.as_str()];
        command.extend(start.args.iter().map(String::as_str));
        launch.valid()?;
        if self.attempted
            || !command_ok(&command)
            || (!start.data_mount.is_empty() && !data_mount_ok(&start.data_mount))
            || !ephemeral_mounts_ok(&start.ephemeral_mounts, &start.data_mount)
            || !start.secrets.keys().all(|name| cx_secret_name(name))
            || (!start.health_path.is_empty()
                && (start.health_port == 0 || !start.health_path.starts_with('/')))
            || !start
                .health_path
                .bytes()
                .all(|byte| byte.is_ascii_graphic())
        {
            return Err("invalid or repeated app start".into());
        }
        let exec = match (
            start.exec.is_empty(),
            machine.read_small(TEMPLATE, 64 << 10),
        ) {
            (true, Some(text)) => {
                serde_json::from_str::<Template>(&text)
                    .map_err(|_| "invalid workload template")?
                    .exec
            }
            _ => start.exec.clone(),
        };

        // A partially configured VM is destroyed by the caller. Refuse an
        // in-place retry, which could remount a live filesystem or replace secrets.
        self.attempted = true;
        mount_root(machine, device)?;
        if !start.data_mount.is_empty() {
            mount_data(machine, device, true, &start.data_mount, &launch)?;
            self.mounted_data = Some(format!("{ROOT}{}", start.data_mount));
        }
        let boot = (|| {
            for mount in &start.ephemeral_mounts {
                mount_ephemeral(machine, mount, &launch)?;
            }
            mount_secrets(machine, &start.secrets, &launch)?;
            seal_root(machine)?;
            launch.run(machine, Some(APP), &command)
        })();
        if let Err(error) = boot {
            // The host tears down a failed boot without sending Drain.
            let _ = machine.run("sync", &[]);
            let _ = self.unmount_data(machine);
            return Err(error);
        }
        self.running = Some(RunningApp {
            health_path: start.health_path.clone(),
            health_port: start.health_port,
            launch,
            exec,
        });
        Ok(())
    }

    pub(crate) fn invoke(
        &mut self,
        machine: &dyn Machine,
        device: ImageDevice,
        payload: &[u8],
        settings: Option<&FunctionStart>,
    ) -> Result<(), String> {
        if self.attempted || payload.len() > MAX_INVOKE_PAYLOAD {
            return Err("invalid or repeated function invocation".into());
        }
        let function = match settings {
            Some(settings) => settings.clone(),
            None => template(machine)?
                .function
                .ok_or("function command is unavailable")?,
        };
        if !function.secrets.keys().all(|name| cx_secret_name(name)) {
            return Err("invalid function secret name".into());
        }
        let launch = Launch {
            env: function
                .env
                .into_iter()
                .chain(function.secrets.clone())
                .collect(),
            workdir: function.workdir,
            uid: function.uid,
            gid: function.gid,
        };
        let mut command = vec![function.entrypoint.as_str()];
        command.extend(function.args.iter().map(String::as_str));
        launch.valid()?;
        if !command_ok(&command) {
            return Err("invalid function command".into());
        }
        self.attempted = true;
        mount_root(machine, device)?;
        mount_data(machine, device, false, "/data", &launch)?;
        mount_secrets(machine, &function.secrets, &launch)?;
        machine.write(PAYLOAD, payload, 0o600)?;
        machine.write(FUNCTION_LOG, b"", 0o600)?;
        seal_root(machine)?;
        launch.run(machine, Some(FUNCTION), &command)?;
        self.invoked = true;
        Ok(())
    }

    pub(crate) fn health_endpoint(&self) -> Option<(String, u16)> {
        self.running
            .as_ref()
            .map(|app| (app.health_path.clone(), app.health_port))
    }

    pub(crate) fn drain(&mut self, machine: &dyn Machine) -> Result<(), String> {
        self.running.as_ref().ok_or("app has not started")?;
        machine.run("systemctl", &["stop", APP])?;
        self.running = None;
        machine.run("sync", &[])?;
        self.unmount_data(machine)
    }

    fn unmount_data(&mut self, machine: &dyn Machine) -> Result<(), String> {
        if let Some(target) = self.mounted_data.as_deref() {
            // A lazy detach could leave writes pending when the host ends the VM.
            machine.run("umount", &[target])?;
            self.mounted_data = None;
            machine.run("sync", &[])?;
        }
        Ok(())
    }

    pub(crate) fn signal(
        &self,
        machine: &dyn Machine,
        signal: AllowedSignal,
    ) -> Result<(), String> {
        self.running.as_ref().ok_or("app has not started")?;
        machine.run(
            "systemctl",
            &["kill", "--kill-whom=main", "--signal", signal.name(), APP],
        )
    }

    pub(crate) fn exec(&self, machine: &dyn Machine, id: &str) -> Result<(), String> {
        let app = self.running.as_ref().ok_or("app has not started")?;
        let command = app.exec.get(id).ok_or("unknown app command ID")?;
        let command: Vec<_> = command.iter().map(String::as_str).collect();
        if !command_ok(&command) {
            return Err("invalid template command".into());
        }
        app.launch.run(machine, None, &command)
    }

    pub(crate) fn invoked(&self) -> bool {
        self.invoked
    }
}

pub(crate) fn http_ok(path: &str, port: u16) -> bool {
    const TIMEOUT: Duration = Duration::from_secs(1);
    let probe = || -> std::io::Result<bool> {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let mut stream = TcpStream::connect_timeout(&address, TIMEOUT)?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"
        )?;
        let mut status = String::new();
        BufReader::new(stream).take(1024).read_line(&mut status)?;
        let mut parts = status.split_whitespace();
        Ok(matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1"))
            && parts
                .next()
                .and_then(|code| code.parse::<u16>().ok())
                .is_some_and(|code| (200..300).contains(&code)))
    };
    probe().unwrap_or(false)
}

pub(crate) fn wait(machine: &dyn Machine, timeout: Duration) -> Result<Option<i64>, String> {
    let deadline = Instant::now() + timeout;
    loop {
        let answer = machine.workload_output(
            "systemctl",
            &[
                "show",
                "--property=ExecMainCode",
                "--property=ExecMainStatus",
                FUNCTION,
            ],
            4096,
        )?;
        let info = std::str::from_utf8(&answer).map_err(|_| "invalid function exit status")?;
        let value = |key: &str| {
            info.lines()
                .find_map(|line| line.strip_prefix(key)?.parse::<i64>().ok())
        };
        match value("ExecMainCode=") {
            Some(0) => {}
            Some(1) => {
                return value("ExecMainStatus=")
                    .map(Some)
                    .ok_or("missing function exit status".into());
            }
            Some(_) => return Ok(Some(-1)),
            None => return Err("missing function exit code".into()),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }
        std::thread::sleep(remaining.min(Duration::from_millis(25)));
    }
}

pub(crate) fn logs(machine: &dyn Machine, role: Role) -> Result<Option<Vec<u8>>, String> {
    if role == Role::Function {
        return machine
            .workload_output(
                "tail",
                &["-c", &FUNCTION_LOG_LIMIT.to_string(), "--", FUNCTION_LOG],
                FUNCTION_LOG_LIMIT,
            )
            .map(Some);
    }
    machine
        .workload_output(
            "journalctl",
            &["--no-pager", "--quiet", "--output=cat", "--unit", APP],
            MAX_LOGS,
        )
        .map(Some)
}

/// Mount targets in a verified image can still contain arbitrary filesystem
/// entries. Never let an image symlink redirect a mount outside the OCI tree.
pub(crate) fn prepare_target(path: &str, file: bool) -> Result<(), String> {
    use std::fs;
    let prepare = || -> std::io::Result<()> {
        let path = Path::new(path);
        let base = Path::new(ROOT);
        let relative = path.strip_prefix(base).map_err(std::io::Error::other)?;
        let mut target = base.to_path_buf();
        for component in relative.components() {
            let std::path::Component::Normal(name) = component else {
                return Err(std::io::Error::other("invalid workload mount target"));
            };
            target.push(name);
            let file = file && target == path;
            match target.symlink_metadata() {
                Ok(meta) if (!file && meta.is_dir()) || (file && meta.is_file()) => {}
                Ok(meta) if file && meta.is_symlink() => {
                    // OCI images may ship a resolver symlink. Replace only
                    // the link in the prepared overlay, without following it.
                    fs::remove_file(&target)?;
                    fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&target)?;
                }
                Ok(_) => return Err(std::io::Error::other("invalid workload mount target type")),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    if file {
                        fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .open(&target)?;
                    } else {
                        fs::create_dir(&target)?;
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    };
    prepare().map_err(|error| format!("workload mount target: {error}"))
}

#[cfg(test)]
pub(crate) fn app_fixture() -> AppStart {
    AppStart {
        entrypoint: "/bin/workit".into(),
        args: vec!["serve".into()],
        env: BTreeMap::new(),
        workdir: "/data".into(),
        uid: 1000,
        gid: 1001,
        secrets: BTreeMap::from([("API_KEY".into(), "fixture-secret".into())]),
        health_path: "/healthz".into(),
        health_port: 8080,
        data_mount: "/data".into(),
        ephemeral_mounts: Vec::new(),
        exec: BTreeMap::new(),
        secret_env: BTreeMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::tests::Record;

    const STOP: &str = "run systemctl stop arca-app.service";
    const SYNC: &str = "run sync";
    const UNMOUNT: &str = "run umount /run/arca-workload/root/data";

    #[test]
    fn drain_stops_flushes_unmounts_and_flushes_again() {
        let machine = Record::default();
        let mut app = Workload::default();
        app.start(&machine, ImageDevice::Erofs, &app_fixture())
            .unwrap();
        let before = machine.steps().len();
        app.drain(&machine).unwrap();
        assert_eq!(machine.steps()[before..], [STOP, SYNC, UNMOUNT, SYNC]);
        assert!(app.mounted_data.is_none());
        assert!(app.health_endpoint().is_none());
    }

    #[test]
    fn a_stop_signals_the_entrypoint_alone_and_gives_it_ten_seconds() {
        let machine = Record::default();
        Workload::default()
            .start(&machine, ImageDevice::Erofs, &app_fixture())
            .unwrap();
        let steps = machine.steps();
        let launch = steps
            .iter()
            .find(|step| step.starts_with("run systemd-run"))
            .unwrap();
        for property in ["KillSignal=SIGTERM", "KillMode=mixed", "TimeoutStopSec=10s"] {
            assert!(
                launch.contains(&format!("--property {property} ")),
                "{property} in {launch}"
            );
        }
    }

    #[test]
    fn drain_without_a_data_volume_only_stops_and_flushes() {
        let machine = Record::default();
        let mut app = Workload::default();
        let mut start = app_fixture();
        start.data_mount.clear();
        start.workdir = "/".into();
        app.start(&machine, ImageDevice::Erofs, &start).unwrap();
        let before = machine.steps().len();
        app.drain(&machine).unwrap();
        assert_eq!(machine.steps()[before..], [STOP, SYNC]);
    }

    #[test]
    fn failed_unmount_leaves_a_stopped_app_with_its_data_still_mounted() {
        let machine = Record::failing(&["umount"]);
        let mut app = Workload::default();
        app.start(&machine, ImageDevice::Erofs, &app_fixture())
            .unwrap();
        let before = machine.steps().len();
        assert_eq!(app.drain(&machine).unwrap_err(), "umount failed");
        assert_eq!(machine.steps()[before..], [STOP, SYNC, UNMOUNT]);
        assert!(app.health_endpoint().is_none());
        assert_eq!(
            app.mounted_data.as_deref(),
            Some("/run/arca-workload/root/data")
        );
    }

    #[test]
    fn failed_start_attempts_unmount_without_masking_the_launch_error() {
        for fail_cleanup in [false, true] {
            let machine = if fail_cleanup {
                Record::failing(&["systemd-run", "sync", "umount"])
            } else {
                Record::failing(&["systemd-run"])
            };
            let mut app = Workload::default();
            let error = app
                .start(&machine, ImageDevice::Erofs, &app_fixture())
                .unwrap_err();
            assert_eq!(error, "workload command failed");
            assert!(app.health_endpoint().is_none());
            assert_eq!(app.mounted_data.is_some(), fail_cleanup);
            let steps = machine.steps();
            let cleanup = steps.iter().position(|step| step == SYNC).unwrap();
            if fail_cleanup {
                assert_eq!(steps[cleanup..], [SYNC, UNMOUNT]);
            } else {
                assert_eq!(steps[cleanup..], [SYNC, UNMOUNT, SYNC]);
            }
        }
    }

    #[test]
    fn ephemeral_mounts_are_optional_and_strict_on_the_wire() {
        let old = serde_json::to_value(app_fixture()).unwrap();
        assert!(old.get("ephemeralMounts").is_none());
        assert!(
            serde_json::from_value::<AppStart>(old)
                .unwrap()
                .ephemeral_mounts
                .is_empty()
        );
        let mut mount =
            serde_json::json!({"path":"/run/workit-artifacts","sizeMib":128,"mode":"0700"});
        assert_eq!(
            serde_json::from_value::<EphemeralMount>(mount.clone())
                .unwrap()
                .size_mib,
            128
        );
        mount["options"] = "exec".into();
        assert!(serde_json::from_value::<EphemeralMount>(mount).is_err());
    }

    #[test]
    fn ephemeral_mounts_require_distinct_normalized_targets() {
        let mount = |path: &str| EphemeralMount {
            path: path.into(),
            size_mib: 1,
            mode: "0700".into(),
        };
        for path in [
            "",
            "/",
            "/run",
            "/dev",
            "/dev/x",
            "/sys/x",
            "/proc",
            "/etc/x",
            "/tmp/x",
            "/run/arca-secrets",
            "/run/arca-secrets/foo",
            "/run/arca-workload",
            "/run/arca-workload/x",
            "/data",
            "/data/sub",
            "relative",
            "//run/x",
            "/run/x/",
            "/run//x",
            "/run/./x",
            "/run/../x",
            "/run/x\0",
            "/run/a b",
            "/run/a,b",
            "/run/a\n",
            "/run/\u{85}",
            "/run/\u{a0}",
        ] {
            assert!(!ephemeral_mounts_ok(&[mount(path)], "/data"), "{path:?}");
        }
        let limit = format!("/run/{}", "x".repeat(250));
        assert!(ephemeral_mounts_ok(&[mount(&limit)], ""));
        assert!(!ephemeral_mounts_ok(&[mount(&format!("{limit}x"))], ""));
        assert!(!ephemeral_mounts_ok(&[mount("/var")], "/var/data"));
        for other in ["/run/a", "/run/a/b"] {
            let mut pair = [mount("/run/a"), mount(other)];
            assert!(!ephemeral_mounts_ok(&pair, ""));
            pair.reverse();
            assert!(!ephemeral_mounts_ok(&pair, ""));
        }
        assert!(ephemeral_mounts_ok(
            &[
                mount("/run/a"),
                mount("/run/ab"),
                mount("/database"),
                mount("/run/arca-secrets-extra")
            ],
            "/data"
        ));
    }

    #[test]
    fn ephemeral_mounts_bound_count_size_and_permissions() {
        let mut mounts: Vec<_> = (0..8)
            .map(|i| EphemeralMount {
                path: format!("/run/a{i}"),
                size_mib: 64,
                mode: "0700".into(),
            })
            .collect();
        assert!(ephemeral_mounts_ok(&mounts, ""));
        mounts[0].size_mib += 1;
        assert!(!ephemeral_mounts_ok(&mounts, ""));
        mounts[0].size_mib = 1;
        mounts.push(EphemeralMount {
            path: "/run/extra".into(),
            ..mounts[0].clone()
        });
        assert!(!ephemeral_mounts_ok(&mounts, ""));
        let mut mount = mounts.pop().unwrap();
        for size in [0, 513, u32::MAX] {
            mount.size_mib = size;
            assert!(!ephemeral_mounts_ok(std::slice::from_ref(&mount), ""));
        }
        mount.size_mib = 512;
        for mode in [
            "0700",
            "0750",
            "0755",
            "0777",
            "1777",
            "4700",
            "4755",
            "2755",
            "700",
            "abcd",
            "0780",
            "0700,exec",
        ] {
            mount.mode = mode.into();
            assert_eq!(
                ephemeral_mounts_ok(std::slice::from_ref(&mount), ""),
                matches!(mode, "0700" | "0750" | "0755")
            );
        }
    }

    #[test]
    fn launch_refuses_reserved_uid_and_gid() {
        for (uid, gid) in [(65535, 10001), (10001, 65535)] {
            let launch = Launch {
                env: BTreeMap::new(),
                workdir: "/".into(),
                uid,
                gid,
            };
            assert!(launch.valid().unwrap_err().contains("reserved ID 65535"));
        }
    }

    use std::net::TcpListener;

    #[test]
    fn health_checks_the_declared_path_and_requires_a_success_status() {
        for status in ["204 No Content", "503 Service Unavailable"] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::scope(|scope| {
                scope.spawn(move || {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut request_line = String::new();
                    let mut reader = BufReader::new(&mut stream);
                    reader.read_line(&mut request_line).unwrap();
                    assert_eq!(request_line, "GET /healthz HTTP/1.1\r\n");
                    loop {
                        request_line.clear();
                        reader.read_line(&mut request_line).unwrap();
                        if request_line == "\r\n" {
                            break;
                        }
                    }
                    write!(stream, "HTTP/1.1 {status}\r\n\r\n").unwrap();
                });
                assert_eq!(http_ok("/healthz", port), status.starts_with("204"));
            });
        }
    }
}
