//! What a caller may ask for one GPU service ([`Request`]), and the OCI runtime config the helper writes from it. The
//! caller never gives a piece of that config: everything that keeps the service in is set here.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::cdi::{CDI_HOOK, Edits, below, clean};
use super::{IDS, SLOTS, seccomp};
use crate::{Subnet, WorkloadImage, file_ok};

/// The most a request may hold, in bytes.
pub const MAX_REQUEST: u64 = 512 << 10;
/// The folders of the container a data volume may not cover.
const DATA_REFUSED: [&str; 12] = [
    "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/run", "/sbin", "/sys", "/tmp",
    "/usr",
];

/// How many of the node's cards a service gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Value", into = "Value")]
pub enum GpuCount {
    All,
    Count(u8),
}

impl TryFrom<Value> for GpuCount {
    type Error = String;

    fn try_from(value: Value) -> Result<Self, String> {
        match (value.as_str(), value.as_u64()) {
            (Some("all"), _) => Ok(Self::All),
            (_, Some(count @ 1..=64)) => Ok(Self::Count(count as u8)),
            _ => Err("the cards are \"all\" or a number from 1 to 64".into()),
        }
    }
}

impl From<GpuCount> for Value {
    fn from(count: GpuCount) -> Self {
        match count {
            GpuCount::All => json!("all"),
            GpuCount::Count(count) => json!(count),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DataVolume {
    /// The volume's file, as `workload-volume` made it for this pool.
    pub file: String,
    /// Where the service sees it.
    pub path: String,
}

/// One start, on the helper's standard input: it may carry secrets, and arguments are visible to every local user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    pub image: String,
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub cwd: String,
    pub uid: u32,
    pub gid: u32,
    pub cards: GpuCount,
    /// PCI addresses of cards another program computes on, which this start does not take.
    #[serde(default)]
    pub busy: Vec<String>,
    pub memory_bytes: u64,
    pub cpus: u32,
    pub shm_bytes: u64,
    #[serde(default)]
    pub data: Option<DataVolume>,
    pub subnet: String,
    pub slot: u32,
    /// The pool's UID range, which `app-net-up` reserved.
    pub users: u32,
    pub dns: Vec<Ipv4Addr>,
}

impl Request {
    /// The checked request, with its image and its subnet.
    pub fn check(&self) -> Result<(WorkloadImage, Subnet), String> {
        let image = WorkloadImage::parse(&self.image)?;
        let subnet = Subnet::parse(&self.subnet)?;
        if self.slot >= SLOTS || self.slot >= subnet.slots() {
            return Err(format!("slot {} is outside the pool", self.slot));
        }
        if !self
            .args
            .first()
            .is_some_and(|program| program.starts_with('/'))
        {
            return Err("the service needs an absolute program".into());
        }
        if self.args.iter().any(|arg| arg.contains('\0')) {
            return Err("an argument holds a NUL byte".into());
        }
        for (key, value) in &self.env {
            let named = key.bytes().enumerate().all(|(at, b)| {
                b == b'_' || b.is_ascii_alphabetic() || (at > 0 && b.is_ascii_digit())
            });
            if key.is_empty() || !named || value.contains('\0') {
                return Err(format!("{key:?} is not a variable"));
            }
            // The toolkit applies these from a hook that runs as root on the host, which is left out. Refused, so that
            // nobody relies on a limit that is not there.
            if matches!(
                key.as_str(),
                "NVIDIA_GPU_MEMORY_LIMIT" | "NVIDIA_GPU_MEMORY_REQUEST"
            ) {
                return Err(format!(
                    "{key} is not supported: a service gets whole cards"
                ));
            }
        }
        if self.cwd != "/" {
            clean(&self.cwd)?;
        }
        if self.uid >= IDS || self.gid >= IDS {
            return Err(format!(
                "user {} and group {} must be below {IDS}, the size of a service's user namespace",
                self.uid, self.gid
            ));
        }
        if self.memory_bytes < 64 << 20 || self.memory_bytes > 1 << 50 {
            return Err("the memory limit is from 64 MiB".into());
        }
        if self.cpus == 0 || self.cpus > 1024 {
            return Err("the CPU limit is from 1 to 1024".into());
        }
        if self.shm_bytes == 0 || self.shm_bytes > self.memory_bytes {
            return Err("/dev/shm takes from the memory limit and cannot be larger".into());
        }
        if self.dns.is_empty() || self.dns.len() > 3 {
            return Err("a service has one to three DNS servers".into());
        }
        if let Some(data) = &self.data {
            file_ok(&data.file)?;
            clean(&data.path)?;
            if !data.file.ends_with(".ext4") || below(&data.path, &DATA_REFUSED) {
                return Err(format!("{:?} cannot hold the data volume", data.path));
            }
        }
        Ok((image, subnet))
    }
}

/// The OCI runtime config of one service. `first` is the host user its root is.
pub fn config(
    request: &Request,
    edits: &Edits,
    bundle: &Path,
    first: u32,
    network_hook: &[String],
) -> Value {
    let mount = |to: &str, kind: &str, from: &str, options: &[&str]| json!({"destination": to, "type": kind, "source": from, "options": options});
    let own_file = |name: &str| bundle.join(name).display().to_string();
    let sized = |bytes: u64, mode: &str| (format!("size={bytes}"), format!("mode={mode}"));
    let (shm, shm_mode) = sized(request.shm_bytes, "1777");
    let (scratch, tmp_mode) = sized(request.memory_bytes / 2, "1777");
    let bound = ["bind", "ro", "nosuid", "nodev", "private"];
    let mut mounts = vec![
        mount("/proc", "proc", "proc", &["nosuid", "noexec", "nodev"]),
        mount(
            "/dev",
            "tmpfs",
            "tmpfs",
            &["nosuid", "strictatime", "mode=755", "size=65536k"],
        ),
        mount(
            "/dev/pts",
            "devpts",
            "devpts",
            &[
                "nosuid",
                "noexec",
                "newinstance",
                "ptmxmode=0666",
                "mode=0620",
            ],
        ),
        mount(
            "/dev/shm",
            "tmpfs",
            "shm",
            &["nosuid", "noexec", "nodev", &shm_mode, &shm],
        ),
        mount(
            "/dev/mqueue",
            "mqueue",
            "mqueue",
            &["nosuid", "noexec", "nodev"],
        ),
        mount(
            "/sys",
            "sysfs",
            "sysfs",
            &["nosuid", "noexec", "nodev", "ro"],
        ),
        mount(
            "/tmp",
            "tmpfs",
            "tmpfs",
            &["nosuid", "nodev", &tmp_mode, &scratch],
        ),
        mount(
            "/run",
            "tmpfs",
            "tmpfs",
            &["nosuid", "nodev", "mode=1777", &scratch],
        ),
        mount("/etc/resolv.conf", "bind", &own_file("resolv.conf"), &bound),
        mount("/etc/hosts", "bind", &own_file("hosts"), &bound),
    ];
    mounts.extend(
        edits
            .mounts
            .iter()
            .map(|file| mount(file, "bind", file, &bound)),
    );
    if let Some(data) = &request.data {
        // Programs may run from it: a model server keeps its Python environment there.
        let options = ["bind", "rw", "nosuid", "nodev", "private"];
        mounts.push(mount(&data.path, "bind", &own_file("data"), &options));
    }
    let mut env = request.env.clone();
    env.extend(edits.env.clone());
    let env: Vec<_> = env
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect();
    let devices: Vec<_> = edits
        .devices
        .iter()
        .map(|device| {
            json!({"path": device.path, "type": "c", "major": device.major, "minor": device.minor,
                "fileMode": 0o666, "uid": 0, "gid": 0})
        })
        .collect();
    let hooks: Vec<_> = edits
        .hooks
        .iter()
        .map(|words| {
            let mut args = vec!["nvidia-cdi-hook".to_string()];
            args.extend(words.iter().cloned());
            json!({"path": CDI_HOOK, "args": args, "env": [], "timeout": 60})
        })
        .collect();
    let ids = json!([{"containerID": 0, "hostID": first, "size": IDS}]);
    json!({
        "ociVersion": "1.1.0",
        "hostname": "gpu-service",
        "root": {"path": own_file("rootfs"), "readonly": true},
        "process": {
            "user": {"uid": request.uid, "gid": request.gid},
            "args": request.args,
            "env": env,
            "cwd": request.cwd,
            "noNewPrivileges": true,
            "capabilities": {
                "bounding": [], "effective": [], "inheritable": [], "permitted": [], "ambient": []
            },
        },
        "mounts": mounts,
        "hooks": {
            "createRuntime": [{"path": network_hook[0], "args": network_hook,
                "env": ["PATH=/usr/sbin:/usr/bin:/sbin:/bin"], "timeout": 30}],
            "createContainer": hooks,
        },
        "linux": {
            "namespaces": [
                {"type": "pid"}, {"type": "network"}, {"type": "ipc"}, {"type": "uts"}, {"type": "mount"},
                {"type": "user"}, {"type": "cgroup"},
            ],
            "uidMappings": ids,
            "gidMappings": ids,
            "devices": devices,
            "seccomp": seccomp::profile(),
            "maskedPaths": [
                "/proc/acpi", "/proc/asound", "/proc/interrupts", "/proc/kcore", "/proc/keys",
                "/proc/latency_stats", "/proc/sched_debug", "/proc/scsi", "/proc/timer_list", "/proc/timer_stats",
                "/sys/devices/virtual/powercap", "/sys/firmware",
            ],
            "readonlyPaths": ["/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"],
        },
    })
}
