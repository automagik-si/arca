//! The NVIDIA CDI spec (`nvidia-ctk cdi generate --output=/run/cdi/nvidia.json`), read as untrusted input to root.
//!
//! The container gets what this module rebuilds from the spec and never a piece of the spec itself: a path, a hook
//! argument or a variable that is not one of the forms below refuses the whole spec. What a compute service does not
//! need (display devices, display hooks, host sockets) is left out, not refused, so the stock toolkit's output works.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::{Component, Path};

use rustix::fs::{Mode, OFlags, open};
use serde::Deserialize;
use serde_json::Value;

use super::{Device, Host};

/// JSON is a deliberate choice: this process already parses JSON, and a YAML parser would be new code run as root.
pub const CDI_SPEC: &str = "/run/cdi/nvidia.json";
/// The only program a hook of the spec may name.
pub const CDI_HOOK: &str = "/usr/bin/nvidia-cdi-hook";
const KIND: &str = "nvidia.com/gpu";
const MAX_SPEC: u64 = 4 << 20;
/// Where the driver's files may come from. They are mounted at the path they have on the host.
const DRIVER_ROOTS: [&str; 3] = ["/usr", "/lib", "/lib64"];
/// Display files and host sockets of the stock spec, which a compute service does without.
const MOUNTS_LEFT_OUT: [&str; 6] = [
    "/etc/X11",
    "/etc/vulkan",
    "/etc/OpenCL",
    "/run/nvidia-persistenced",
    "/run/nvidia-fabricmanager",
    "/tmp/nvidia-mps",
];
/// Hooks of the stock spec that are not run: the first would run as root on the host, the others serve displays or old
/// runtimes.
const HOOKS_LEFT_OUT: [&str; 3] = [
    "apply-cuda-memory-limits",
    "update-application-profile",
    "chmod",
];

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Spec {
    #[serde(rename = "cdiVersion")]
    _version: String,
    kind: String,
    #[serde(default, rename = "annotations")]
    _annotations: Value,
    devices: Vec<SpecDevice>,
    #[serde(default)]
    container_edits: SpecEdits,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SpecDevice {
    name: String,
    #[serde(default, rename = "annotations")]
    _annotations: Value,
    container_edits: SpecEdits,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SpecEdits {
    #[serde(default)]
    env: Vec<String>,
    #[serde(default)]
    device_nodes: Vec<SpecNode>,
    #[serde(default)]
    mounts: Vec<SpecMount>,
    #[serde(default)]
    hooks: Vec<SpecHook>,
    /// Groups of the host's device nodes. The service runs in its own user namespace, where they mean nothing.
    #[serde(default, rename = "additionalGids")]
    _additional_gids: Vec<u32>,
}

/// The spec's own numbers and modes are not used: the node itself is asked.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SpecNode {
    path: String,
    host_path: Option<String>,
    #[serde(rename = "type")]
    _kind: Option<String>,
    #[serde(rename = "major")]
    _major: Option<i64>,
    #[serde(rename = "minor")]
    _minor: Option<i64>,
    #[serde(rename = "fileMode")]
    _file_mode: Option<u32>,
    #[serde(rename = "permissions")]
    _permissions: Option<String>,
    #[serde(rename = "uid")]
    _uid: Option<u32>,
    #[serde(rename = "gid")]
    _gid: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SpecMount {
    host_path: String,
    container_path: String,
    /// Not used: every mount is read-only, without devices or setuid files.
    #[serde(default, rename = "options")]
    _options: Vec<String>,
    #[serde(default, rename = "type")]
    _kind: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SpecHook {
    hook_name: String,
    path: String,
    #[serde(default)]
    args: Vec<String>,
    /// Not used: a hook runs with an empty environment.
    #[serde(default, rename = "env")]
    _env: Vec<String>,
    #[serde(rename = "timeout")]
    _timeout: Option<u64>,
}

/// What a container gets, every value checked.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Edits {
    pub env: BTreeMap<String, String>,
    pub devices: Vec<Device>,
    /// Files, each mounted read-only at the path it has on the host.
    pub mounts: BTreeSet<String>,
    /// The arguments of [`CDI_HOOK`], from the sub-command on, for each `createContainer` hook.
    pub hooks: Vec<Vec<String>>,
}

impl Edits {
    fn add(&mut self, other: &Self) {
        self.env.extend(other.env.clone());
        for device in &other.devices {
            if !self.devices.contains(device) {
                self.devices.push(device.clone());
            }
        }
        self.mounts.extend(other.mounts.iter().cloned());
        for hook in &other.hooks {
            if !self.hooks.contains(hook) {
                self.hooks.push(hook.clone());
            }
        }
    }
}

/// The node's cards by device minor (`/dev/nvidia<minor>`), and what every one of them needs.
#[derive(Debug, PartialEq, Eq)]
pub struct Cards {
    cards: BTreeMap<u32, Edits>,
    common: Edits,
}

impl Cards {
    pub fn read(host: &Host) -> Result<Self, String> {
        let path = host.path(CDI_SPEC);
        let file = match open(
            &path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => std::fs::File::from(fd),
            Err(rustix::io::Errno::NOENT) => {
                return Err(format!(
                    "the node has no NVIDIA CDI spec: {CDI_SPEC} is missing (nvidia-ctk cdi generate --output={CDI_SPEC} writes it)"
                ));
            }
            Err(error) => return Err(format!("{CDI_SPEC}: {error}")),
        };
        let meta = file.metadata().map_err(|error| error.to_string())?;
        host.trusted_file(CDI_SPEC, &meta)?;
        let mut text = String::new();
        file.take(MAX_SPEC + 1)
            .read_to_string(&mut text)
            .map_err(|error| format!("{CDI_SPEC}: {error}"))?;
        if text.len() as u64 > MAX_SPEC {
            return Err(format!("{CDI_SPEC} is larger than {MAX_SPEC} bytes"));
        }
        Self::parse(host, &text).map_err(|why| format!("{CDI_SPEC} is refused: {why}"))
    }

    pub fn parse(host: &Host, text: &str) -> Result<Self, String> {
        let spec: Spec = serde_json::from_str(text).map_err(|error| error.to_string())?;
        if spec.kind != KIND {
            return Err(format!("its kind is {:?}, not {KIND}", spec.kind));
        }
        let common = edits(host, &spec.container_edits)?;
        if common.devices.iter().any(|device| device.card().is_some()) {
            return Err("it gives a card to every container".into());
        }
        let mut cards = BTreeMap::new();
        for device in &spec.devices {
            let edits = edits(host, &device.container_edits)
                .map_err(|why| format!("device {:?}: {why}", device.name))?;
            // The spec names a card by its index, its UUID or both, and `all` names every card.
            let minors: BTreeSet<_> = edits.devices.iter().filter_map(Device::card).collect();
            if let (1, Some(minor)) = (minors.len(), minors.first()) {
                cards.entry(*minor).or_insert(edits);
            }
        }
        if cards.is_empty() {
            return Err("it names no card".into());
        }
        Ok(Self { cards, common })
    }

    pub fn minors(&self) -> impl Iterator<Item = u32> + '_ {
        self.cards.keys().copied()
    }

    /// What a container with these cards gets, and no other card's node.
    pub fn edits(&self, minors: &[u32]) -> Result<Edits, String> {
        let mut edits = self.common.clone();
        for minor in minors {
            edits.add(
                self.cards
                    .get(minor)
                    .ok_or_else(|| format!("the CDI spec has no card {minor}"))?,
            );
        }
        Ok(edits)
    }
}

fn edits(host: &Host, spec: &SpecEdits) -> Result<Edits, String> {
    let mut edits = Edits::default();
    for pair in &spec.env {
        let (key, value) = pair
            .split_once('=')
            .filter(|(key, value)| {
                key.starts_with("NVIDIA_")
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                    && value.len() <= 4096
                    && !value.chars().any(char::is_control)
            })
            .ok_or_else(|| format!("the variable {pair:?} is not one of NVIDIA's"))?;
        edits.env.insert(key.into(), value.into());
    }
    for node in &spec.device_nodes {
        if node
            .host_path
            .as_ref()
            .is_some_and(|host_path| *host_path != node.path)
        {
            return Err(format!(
                "the device {:?} has another path on the host",
                node.path
            ));
        }
        if let Some(device) = device(host, &node.path)?
            && !edits.devices.contains(&device)
        {
            edits.devices.push(device);
        }
    }
    for mount in &spec.mounts {
        if mount.host_path != mount.container_path {
            return Err(format!(
                "the mount {:?} has another path in the container",
                mount.host_path
            ));
        }
        clean(&mount.host_path)?;
        if below(&mount.host_path, &MOUNTS_LEFT_OUT) {
            continue;
        }
        driver_file(host, &mount.host_path)?;
        edits.mounts.insert(mount.host_path.clone());
    }
    for hook in &spec.hooks {
        edits.hooks.extend(self::hook(hook)?);
    }
    Ok(edits)
}

/// The node of a compute device, `None` for one a compute service does without, or why the spec is refused.
fn device(host: &Host, path: &str) -> Result<Option<Device>, String> {
    clean(path)?;
    let name = path
        .strip_prefix("/dev/")
        .ok_or_else(|| format!("{path:?} is not a device node"))?;
    // Mode setting and the display nodes would let a compute service change what the node's screen shows.
    if name == "nvidia-modeset"
        || ["dri/", "nvidia-caps/", "nvidia-caps-imex-channels/"]
            .iter()
            .any(|folder| name.starts_with(folder))
    {
        return Ok(None);
    }
    let known = matches!(name, "nvidiactl" | "nvidia-uvm" | "nvidia-uvm-tools")
        || name.strip_prefix("nvidia").is_some_and(card_number);
    if !known {
        return Err(format!("{path:?} is not an NVIDIA compute device"));
    }
    let device = host.device(path)?;
    if !host.nvidia_majors()?.contains(&device.major) {
        return Err(format!("{path} is not a device of the NVIDIA driver"));
    }
    if device.mode & 0o006 != 0o006 {
        return Err(format!(
            "{path} is closed to other users, so a service in its own user namespace cannot open it"
        ));
    }
    Ok(Some(device))
}

/// The number in `/dev/nvidia<number>`, written in one way only.
pub(super) fn card_number(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 3
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'))
}

/// An absolute path in its one plain form: no `..`, no `.`, no doubled or trailing `/`, nothing a mount option or a
/// hook's list could read as a separator.
pub(super) fn clean(path: &str) -> Result<(), String> {
    let normal = Path::new(path)
        .components()
        .enumerate()
        .all(|(at, part)| match part {
            Component::RootDir => at == 0,
            Component::Normal(_) => at > 0,
            _ => false,
        });
    let rebuilt: String = Path::new(path)
        .components()
        .skip(1)
        .map(|part| format!("/{}", part.as_os_str().to_string_lossy()))
        .collect();
    if path.len() <= 4096
        && normal
        && rebuilt == path
        && !path
            .chars()
            .any(|c| c.is_control() || matches!(c, ':' | ',' | '\\' | '"'))
    {
        Ok(())
    } else {
        Err(format!("{path:?} is not a plain absolute path"))
    }
}

pub(super) fn below(path: &str, folders: &[&str]) -> bool {
    folders.iter().any(|folder| {
        path.strip_prefix(folder)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

fn in_driver_roots(path: &str) -> Result<(), String> {
    clean(path)?;
    if below(path, &DRIVER_ROOTS) && !DRIVER_ROOTS.contains(&path) {
        Ok(())
    } else {
        Err(format!("{path:?} is outside /usr and /lib"))
    }
}

/// A file of the driver: root's, regular, writable by nobody else, and under `/usr` once every link is followed.
fn driver_file(host: &Host, path: &str) -> Result<(), String> {
    in_driver_roots(path)?;
    let real = std::fs::canonicalize(host.path(path))
        .map_err(|error| format!("{path}: {error} (a driver update needs a new CDI spec)"))?;
    if !real.starts_with(host.path("/usr")) {
        return Err(format!("{path} leads outside /usr"));
    }
    let meta = std::fs::metadata(&real).map_err(|error| format!("{path}: {error}"))?;
    host.trusted_file(path, &meta)
}

/// The arguments of a hook, rebuilt from the forms the toolkit writes, or `None` for one that is left out.
fn hook(hook: &SpecHook) -> Result<Option<Vec<String>>, String> {
    if hook.path != CDI_HOOK {
        return Err(format!("the hook {:?} is not {CDI_HOOK}", hook.path));
    }
    let [_, name, args @ ..] = hook.args.as_slice() else {
        return Err("a hook names no sub-command".into());
    };
    if HOOKS_LEFT_OUT.contains(&name.as_str()) {
        return Ok(None);
    }
    if hook.hook_name != "createContainer" {
        return Err(format!("the hook {name:?} runs at {:?}", hook.hook_name));
    }
    let mut words = vec![name.clone()];
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let (flag, value) = match arg.split_once('=') {
            Some((flag, value)) => (flag, value.to_string()),
            None => (
                arg.as_str(),
                args.next()
                    .ok_or_else(|| format!("the hook {name:?} ends at {arg:?}"))?
                    .clone(),
            ),
        };
        match (name.as_str(), flag) {
            ("create-symlinks", "--link") => {
                let (target, link) = value
                    .split_once("::")
                    .ok_or_else(|| format!("{value:?} is not a link"))?;
                // The names of the display nodes, which are left out too.
                if link.starts_with("/dev/dri/") {
                    continue;
                }
                link_ok(target, link)?;
            }
            ("update-ldcache", "--folder") => in_driver_roots(&value)?,
            // The hook's own default; it is not passed on.
            ("update-ldcache", "--ldconfig-path")
                if matches!(
                    value.trim_start_matches('@'),
                    "/sbin/ldconfig" | "/usr/sbin/ldconfig"
                ) =>
            {
                continue;
            }
            ("enable-cuda-compat", "--host-driver-version" | "--host-cuda-version")
                if !value.is_empty()
                    && value.len() <= 32
                    && value.bytes().all(|b| b.is_ascii_digit() || b == b'.') => {}
            _ => return Err(format!("the hook {name:?} has the argument {arg:?}")),
        }
        words.push(format!("{flag}={value}"));
    }
    match name.as_str() {
        // Every link was a display node's.
        "create-symlinks" if words.len() == 1 => Ok(None),
        "create-symlinks"
        | "update-ldcache"
        | "enable-cuda-compat"
        | "disable-device-node-modification" => Ok(Some(words)),
        _ => Err(format!("the hook {name:?} is not known")),
    }
}

/// A link inside the driver's folders to a name inside the driver's folders.
fn link_ok(target: &str, link: &str) -> Result<(), String> {
    in_driver_roots(link)?;
    let mut at: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        let parent = link.rsplit_once('/').map_or("", |(parent, _)| parent);
        parent.split('/').skip(1).collect()
    };
    for part in target.split('/').filter(|part| !part.is_empty()) {
        if part == ".." {
            at.pop()
                .ok_or_else(|| format!("the link target {target:?} leaves the root"))?;
        } else {
            at.push(part);
        }
    }
    in_driver_roots(&format!("/{}", at.join("/")))
        .map_err(|_| format!("the link {link:?} leads to {target:?}"))
}
