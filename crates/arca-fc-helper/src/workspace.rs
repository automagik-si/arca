use super::*;
use serde::Serialize;
use std::fmt::Write as _;

mod import;

pub const DATA_DISK: &str = "data";
pub(super) const MARK: &str = "workspace/";
const BRIDGE: &str = "arcak-svcbr";
pub const WORKSPACE_GATEWAY: Ipv4Addr = Ipv4Addr::new(169, 254, 1, 1);
const POOL: &str = "incus";
const NAMESPACE: &str = "arca-workspaces";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceCommand {
    Create(String),
    Import {
        id: String,
        source: String,
        ticket: String,
    },
    ImportReady(String),
    RootfsExists(String),
    Boot {
        id: String,
        kernel: String,
        rootfs: String,
        network: WorkspaceNetwork,
    },
    Inspect(String),
    Network(String, WorkspaceNetwork),
    Wait(String),
    Kill(String),
    Clean(String),
    Remove(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceNetwork {
    pub address: Ipv4Addr,
    pub dns: Ipv4Addr,
    pub ingress: Vec<WorkspaceRule>,
    pub egress: Vec<WorkspaceRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceRule {
    pub allow: bool,
    pub source: String,
    pub destination: Vec<String>,
    pub protocol: String,
    pub ports: Vec<String>,
    pub front: bool,
}

fn network(text: &str) -> Result<WorkspaceNetwork, String> {
    let net: WorkspaceNetwork = serde_json::from_str(text).map_err(|error| error.to_string())?;
    let cidr = |range: &str| {
        range.split_once('/').is_some_and(|(address, prefix)| {
            address.parse::<Ipv4Addr>().is_ok()
                && number::<u8>(prefix, "prefix").is_ok_and(|n| n <= 32)
        })
    };
    let port = |port: &str| {
        let valid = |value| number::<u16>(value, "port").is_ok_and(|n| n > 0);
        port.split_once('-')
            .map_or_else(|| valid(port), |(first, last)| valid(first) && valid(last))
    };
    if net.ingress.iter().chain(&net.egress).any(|rule| {
        (!rule.source.is_empty() && !cidr(&rule.source))
            || !rule.destination.iter().all(|range| cidr(range))
            || !matches!(rule.protocol.as_str(), "" | "tcp" | "udp" | "icmp4")
            || (!rule.ports.is_empty() && !matches!(rule.protocol.as_str(), "tcp" | "udp"))
            || !rule.ports.iter().all(|p| port(p))
    }) {
        return Err("invalid workspace network rule".into());
    }
    Ok(net)
}

impl WorkspaceCommand {
    pub(super) fn parse(words: &[&str]) -> Result<Self, String> {
        let id = |text: &str| {
            key_ok(
                text.strip_prefix("svc_")
                    .and_then(|s| s.get(..16))
                    .unwrap_or(""),
            )?;
            key_ok(text.get(20..).unwrap_or(""))?;
            Ok::<_, String>(text.to_owned())
        };
        Ok(match words {
            ["create", name] => Self::Create(id(name)?),
            ["import", name, source, ticket] => Self::Import {
                id: id(name)?,
                source: import::source_name(source)?,
                ticket: id(ticket)?,
            },
            ["import-ready", name] => Self::ImportReady(id(name)?),
            ["rootfs-exists", rootfs] => Self::RootfsExists(file_ok(rootfs)?),
            ["boot", name, kernel, rootfs, net] => Self::Boot {
                id: id(name)?,
                kernel: file_ok(kernel)?,
                rootfs: file_ok(rootfs)?,
                network: network(net)?,
            },
            ["inspect", name] => Self::Inspect(id(name)?),
            ["network", name, net] => Self::Network(id(name)?, network(net)?),
            ["wait", name] => Self::Wait(id(name)?),
            ["kill", name] => Self::Kill(id(name)?),
            ["clean", name] => Self::Clean(id(name)?),
            ["remove", name] => Self::Remove(id(name)?),
            _ => return Err("invalid workspace helper command".into()),
        })
    }

    pub(super) fn args(&self) -> Vec<String> {
        let args = |verb: &str, id: &String| vec![verb.into(), id.clone()];
        match self {
            Self::Create(id) => args("create", id),
            Self::Import { id, source, ticket } => {
                let mut words = args("import", id);
                words.extend([source.clone(), ticket.clone()]);
                words
            }
            Self::ImportReady(id) => args("import-ready", id),
            Self::RootfsExists(rootfs) => args("rootfs-exists", rootfs),
            Self::Boot {
                id,
                kernel,
                rootfs,
                network,
            } => {
                let mut words = args("boot", id);
                words.extend([kernel.clone(), rootfs.clone(), json!(network).to_string()]);
                words
            }
            Self::Inspect(id) => args("inspect", id),
            Self::Network(id, network) => {
                let mut words = args("network", id);
                words.push(json!(network).to_string());
                words
            }
            Self::Wait(id) => args("wait", id),
            Self::Kill(id) => args("kill", id),
            Self::Clean(id) => args("clean", id),
            Self::Remove(id) => args("remove", id),
        }
    }
}

pub fn workspace_tap(id: &str) -> String {
    format!("fcws{}", pool_tag(id))
}

fn workspace_uid(uid_base: u32, address: Ipv4Addr) -> u32 {
    uid_base + JAIL_USERS + 1 + u32::from(address.octets()[3])
}

fn name(id: &str) -> String {
    format!("ws-{}", id.trim_start_matches("svc_"))
}

fn rbd_args<'a>(op: &'a str, target: &'a str) -> [&'a str; 8] {
    [
        op,
        "--pool",
        POOL,
        "--namespace",
        NAMESPACE,
        "--id",
        NAMESPACE,
        target,
    ]
}

fn mapped(image: &str) -> Result<Option<PathBuf>, String> {
    let output = capture("rbd", &["device", "list", "--format", "json"])?;
    mapped_device(image, &output)
}

fn mapped_device(image: &str, output: &str) -> Result<Option<PathBuf>, String> {
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(output).map_err(|error| error.to_string())?;
    rows.iter()
        .find(|row| row["pool"] == POOL && row["namespace"] == NAMESPACE && row["name"] == image)
        .map(|row| {
            row["device"]
                .as_str()
                .filter(|device| !device.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| format!("the RBD mapping for {image} has no device"))
        })
        .transpose()
}

fn unmap_disk(
    image: &str,
    mut mapped: impl FnMut(&str) -> Result<Option<PathBuf>, String>,
    unmap: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), String> {
    if let Some(device) = mapped(image)? {
        unmap(&device)?;
        if mapped(image)?.is_some() {
            return Err(format!("the workspace disk {image} is still mapped"));
        }
    }
    Ok(())
}

fn install_disk(root: &Path, device: &Path, uid: u32, gid: u32) -> Result<(), String> {
    use rustix::fs::{CWD, FileType, Mode, mknodat};
    let meta = fs::metadata(device).map_err(|error| format!("RBD block device: {error}"))?;
    let dest = root.join(DATA_DISK);
    mknodat(
        CWD,
        &dest,
        FileType::BlockDevice,
        Mode::from_raw_mode(0o600),
        meta.rdev(),
    )
    .map_err(|error| format!("workspace block node: {error}"))?;
    chown(&dest, uid, gid)
}

fn rule_text(rule: &WorkspaceRule) -> String {
    let mut text = String::new();
    if rule.front {
        let _ = write!(text, "iifname \"{BRIDGE}\" ");
    }
    if !rule.source.is_empty() {
        let _ = write!(text, "ip saddr {} ", rule.source);
    }
    if !rule.destination.is_empty() {
        let _ = write!(text, "ip daddr {{ {} }} ", rule.destination.join(", "));
    }
    match (rule.protocol.as_str(), rule.ports.is_empty()) {
        ("", _) => {}
        ("icmp4", _) => text.push_str("ip protocol icmp "),
        (protocol, true) => {
            let _ = write!(text, "ip protocol {protocol} ");
        }
        (protocol, false) => {
            let _ = write!(text, "{protocol} dport {{ {} }} ", rule.ports.join(", "));
        }
    }
    text.push_str(if rule.allow { "accept\n" } else { "drop\n" });
    text
}

fn apply_network(tap: &str, net: &WorkspaceNetwork) -> Result<(), String> {
    let address = net.address;
    let dns = net.dns;
    let rules = |rules: &[WorkspaceRule]| rules.iter().map(rule_text).collect::<String>();
    with_input(
        "nft",
        &["-f", "-"],
        &format!(
            "table inet {tap} {{}}
         delete table inet {tap}
         table inet {tap} {{
           chain guard {{ type filter hook prerouting priority -300; policy accept;
             iifname \"{tap}\" meta nfproto ipv6 drop
             iifname \"{tap}\" ether saddr != {GUEST_MAC} drop
             iifname \"{tap}\" ip saddr != {address} drop
           }}
           chain input {{ type filter hook input priority -10; policy accept;
             iifname \"{tap}\" ip daddr {dns} udp dport 53 accept
             iifname \"{tap}\" ip daddr {dns} tcp dport 53 accept
             iifname \"{tap}\" drop
           }}
           chain output {{ type filter hook output priority -10; policy accept;
             oifname \"{tap}\" ct state established,related accept
             oifname \"{tap}\" drop
           }}
           chain forward {{ type filter hook forward priority -10; policy accept;
             iifname \"{tap}\" jump guest_out
             oifname \"{tap}\" jump guest_in
           }}
           chain guest_out {{
             ct state established,related accept
             {}drop
           }}
           chain guest_in {{
             ct state established,related accept
             {}drop
           }}
         }}",
            rules(&net.egress),
            rules(&net.ingress)
        ),
    )
}

fn setup_tap(
    settings: &Settings,
    jail: &Path,
    tap: &str,
    net: &WorkspaceNetwork,
    uid: u32,
) -> Result<(), String> {
    // Keep the name check and creation together with respect to other workspace starts and stops.
    let lock = start_lock(settings)?;
    if Path::new(NET_DEVICES).join(tap).exists() {
        return Err(format!("workspace tap {tap} already exists"));
    }
    add_tap(tap, uid, settings.gid)?;
    if let Err(error) = fs::write(network_path(jail), net.address.to_string()) {
        let _ = sh(IP, &["link", "del", tap]);
        return Err(error.to_string());
    }
    drop(lock);
    apply_network(tap, net)?;
    sh(
        IP,
        &[
            "addr",
            "add",
            &format!("{WORKSPACE_GATEWAY}/32"),
            "dev",
            tap,
        ],
    )?;
    sh(IP, &["link", "set", tap, "up"])?;
    let address = net.address.to_string();
    sh(
        IP,
        &["route", "replace", &format!("{address}/32"), "dev", tap],
    )?;
    sh(IP, &["neigh", "replace", "proxy", &address, "dev", BRIDGE])
}

pub(super) fn enable_memory(cgroups: &Path) -> Result<(), String> {
    for group in [cgroups.to_owned(), cgroups.join(PARENT_CGROUP)] {
        fs::write(group.join("cgroup.subtree_control"), "+memory")
            .map_err(|error| format!("workspace cgroup memory controller: {error}"))?;
    }
    Ok(())
}

fn network_path(jail: &Path) -> PathBuf {
    jail.join("arca-workspace-address")
}

pub(super) fn clean_tap(settings: &Settings, jail: &Path, jail_name: &str) -> Result<(), String> {
    let address = match fs::read_to_string(network_path(jail)) {
        Ok(address) => address,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.to_string()),
    };
    let _lock = start_lock(settings)?;
    let tap = workspace_tap(&format!("svc_{}", jail_name.trim_start_matches("ws-")));
    with_input(
        "nft",
        &["-f", "-"],
        &format!("table inet {tap} {{}}\ndelete table inet {tap}\n"),
    )?;
    let _ = sh(IP, &["neigh", "del", "proxy", &address, "dev", BRIDGE]);
    let _ = sh(IP, &["link", "del", &tap]);
    if Path::new(NET_DEVICES).join(&tap).exists() {
        return Err(format!("workspace tap {tap} is still present"));
    }
    fs::remove_file(network_path(jail)).map_err(|error| error.to_string())
}

fn processes(cgroups: &Path, group: &Path) -> Result<Vec<u32>, String> {
    match fs::symlink_metadata(group) {
        Ok(meta) if meta.is_dir() => procs(group),
        Ok(_) => Err(format!("{}: not a cgroup folder", group.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let controllers = cgroups.join("cgroup.controllers");
            fs::read(&controllers)
                .map(|_| Vec::new())
                .map_err(|error| format!("{}: {error}", controllers.display()))
        }
        Err(error) => Err(format!("{}: {error}", group.display())),
    }
}

fn wait_for_exit(cgroups: &Path, group: &Path, until: Instant) -> Result<bool, String> {
    while !processes(cgroups, group)?.is_empty() {
        if Instant::now() >= until {
            return Ok(false);
        }
        std::thread::park_timeout(Duration::from_millis(50));
    }
    Ok(true)
}

/// The Wait error reported when the workspace stays populated through the deadline.
pub fn shutdown_timeout(id: &str) -> String {
    format!("workspace {id} did not shut down in 30 seconds; its disk is still mapped")
}

fn wait(cgroups: &Path, id: &str, until: Instant) -> Result<String, String> {
    if !wait_for_exit(cgroups, &cgroup(cgroups, &name(id)), until)? {
        return Err(shutdown_timeout(id));
    }
    Ok(String::new())
}

fn is_workspace_process(process: &Path, root: &fs::Metadata, executable: &fs::Metadata) -> bool {
    let same_file = |entry: &str, expected: &fs::Metadata| {
        fs::metadata(process.join(entry))
            .is_ok_and(|actual| (actual.dev(), actual.ino()) == (expected.dev(), expected.ino()))
    };
    same_file("root", root)
        && same_file("exe", executable)
        && fs::read_to_string(process.join("status")).is_ok_and(|status| {
            status.lines().any(|line| {
                line.strip_prefix("NSpid:").is_some_and(|ids| {
                    // The jailer execs Firecracker as PID 1 of a new PID namespace.
                    let mut ids = ids.split_whitespace();
                    ids.next();
                    ids.next_back() == Some("1")
                })
            })
        })
}

fn kill(settings: &Settings, cgroups: &Path, id: &str) -> Result<bool, String> {
    use rustix::io::Errno;
    use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};

    let name = name(id);
    let jail = settings.jail(&name);
    let group = cgroup(cgroups, &name);
    let lock = lock_jail(&jail)?;
    let candidates = processes(cgroups, &group)?;
    if candidates.is_empty() {
        return Ok(false);
    }
    if lock.is_none() || fs::read_to_string(jail.join("arca-pool")).ok().as_deref() != Some(MARK) {
        return Err(format!("the cgroup {name} has no marked workspace jail"));
    }
    let root = jail.join("root");
    let metadata = |path: &Path| {
        fs::symlink_metadata(path).map_err(|error| format!("{}: {error}", path.display()))
    };
    let root_meta = metadata(&root)?;
    let executable = metadata(&root.join(settings.exec_name()))?;
    if !root_meta.is_dir() || !executable.is_file() {
        return Err(format!(
            "the jail {name} has no workspace root or Firecracker executable"
        ));
    }
    let mut target = None;
    for raw in candidates {
        let process = Path::new("/proc").join(raw.to_string());
        if !is_workspace_process(&process, &root_meta, &executable) {
            continue;
        }
        let pid = i32::try_from(raw)
            .ok()
            .and_then(Pid::from_raw)
            .ok_or_else(|| format!("invalid pid in workspace cgroup {name}"))?;
        // Verify again after opening the pidfd so PID reuse cannot redirect the signal.
        let fd = match pidfd_open(pid, PidfdFlags::empty()) {
            Ok(fd) => fd,
            Err(Errno::SRCH) => continue,
            Err(error) => return Err(format!("opening a pidfd in workspace {id}: {error}")),
        };
        if is_workspace_process(&process, &root_meta, &executable)
            && processes(cgroups, &group)?.contains(&raw)
        {
            if target.is_some() {
                return Err(format!(
                    "more than one Firecracker process matches workspace {id}"
                ));
            }
            target = Some(fd);
        }
    }
    let Some(target) = target else {
        return Ok(false);
    };
    match pidfd_send_signal(&target, Signal::KILL) {
        Ok(()) => Ok(true),
        Err(Errno::SRCH) => Ok(false),
        Err(error) => Err(format!("sending SIGKILL to workspace {id}: {error}")),
    }
}

fn boot(
    settings: &Settings,
    id: &str,
    kernel: &str,
    rootfs: &str,
    net: &WorkspaceNetwork,
) -> Result<String, String> {
    let image = format!("ws-{id}");
    let name = name(id);
    let (root, _lock) = new_jail(settings, MARK, &name)?;
    if let Some(device) = mapped(&image)? {
        return Err(format!(
            "{image} is mapped at {}; stop the workspace before starting",
            device.display()
        ));
    }
    let device = capture("rbd", &rbd_args("map", &image))?;
    let uid = workspace_uid(settings.uid_base, net.address);
    install_disk(&root, Path::new(device.trim()), uid, settings.gid)?;
    link_or_clone(&settings.images.join(kernel), &root.join(KERNEL))?;
    let image = settings.images.join(rootfs);
    if fs::metadata(&image)
        .map_err(|error| format!("workspace root image: {error}"))?
        .mode()
        & 0o222
        != 0
    {
        return Err("the workspace root image must be read-only".into());
    }
    if fs::hard_link(&image, root.join(ROOT_DISK)).is_err() {
        clone_file(&image, &root.join(ROOT_DISK), 0o444)?;
    }
    chown(&root.join(FIRECRACKER_LOG), uid, settings.gid)?;
    setup_tap(
        settings,
        &settings.jail(&name),
        &workspace_tap(id),
        net,
        uid,
    )?;
    start_jail(
        settings,
        Path::new(CGROUPS),
        Path::new(NET_DEVICES),
        IP,
        MARK,
        &name,
        uid,
    )?;
    Ok(json!({ "root": root }).to_string())
}

fn clean_jail(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    mut remove_group: impl FnMut(&Path) -> std::io::Result<()>,
) -> Result<(), String> {
    let name = name(id);
    let jail = settings.jail(&name);
    let mut lock = lock_jail(&jail)?;
    let _start_lock = if lock.is_none() {
        // Serialize removal with jail creation, then check whether a start got there first.
        let start = start_lock(settings)?;
        lock = lock_jail(&jail)?;
        lock.is_none().then_some(start)
    } else {
        None
    };
    let group = cgroup(cgroups, &name);
    if !wait_for_exit(cgroups, &group, Instant::now() + Duration::from_secs(30))? {
        return Err(shutdown_timeout(id));
    }
    // Removal of a populated cgroup fails. Cleanup must never signal the group.
    match remove_cgroup_until(Instant::now() + END_WAIT, || remove_group(&group)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        result => result.map_err(|error| format!("{}: {error}", group.display()))?,
    }
    if lock.is_some() {
        clean_tap(settings, &jail, &name)?;
        remove_jail(&jail)?;
    }
    Ok(())
}

pub(super) fn execute(settings: &Settings, command: &WorkspaceCommand) -> Result<String, String> {
    let cgroups = Path::new(CGROUPS);
    match command {
        WorkspaceCommand::Create(id) => {
            let image = format!("ws-{id}");
            let mut args = rbd_args("create", &image).to_vec();
            args.extend(["--size", "20G", "--image-feature", "layering"]);
            sh("rbd", &args)?;
            Ok(String::new())
        }
        WorkspaceCommand::Import { id, source, ticket } => {
            import::copy(settings, id, source, ticket)?;
            Ok(String::new())
        }
        WorkspaceCommand::ImportReady(id) => import::ready(id),
        WorkspaceCommand::RootfsExists(rootfs) => {
            Ok(settings.images.join(rootfs).is_file().to_string())
        }
        WorkspaceCommand::Boot {
            id,
            kernel,
            rootfs,
            network,
        } => boot(settings, id, kernel, rootfs, network),
        WorkspaceCommand::Inspect(id) => {
            let name = name(id);
            Ok(json!({
                "root": settings.jail(&name).join("root"),
                "running": !processes(cgroups, &cgroup(cgroups, &name))?.is_empty()
            })
            .to_string())
        }
        WorkspaceCommand::Network(id, network) => {
            let name = name(id);
            let jail = settings.jail(&name);
            if let Some(_lock) = lock_jail(&jail)?
                && !processes(cgroups, &cgroup(cgroups, &name))?.is_empty()
            {
                apply_network(&workspace_tap(id), network)?;
            }
            Ok(String::new())
        }
        WorkspaceCommand::Wait(id) => wait(cgroups, id, Instant::now() + Duration::from_secs(30)),
        WorkspaceCommand::Kill(id) => Ok(kill(settings, cgroups, id)?.to_string()),
        WorkspaceCommand::Clean(id) | WorkspaceCommand::Remove(id) => {
            clean_jail(settings, cgroups, id, |group| fs::remove_dir(group))?;
            let image = format!("ws-{id}");
            unmap_disk(&image, mapped, |device| {
                sh("rbd", &rbd_args("unmap", &device.to_string_lossy()))
            })?;
            if matches!(command, WorkspaceCommand::Remove(_)) {
                sh("rbd", &rbd_args("rm", &image))?;
            }
            Ok(String::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_device_is_a_mapping_error() {
        let listing =
            r#"[{"pool":"incus","namespace":"arca-workspaces","name":"ws-example","device":""}]"#;
        assert_eq!(
            mapped_device("ws-example", listing),
            Err("the RBD mapping for ws-example has no device".into())
        );
    }

    #[test]
    fn wait_and_kill_round_trip_as_workspace_requests() {
        let id = "svc_0123456789abcdef0123456789abcdef";
        for (verb, request) in [
            ("wait", WorkspaceCommand::Wait(id.into())),
            ("kill", WorkspaceCommand::Kill(id.into())),
        ] {
            let command = Command::Workspace(request);
            let args = command.args();
            assert_eq!(args, ["workspace", verb, id]);
            assert_eq!(Command::parse(&args), Ok(command));
        }
    }

    #[test]
    fn retries_busy_cgroup_removal() {
        let mut attempts = 0;
        remove_cgroup_until(Instant::now() + END_WAIT, || {
            attempts += 1;
            if attempts == 1 {
                Err(rustix::io::Errno::BUSY.into())
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert_eq!(attempts, 2);
    }

    #[test]
    fn clean_removes_an_empty_cgroup_without_a_jail() {
        use rustix::fs::{FlockOperation, flock};
        use rustix::io::Errno;

        let dir = std::env::temp_dir().join(format!("ws-clean-test-{}", std::process::id()));
        let settings = Settings {
            firecracker: "firecracker".into(),
            jailer: "jailer".into(),
            jails: dir.join("jails"),
            store: dir.join("store"),
            images: dir.join("images"),
            uid_base: 1000,
            gid: 1000,
        };
        let id = "svc_0123456789abcdef0123456789abcdef";
        let cgroups = dir.join("cgroups");
        let group = cgroup(&cgroups, &name(id));
        fs::create_dir_all(&settings.jails).unwrap();
        let start = fs::File::create(settings.jails.join(START_LOCK)).unwrap();
        fs::create_dir_all(&group).unwrap();
        fs::write(group.join("cgroup.procs"), []).unwrap();
        assert!(!settings.jail(&name(id)).exists());
        let result = clean_jail(&settings, &cgroups, id, |path| {
            assert_eq!(path, group);
            assert_eq!(
                flock(&start, FlockOperation::NonBlockingLockExclusive),
                Err(Errno::WOULDBLOCK)
            );
            // cgroupfs removes its virtual files as part of rmdir.
            fs::remove_file(path.join("cgroup.procs"))?;
            fs::remove_dir(path)
        });
        let group_remains = group.exists();
        fs::remove_dir_all(&dir).unwrap();
        result.unwrap();
        assert!(!group_remains, "clean must remove the empty cgroup");
    }

    #[test]
    fn wait_distinguishes_a_populated_cgroup_from_a_read_error() {
        let cgroups = std::env::temp_dir().join(format!("ws-wait-test-{}", std::process::id()));
        let id = "svc_0123456789abcdef0123456789abcdef";
        let group = cgroup(&cgroups, &name(id));
        let procs = group.join("cgroup.procs");
        fs::create_dir_all(&group).unwrap();
        fs::write(&procs, "42\n").unwrap();
        let timed_out = wait(&cgroups, id, Instant::now());
        fs::write(&procs, []).unwrap();
        let exited = wait(&cgroups, id, Instant::now());
        fs::remove_file(&procs).unwrap();
        let failed = wait(&cgroups, id, Instant::now());
        fs::remove_dir_all(&cgroups).unwrap();

        assert_eq!(
            timed_out,
            Err(format!(
                "workspace {id} did not shut down in 30 seconds; its disk is still mapped"
            ))
        );
        assert_eq!(exited, Ok(String::new()));
        assert!(failed.unwrap_err().contains("cgroup.procs"));
    }

    #[test]
    fn unmap_rejects_a_disk_that_remains_mapped() {
        let mut unmapped = false;
        let result = unmap_disk(
            "ws-example",
            |image| {
                assert_eq!(image, "ws-example");
                Ok(Some("/dev/rbd1".into()))
            },
            |device| {
                assert_eq!(device, Path::new("/dev/rbd1"));
                unmapped = true;
                Ok(())
            },
        );
        assert!(unmapped);
        assert_eq!(
            result,
            Err("the workspace disk ws-example is still mapped".into())
        );
    }

    #[test]
    fn unmap_rechecks_the_mapping_after_the_command() {
        use std::cell::Cell;

        let unmapped = Cell::new(false);
        let mut checks = 0;
        unmap_disk(
            "ws-example",
            |image| {
                assert_eq!(image, "ws-example");
                checks += 1;
                Ok((!unmapped.get()).then(|| "/dev/rbd1".into()))
            },
            |device| {
                assert_eq!(device, Path::new("/dev/rbd1"));
                unmapped.set(true);
                Ok(())
            },
        )
        .unwrap();
        assert!(unmapped.get());
        assert_eq!(checks, 2);
    }

    #[test]
    fn kill_identity_requires_the_workspaces_root_and_executable() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!("ws-kill-test-{}", std::process::id()));
        let root = dir.join("jail");
        let other_root = dir.join("another-jail");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir(&other_root).unwrap();
        fs::write(root.join("firecracker"), "").unwrap();
        fs::write(root.join("other"), "").unwrap();
        fs::write(other_root.join("firecracker"), "").unwrap();
        let root_meta = fs::metadata(&root).unwrap();
        let executable_meta = fs::metadata(root.join("firecracker")).unwrap();
        for (name, chroot, exe, pids, expected) in [
            (
                "workspace",
                &root,
                Some(root.join("firecracker")),
                "42 1",
                true,
            ),
            ("kvm-thread", &root, None, "43", false),
            (
                "other-executable",
                &root,
                Some(root.join("other")),
                "44 1",
                false,
            ),
            (
                "other-jail",
                &other_root,
                Some(root.join("firecracker")),
                "45 1",
                false,
            ),
            (
                "same-executable-name",
                &root,
                Some(other_root.join("firecracker")),
                "46 1",
                false,
            ),
            (
                "not-namespace-init",
                &root,
                Some(root.join("firecracker")),
                "47 2",
                false,
            ),
        ] {
            let process = dir.join(name);
            fs::create_dir(&process).unwrap();
            symlink(chroot, process.join("root")).unwrap();
            if let Some(exe) = exe {
                symlink(exe, process.join("exe")).unwrap();
            }
            fs::write(process.join("status"), format!("NSpid:\t{pids}\n")).unwrap();
            assert_eq!(
                is_workspace_process(&process, &root_meta, &executable_meta),
                expected,
                "{name}"
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn workspaces_use_separate_jail_users_and_taps() {
        let uid_base = 1000;
        let last_runner = uid_base + (crate::POOLS - 1) * crate::POOL_USERS + crate::POOL_USERS - 1;
        assert!(last_runner < workspace_uid(uid_base, Ipv4Addr::UNSPECIFIED));
        let first = workspace_uid(uid_base, Ipv4Addr::new(192, 0, 2, 10));
        let second = workspace_uid(uid_base, Ipv4Addr::new(192, 0, 2, 11));
        assert!(first > uid_base + JAIL_USERS);
        assert_eq!(second, first + 1);
        assert_ne!(
            workspace_tap(&format!("svc_{}", "a".repeat(32))),
            workspace_tap(&format!("svc_{}", "b".repeat(32))),
        );
    }

    #[test]
    fn rbd_uses_the_workspace_namespace_and_plain_krbd() {
        assert_eq!(
            rbd_args("map", "ws-svc_example"),
            [
                "map",
                "--pool",
                "incus",
                "--namespace",
                "arca-workspaces",
                "--id",
                "arca-workspaces",
                "ws-svc_example"
            ]
        );
        assert_eq!(
            rbd_args("unmap", "/dev/rbd1"),
            [
                "unmap",
                "--pool",
                "incus",
                "--namespace",
                "arca-workspaces",
                "--id",
                "arca-workspaces",
                "/dev/rbd1"
            ]
        );
        let command =
            Command::Workspace(WorkspaceCommand::Clean(format!("svc_{}", "a".repeat(32))));
        assert_eq!(Command::parse(&command.args()), Ok(command));
    }

    #[test]
    fn import_argv_names_one_incus_block_image_and_workspace() {
        let id = format!("svc_{}", "a".repeat(32));
        let ticket = format!("svc_{}", "b".repeat(32));
        let source = "virtual-machine_project_workspace.block";
        let command = Command::Workspace(WorkspaceCommand::Import {
            id: id.clone(),
            source: source.into(),
            ticket: ticket.clone(),
        });
        assert_eq!(
            command.args(),
            ["workspace", "import", &id, source, &ticket]
        );
        assert_eq!(Command::parse(&command.args()), Ok(command));
        for invalid in [
            "pool/virtual-machine_example.block",
            "virtual-machine_example@s.block",
            "virtual-machine_example",
        ] {
            let words = ["workspace", "import", &id, invalid, &ticket].map(str::to_owned);
            assert!(Command::parse(&words).is_err());
        }
        let ready = Command::Workspace(WorkspaceCommand::ImportReady(id));
        assert_eq!(Command::parse(&ready.args()), Ok(ready));
    }
}
