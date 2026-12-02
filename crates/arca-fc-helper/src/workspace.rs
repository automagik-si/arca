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
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(&output).map_err(|error| error.to_string())?;
    Ok(rows.into_iter().find_map(|row| {
        (row["pool"] == POOL && row["namespace"] == NAMESPACE && row["name"] == image)
            .then(|| row["device"].as_str().map(PathBuf::from))
            .flatten()
    }))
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

fn running(group: &Path) -> Result<bool, String> {
    if !group.exists() {
        return Ok(false);
    }
    Ok(!procs(group)?.is_empty())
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
                "running": running(&cgroup(cgroups, &name))?
            })
            .to_string())
        }
        WorkspaceCommand::Network(id, network) => {
            let name = name(id);
            let jail = settings.jail(&name);
            if let Some(_lock) = lock_jail(&jail)?
                && running(&cgroup(cgroups, &name))?
            {
                apply_network(&workspace_tap(id), network)?;
            }
            Ok(String::new())
        }
        WorkspaceCommand::Clean(id) | WorkspaceCommand::Remove(id) => {
            let name = name(id);
            let jail = settings.jail(&name);
            let lock = lock_jail(&jail)?;
            let until = Instant::now() + Duration::from_secs(30);
            while running(&cgroup(cgroups, &name))? {
                if Instant::now() >= until {
                    return Err(format!(
                        "workspace {id} did not shut down in 30 seconds; its disk is still mapped"
                    ));
                }
                std::thread::park_timeout(Duration::from_millis(50));
            }
            if lock.is_some() {
                end_locked(settings, cgroups, Path::new(NET_DEVICES), IP, MARK, &name)?;
            }
            let image = format!("ws-{id}");
            if let Some(device) = mapped(&image)? {
                sh("rbd", &rbd_args("unmap", &device.to_string_lossy()))?;
            }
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
