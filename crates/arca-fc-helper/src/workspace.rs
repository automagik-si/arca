use super::*;
use serde::Serialize;
use std::fmt::Write as _;

mod answers;
mod cold;
mod import;
mod local;
mod migration;
mod records;
pub use serial::capture as capture_console;
pub(crate) mod serial;
mod snapshot;

pub const DATA_DISK: &str = "data";
pub(super) const MARK: &str = "workspace/";
const BRIDGE: &str = "arcak-svcbr";
pub const WORKSPACE_GATEWAY: Ipv4Addr = Ipv4Addr::new(169, 254, 1, 1);
const POOL: &str = "incus";
const NAMESPACE: &str = "arca-workspaces";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceCommand {
    ReceiveImage,
    ExportDisk(String),
    /// Finish an attempt whose end this source did not see.
    HotSettle {
        id: String,
        peer: String,
    },
    /// Remove the stopped copy that a finished move left on the source.
    HotFinish(String),
    /// Say what this host holds of a moved guest and what to do next.
    HotStatus(String),
    HotSend {
        id: String,
        peer: String,
        precopy: bool,
    },
    HotReceive {
        id: String,
        peer: String,
    },
    /// One round of a cold move from here. The last one stops with the machine given away.
    ColdSend {
        id: String,
        peer: String,
        plan: String,
        last: bool,
    },
    ColdPrepare {
        id: String,
        peer: String,
        plan: String,
        bytes: u64,
    },
    ColdDiscard(String),
    ColdBegin(String),
    ColdDecide {
        id: String,
        peer: String,
        word: String,
    },
    ColdStatus(String),
    /// Say whether the running guest answers on its address: to ARP, and to a connection to its SSH port.
    GuestAnswers {
        id: String,
        address: Ipv4Addr,
    },
    HotPrepare {
        id: String,
        peer: String,
        network: WorkspaceNetwork,
        rootfs: Option<String>,
    },
    ListImages,
    ImageSize(String),
    RemoveImage(String),
    AdoptImage {
        id: String,
        image: String,
        bytes: u64,
    },
    BootImported {
        id: String,
        kernel: String,
        network: WorkspaceNetwork,
        mib: u64,
    },
    Console(String),
    Storage,
    Create(String, WorkspaceStorage),
    Import {
        id: String,
        source: String,
        ticket: String,
    },
    ImportReady(String),
    /// Whether a boot would find this kernel or root file. One that it would refuse is an error, with the reason.
    RootfsExists(String),
    Boot {
        id: String,
        storage: WorkspaceStorage,
        kernel: String,
        rootfs: String,
        network: WorkspaceNetwork,
    },
    BootDevice {
        id: String,
        kernel: String,
        rootfs: String,
        device: PathBuf,
        network: WorkspaceNetwork,
    },
    Restore {
        id: String,
        key: String,
        device: PathBuf,
        network: WorkspaceNetwork,
    },
    SnapshotKey {
        kernel: String,
        rootfs: String,
        rootfs_digest: String,
        cpus: u32,
        mib: u64,
        boot_args: String,
    },
    SnapshotBoot {
        key: String,
        kernel: String,
        rootfs: String,
    },
    SnapshotStop {
        key: String,
    },
    SnapshotAbort {
        key: String,
    },
    SnapshotKeep {
        key: String,
    },
    SnapshotPrune {
        keep: Vec<String>,
    },
    SnapshotReady {
        key: String,
    },
    Inspect(String),
    Network(String, WorkspaceNetwork),
    Wait(String),
    WaitImported(String),
    Kill(String),
    Clean(String, WorkspaceStorage),
    Remove(String, WorkspaceStorage),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceNetwork {
    pub address: Ipv4Addr,
    pub dns: Ipv4Addr,
    /// Route through the host without a managed service bridge.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub standalone: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routed_tcp_ports: Vec<u16>,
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
    if net.routed_tcp_ports.contains(&0)
        || net.ingress.iter().chain(&net.egress).any(|rule| {
            (!rule.source.is_empty() && !cidr(&rule.source))
                || !rule.destination.iter().all(|range| cidr(range))
                || !matches!(rule.protocol.as_str(), "" | "tcp" | "udp" | "icmp4")
                || (!rule.ports.is_empty() && !matches!(rule.protocol.as_str(), "tcp" | "udp"))
                || !rule.ports.iter().all(|p| port(p))
        })
    {
        return Err("invalid workspace network rule".into());
    }
    Ok(net)
}

impl WorkspaceCommand {
    pub(super) fn parse(words: &[&str]) -> Result<Self, String> {
        let id = |text: &str| {
            validate_id(text)?;
            Ok::<_, String>(text.to_owned())
        };
        Ok(match words {
            ["receive-image"] => Self::ReceiveImage,
            ["export-disk", name] => Self::ExportDisk(id(name)?),
            ["hot-settle", name, peer] if migration::valid_peer(peer) => Self::HotSettle {
                id: id(name)?,
                peer: (*peer).into(),
            },
            ["hot-finish", name] => Self::HotFinish(id(name)?),
            ["hot-status", name] => Self::HotStatus(id(name)?),
            ["hot-send", name, peer, precopy @ ..]
                if migration::valid_peer(peer) && matches!(precopy, [] | ["no-precopy"]) =>
            {
                Self::HotSend {
                    id: id(name)?,
                    peer: (*peer).into(),
                    precopy: precopy.is_empty(),
                }
            }
            ["cold-send", name, peer, plan, round]
                if migration::valid_peer(peer)
                    && migration::valid_peer(plan)
                    && ["last", "running"].contains(round) =>
            {
                Self::ColdSend {
                    id: id(name)?,
                    peer: (*peer).into(),
                    plan: (*plan).into(),
                    last: *round == "last",
                }
            }
            ["cold-prepare", name, peer, plan, bytes]
                if migration::valid_peer(peer) && migration::valid_peer(plan) =>
            {
                Self::ColdPrepare {
                    id: id(name)?,
                    peer: (*peer).into(),
                    plan: (*plan).into(),
                    bytes: number(bytes, "disk size")?,
                }
            }
            ["cold-discard", name] => Self::ColdDiscard(id(name)?),
            ["cold-begin", name] => Self::ColdBegin(id(name)?),
            ["cold-decide", name, peer, word] if migration::valid_peer(peer) => Self::ColdDecide {
                id: id(name)?,
                peer: (*peer).into(),
                word: (*word).into(),
            },
            ["cold-status", name] => Self::ColdStatus(id(name)?),
            ["guest-answers", name, address] => Self::GuestAnswers {
                id: id(name)?,
                address: address
                    .parse()
                    .map_err(|_| format!("{address:?} is not an IPv4 address"))?,
            },
            ["hot-receive", name, peer] if migration::valid_peer(peer) => Self::HotReceive {
                id: id(name)?,
                peer: (*peer).into(),
            },
            ["hot-prepare", name, peer, net, rootfs]
                if migration::valid_peer(peer) && (*rootfs == "-" || file_ok(rootfs).is_ok()) =>
            {
                Self::HotPrepare {
                    id: id(name)?,
                    peer: (*peer).into(),
                    network: network(net)?,
                    rootfs: (*rootfs != "-").then(|| (*rootfs).into()),
                }
            }
            ["list-images"] => Self::ListImages,
            ["image-size", image] if raw_image::name_ok(image) => Self::ImageSize((*image).into()),
            ["remove-image", image] if raw_image::name_ok(image) => {
                Self::RemoveImage((*image).into())
            }
            ["adopt-image", name, image, bytes] if raw_image::name_ok(image) => Self::AdoptImage {
                id: id(name)?,
                image: (*image).into(),
                bytes: number(bytes, "image size")?,
            },
            ["boot-imported", name, kernel, net, mib] => {
                let mib = number(mib, "memory size")?;
                if !(512..=65536).contains(&mib) {
                    return Err("invalid imported VM memory size".into());
                }
                Self::BootImported {
                    id: id(name)?,
                    kernel: file_ok(kernel)?,
                    network: network(net)?,
                    mib,
                }
            }
            ["console", name] => Self::Console(id(name)?),
            ["storage"] => Self::Storage,
            ["create", name] => Self::Create(id(name)?, WorkspaceStorage::Rbd),
            ["create", name, "local"] => Self::Create(id(name)?, WorkspaceStorage::Local),
            ["import", name, source, ticket] => Self::Import {
                id: id(name)?,
                source: import::source_name(source)?,
                ticket: id(ticket)?,
            },
            ["import-ready", name] => Self::ImportReady(id(name)?),
            ["rootfs-exists", rootfs] => Self::RootfsExists(file_ok(rootfs)?),
            ["boot", name, kernel, rootfs, net] | ["boot", name, kernel, rootfs, net, "local"] => {
                Self::Boot {
                    id: id(name)?,
                    storage: if words.len() == 5 {
                        WorkspaceStorage::Rbd
                    } else {
                        WorkspaceStorage::Local
                    },
                    kernel: file_ok(kernel)?,
                    rootfs: file_ok(rootfs)?,
                    network: network(net)?,
                }
            }
            ["boot-device", name, kernel, rootfs, disk, net] => Self::BootDevice {
                id: id(name)?,
                kernel: file_ok(kernel)?,
                rootfs: file_ok(rootfs)?,
                device: device(disk)?,
                network: network(net)?,
            },
            ["restore", name, key, disk, net] => Self::Restore {
                id: id(name)?,
                key: key_ok(key)?,
                device: device(disk)?,
                network: network(net)?,
            },
            ["snapshot-key", kernel, rootfs, digest, cpus, mib, boot_args] => Self::SnapshotKey {
                kernel: file_ok(kernel)?,
                rootfs: file_ok(rootfs)?,
                rootfs_digest: (*digest).into(),
                cpus: number(cpus, "CPU count")?,
                mib: number(mib, "memory size")?,
                boot_args: (*boot_args).into(),
            },
            ["snapshot-boot", key, kernel, rootfs] => Self::SnapshotBoot {
                key: key_ok(key)?,
                kernel: file_ok(kernel)?,
                rootfs: file_ok(rootfs)?,
            },
            ["snapshot-stop", key] => Self::SnapshotStop { key: key_ok(key)? },
            ["snapshot-abort", key] => Self::SnapshotAbort { key: key_ok(key)? },
            ["snapshot-keep", key] => Self::SnapshotKeep { key: key_ok(key)? },
            ["snapshot-prune", keys @ ..] => Self::SnapshotPrune {
                keep: keys
                    .iter()
                    .map(|key| key_ok(key))
                    .collect::<Result<_, _>>()?,
            },
            ["snapshot-ready", key] => Self::SnapshotReady { key: key_ok(key)? },
            ["inspect", name] => Self::Inspect(id(name)?),
            ["network", name, net] => Self::Network(id(name)?, network(net)?),
            ["wait", name, "35"] => Self::WaitImported(id(name)?),
            ["wait", name] => Self::Wait(id(name)?),
            ["kill", name] => Self::Kill(id(name)?),
            ["clean", name] => Self::Clean(id(name)?, WorkspaceStorage::Rbd),
            ["clean", name, "local"] => Self::Clean(id(name)?, WorkspaceStorage::Local),
            ["remove", name] => Self::Remove(id(name)?, WorkspaceStorage::Rbd),
            ["remove", name, "local"] => Self::Remove(id(name)?, WorkspaceStorage::Local),
            _ => return Err("invalid workspace helper command".into()),
        })
    }

    pub(super) fn args(&self) -> Vec<String> {
        let args = |verb: &str, id: &String| vec![verb.into(), id.clone()];
        let with_storage = |mut words: Vec<String>, storage: WorkspaceStorage| {
            if storage == WorkspaceStorage::Local {
                words.push("local".into());
            }
            words
        };
        match self {
            Self::ReceiveImage => vec!["receive-image".into()],
            Self::ExportDisk(id) => args("export-disk", id),
            Self::HotSettle { id, peer } => vec!["hot-settle".into(), id.clone(), peer.clone()],
            Self::HotFinish(id) => args("hot-finish", id),
            Self::HotStatus(id) => args("hot-status", id),
            Self::HotSend { id, peer, precopy } => {
                let mut words = vec!["hot-send".into(), id.clone(), peer.clone()];
                if !precopy {
                    words.push("no-precopy".into());
                }
                words
            }
            Self::ColdSend {
                id,
                peer,
                plan,
                last,
            } => vec![
                "cold-send".into(),
                id.clone(),
                peer.clone(),
                plan.clone(),
                if *last { "last" } else { "running" }.into(),
            ],
            Self::ColdPrepare {
                id,
                peer,
                plan,
                bytes,
            } => vec![
                "cold-prepare".into(),
                id.clone(),
                peer.clone(),
                plan.clone(),
                bytes.to_string(),
            ],
            Self::ColdDiscard(id) => args("cold-discard", id),
            Self::ColdBegin(id) => args("cold-begin", id),
            Self::ColdDecide { id, peer, word } => {
                vec!["cold-decide".into(), id.clone(), peer.clone(), word.clone()]
            }
            Self::ColdStatus(id) => args("cold-status", id),
            Self::GuestAnswers { id, address } => {
                vec!["guest-answers".into(), id.clone(), address.to_string()]
            }
            Self::HotReceive { id, peer } => vec!["hot-receive".into(), id.clone(), peer.clone()],
            Self::HotPrepare {
                id,
                peer,
                network,
                rootfs,
            } => vec![
                "hot-prepare".into(),
                id.clone(),
                peer.clone(),
                json!(network).to_string(),
                rootfs.as_deref().unwrap_or("-").into(),
            ],
            Self::ListImages => vec!["list-images".into()],
            Self::ImageSize(image) => args("image-size", image),
            Self::RemoveImage(image) => args("remove-image", image),
            Self::Console(id) => args("console", id),
            Self::AdoptImage { id, image, bytes } => vec![
                "adopt-image".into(),
                id.clone(),
                image.clone(),
                bytes.to_string(),
            ],
            Self::BootImported {
                id,
                kernel,
                network,
                mib,
            } => vec![
                "boot-imported".into(),
                id.clone(),
                kernel.clone(),
                json!(network).to_string(),
                mib.to_string(),
            ],
            Self::Storage => vec!["storage".into()],
            Self::Create(id, storage) => with_storage(args("create", id), *storage),
            Self::Import { id, source, ticket } => {
                let mut words = args("import", id);
                words.extend([source.clone(), ticket.clone()]);
                words
            }
            Self::ImportReady(id) => args("import-ready", id),
            Self::RootfsExists(rootfs) => args("rootfs-exists", rootfs),
            Self::Boot {
                id,
                storage,
                kernel,
                rootfs,
                network,
            } => {
                let mut words = args("boot", id);
                words.extend([kernel.clone(), rootfs.clone(), json!(network).to_string()]);
                with_storage(words, *storage)
            }
            Self::BootDevice {
                id,
                kernel,
                rootfs,
                device,
                network,
            } => {
                let mut words = args("boot-device", id);
                words.extend([
                    kernel.clone(),
                    rootfs.clone(),
                    device_arg(device),
                    json!(network).to_string(),
                ]);
                words
            }
            Self::Restore {
                id,
                key,
                device,
                network,
            } => {
                let mut words = args("restore", id);
                words.extend([key.clone(), device_arg(device), json!(network).to_string()]);
                words
            }
            Self::SnapshotKey {
                kernel,
                rootfs,
                rootfs_digest,
                cpus,
                mib,
                boot_args,
            } => vec![
                "snapshot-key".into(),
                kernel.clone(),
                rootfs.clone(),
                rootfs_digest.clone(),
                cpus.to_string(),
                mib.to_string(),
                boot_args.clone(),
            ],
            Self::SnapshotBoot {
                key,
                kernel,
                rootfs,
            } => {
                let mut words = args("snapshot-boot", key);
                words.extend([kernel.clone(), rootfs.clone()]);
                words
            }
            Self::SnapshotStop { key } => args("snapshot-stop", key),
            Self::SnapshotAbort { key } => args("snapshot-abort", key),
            Self::SnapshotKeep { key } => args("snapshot-keep", key),
            Self::SnapshotPrune { keep } => {
                let mut words = vec!["snapshot-prune".into()];
                words.extend(keep.iter().cloned());
                words
            }
            Self::SnapshotReady { key } => args("snapshot-ready", key),
            Self::Inspect(id) => args("inspect", id),
            Self::Network(id, network) => {
                let mut words = args("network", id);
                words.push(json!(network).to_string());
                words
            }
            Self::WaitImported(id) => vec!["wait".into(), id.clone(), "35".into()],
            Self::Wait(id) => args("wait", id),
            Self::Kill(id) => args("kill", id),
            Self::Clean(id, storage) => with_storage(args("clean", id), *storage),
            Self::Remove(id, storage) => with_storage(args("remove", id), *storage),
        }
    }
}

/// Accept only the literal spelling of a kernel RBD or DRBD device.
pub use arca_fc_api::validate_block_device_path;

fn device(text: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(text);
    validate_block_device_path(&path)?;
    Ok(path)
}

fn device_arg(path: &Path) -> String {
    // The CLI accepts only ASCII device names. Lossy conversion of an invalid path still fails parsing.
    path.to_string_lossy().into_owned()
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

pub fn validate_id(id: &str) -> Result<(), String> {
    let Some(suffix) = id.strip_prefix("svc_") else {
        return Err("invalid workspace ID".into());
    };
    if suffix.len() != 32
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid workspace ID".into());
    }
    Ok(())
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

fn remove_image(image: &str) -> Result<(), String> {
    sh("rbd", &rbd_args("rm", image)).or_else(|error| {
        // A prior removal may have deleted the image before its caller could
        // save the result. Require a successful listing to confirm absence.
        if rbd_image_exists(image, false) == Ok(false) {
            Ok(())
        } else {
            Err(error)
        }
    })
}

fn rbd_image_exists(image: &str, standalone: bool) -> Result<bool, String> {
    let output = std::process::Command::new("rbd")
        .args([
            "ls",
            "--pool",
            POOL,
            "--namespace",
            NAMESPACE,
            "--id",
            NAMESPACE,
            "--format",
            "json",
        ])
        .stdin(Stdio::null())
        .output();
    let output = match output {
        Err(error)
            if standalone
                && error.kind() == std::io::ErrorKind::NotFound
                && std::env::var_os("CEPH_CONF").is_none()
                && !Path::new("/etc/ceph/ceph.conf")
                    .try_exists()
                    .map_err(|error| error.to_string())? =>
        {
            return Ok(false);
        }
        result => result.map_err(|error| format!("checking workspace RBD inventory: {error}"))?,
    };
    if !output.status.success() {
        return Err(format!(
            "checking workspace RBD inventory: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let images: Vec<String> = serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("reading workspace RBD inventory: {error}"))?;
    Ok(images.iter().any(|name| name == image))
}

fn mapped(image: &str) -> Result<Option<PathBuf>, String> {
    mapped_device(image, &rbd_mappings()?, false)
}

fn rbd_mappings() -> Result<String, String> {
    capture("rbd", &["device", "list", "--format", "json"])
}

fn mapped_device(image: &str, output: &str, head_only: bool) -> Result<Option<PathBuf>, String> {
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(output).map_err(|error| error.to_string())?;
    let mut matches = rows.iter().filter(|row| {
        row["pool"] == POOL
            && row["namespace"] == NAMESPACE
            && row["name"] == image
            && (!head_only || row["snap"].is_null() || row["snap"] == "-")
    });
    let first = matches.next();
    if head_only && matches.next().is_some() {
        return Err(format!("multiple devices map the RBD image {image}"));
    }
    first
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

fn install_disk(root: &Path, rdev: u64, uid: u32, gid: u32) -> Result<(), String> {
    use rustix::fs::{CWD, FileType, Mode, mknodat};
    let dest = root.join(DATA_DISK);
    mknodat(
        CWD,
        &dest,
        FileType::BlockDevice,
        Mode::from_raw_mode(0o600),
        rdev,
    )
    .map_err(|error| format!("workspace block node: {error}"))?;
    chown(&dest, uid, gid)
}

fn external_rdev(device: &Path) -> Result<u64, String> {
    validate_block_device_path(device)?;
    use rustix::fs::{FileType, Mode, OFlags, fstat, open};
    // O_PATH obtains metadata without opening or issuing I/O to the device itself.
    let fd = open(
        device,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| format!("block device: {error}"))?;
    let stat = fstat(&fd).map_err(|error| format!("block device: {error}"))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::BlockDevice {
        return Err("the storage backend's device must be a block node".into());
    }
    Ok(stat.st_rdev)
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
    with_input("nft", &["-f", "-"], &network_rules(tap, net))
}

fn network_rules(tap: &str, net: &WorkspaceNetwork) -> String {
    let address = net.address;
    let dns = net.dns;
    let rules = |rules: &[WorkspaceRule]| rules.iter().map(rule_text).collect::<String>();
    let nat = if net.standalone {
        format!(
            "chain nat {{ type nat hook postrouting priority srcnat; policy accept;\n iifname \"{tap}\" ip saddr {address} masquerade\n }}"
        )
    } else {
        String::new()
    };
    let mut host_input = String::new();
    let mut host_output = format!("oifname \"{tap}\" ct state established,related accept");
    if net.standalone {
        host_input =
            format!("iifname \"{tap}\" ct direction reply ct state established,related accept");
        host_output =
            format!("oifname \"{tap}\" ct direction reply ct state established,related accept");
        if !net.routed_tcp_ports.is_empty() {
            let ports = net
                .routed_tcp_ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            write!(
                host_output,
                "\n oifname \"{tap}\" ip daddr {address} tcp dport {{ {ports} }} accept"
            )
            .expect("write to string");
        }
    }
    format!(
        "table inet {tap} {{}}
         delete table inet {tap}
         table inet {tap} {{
           chain guard {{ type filter hook prerouting priority -300; policy accept;
             iifname \"{tap}\" meta nfproto ipv6 drop
             iifname \"{tap}\" ether saddr != {GUEST_MAC} drop
             iifname \"{tap}\" ip saddr != {address} drop
           }}
           chain input {{ type filter hook input priority -10; policy accept;
             {host_input}
             iifname \"{tap}\" ip daddr {dns} udp dport 53 accept
             iifname \"{tap}\" ip daddr {dns} tcp dport 53 accept
             iifname \"{tap}\" drop
           }}
           chain output {{ type filter hook output priority -10; policy accept;
             {host_output}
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
           {nat}
         }}",
        rules(&net.egress),
        rules(&net.ingress)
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
    add_tap(IP, tap, uid, settings.gid)?;
    let network = if net.standalone {
        format!("standalone {}", net.address)
    } else {
        net.address.to_string()
    };
    if let Err(error) = fs::write(network_path(jail), network) {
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
    if net.standalone {
        Ok(())
    } else {
        sh(IP, &["neigh", "replace", "proxy", &address, "dev", BRIDGE])
    }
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
    if snapshot::is_snapshot_jail(jail_name) {
        return snapshot::clean_tap(settings, jail, jail_name);
    }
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
    if !address.starts_with("standalone ") {
        let _ = sh(IP, &["neigh", "del", "proxy", &address, "dev", BRIDGE]);
    }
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

const SHARED_LOCK_WAIT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiskOwner {
    Rbd,
    Helper,
    Backend,
}

// Kept across Clean so a stopped disk retains its backend and an external
// device remains distinguishable from an RBD mapping created by Boot.
struct DiskOwnership {
    marker: PathBuf,
    _lock: FileLock,
}

impl DiskOwnership {
    fn lock(settings: &Settings, id: &str) -> Result<Self, String> {
        Self::lock_with(settings, id, false)
    }

    /// With `bounded` a lock that stays busy is an error. All IDs that begin with the same two characters share
    /// it, so another machine's short step is waited for.
    fn lock_with(settings: &Settings, id: &str, bounded: bool) -> Result<Self, String> {
        let dir = settings.jails.join("arca-workspace-disks");
        folder(&dir, 0o700)?;
        let shard = id.get(4..6).ok_or("missing workspace ID prefix")?;
        let lock = fs::File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(format!("{shard}.lock")))
            .map_err(|error| error.to_string())?;
        if bounded {
            let end = Instant::now() + SHARED_LOCK_WAIT;
            while let Err(error) = lock.try_lock() {
                if !matches!(error, fs::TryLockError::WouldBlock) || Instant::now() >= end {
                    return Err(format!("workspace disk lock: {error}"));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        } else {
            lock.lock().map_err(|error| error.to_string())?;
        }
        let marker = dir.join(id);
        migration::check_transfer(&marker)?;
        records::lift_stale(&marker)?;
        Ok(Self {
            marker,
            _lock: FileLock(lock),
        })
    }

    fn owner(&self) -> Result<Option<DiskOwner>, String> {
        match fs::read(&self.marker) {
            Ok(value) if value == b"rbd" => Ok(Some(DiskOwner::Rbd)),
            Ok(value) if value == b"helper" => Ok(Some(DiskOwner::Helper)),
            Ok(value) if value == b"backend" => Ok(Some(DiskOwner::Backend)),
            // Only older releases need the word. This one reads the mark beside it.
            Ok(value) if value == records::MOVED => Ok(None),
            Ok(_) => Err("invalid workspace disk ownership marker".into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }

    fn require_local(&self, id: &str) -> Result<(), String> {
        if self.owner()?.is_some() || rbd_image_exists(&format!("ws-{id}"), true)? {
            return Err(
                "workspace has a block-device owner; refusing a local disk operation".into(),
            );
        }
        Ok(())
    }

    fn require_rbd(&self, settings: &Settings, id: &str) -> Result<(), String> {
        local::refuse_existing(settings, id)?;
        if self.owner()? == Some(DiskOwner::Backend) {
            return Err("workspace has an external disk owner; refusing an RBD operation".into());
        }
        Ok(())
    }

    fn set(&self, owner: DiskOwner) -> Result<(), String> {
        use std::io::Write as _;
        let value = match owner {
            DiskOwner::Rbd => b"rbd".as_slice(),
            DiskOwner::Helper => b"helper".as_slice(),
            DiskOwner::Backend => b"backend".as_slice(),
        };
        let part = self.marker.with_extension("part");
        (|| {
            let mut file = fs::File::create(&part)?;
            file.write_all(value)?;
            file.sync_all()?;
            fs::rename(&part, &self.marker)?;
            let dir = self.marker.parent().expect("ownership directory");
            fs::File::open(dir)?.sync_all()?;
            fs::File::open(dir.parent().expect("jails directory"))?.sync_all()
        })()
        .map_err(|error: std::io::Error| format!("saving workspace disk ownership: {error}"))
    }

    fn clear(&self) -> Result<(), String> {
        match fs::remove_file(&self.marker) {
            Ok(()) => fs::File::open(self.marker.parent().expect("ownership directory"))
                .and_then(|dir| dir.sync_all())
                .map_err(|error| error.to_string()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.to_string()),
        }
    }
}

fn boot(
    settings: &Settings,
    id: &str,
    storage: WorkspaceStorage,
    kernel: &str,
    rootfs: &str,
    net: &WorkspaceNetwork,
) -> Result<String, String> {
    if storage == WorkspaceStorage::Local {
        return boot_local(settings, id, kernel, Some(rootfs), net, None);
    }
    let ownership = DiskOwnership::lock(settings, id)?;
    ownership.require_rbd(settings, id)?;
    let image = format!("ws-{id}");
    let jail_name = name(id);
    let (root, _lock) = new_jail(settings, MARK, &jail_name)?;
    if let Some(device) = mapped(&image)? {
        return Err(format!(
            "{image} is mapped at {}; stop the workspace before starting",
            device.display()
        ));
    }
    ownership.set(DiskOwner::Helper)?;
    let device = capture("rbd", &rbd_args("map", &image))?;
    let rdev = fs::metadata(device.trim())
        .map_err(|error| format!("RBD block device: {error}"))?
        .rdev();
    install_cold_images(settings, &root, kernel, rootfs)?;
    let uid = workspace_uid(settings.uid_base, net.address);
    install_disk(&root, rdev, uid, settings.gid)?;
    launch(settings, &root, id, net, uid)?;
    Ok(json!({ "root": root }).to_string())
}

fn boot_local(
    settings: &Settings,
    id: &str,
    kernel: &str,
    rootfs: Option<&str>,
    net: &WorkspaceNetwork,
    mib: Option<u64>,
) -> Result<String, String> {
    let ownership = DiskOwnership::lock(settings, id)?;
    migration::require_bootable(&ownership)?;
    ownership.require_local(id)?;
    let disk = local::Disk::for_boot(settings, id, rootfs.is_none())?
        .ok_or("workspace disk is missing")?;
    let jail_name = name(id);
    let (root, _lock) = new_jail(settings, MARK, &jail_name)?;
    let uid = workspace_uid(settings.uid_base, net.address);
    let result = match rootfs {
        Some(rootfs) => install_cold_images(settings, &root, kernel, rootfs)
            .and_then(|()| disk.attach(&root.join(DATA_DISK), uid, settings.gid)),
        None => shipped(settings, kernel)
            .and_then(|kernel| link_or_clone(&kernel, &root.join(KERNEL)))
            .and_then(|()| disk.attach(&root.join(ROOT_DISK), uid, settings.gid)),
    }
    .and_then(|()| launch_with_console(settings, &root, id, net, uid, mib));
    if let Err(cause) = result {
        let cleanup = end_locked(
            settings,
            Path::new(CGROUPS),
            Path::new(NET_DEVICES),
            IP,
            MARK,
            &jail_name,
        )
        .and_then(|()| disk.restore());
        return Err(match cleanup {
            Ok(()) => cause,
            Err(cleanup) => format!("{cause}; cleaning workspace jail: {cleanup}"),
        });
    }
    Ok(json!({"root":root}).to_string())
}

/// An external disk or jail preflight refused before this attempt acquired a jail.
pub const EXTERNAL_LAUNCH_REFUSED: i32 = 3;

#[derive(Debug)]
pub enum ExternalLaunchError<E> {
    Refused(E),
    Failed(E),
}

impl<E> From<E> for ExternalLaunchError<E> {
    fn from(error: E) -> Self {
        Self::Failed(error)
    }
}

impl<E> ExternalLaunchError<E> {
    pub fn into_inner(self) -> E {
        match self {
            Self::Refused(error) | Self::Failed(error) => error,
        }
    }
}

fn existing_mapping(image: &str) -> Result<Option<PathBuf>, String> {
    if rbd_image_exists(image, true)? {
        return mapped_device(image, &rbd_mappings()?, true)?
            .map(Some)
            .ok_or_else(|| {
                "workspace has an unmapped RBD disk; refusing an external-device operation".into()
            });
    }
    Ok(None)
}

fn backend_image(
    image: &str,
    rbd: impl Fn(&[&str]) -> Result<String, String>,
) -> Result<bool, String> {
    let mut args = rbd_args("image-meta", image).to_vec();
    args.insert(1, "list");
    args.extend(["--format", "json"]);
    let raw = rbd(&args)?;
    let metadata: BTreeMap<String, String> = if raw.trim().is_empty() {
        BTreeMap::new()
    } else {
        serde_json::from_str(&raw).map_err(|error| error.to_string())?
    };
    if let Some(owner) = metadata.get("arca.owner") {
        return Ok(owner == "arca-storage");
    }
    if metadata.contains_key(import::IMPORT_META) {
        return Ok(false);
    }
    let mut args = rbd_args("info", image).to_vec();
    args.extend(["--format", "json"]);
    #[derive(Deserialize)]
    struct ImageInfo {
        name: String,
        features: Vec<String>,
    }
    let info: ImageInfo = serde_json::from_str(&rbd(&args)?).map_err(|error| error.to_string())?;
    Ok(info.name == image
        && info
            .features
            .iter()
            .any(|feature| feature == "exclusive-lock"))
}

fn check_external_device(
    ownership: &DiskOwnership,
    id: &str,
    device: &Path,
    mapping: impl FnOnce(&str) -> Result<Option<PathBuf>, String>,
    provenance: impl FnOnce(&str) -> Result<bool, String>,
    read_device: impl Fn(&Path) -> Result<u64, String>,
) -> Result<u64, String> {
    let owner = ownership.owner()?;
    if matches!(owner, Some(DiskOwner::Rbd | DiskOwner::Helper)) {
        return Err(
            "workspace has an RBD disk owner; refusing an external-device operation".into(),
        );
    }
    let image = format!("ws-{id}");
    let mapped = mapping(&image)?;
    if mapped.is_some() && !provenance(&image).unwrap_or(false) {
        return Err(
            "workspace RBD disk lacks backend provenance; refusing an external-device operation"
                .into(),
        );
    }
    let rdev = read_device(device)?;
    if let Some(mapped) = mapped
        && read_device(&mapped)? != rdev
    {
        return Err(
            "workspace has a different RBD disk; refusing an external-device operation".into(),
        );
    }
    Ok(rdev)
}

fn launch_external(
    settings: &Settings,
    id: &str,
    device: &Path,
    net: &WorkspaceNetwork,
    install_images: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<String, ExternalLaunchError<String>> {
    with_external_jail(
        settings,
        id,
        device,
        existing_mapping,
        |image| backend_image(image, |args| capture("rbd", args)),
        external_rdev,
        |root, rdev| {
            let name = name(id);
            if let Err(cause) = install_images(root) {
                return Err(unmade(&settings.jail(&name), cause));
            }
            let uid = workspace_uid(settings.uid_base, net.address);
            if let Err(cause) = install_disk(root, rdev, uid, settings.gid)
                .and_then(|()| launch(settings, root, id, net, uid))
            {
                let cgroups = Path::new(CGROUPS);
                return Err(
                    match end_locked(settings, cgroups, Path::new(NET_DEVICES), IP, MARK, &name) {
                        Ok(()) => cause,
                        Err(cleanup) => format!("{cause}; cleaning workspace jail: {cleanup}"),
                    },
                );
            }
            Ok(())
        },
    )
}

fn with_external_jail(
    settings: &Settings,
    id: &str,
    device: &Path,
    mapping: impl FnOnce(&str) -> Result<Option<PathBuf>, String>,
    provenance: impl FnOnce(&str) -> Result<bool, String>,
    read_device: impl Fn(&Path) -> Result<u64, String>,
    launch: impl FnOnce(&Path, u64) -> Result<(), String>,
) -> Result<String, ExternalLaunchError<String>> {
    let name = name(id);
    let (_ownership, rdev) = (|| {
        let ownership = DiskOwnership::lock(settings, id)?;
        local::refuse_existing(settings, id)?;
        let rdev = check_external_device(&ownership, id, device, mapping, provenance, read_device)?;
        match fs::symlink_metadata(settings.jail(&name)) {
            Ok(_) => return Err(format!("the jail {name} exists already")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.to_string()),
        }
        // Clean must recognize a backend jail even if the helper exits during its creation.
        ownership.set(DiskOwner::Backend)?;
        Ok((ownership, rdev))
    })()
    .map_err(ExternalLaunchError::Refused)?;
    let (root, _lock) = make_jail(settings, MARK, &name, || Ok(()), || ())?;
    launch(&root, rdev).map_err(ExternalLaunchError::Failed)?;
    Ok(json!({ "root": root }).to_string())
}

/// Run BootDevice admission and jail creation against an unprivileged host fixture.
#[cfg(feature = "test-support")]
pub fn boot_device_fixture(
    settings: &Settings,
    command: WorkspaceCommand,
    mappings: &str,
    rbd: impl Fn(&[&str]) -> Result<String, String>,
    read_device: impl Fn(&Path) -> Result<u64, String>,
) -> Result<String, ExternalLaunchError<String>> {
    let WorkspaceCommand::BootDevice { id, device, .. } = command else {
        panic!("expected BootDevice")
    };
    with_external_jail(
        settings,
        &id,
        &device,
        |image| {
            mapped_device(image, mappings, true)?
                .map(Some)
                .ok_or("fixture image is unmapped".into())
        },
        |image| backend_image(image, rbd),
        read_device,
        |_, _| Ok(()),
    )
}

fn install_cold_images(
    settings: &Settings,
    root: &Path,
    kernel: &str,
    rootfs: &str,
) -> Result<(), String> {
    let (kernel, rootfs) = (shipped(settings, kernel)?, shipped(settings, rootfs)?);
    link_or_clone(&kernel, &root.join(KERNEL))?;
    snapshot::link_read_only(&rootfs, &root.join(ROOT_DISK))
}

fn launch(
    settings: &Settings,
    root: &Path,
    id: &str,
    net: &WorkspaceNetwork,
    uid: u32,
) -> Result<(), String> {
    launch_with_console(settings, root, id, net, uid, None)
}

fn launch_with_console(
    settings: &Settings,
    root: &Path,
    id: &str,
    net: &WorkspaceNetwork,
    uid: u32,
    mib: Option<u64>,
) -> Result<(), String> {
    let name = name(id);
    chown(&root.join(FIRECRACKER_LOG), uid, settings.gid)?;
    setup_tap(
        settings,
        &settings.jail(&name),
        &workspace_tap(id),
        net,
        uid,
    )?;
    start_jail_with_console(
        settings,
        Path::new(CGROUPS),
        Path::new(NET_DEVICES),
        IP,
        MARK,
        &name,
        uid,
        mib.map(|mib| (id, mib)),
    )
}

fn clean_jail(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    mut remove_group: impl FnMut(&Path) -> std::io::Result<()>,
) -> Result<(), String> {
    let name = name(id);
    let jail = settings.jail(&name);
    let lock = lock_jail(&jail)?;
    let group = cgroup(cgroups, &name);
    if !processes(cgroups, &group)?.is_empty() {
        return Err(format!("workspace {id} is still running"));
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

fn export_disk(
    settings: &Settings,
    cgroups: &Path,
    id: &str,
    reader: &mut impl std::io::Read,
    writer: &mut impl std::io::Write,
) -> std::io::Result<()> {
    let cold_disk = || -> Result<_, String> {
        validate_id(id)?;
        // Boot, Clean and Remove take the same ownership lock before changing the jail or disk.
        let owner = DiskOwnership::lock_with(settings, id, true)?;
        migration::require_unfenced(&owner)?;
        let name = name(id);
        let group = cgroup(cgroups, &name);
        match fs::symlink_metadata(&group) {
            Ok(meta) if meta.is_dir() => {
                // `populated` includes live processes in descendant cgroups.
                let events = fs::read_to_string(group.join("cgroup.events"))
                    .map_err(|_| "cannot read workspace cgroup state")?;
                if events
                    .lines()
                    .find_map(|line| line.strip_prefix("populated "))
                    != Some("0")
                {
                    return Err("workspace cgroup is populated or its state is unknown".into());
                }
            }
            Ok(_) => return Err("invalid workspace cgroup".into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::read(cgroups.join("cgroup.controllers"))
                    .map_err(|_| "cannot verify workspace cgroup hierarchy")?;
            }
            Err(_) => return Err("cannot inspect workspace cgroup".into()),
        }
        match fs::symlink_metadata(settings.jail(&name)) {
            Ok(_) => return Err("workspace jail still exists".into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err("cannot inspect workspace jail".into()),
        }
        Ok((owner, local::open_for_export(settings, id)?))
    };
    let (owner, disk) = match cold_disk() {
        Ok(locks) => locks,
        Err(error) => {
            // Consume the bounded request so the caller can finish writing it.
            // Preserve the admission refusal even if the frame is incomplete.
            let _ = raw_image::read_frame::<raw_image::ExportRequest>(reader);
            return raw_image::write_frame(writer, &json!({"ok":false,"error":error}));
        }
    };
    // The disk lock protects this workspace during the stream.
    drop(owner);
    raw_image::export(disk.file(), id, reader, writer)
}

pub fn execute(
    settings: &Settings,
    command: &WorkspaceCommand,
) -> Result<String, ExternalLaunchError<String>> {
    let cgroups = Path::new(CGROUPS);
    let answer: Result<_, String> = match command {
        WorkspaceCommand::ReceiveImage => raw_image::receive(
            &settings.store,
            &mut std::io::stdin().lock(),
            &mut std::io::stdout().lock(),
            settings.vm_import_max_bytes.unwrap_or(raw_image::MAX_BYTES),
        )
        .map(|()| String::new())
        .map_err(|e| e.to_string()),
        WorkspaceCommand::ExportDisk(id) => export_disk(
            settings,
            cgroups,
            id,
            &mut std::io::stdin().lock(),
            &mut std::io::stdout().lock(),
        )
        .map(|()| String::new())
        .map_err(|e| e.to_string()),
        WorkspaceCommand::HotSettle { id, peer } => migration::settle(settings, cgroups, id, peer),
        WorkspaceCommand::HotFinish(id) => {
            migration::finish(settings, cgroups, id, Path::new(local::SYS_BLOCK))
        }
        WorkspaceCommand::HotStatus(id) => migration::status(settings, cgroups, id),
        WorkspaceCommand::HotSend { id, peer, precopy } => {
            migration::send(settings, cgroups, id, peer, *precopy)
        }
        WorkspaceCommand::ColdSend {
            id,
            peer,
            plan,
            last,
        } => cold::send(settings, cgroups, id, peer, plan, *last),
        WorkspaceCommand::ColdPrepare {
            id,
            peer,
            plan,
            bytes,
        } => cold::prepare(settings, cgroups, id, peer, plan, *bytes),
        WorkspaceCommand::ColdDiscard(id) => cold::discard(settings, id),
        WorkspaceCommand::ColdBegin(id) => cold::begin(settings, id),
        WorkspaceCommand::ColdDecide { id, peer, word } => {
            cold::decide(settings, cgroups, id, peer, word)
        }
        WorkspaceCommand::ColdStatus(id) => cold::status(settings, cgroups, id),
        WorkspaceCommand::GuestAnswers { id, address } => answers::ask(
            &settings.jail(&name(id)),
            Path::new(NET_DEVICES),
            id,
            *address,
            packet_socket::open,
        )
        .map(|answers| json!(answers).to_string()),
        WorkspaceCommand::HotReceive { id, peer } => {
            migration::receive(settings, cgroups, id, peer)
        }
        WorkspaceCommand::HotPrepare {
            id,
            peer,
            network,
            rootfs,
        } => migration::prepare(settings, cgroups, id, peer, network, rootfs.as_deref()),
        WorkspaceCommand::ListImages => raw_image::list(&settings.store)
            .map(|v| v.to_string())
            .map_err(|e| e.to_string()),
        WorkspaceCommand::RemoveImage(name) => raw_image::remove(&settings.store, name)
            .map(|()| String::new())
            .map_err(|e| e.to_string()),
        WorkspaceCommand::ImageSize(name) => raw_image::directory(&settings.store, ".vm-imports")
            .and_then(|dir| raw_image::source(&dir, name)?.metadata())
            .map(|meta| meta.len().to_string())
            .map_err(|e| e.to_string()),
        WorkspaceCommand::Console(id) => serial::read(settings, id),
        WorkspaceCommand::AdoptImage { id, image, bytes } => {
            let owner = DiskOwnership::lock(settings, id)?;
            migration::require_unfenced(&owner)?;
            owner.require_local(id)?;
            local::adopt(settings, id, image, *bytes).map_err(|e| e.to_string())?;
            Ok(String::new())
        }
        WorkspaceCommand::BootImported {
            id,
            kernel,
            network,
            mib,
        } => boot_local(settings, id, kernel, None, network, Some(*mib)),
        WorkspaceCommand::Storage => Ok(json!(settings.workspace_storage).to_string()),
        WorkspaceCommand::Create(id, storage) => {
            let ownership = DiskOwnership::lock(settings, id)?;
            if *storage == WorkspaceStorage::Local {
                migration::require_unfenced(&ownership)?;
                ownership.require_local(id)?;
                local::create(settings, id)?;
                return Ok(String::new());
            }
            ownership.require_rbd(settings, id)?;
            if ownership.owner()?.is_none() {
                // Record the backend before RBD can create a disk, including an interrupted create.
                ownership.set(DiskOwner::Rbd)?;
            }
            let image = format!("ws-{id}");
            let mut args = rbd_args("create", &image).to_vec();
            args.extend(["--size", "20G", "--image-feature", "layering"]);
            sh("rbd", &args)?;
            Ok(String::new())
        }
        WorkspaceCommand::Import { .. } | WorkspaceCommand::ImportReady(_)
            if settings.workspace_storage == WorkspaceStorage::Local =>
        {
            Err("RBD workspace import requires workspaceStorage=rbd".into())
        }
        WorkspaceCommand::Import { id, source, ticket } => {
            import::copy(settings, id, source, ticket)?;
            Ok(String::new())
        }
        WorkspaceCommand::ImportReady(id) => {
            let ownership = DiskOwnership::lock(settings, id)?;
            ownership.require_rbd(settings, id)?;
            import::ready(id)
        }
        WorkspaceCommand::RootfsExists(file) => {
            match fs::symlink_metadata(settings.images.join(file)) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok("false".into()),
                _ => shipped(settings, file).map(|_| "true".into()),
            }
        }
        WorkspaceCommand::Boot {
            id,
            storage,
            kernel,
            rootfs,
            network,
        } => boot(settings, id, *storage, kernel, rootfs, network),
        WorkspaceCommand::BootDevice {
            id,
            kernel,
            rootfs,
            device,
            network,
        } => {
            return launch_external(settings, id, device, network, |root| {
                install_cold_images(settings, root, kernel, rootfs)
            });
        }
        WorkspaceCommand::Restore {
            id,
            key,
            device,
            network,
        } => {
            return launch_external(settings, id, device, network, |root| {
                snapshot::install(settings, key, root)
            });
        }
        WorkspaceCommand::SnapshotKey {
            kernel,
            rootfs,
            rootfs_digest,
            cpus,
            mib,
            boot_args,
        } => {
            let inputs = key_inputs(settings, kernel, rootfs, *cpus, *mib, boot_args)?;
            Ok(json!({ "key": snapshot::key(inputs, rootfs_digest) }).to_string())
        }
        WorkspaceCommand::SnapshotBoot {
            key,
            kernel,
            rootfs,
        } => snapshot::boot(settings, key, kernel, rootfs),
        WorkspaceCommand::SnapshotStop { key } => snapshot::stop(settings, key, false),
        WorkspaceCommand::SnapshotAbort { key } => snapshot::stop(settings, key, true),
        WorkspaceCommand::SnapshotKeep { key } => snapshot::keep(settings, key),
        WorkspaceCommand::SnapshotPrune { keep } => snapshot::prune(settings, keep),
        WorkspaceCommand::SnapshotReady { key } => snapshot::ready(settings, key),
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
        WorkspaceCommand::WaitImported(id) => wait_for_exit(
            cgroups,
            &cgroup(cgroups, &name(id)),
            Instant::now() + Duration::from_secs(35),
        )
        .map(|exited| exited.to_string()),
        WorkspaceCommand::Kill(id) => Ok(kill(settings, cgroups, id)?.to_string()),
        WorkspaceCommand::Clean(id, storage) | WorkspaceCommand::Remove(id, storage) => {
            let ownership = DiskOwnership::lock(settings, id)?;
            if *storage == WorkspaceStorage::Local {
                ownership.require_local(id)?;
                clean_jail(settings, cgroups, id, |group| fs::remove_dir(group))?;
                if matches!(command, WorkspaceCommand::Remove(..)) {
                    migration::remove_local(&ownership, || {
                        local::remove(settings, id, Path::new(local::SYS_BLOCK))
                    })?;
                    serial::remove(settings, id)?;
                } else if let Some(disk) = local::Disk::open(settings, id, None)? {
                    disk.restore()?;
                }
                return Ok(String::new());
            }
            local::refuse_existing(settings, id)?;
            let owner = ownership.owner()?;
            let legacy_jail =
                owner.is_none() && fs::symlink_metadata(settings.jail(&name(id))).is_ok();
            if legacy_jail {
                if !processes(cgroups, &cgroup(cgroups, &name(id)))?.is_empty() {
                    return Err(ExternalLaunchError::Failed(format!(
                        "workspace {id} is still running"
                    )));
                }
                // Older helpers created the jail before mapping and recorded no ownership.
                ownership.set(DiskOwner::Helper)?;
            }
            clean_jail(settings, cgroups, id, |group| fs::remove_dir(group))?;
            if owner == Some(DiskOwner::Backend) {
                return Ok(String::new());
            }
            let remove = matches!(command, WorkspaceCommand::Remove(..));
            if owner == Some(DiskOwner::Helper) || legacy_jail || remove {
                let image = format!("ws-{id}");
                unmap_disk(&image, mapped, |device| {
                    sh("rbd", &rbd_args("unmap", &device.to_string_lossy()))
                })?;
                if remove {
                    remove_image(&image)?;
                    ownership.clear()?;
                } else {
                    ownership.set(DiskOwner::Rbd)?;
                }
            }
            Ok(String::new())
        }
    };
    answer.map_err(ExternalLaunchError::Failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standalone_workspace_host_output_admits_only_current_routed_ports() {
        let mut net = WorkspaceNetwork {
            address: "192.0.2.2".parse().unwrap(),
            dns: "192.0.2.53".parse().unwrap(),
            standalone: true,
            routed_tcp_ports: vec![3000, 8080],
            ingress: vec![],
            egress: vec![],
        };
        let output = |net: &WorkspaceNetwork| {
            network_rules("fcwsfixture", net)
                .split("chain output")
                .nth(1)
                .unwrap()
                .split("chain forward")
                .next()
                .unwrap()
                .to_owned()
        };
        let before = output(&net);
        let opening = r#"oifname "fcwsfixture" ip daddr 192.0.2.2 tcp dport { 3000, 8080 } accept"#;
        let drop = r#"oifname "fcwsfixture" drop"#;
        assert!(before.find(opening).unwrap() < before.find(drop).unwrap());
        assert!(before.contains("ct direction reply ct state established"));
        net.routed_tcp_ports.remove(0);
        let updated = output(&net);
        assert!(updated.contains("tcp dport { 8080 } accept"));
        assert!(!updated.contains("3000"));
        net.routed_tcp_ports.clear();
        assert!(!output(&net).contains("tcp dport"));
        assert!(output(&net).contains(drop));
    }

    #[test]
    fn external_device_names_are_checked_without_path_normalization() {
        for good in ["/dev/rbd0", "/dev/drbd17"] {
            assert!(validate_block_device_path(Path::new(good)).is_ok());
        }
        for bad in [
            "/dev/rbd",
            "/dev/drbd",
            "/dev/./rbd0",
            "/dev//rbd0",
            "/dev/rbd0/",
            "/dev/drbd0/../rbd0",
            "dev/rbd0",
            "/dev/rbd-1",
            "/dev/drbd01",
            "/dev/drbd١",
            "/dev/rbd123456789012345678901234567890",
            "/dev/mapper/rbd0",
        ] {
            assert!(validate_block_device_path(Path::new(bad)).is_err(), "{bad}");
        }
        assert!(external_rdev(Path::new("/dev/null")).is_err());
    }

    #[test]
    fn first_external_launch_claims_only_its_mapped_workspace_image() {
        let dir = std::env::temp_dir().join(format!("ws-external-mapping-{}", std::process::id()));
        let settings = Settings {
            firecracker: "firecracker".into(),
            jailer: "jailer".into(),
            jails: dir.join("jails"),
            store: dir.join("store"),
            images: dir.join("images"),
            uid_base: 1000,
            workspace_storage: Default::default(),
            vm_import_max_bytes: None,
            gpu_services: false,
            gid: 1000,
        };
        let id = "svc_0123456789abcdef0123456789abcdef";
        let mapping = |image: &str| {
            assert_eq!(image, format!("ws-{id}"));
            mapped_device(image, &json!([
                {"pool":POOL, "namespace":NAMESPACE, "name":image, "snap":"older", "device":"/dev/rbd8"},
                {"pool":POOL, "namespace":NAMESPACE, "name":image, "snap":"-", "device":"/dev/rbd7"}
            ]).to_string(), true)
        };
        let run = |device: &str, metadata: &str| {
            with_external_jail(
                &settings,
                id,
                Path::new(device),
                mapping,
                |image| {
                    backend_image(image, |args| match args {
                        ["image-meta", "list", ..] => Ok(metadata.into()),
                        ["info", ..] => Ok(
                            json!({"name": image, "features": ["layering", "exclusive-lock"]})
                                .to_string(),
                        ),
                        _ => panic!("unexpected RBD command {args:?}"),
                    })
                },
                |path| Ok(if path == Path::new("/dev/rbd7") { 7 } else { 8 }),
                |root, rdev| {
                    assert!(root.is_dir());
                    assert_eq!(rdev, 7);
                    Ok(())
                },
            )
        };
        assert!(matches!(
            run("/dev/rbd8", r#"{"arca.owner":"arca-storage"}"#),
            Err(ExternalLaunchError::Refused(_))
        ));
        assert!(matches!(
            run("/dev/rbd7", r#"{"arca.owner":""}"#),
            Err(ExternalLaunchError::Refused(_))
        ));
        assert!(
            DiskOwnership::lock(&settings, id)
                .unwrap()
                .owner()
                .unwrap()
                .is_none()
        );
        assert!(!settings.jail(&name(id)).exists());
        // No owner metadata on a pre-upgrade storage-backend image.
        run("/dev/rbd7", "").unwrap();
        assert!(matches!(
            DiskOwnership::lock(&settings, id).unwrap().owner(),
            Ok(Some(DiskOwner::Backend))
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn partial_workspace_jail_is_cleaned_after_failed_compensation() {
        let dir = std::env::temp_dir().join(format!("ws-partial-jail-{}", std::process::id()));
        let settings = Settings {
            firecracker: "firecracker".into(),
            jailer: "jailer".into(),
            jails: dir.join("jails"),
            store: dir.join("store"),
            images: dir.join("images"),
            uid_base: 1000,
            workspace_storage: Default::default(),
            vm_import_max_bytes: None,
            gpu_services: false,
            gid: 1000,
        };
        let id = "svc_0123456789abcdef0123456789abcdef";
        let name = name(id);
        let jail = settings.jail(&name);
        fs::create_dir_all(&settings.jails).unwrap();
        let parent = jail.parent().unwrap();
        let error = make_jail(
            &settings,
            MARK,
            &name,
            || Ok(()),
            || {
                fs::create_dir(jail.join("root")).unwrap();
                fs::set_permissions(parent, fs::Permissions::from_mode(0o555)).unwrap();
            },
        )
        .unwrap_err();
        fs::set_permissions(parent, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(error, ExternalLaunchError::Failed(why) if why.contains("removing")));
        assert!(jail.exists());
        assert!(matches!(
            make_jail(&settings, MARK, &name, || Ok(()), || ()),
            Err(ExternalLaunchError::Refused(_))
        ));
        let cgroups = dir.join("cgroups");
        fs::create_dir(&cgroups).unwrap();
        fs::write(cgroups.join("cgroup.controllers"), "").unwrap();
        clean_jail(&settings, &cgroups, id, |group| fs::remove_dir(group)).unwrap();
        assert!(!jail.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn invalid_external_device_preserves_helper_ownership_and_leaves_no_jail() {
        let dir = std::env::temp_dir().join(format!("ws-invalid-device-{}", std::process::id()));
        let settings = Settings {
            firecracker: "firecracker".into(),
            jailer: "jailer".into(),
            jails: dir.join("jails"),
            store: dir.join("store"),
            images: dir.join("images"),
            uid_base: 1000,
            workspace_storage: Default::default(),
            vm_import_max_bytes: None,
            gpu_services: false,
            gid: 1000,
        };
        let id = "svc_0123456789abcdef0123456789abcdef";
        DiskOwnership::lock(&settings, id)
            .unwrap()
            .set(DiskOwner::Helper)
            .unwrap();
        let net = WorkspaceNetwork {
            address: "192.0.2.2".parse().unwrap(),
            dns: "192.0.2.53".parse().unwrap(),
            standalone: false,
            routed_tcp_ports: vec![],
            ingress: vec![],
            egress: vec![],
        };
        assert!(
            launch_external(&settings, id, Path::new("/dev/null"), &net, |_| {
                panic!("an invalid device must be rejected before installing images")
            })
            .is_err()
        );
        assert!(matches!(
            DiskOwnership::lock(&settings, id).unwrap().owner(),
            Ok(Some(DiskOwner::Helper))
        ));
        assert!(!settings.jail(&name(id)).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn snapshot_helper_rejects_unsafe_arguments() {
        let parse = |words: &[&str]| {
            Command::parse(
                &words
                    .iter()
                    .map(|word| (*word).to_owned())
                    .collect::<Vec<_>>(),
            )
        };
        for key in ["../snap", "ABCDEF0123456789", "0123456789abcdef/"] {
            assert!(parse(&["workspace", "snapshot-ready", key]).is_err());
            assert!(parse(&["workspace", "snapshot-prune", "0123456789abcdef", key]).is_err());
        }
        assert!(
            parse(&[
                "workspace",
                "snapshot-boot",
                "0123456789abcdef",
                "../kernel",
                "rootfs"
            ])
            .is_err()
        );
        let net =
            json!({ "address": "192.0.2.2", "dns": "192.0.2.53", "ingress": [], "egress": [] });
        let net = net.to_string();
        let id = "svc_0123456789abcdef0123456789abcdef";
        assert!(
            parse(&[
                "workspace",
                "restore",
                id,
                "0123456789abcdef",
                "/dev/rbd0",
                &net
            ])
            .is_ok()
        );
        assert!(
            parse(&[
                "workspace",
                "restore",
                id,
                "0123456789abcdef",
                "/dev/rbd0/",
                &net
            ])
            .is_err()
        );
        assert!(
            parse(&[
                "workspace",
                "boot-device",
                id,
                "kernel",
                "rootfs",
                "/dev/drbd0",
                &net
            ])
            .is_ok()
        );
    }

    #[test]
    fn an_empty_device_is_a_mapping_error() {
        let listing =
            r#"[{"pool":"incus","namespace":"arca-workspaces","name":"ws-example","device":""}]"#;
        assert_eq!(
            mapped_device("ws-example", listing, false),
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
        let dir = std::env::temp_dir().join(format!("ws-clean-test-{}", std::process::id()));
        let settings = Settings {
            firecracker: "firecracker".into(),
            jailer: "jailer".into(),
            jails: dir.join("jails"),
            store: dir.join("store"),
            images: dir.join("images"),
            uid_base: 1000,
            workspace_storage: Default::default(),
            vm_import_max_bytes: None,
            gpu_services: false,
            gid: 1000,
        };
        let id = "svc_0123456789abcdef0123456789abcdef";
        let cgroups = dir.join("cgroups");
        let group = cgroup(&cgroups, &name(id));
        fs::create_dir_all(&group).unwrap();
        fs::write(cgroups.join("cgroup.controllers"), []).unwrap();
        fs::write(group.join("cgroup.procs"), []).unwrap();
        assert!(!settings.jail(&name(id)).exists());
        let result = clean_jail(&settings, &cgroups, id, |path| {
            assert_eq!(path, group);
            // cgroupfs removes its virtual files as part of rmdir.
            fs::remove_file(path.join("cgroup.procs"))?;
            fs::remove_dir(path)
        });
        result.unwrap();
        assert!(!group.exists(), "clean must remove the empty cgroup");
        clean_jail(&settings, &cgroups, id, |path| fs::remove_dir(path)).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn clean_refuses_a_live_cgroup_without_touching_the_jail() {
        let dir = std::env::temp_dir().join(format!("ws-clean-live-{}", std::process::id()));
        let settings = Settings {
            firecracker: "firecracker".into(),
            jailer: "jailer".into(),
            jails: dir.join("jails"),
            store: dir.join("store"),
            images: dir.join("images"),
            uid_base: 1000,
            workspace_storage: Default::default(),
            vm_import_max_bytes: None,
            gpu_services: false,
            gid: 1000,
        };
        let id = "svc_0123456789abcdef0123456789abcdef";
        let jail = settings.jail(&name(id));
        let cgroups = dir.join("cgroups");
        let group = cgroup(&cgroups, &name(id));
        fs::create_dir_all(&jail).unwrap();
        fs::create_dir_all(&group).unwrap();
        fs::write(group.join("cgroup.procs"), "42\n").unwrap();

        let result = clean_jail(&settings, &cgroups, id, |_| {
            panic!("cleanup must not try to remove a live cgroup")
        });
        assert_eq!(result, Err(format!("workspace {id} is still running")));
        assert!(jail.is_dir());
        assert_eq!(
            fs::read_to_string(group.join("cgroup.procs")).unwrap(),
            "42\n"
        );
        fs::remove_dir_all(dir).unwrap();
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
        let command = Command::Workspace(WorkspaceCommand::Clean(
            format!("svc_{}", "a".repeat(32)),
            WorkspaceStorage::Rbd,
        ));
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
