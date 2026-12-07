use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
};

use serde::{Deserialize, de::DeserializeOwned};

use crate::{
    BackendKind, CommandRunner, DiskState, LeaseAuthority, NodeId, PeerSyncStatus,
    ReplicationHealth, SignedLease, SnapshotName, StorageBackend, StorageError, VolumeHandle,
    VolumeId, VolumeRole, VolumeSpec,
    runner::checked,
    types::{valid_identifier, with_rollback},
};

#[derive(Clone, Debug)]
pub struct CephRbdConfig {
    pub cluster: String,
    pub pool: String,
    pub namespace: String,
    pub client_id: String,
    pub image_prefix: String,
    pub mirror_interval: Option<String>,
    pub blocklist_expire_secs: u64,
    pub peer_storage_ips: BTreeMap<NodeId, IpAddr>,
    pub local_storage_ip: Option<IpAddr>,
}

impl Default for CephRbdConfig {
    fn default() -> Self {
        Self {
            cluster: "ceph".into(),
            pool: "incus".into(),
            namespace: "arca-workspaces".into(),
            client_id: "arca-workspaces".into(),
            image_prefix: "ws-".into(),
            mirror_interval: None,
            blocklist_expire_secs: 86_400,
            peer_storage_ips: BTreeMap::new(),
            local_storage_ip: None,
        }
    }
}

pub struct CephRbdBackend {
    config: CephRbdConfig,
    authority: LeaseAuthority,
    runner: Arc<dyn CommandRunner>,
    mutations: Mutex<()>,
}

impl CephRbdBackend {
    pub fn new(
        config: CephRbdConfig,
        authority: LeaseAuthority,
        runner: Arc<dyn CommandRunner>,
    ) -> Result<Self, StorageError> {
        for (name, value) in [
            ("Ceph cluster", config.cluster.as_str()),
            ("Ceph pool", &config.pool),
            ("RBD namespace", &config.namespace),
            ("Ceph client ID", &config.client_id),
            ("RBD image prefix", &config.image_prefix),
        ] {
            if value.len() > 128 || !valid_identifier(value) {
                return Err(StorageError::InvalidInput(name));
            }
        }
        if config
            .mirror_interval
            .as_deref()
            .is_some_and(|interval| !valid_interval(interval))
        {
            return Err(StorageError::InvalidInput("RBD mirror schedule interval"));
        }
        if !(60..=604_800).contains(&config.blocklist_expire_secs) {
            return Err(StorageError::InvalidInput("Ceph blocklist expiry"));
        }
        if config
            .peer_storage_ips
            .contains_key(authority.this_node_id())
            || config.peer_storage_ips.values().any(|ip| {
                config.local_storage_ip.map(|ip| ip.to_canonical()) == Some(ip.to_canonical())
            })
        {
            return Err(StorageError::InvalidInput(
                "Ceph peer storage address identifies the local node",
            ));
        }
        Ok(Self {
            config,
            authority,
            runner,
            mutations: Mutex::new(()),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, ()>, StorageError> {
        self.mutations
            .lock()
            .map_err(|_| StorageError::Persistence("Ceph operation lock poisoned"))
    }

    fn image(&self, id: &VolumeId) -> String {
        format!("{}{id}", self.config.image_prefix)
    }

    fn rbd(&self, args: &[&str]) -> Result<String, StorageError> {
        self.command(
            "rbd",
            &[
                &[
                    "--pool",
                    &self.config.pool,
                    "--namespace",
                    &self.config.namespace,
                ],
                args,
            ]
            .concat(),
        )
    }

    fn command(&self, program: &str, args: &[&str]) -> Result<String, StorageError> {
        let mut argv = vec![
            "--cluster",
            &self.config.cluster,
            "--id",
            &self.config.client_id,
        ];
        argv.extend_from_slice(args);
        checked(self.runner.as_ref(), program, &argv)
    }

    fn rbd_json<T: DeserializeOwned>(&self, args: &[&str]) -> Result<T, StorageError> {
        Ok(serde_json::from_str(&self.rbd(args)?)?)
    }

    fn mapped_device(&self, image: &str) -> Result<Option<PathBuf>, StorageError> {
        let mappings: Vec<MappedDevice> = self.rbd_json(&["device", "list", "--format", "json"])?;
        let mut matches = mappings.iter().filter(|device| {
            device.pool == self.config.pool
                && device.namespace == self.config.namespace
                && device.name == image
        });
        let path = matches
            .next()
            .map(|device| device_path(&device.device))
            .transpose()?;
        if matches.next().is_some() {
            return Err(StorageError::InvalidResponse(
                "multiple devices map the same RBD image",
            ));
        }
        Ok(path)
    }

    fn mirror_status(&self, image: &str) -> Result<MirrorStatus, StorageError> {
        self.rbd_json(&["mirror", "image", "status", image, "--format", "json"])
    }
}

impl StorageBackend for CephRbdBackend {
    fn create_volume(
        &self,
        id: &VolumeId,
        spec: &VolumeSpec,
    ) -> Result<VolumeHandle, StorageError> {
        spec.validate()?;
        if spec
            .pool_hint
            .as_deref()
            .is_some_and(|pool| pool != self.config.pool)
        {
            return Err(StorageError::InvalidInput(
                "Ceph pool hint does not match the configured pool",
            ));
        }
        let _guard = self.lock()?;
        let image = self.image(id);
        let locator = format!("{}/{}/{image}", self.config.pool, self.config.namespace);
        let size_mib = spec.size_bytes.div_ceil(1 << 20);
        self.rbd(&[
            "create",
            "--size",
            &size_mib.to_string(),
            "--image-feature",
            "layering,exclusive-lock",
            &image,
        ])?;
        if let Some(interval) = &self.config.mirror_interval {
            let setup = self
                .rbd(&["mirror", "image", "enable", &locator, "snapshot"])
                .and_then(|_| {
                    self.command(
                        "rbd",
                        &[
                            "mirror",
                            "snapshot",
                            "schedule",
                            "add",
                            "--pool",
                            &self.config.pool,
                            "--namespace",
                            &self.config.namespace,
                            "--image",
                            &image,
                            interval,
                        ],
                    )
                });
            if let Err(error) = setup {
                return Err(with_rollback(error, self.rbd(&["rm", &image]).map(|_| ())));
            }
        }
        Ok(VolumeHandle {
            volume_id: id.clone(),
            backend: BackendKind::CephRbd,
            locator,
            size_bytes: size_mib << 20,
        })
    }

    fn fence_peer(
        &self,
        id: &VolumeId,
        dead_node: &NodeId,
        lease: &SignedLease,
    ) -> Result<(), StorageError> {
        let _guard = self.lock()?;
        let epoch = self.authority.verify_fence_lease(id, dead_node, lease)?;
        let peer_ip = self
            .config
            .peer_storage_ips
            .get(dead_node)
            .ok_or_else(|| StorageError::UnknownPeer(dead_node.clone()))?
            .to_canonical();
        if self.config.local_storage_ip.map(|ip| ip.to_canonical()) == Some(peer_ip) {
            return Err(StorageError::WrongFenceTarget);
        }
        // A confirmed fence must still be in effect at the end of this lease's window.
        if self.config.blocklist_expire_secs * 1000 < lease.ttl_ms {
            return Err(StorageError::InvalidInput(
                "Ceph blocklist expiry is shorter than the lease TTL",
            ));
        }
        let status: WatcherStatus =
            self.rbd_json(&["status", &self.image(id), "--format", "json"])?;
        let mut matching = BTreeSet::new();
        for watcher in status.watchers {
            let address = CephAddress::parse(&watcher.address)?;
            if address.ip == peer_ip {
                matching.insert(address);
            }
        }
        if matching.is_empty() {
            matching.insert(CephAddress {
                ip: peer_ip,
                port: 0,
                nonce: 0,
            });
        }
        let expiry = self.config.blocklist_expire_secs.to_string();
        for address in &matching {
            self.authority.check_time(lease)?;
            self.command(
                "ceph",
                &["osd", "blocklist", "add", &address.to_string(), &expiry],
            )?;
        }
        let blocklist: Blocklist = serde_json::from_str(
            &self.command("ceph", &["osd", "blocklist", "ls", "--format", "json"])?,
        )?;
        let entries = blocklist
            .entries()
            .into_iter()
            .map(|entry| CephAddress::parse(&entry.addr))
            .collect::<Result<BTreeSet<_>, _>>()?;
        if !matching.is_subset(&entries) {
            return Err(StorageError::FenceUnconfirmed);
        }
        self.authority.check_time(lease)?;
        self.authority.record_fence(id, epoch, dead_node)
    }

    fn attach_primary(&self, id: &VolumeId, lease: &SignedLease) -> Result<PathBuf, StorageError> {
        let _guard = self.lock()?;
        self.authority.authorize_promote(id, lease)?;
        let image = self.image(id);
        if self.config.mirror_interval.is_some()
            && self.mirror_status(&image)?.local.role() != VolumeRole::Primary
        {
            self.authority.check_time(lease)?;
            let mut args = vec!["mirror", "image", "promote", &image];
            if lease.fence_target_node_id.is_some() {
                args.push("--force");
            }
            self.rbd(&args)?;
        }
        let mapped = self.mapped_device(&image)?;
        self.authority.check_time(lease)?;
        if let Some(path) = mapped {
            return Ok(path);
        }
        let device = self.rbd(&["map", &image])?;
        device_path(device.strip_suffix('\n').unwrap_or(&device))
    }

    fn demote_secondary(&self, id: &VolumeId) -> Result<(), StorageError> {
        let _guard = self.lock()?;
        let image = self.image(id);
        if let Some(path) = self.mapped_device(&image)? {
            self.rbd(&["unmap", path.to_str().expect("validated ASCII path")])?;
            if self.mapped_device(&image)?.is_some() {
                return Err(StorageError::InvalidResponse(
                    "RBD image is still mapped after unmap",
                ));
            }
        }
        if self.config.mirror_interval.is_some() {
            self.rbd(&["mirror", "image", "demote", &image])?;
        }
        Ok(())
    }

    fn snapshot_create(&self, id: &VolumeId, snap: &str) -> Result<(), StorageError> {
        let snap = SnapshotName::new(snap)?;
        let _guard = self.lock()?;
        self.rbd(&[
            "snap",
            "create",
            &format!("{}@{}", self.image(id), snap.as_str()),
        ])?;
        Ok(())
    }

    fn sync_status(&self, id: &VolumeId) -> Result<ReplicationHealth, StorageError> {
        let image = self.image(id);
        if self.config.mirror_interval.is_some() {
            return Ok(self.mirror_status(&image)?.health());
        }
        let info: ImageInfo = self.rbd_json(&["info", &image, "--format", "json"])?;
        if info.size == 0 || info.name.as_deref().is_some_and(|name| name != image) {
            return Err(StorageError::InvalidResponse("unexpected RBD image info"));
        }
        Ok(ReplicationHealth {
            role: if self.mapped_device(&image)?.is_some() {
                VolumeRole::Primary
            } else {
                VolumeRole::Secondary
            },
            local_disk: DiskState::UpToDate,
            quorum: true,
            in_sync: true,
            lag_bytes: None,
            peers: Vec::new(),
            degraded_reason: None,
        })
    }
}

fn valid_interval(interval: &str) -> bool {
    let bytes = interval.as_bytes();
    let [first, .., unit] = bytes else {
        return false;
    };
    (b'1'..=b'9').contains(first)
        && b"smhd".contains(unit)
        && bytes[..bytes.len() - 1].iter().all(u8::is_ascii_digit)
        && interval[..interval.len() - 1].parse::<u64>().is_ok()
}

fn device_path(value: &str) -> Result<PathBuf, StorageError> {
    let valid = value.strip_prefix("/dev/rbd").is_some_and(|digits| {
        !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
            && (digits == "0" || !digits.starts_with('0'))
            && digits.parse::<u32>().is_ok()
    });
    if !valid {
        return Err(StorageError::InvalidResponse("invalid RBD device path"));
    }
    Ok(PathBuf::from(value))
}

#[derive(Deserialize)]
struct MappedDevice {
    pool: String,
    #[serde(default)]
    namespace: String,
    name: String,
    device: String,
}

#[derive(Deserialize)]
struct ImageInfo {
    name: Option<String>,
    size: u64,
}

#[derive(Deserialize)]
struct WatcherStatus {
    watchers: Vec<Watcher>,
}

#[derive(Deserialize)]
struct Watcher {
    address: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Blocklist {
    List(Vec<BlocklistEntry>),
    Object { blocklist: Vec<BlocklistEntry> },
}

impl Blocklist {
    fn entries(self) -> Vec<BlocklistEntry> {
        match self {
            Self::List(entries) | Self::Object { blocklist: entries } => entries,
        }
    }
}

#[derive(Deserialize)]
struct BlocklistEntry {
    addr: String,
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct CephAddress {
    ip: IpAddr,
    port: u16,
    nonce: u32,
}

impl CephAddress {
    fn parse(value: &str) -> Result<Self, StorageError> {
        let invalid = || StorageError::InvalidResponse("invalid Ceph watcher or blocklist address");
        let (endpoint, nonce) = value.split_once('/').ok_or_else(invalid)?;
        let endpoint = ["v1:", "v2:", "any:"]
            .iter()
            .find_map(|prefix| endpoint.strip_prefix(prefix))
            .unwrap_or(endpoint);
        let (ip, port) = if let Ok(socket) = endpoint.parse::<SocketAddr>() {
            if matches!(socket, SocketAddr::V6(v6) if v6.scope_id() != 0) {
                return Err(invalid());
            }
            (socket.ip(), socket.port())
        } else {
            let ip = endpoint
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(endpoint);
            (ip.parse::<IpAddr>().map_err(|_| invalid())?, 0)
        };
        if nonce.is_empty() || !nonce.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        Ok(Self {
            ip: ip.to_canonical(),
            port,
            nonce: nonce.parse().map_err(|_| invalid())?,
        })
    }
}

impl std::fmt::Display for CephAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.port != 0 || self.nonce != 0 {
            return write!(f, "{}/{}", SocketAddr::new(self.ip, self.port), self.nonce);
        }
        match self.ip {
            IpAddr::V4(ip) => write!(f, "{ip}/0"),
            IpAddr::V6(ip) => write!(f, "[{ip}]/0"),
        }
    }
}

#[derive(Deserialize)]
struct MirrorStatus {
    #[serde(flatten)]
    local: MirrorSite,
    #[serde(default)]
    peer_sites: Vec<MirrorSite>,
}

#[derive(Deserialize)]
struct MirrorSite {
    state: String,
    description: Option<String>,
    last_update: Option<String>,
    up: Option<bool>,
    primary: Option<bool>,
    mirror_uuid: Option<String>,
    site_name: Option<String>,
    lag_bytes: Option<u64>,
}

impl MirrorSite {
    fn is_up(&self) -> bool {
        self.up.unwrap_or_else(|| self.state.starts_with("up+")) && !self.state.starts_with("down+")
    }

    fn condition(&self) -> &str {
        self.state
            .split_once('+')
            .map_or(&self.state, |(_, state)| state)
    }

    fn role(&self) -> VolumeRole {
        use VolumeRole::*;
        if self.degraded_reason().is_some() {
            return Unknown;
        }
        match (self.primary, self.condition()) {
            (Some(true), _) | (None, "stopped") => Primary,
            (Some(false), _) | (None, "replaying") => Secondary,
            _ => Unknown,
        }
    }

    fn degraded_reason(&self) -> Option<String> {
        let condition = self.condition();
        let split_brain = self.description.as_deref().is_some_and(|s| {
            let s = s.to_ascii_lowercase();
            s.contains("split-brain") || s.contains("split brain")
        });
        if split_brain || condition == "split-brain" {
            return Some("RBD mirror split-brain".into());
        }
        if !self.is_up() || !matches!(condition, "stopped" | "replaying") {
            return Some(match &self.description {
                Some(description) => format!("{}: {description}", self.state),
                None => self.state.clone(),
            });
        }
        None
    }

    fn disk(&self) -> DiskState {
        if self.role() == VolumeRole::Primary
            || self.lag_bytes == Some(0) && self.role() == VolumeRole::Secondary
        {
            DiskState::UpToDate
        } else if self.role() == VolumeRole::Secondary {
            DiskState::Consistent
        } else {
            DiskState::Unknown
        }
    }
}

impl MirrorStatus {
    fn health(self) -> ReplicationHealth {
        let peers: Vec<_> = self
            .peer_sites
            .into_iter()
            .map(|site| PeerSyncStatus {
                role: site.role(),
                disk: site.disk(),
                connected: site.is_up(),
                in_sync: site.degraded_reason().is_none() && site.lag_bytes == Some(0),
                lag_bytes: site.lag_bytes,
                degraded_reason: site.degraded_reason(),
                peer_id: site.mirror_uuid.or(site.site_name).unwrap_or_default(),
                last_update: site.last_update,
                diskless_tiebreaker: false,
            })
            .collect();
        let degraded_reason = self
            .local
            .degraded_reason()
            .or_else(|| peers.iter().find_map(|peer| peer.degraded_reason.clone()));
        ReplicationHealth {
            role: self.local.role(),
            local_disk: self.local.disk(),
            quorum: self.local.is_up() && self.local.degraded_reason().is_none(),
            in_sync: degraded_reason.is_none()
                && (self.local.role() == VolumeRole::Primary || self.local.lag_bytes == Some(0))
                && !peers.is_empty()
                && peers.iter().all(|peer| peer.in_sync),
            lag_bytes: self.local.lag_bytes,
            peers,
            degraded_reason,
        }
    }
}
