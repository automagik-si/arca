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

/// RBD watcher and address fencing applies to the configured Ceph cluster.
/// Cross-cluster snapshot-mirror takeover requires separate isolation of the
/// old primary's clients on the remote cluster before using a takeover lease.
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

    fn needs_owner_stamp(&self, image: &str, info: &ImageInfo) -> Result<bool, StorageError> {
        let raw = self.rbd(&["image-meta", "list", image, "--format", "json"])?;
        // rbd prints nothing on a successful listing of an empty metadata set.
        let metadata: BTreeMap<String, String> = if raw.trim().is_empty() {
            BTreeMap::new()
        } else {
            serde_json::from_str(&raw)?
        };
        match metadata.get("arca.owner").map(String::as_str) {
            Some("arca-storage") => Ok(false),
            None if !metadata.contains_key("arca.workspace-import")
                && info
                    .features
                    .iter()
                    .any(|feature| feature == "exclusive-lock") =>
            {
                Ok(true)
            }
            _ => Err(StorageError::InvalidResponse(
                "RBD image lacks backend provenance",
            )),
        }
    }

    fn mapped_device(&self, image: &str) -> Result<Option<PathBuf>, StorageError> {
        let mappings: Vec<MappedDevice> =
            serde_json::from_str(&self.command("rbd", &["device", "list", "--format", "json"])?)?;
        let mut matches = mappings.iter().filter(|device| {
            device.pool == self.config.pool
                && device.namespace == self.config.namespace
                && device.name == image
                && device.snap.as_deref().is_none_or(|snap| snap == "-")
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

    fn unmap_image(&self, image: &str) -> Result<(), StorageError> {
        if let Some(path) = self.mapped_device(image)? {
            self.command(
                "rbd",
                &["unmap", path.to_str().expect("validated ASCII path")],
            )?;
            if self.mapped_device(image)?.is_some() {
                return Err(StorageError::InvalidResponse(
                    "RBD image is still mapped after unmap",
                ));
            }
        }
        Ok(())
    }

    fn mirror_status(&self, image: &str) -> Result<MirrorStatus, StorageError> {
        let status: MirrorStatus =
            self.rbd_json(&["mirror", "image", "status", image, "--format", "json"])?;
        if status.name != image {
            return Err(StorageError::InvalidResponse("unexpected RBD mirror image"));
        }
        Ok(status)
    }

    fn image_info(&self, image: &str) -> Result<ImageInfo, StorageError> {
        let info: ImageInfo = self.rbd_json(&["info", image, "--format", "json"])?;
        if info.size == 0 || info.name.as_deref() != Some(image) {
            return Err(StorageError::InvalidResponse("unexpected RBD image info"));
        }
        Ok(info)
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
        if let Err(error) = self.rbd(&["image-meta", "set", &image, "arca.owner", "arca-storage"]) {
            return Err(with_rollback(error, self.rbd(&["rm", &image]).map(|_| ())));
        }
        if let Some(interval) = &self.config.mirror_interval {
            let setup = self
                .rbd(&["mirror", "image", "enable", &image, "snapshot"])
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
        // A port and nonce of zero cover remaps from this storage address.
        let mut matching = BTreeSet::from([CephAddress {
            ip: peer_ip,
            port: 0,
            nonce: 0,
        }]);
        for watcher in status.watchers {
            let address = CephAddress::parse(&watcher.address)?;
            if address.ip == peer_ip {
                matching.insert(address);
            }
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
            .filter_map(|entry| CephAddress::parse(entry.get("addr")?.as_str()?).ok())
            .collect::<BTreeSet<_>>();
        if !matching.is_subset(&entries) {
            return Err(StorageError::FenceUnconfirmed);
        }
        self.authority.check_time(lease)?;
        self.authority.record_fence(id, epoch, dead_node)
    }

    fn attach_primary(&self, id: &VolumeId, lease: &SignedLease) -> Result<PathBuf, StorageError> {
        let _guard = self.lock()?;
        let image = self.image(id);
        let info = self.image_info(&image)?;
        if self.config.mirror_interval.is_some() {
            info.mirror_role()?;
        }
        let mapped = self.mapped_device(&image)?;
        let stamp = self.needs_owner_stamp(&image, &info)?;
        self.authority.authorize_promote(id, lease)?;
        let promote = self.config.mirror_interval.is_some()
            && self.image_info(&image)?.mirror_role()? == VolumeRole::Secondary;
        if promote {
            self.authority.check_time(lease)?;
            let mut args = vec!["mirror", "image", "promote", &image];
            if lease.fence_target_node_id.is_some() {
                args.push("--force");
            }
            self.rbd(&args)?;
        }
        let mut may_be_mapped = mapped.is_some();
        let attach = (|| {
            self.authority.check_time(lease)?;
            if stamp {
                self.rbd(&["image-meta", "set", &image, "arca.owner", "arca-storage"])?;
                self.authority.check_time(lease)?;
            }
            if let Some(path) = mapped {
                return Ok(path);
            }
            may_be_mapped = true;
            let device = self.rbd(&["map", &image])?;
            device_path(device.strip_suffix('\n').unwrap_or(&device))
        })();
        attach.map_err(|mut error| {
            if promote {
                if may_be_mapped {
                    error = with_rollback(error, self.unmap_image(&image));
                }
                error = with_rollback(
                    error,
                    self.rbd(&["mirror", "image", "demote", &image]).map(drop),
                );
            }
            error
        })
    }

    fn demote_secondary(&self, id: &VolumeId) -> Result<(), StorageError> {
        let _guard = self.lock()?;
        let image = self.image(id);
        self.unmap_image(&image)?;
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
        let info = self.image_info(&image)?;
        if self.config.mirror_interval.is_some() {
            return Ok(self.mirror_status(&image)?.health(info.mirror_role()?));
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
        && b"mhd".contains(unit)
        && bytes[..bytes.len() - 1].iter().all(u8::is_ascii_digit)
        && interval[..interval.len() - 1]
            .parse::<u32>()
            .is_ok_and(|count| (1..=1_000_000).contains(&count))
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
    // Ceph emits the unused mapping ID as a number or string. Ignore it.
    pool: String,
    #[serde(default)]
    namespace: String,
    name: String,
    #[serde(default)]
    snap: Option<String>,
    device: String,
}

#[cfg(test)]
#[test]
fn mapped_device_accepts_numeric_and_string_ids() {
    for id in [serde_json::json!(0), serde_json::json!("0")] {
        let device: MappedDevice = serde_json::from_value(serde_json::json!({
            "id": id,
            "pool": "pool",
            "name": "image",
            "device": "/dev/rbd0",
        }))
        .unwrap();
        assert_eq!(device.device, "/dev/rbd0");
    }
}

#[derive(Deserialize)]
struct ImageInfo {
    #[serde(default)]
    features: Vec<String>,
    name: Option<String>,
    size: u64,
    mirroring: Option<ImageMirroring>,
}

#[derive(Deserialize)]
struct ImageMirroring {
    primary: Option<bool>,
    state: String,
    mode: String,
}

impl ImageInfo {
    fn mirror_role(&self) -> Result<VolumeRole, StorageError> {
        match &self.mirroring {
            Some(mirror) if mirror.state == "enabled" && mirror.mode == "snapshot" => {
                match mirror.primary {
                    Some(true) => Ok(VolumeRole::Primary),
                    Some(false) => Ok(VolumeRole::Secondary),
                    None => Err(StorageError::InvalidResponse(
                        "RBD mirror image has no primary flag",
                    )),
                }
            }
            _ => Err(StorageError::InvalidResponse(
                "RBD image is not enabled for snapshot mirroring",
            )),
        }
    }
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
    List(Vec<serde_json::Value>),
    Object { blocklist: Vec<serde_json::Value> },
}

impl Blocklist {
    fn entries(self) -> Vec<serde_json::Value> {
        match self {
            Self::List(entries) | Self::Object { blocklist: entries } => entries,
        }
    }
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
        write!(f, "{}/{}", SocketAddr::new(self.ip, self.port), self.nonce)
    }
}

#[derive(Deserialize)]
struct MirrorStatus {
    name: String,
    #[serde(flatten)]
    local: MirrorSite,
    #[serde(default)]
    peer_sites: Vec<MirrorPeer>,
}

#[derive(Deserialize)]
struct MirrorPeer {
    site_name: String,
    #[serde(default)]
    mirror_uuids: MirrorUuids,
    #[serde(flatten)]
    status: MirrorSite,
}

#[derive(Default, Deserialize)]
#[serde(untagged)]
enum MirrorUuids {
    One(String),
    Many(Vec<String>),
    #[default]
    Missing,
}

impl MirrorUuids {
    fn first(self) -> Option<String> {
        match self {
            Self::One(uuid) => (!uuid.is_empty()).then_some(uuid),
            Self::Many(uuids) => uuids.into_iter().find(|uuid| !uuid.is_empty()),
            Self::Missing => None,
        }
    }
}

#[derive(Deserialize)]
struct MirrorSite {
    // Ceph can omit the local status fields when there is no daemon status.
    state: Option<String>,
    description: Option<String>,
    last_update: Option<String>,
}

#[derive(Deserialize)]
struct ReplayProgress {
    replay_state: Option<String>,
    lag_bytes: Option<u64>,
    bytes_per_snapshot: Option<f64>,
    bytes_per_second: Option<f64>,
    seconds_until_synced: Option<u64>,
}

impl ReplayProgress {
    fn in_sync(&self) -> bool {
        matches!(self.replay_state.as_deref(), Some("idle") | None)
            && self.lag_bytes.is_none_or(|lag| lag == 0)
    }

    fn lag_bytes(&self) -> Option<u64> {
        self.lag_bytes.or_else(|| {
            if self.replay_state.as_deref() != Some("syncing") {
                return None;
            }
            // Ceph reports a rolling average snapshot size. Use it only as an
            // estimate during active replay if the backlog estimate is absent.
            let estimate = self
                .seconds_until_synced
                .zip(self.bytes_per_second)
                .map(|(seconds, rate)| seconds as f64 * rate)
                .or(self.bytes_per_snapshot)?;
            (estimate.is_finite() && estimate >= 0.0 && estimate < u64::MAX as f64)
                .then(|| estimate.ceil() as u64)
        })
    }
}

impl MirrorSite {
    fn state(&self) -> &str {
        self.state.as_deref().unwrap_or("down+unknown")
    }

    fn peer_role(&self) -> VolumeRole {
        match self.state() {
            "up+stopped" if self.description.as_deref() == Some("local image is primary") => {
                VolumeRole::Primary
            }
            "up+replaying" => VolumeRole::Secondary,
            _ => VolumeRole::Unknown,
        }
    }

    fn degraded_reason(&self, role: VolumeRole) -> Option<String> {
        let description = self
            .description
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if description.contains("split-brain")
            || description.contains("split brain")
            || self.state().ends_with("+split-brain")
        {
            return Some("RBD mirror split-brain".into());
        }
        if !description.contains("error")
            && (self.state() == "up+replaying"
                || self.state() == "up+stopped" && role == VolumeRole::Primary)
        {
            return None;
        }
        Some(match &self.description {
            Some(description) => format!("{}: {description}", self.state()),
            None => self.state().into(),
        })
    }

    fn replay_progress(&self) -> Option<ReplayProgress> {
        let description = self.description.as_deref()?;
        let json = &description[description.find('{')?..];
        serde_json::from_str(json).ok()
    }

    fn disk(role: VolumeRole, in_sync: bool) -> DiskState {
        match role {
            VolumeRole::Primary => DiskState::UpToDate,
            VolumeRole::Secondary if in_sync => DiskState::UpToDate,
            VolumeRole::Secondary => DiskState::Consistent,
            VolumeRole::Unknown => DiskState::Unknown,
        }
    }
}

impl MirrorStatus {
    fn health(self, role: VolumeRole) -> ReplicationHealth {
        let peers: Vec<_> = self
            .peer_sites
            .into_iter()
            .map(|peer| {
                let mut role = peer.status.peer_role();
                let degraded_reason = peer.status.degraded_reason(role);
                if degraded_reason.is_some() {
                    role = VolumeRole::Unknown;
                }
                let progress = peer.status.replay_progress();
                let in_sync = degraded_reason.is_none()
                    && progress.as_ref().is_none_or(ReplayProgress::in_sync);
                PeerSyncStatus {
                    role,
                    disk: MirrorSite::disk(role, in_sync),
                    connected: peer.status.state().starts_with("up+"),
                    in_sync,
                    lag_bytes: progress.as_ref().and_then(ReplayProgress::lag_bytes),
                    degraded_reason,
                    peer_id: peer.mirror_uuids.first().unwrap_or(peer.site_name),
                    last_update: peer.status.last_update,
                    diskless_tiebreaker: false,
                }
            })
            .collect();
        // One-way snapshot mirroring only needs a daemon on the receiving site.
        let no_local_daemon = role == VolumeRole::Primary
            && self.local.state() == "down+unknown"
            && matches!(
                self.local.description.as_deref(),
                None | Some("status not found")
            )
            && !peers.is_empty()
            && peers.iter().all(|peer| peer.role == VolumeRole::Secondary);
        let local_degraded = if no_local_daemon {
            None
        } else {
            self.local.degraded_reason(role)
        };
        let quorum = local_degraded.is_none();
        let progress = self.local.replay_progress();
        let local_in_sync = quorum && progress.as_ref().is_none_or(ReplayProgress::in_sync);
        let degraded_reason = local_degraded
            .or_else(|| peers.iter().find_map(|peer| peer.degraded_reason.clone()))
            .or_else(|| no_local_daemon.then(|| "no local rbd-mirror daemon".into()));
        ReplicationHealth {
            role,
            local_disk: MirrorSite::disk(role, local_in_sync),
            quorum,
            // A receiving site can report its own replay without peer_sites.
            in_sync: local_in_sync
                && (role == VolumeRole::Secondary || !peers.is_empty())
                && peers.iter().all(|peer| peer.in_sync),
            lag_bytes: progress.as_ref().and_then(ReplayProgress::lag_bytes),
            peers,
            degraded_reason,
        }
    }
}
