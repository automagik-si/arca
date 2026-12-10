//! Per-NVMe LVM thin volumes with synchronous DRBD replication.

mod config;
pub mod netlink;
mod placement;

use std::{
    collections::BTreeMap,
    fs::{self, File},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
};

pub use config::{
    DrbdFenceHandlers, DrbdLvmConfig, DrbdNodeSpec, DrbdVolumeBinding, NvmeThinPool, valid_lv_name,
};

use config::{PoolRegistry, Registry, RegistryEntry, resource_name};
use netlink::{ConnectionInfo, DrbdClient, DrbdCommand, DrbdReply, NetlinkTransport, PeerInfo};

use crate::{
    BackendKind, CommandRunner, DiskState, LeaseAuthority, NodeId, PeerSyncStatus,
    ReplicationHealth, SignedLease, SnapshotName, StorageBackend, StorageError, VolumeHandle,
    VolumeId, VolumeRole, VolumeSpec,
    persistence::{DurableFile, atomic_write},
    runner::checked,
    types::with_rollback,
};

pub trait PeerFenceHook: Send + Sync {
    /// Isolate the old primary's storage access and return only after confirming
    /// the fence. The isolation must remain effective through the lease window.
    fn fence_node(
        &self,
        id: &VolumeId,
        dead_node: &NodeId,
        lease: &SignedLease,
    ) -> Result<(), StorageError>;
}

pub struct DrbdLvmBackend {
    config: DrbdLvmConfig,
    local: usize,
    registry: DurableFile,
    /// Hot-added thin pools. Readers take it inside the registry lock, so a
    /// binding never names a pool they cannot see.
    pools: DurableFile,
    authority: LeaseAuthority,
    runner: Arc<dyn CommandRunner>,
    drbd: DrbdClient,
    fence: Arc<dyn PeerFenceHook>,
    mutations: Mutex<()>,
}

impl DrbdLvmBackend {
    /// Allocation ranges and resource directories are reserved for this backend.
    /// Provision replicas in the same order with the same ranges and pool names,
    /// so each host renders the same binding and network endpoints.
    ///
    /// Unhinted volumes go to the local thin pool with the most free space, which
    /// can differ between hosts: create the volume unhinted on one data node, then
    /// pass its binding's `vg/thin_pool` as the hint on the other replicas.
    pub fn new(
        mut config: DrbdLvmConfig,
        authority: LeaseAuthority,
        runner: Arc<dyn CommandRunner>,
        transport: Arc<dyn NetlinkTransport>,
        fence: Arc<dyn PeerFenceHook>,
    ) -> Result<Self, StorageError> {
        let local = config.validate(authority.this_node_id())?;
        let registry = DurableFile::open::<Registry>(&config.state_dir, "drbd-volumes.json")?;
        let pools = DurableFile::open::<PoolRegistry>(&config.state_dir, "drbd-pools.json")?;
        registry.with_lock(|file| {
            let effective =
                pools.with_lock(|pools| config.effective_pools(&pools.read::<PoolRegistry>()?))?;
            config.validate_registry(&effective, &file.read()?)
        })?;
        fs::create_dir_all(&config.res_dir)?;
        config.res_dir = fs::canonicalize(&config.res_dir)?;
        if !config
            .res_dir
            .to_str()
            .is_some_and(|path| path.len() <= 4000 && !path.chars().any(char::is_control))
        {
            return Err(StorageError::InvalidInput("DRBD configuration directory"));
        }
        Ok(Self {
            config,
            local,
            registry,
            pools,
            authority,
            runner,
            drbd: DrbdClient::new(transport),
            fence,
            mutations: Mutex::new(()),
        })
    }

    pub fn volume_binding(&self, id: &VolumeId) -> Result<DrbdVolumeBinding, StorageError> {
        self.registry.with_lock(|file| {
            let mut registry: Registry = file.read()?;
            self.validate_registry(&registry)?;
            Ok(ready_binding(&mut registry, id)?.clone())
        })
    }

    /// Configured thin pools followed by hot-added ones, in the order added.
    pub fn thin_pools(&self) -> Result<Vec<NvmeThinPool>, StorageError> {
        self.pools
            .with_lock(|file| self.config.effective_pools(&file.read::<PoolRegistry>()?))
    }

    /// Registers another per-NVMe thin pool without a restart. Existing bindings
    /// keep their pool. The volume group must be new to this backend, and a data
    /// node must report `vg/thin_pool` as an LVM thin pool before it is recorded.
    /// A diskless node has no local pools, so it records the pool unchecked.
    /// Add the pool on every replica before hinting volumes onto it.
    pub fn add_thin_pool(&self, pool: NvmeThinPool) -> Result<(), StorageError> {
        if !pool.valid() {
            return Err(StorageError::InvalidInput("per-NVMe LVM thin pool"));
        }
        let _guard = self.lock()?;
        self.pools.with_lock(|file| {
            let mut added: PoolRegistry = file.read()?;
            if self
                .config
                .effective_pools(&added)?
                .iter()
                .any(|known| known.vg == pool.vg)
            {
                return Err(StorageError::InvalidInput(
                    "LVM volume group already has a registered thin pool",
                ));
            }
            if !self.local().diskless_tiebreaker {
                placement::free_bytes(self.runner.as_ref(), std::slice::from_ref(&pool))?;
            }
            added.push(pool);
            file.write(&added)
        })
    }

    /// Checks bindings against configured and hot-added pools. Call it inside
    /// the registry lock; it returns the pools it checked against.
    fn validate_registry(&self, registry: &Registry) -> Result<Vec<NvmeThinPool>, StorageError> {
        let pools = self.thin_pools()?;
        self.config.validate_registry(&pools, registry)?;
        Ok(pools)
    }

    fn lock(&self) -> Result<MutexGuard<'_, ()>, StorageError> {
        self.mutations
            .lock()
            .map_err(|_| StorageError::Persistence("DRBD operation lock poisoned"))
    }

    fn local(&self) -> &DrbdNodeSpec {
        &self.config.nodes[self.local]
    }

    fn drbdadm(&self, path: &Path, args: &[&str]) -> Result<(), StorageError> {
        let path = path
            .to_str()
            .ok_or(StorageError::InvalidInput("DRBD resource path"))?;
        let argv = [&["-c", path], args].concat();
        checked(self.runner.as_ref(), "drbdadm", &argv).map(|_| ())
    }

    fn health(
        &self,
        resource: &str,
        binding: &DrbdVolumeBinding,
    ) -> Result<LiveHealth, StorageError> {
        let family = self.drbd.family()?;
        let mut local = None;
        let mut disk = None;
        let mut connections = BTreeMap::new();
        let mut devices = BTreeMap::new();
        for command in [
            DrbdCommand::GetResources,
            DrbdCommand::GetDevices,
            DrbdCommand::GetConnections,
            DrbdCommand::GetPeerDevices,
        ] {
            for bytes in self.drbd.dump(family, command, resource)? {
                let reply = DrbdReply::parse(&bytes, command)?;
                let context = reply.context()?;
                if context.resource != resource {
                    continue;
                }
                let this_device = || context.volume == Some(0) && reply.minor == binding.minor;
                match command {
                    DrbdCommand::GetResources => {
                        if local.replace(reply.resource_info()?).is_some() {
                            return Err(StorageError::NetlinkProtocol(
                                "duplicate DRBD resource state",
                            ));
                        }
                    }
                    DrbdCommand::GetDevices if this_device() => {
                        if disk.replace(reply.device_info()?).is_some() {
                            return Err(StorageError::NetlinkProtocol(
                                "duplicate DRBD device state",
                            ));
                        }
                    }
                    DrbdCommand::GetConnections => {
                        insert_peer(&mut connections, context.peer, reply.connection_info()?)?
                    }
                    DrbdCommand::GetPeerDevices if this_device() => {
                        insert_peer(&mut devices, context.peer, reply.peer_info()?)?
                    }
                    _ => {}
                }
            }
        }
        let local = local.ok_or(StorageError::NetlinkProtocol("missing DRBD resource state"))?;
        let disk = disk.ok_or(StorageError::NetlinkProtocol(
            "missing DRBD local volume state",
        ))?;
        let peers: Vec<_> = self
            .config
            .nodes
            .iter()
            .filter(|node| node.drbd_node_id != self.local().drbd_node_id)
            .map(|node| {
                peer_health(
                    node,
                    connections.get(&node.drbd_node_id),
                    devices.get(&node.drbd_node_id),
                )
            })
            .collect();
        let data_peers: Vec<_> = peers
            .iter()
            .filter(|peer| !peer.diskless_tiebreaker)
            .collect();
        let lag_bytes = data_peers.iter().try_fold(0, |largest, peer| {
            peer.lag_bytes.map(|lag| largest.max(lag))
        });
        let in_sync = disk.quorum
            && !local.suspended
            && disk.disk == DiskState::UpToDate
            && data_peers.iter().all(|peer| peer.in_sync);
        let degraded_reason = if !disk.quorum {
            Some("DRBD device has lost quorum".into())
        } else if local.suspended {
            Some("DRBD resource is suspended".into())
        } else if !self.local().diskless_tiebreaker && disk.disk != DiskState::UpToDate {
            Some(format!("DRBD local disk is {:?}", disk.disk))
        } else {
            peers.iter().find_map(|peer| peer.degraded_reason.clone())
        };
        Ok(LiveHealth {
            family,
            suspended: local.suspended,
            diskless: disk.diskless,
            fresh_data_peers: self
                .config
                .nodes
                .iter()
                .filter(|node| {
                    !node.diskless_tiebreaker && node.drbd_node_id != self.local().drbd_node_id
                })
                .all(|node| {
                    connections
                        .get(&node.drbd_node_id)
                        .is_some_and(|state| state.connected && state.role == VolumeRole::Secondary)
                        && devices.get(&node.drbd_node_id).is_some_and(|state| {
                            !state.diskless
                                && state.established
                                && state.disk == DiskState::Inconsistent
                        })
                }),
            health: ReplicationHealth {
                role: local.role,
                local_disk: disk.disk,
                quorum: disk.quorum,
                in_sync,
                lag_bytes,
                peers,
                degraded_reason,
            },
        })
    }
}

impl StorageBackend for DrbdLvmBackend {
    fn create_volume(
        &self,
        id: &VolumeId,
        spec: &VolumeSpec,
    ) -> Result<VolumeHandle, StorageError> {
        spec.validate()?;
        let _guard = self.lock()?;
        self.registry.with_lock(|file| {
            let mut registry: Registry = file.read()?;
            let pools = self.validate_registry(&registry)?;
            if let Some(entry) = registry.get(id) {
                return Err(if entry.ready {
                    StorageError::VolumeAlreadyExists(id.clone())
                } else {
                    StorageError::ProvisioningIncomplete(id.clone())
                });
            }

            let capacity = (!self.local().diskless_tiebreaker).then_some(self.runner.as_ref());
            let binding = self.config.allocate(&registry, id, || {
                placement::choose_pool(&pools, spec, capacity)
            })?;
            let resource = resource_name(id);
            let path = self.config.res_dir.join(format!("{resource}.res"));
            match fs::symlink_metadata(&path) {
                Ok(_) => return Err(StorageError::VolumeAlreadyExists(id.clone())),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
            registry.insert(
                id.clone(),
                RegistryEntry {
                    binding: binding.clone(),
                    ready: false,
                },
            );
            file.write(&registry)?;

            let mut lv_created = false;
            let mut config_created = false;
            let mut up_attempted = false;
            let mut uncertain_lv = false;
            let lv_path = format!("{}/{}", binding.vg, binding.lv);
            let provision = (|| {
                if !self.local().diskless_tiebreaker {
                    let pool = format!("{}/{}", binding.vg, binding.thin_pool);
                    let size = format!("{}B", spec.size_bytes);
                    let create = checked(
                        self.runner.as_ref(),
                        "lvcreate",
                        &["-V", &size, "-T", &pool, "-n", &binding.lv],
                    );
                    uncertain_lv = create
                        .as_ref()
                        .is_err_and(|error| !matches!(error, StorageError::CommandFailed { .. }));
                    create?;
                    lv_created = true;
                }
                atomic_write(
                    &path,
                    self.config.render(&resource, &binding).as_bytes(),
                    Some(&mut config_created),
                )?;
                if lv_created {
                    self.drbdadm(&path, &["create-md", "--force", &resource])?;
                }
                up_attempted = true;
                self.drbdadm(&path, &["up", &resource])?;
                Ok(())
            })();
            let publish = provision.and_then(|()| {
                registry.get_mut(id).expect("reserved binding").ready = true;
                file.write(&registry)
            });
            if let Err(error) = publish {
                let cleanup = (|| {
                    if uncertain_lv {
                        return Err(StorageError::ProvisioningIncomplete(id.clone()));
                    }
                    let entry = registry.get_mut(id).expect("reserved binding");
                    if entry.ready {
                        // A failed directory sync can leave the ready record installed.
                        // Restore the pending marker before tearing down its resource.
                        entry.ready = false;
                        file.write(&registry)?;
                    }
                    if up_attempted {
                        self.drbdadm(&path, &["down", &resource])?;
                    }
                    if config_created {
                        fs::remove_file(&path)?;
                        File::open(&self.config.res_dir)?.sync_all()?;
                    }
                    if lv_created {
                        checked(self.runner.as_ref(), "lvremove", &["-f", &lv_path])?;
                    }
                    registry.remove(id);
                    file.write(&registry)
                })();
                return Err(with_rollback(error, cleanup));
            }
            Ok(VolumeHandle {
                volume_id: id.clone(),
                backend: BackendKind::DrbdLvm,
                locator: format!("/dev/drbd{}", binding.minor),
                size_bytes: spec.size_bytes,
            })
        })
    }

    fn attach_primary(&self, id: &VolumeId, lease: &SignedLease) -> Result<PathBuf, StorageError> {
        let _guard = self.lock()?;
        if self.local().diskless_tiebreaker {
            return Err(StorageError::DisklessNode);
        }
        self.registry.with_lock(|file| {
            let mut registry: Registry = file.read()?;
            self.validate_registry(&registry)?;
            let mut binding = ready_binding(&mut registry, id)?;
            let resource = resource_name(id);
            let mut live = self.health(&resource, binding)?;
            let bootstrap = !binding.initialized
                && live.health.local_disk == DiskState::Inconsistent
                && lease.fence_target_node_id.is_none()
                && {
                    let state = self.authority.epoch_state(id)?;
                    state.is_bootstrap_epoch(lease.epoch)
                        || binding.bootstrap_pending && state.is_consecutive_self_epoch(lease.epoch)
                };
            live.check_promotion(bootstrap)?;
            if bootstrap && !binding.bootstrap_pending {
                // Record the attempt before authorization can consume the epoch.
                binding.bootstrap_pending = true;
                file.write(&registry)?;
                binding = ready_binding(&mut registry, id)?;
            }
            self.authority.authorize_promote(id, lease)?;

            live = self.health(&resource, binding)?;
            if bootstrap && live.health.local_disk != DiskState::UpToDate {
                live.check_promotion(true)?;
                self.authority.check_time(lease)?;
                // A retry can clear the bitmap only while every data replica
                // is still fresh and Inconsistent.
                self.drbdadm(
                    &self.config.res_dir.join(format!("{resource}.res")),
                    &[
                        "new-current-uuid",
                        "--clear-bitmap",
                        &format!("{resource}/0"),
                    ],
                )?;
                live = self.health(&resource, binding)?;
            }
            live.check_promotion(false)?;
            self.authority.check_time(lease)?;
            self.drbd
                .configure(live.family, DrbdCommand::Primary, &resource, None)?;
            let path = PathBuf::from(format!("/dev/drbd{}", binding.minor));
            if !binding.initialized {
                binding.bootstrap_pending = false;
                binding.initialized = true;
                file.write(&registry)?;
            }
            Ok(path)
        })
    }

    fn demote_secondary(&self, id: &VolumeId) -> Result<(), StorageError> {
        let _guard = self.lock()?;
        self.volume_binding(id)?;
        let family = self.drbd.family()?;
        self.drbd
            .configure(family, DrbdCommand::Secondary, &resource_name(id), None)
    }

    fn fence_peer(
        &self,
        id: &VolumeId,
        dead_node: &NodeId,
        lease: &SignedLease,
    ) -> Result<(), StorageError> {
        let _guard = self.lock()?;
        let epoch = self.authority.verify_fence_lease(id, dead_node, lease)?;
        let peer = self
            .config
            .nodes
            .iter()
            .find(|node| &node.node_id == dead_node)
            .ok_or_else(|| StorageError::UnknownPeer(dead_node.clone()))?;
        self.volume_binding(id)?;
        let family = self.drbd.family()?;
        self.authority.check_time(lease)?;
        self.fence.fence_node(id, dead_node, lease)?;
        self.authority.check_time(lease)?;
        self.drbd.configure(
            family,
            DrbdCommand::Disconnect,
            &resource_name(id),
            Some(peer.drbd_node_id),
        )?;
        self.authority.check_time(lease)?;
        self.authority.record_fence(id, epoch, dead_node)
    }

    fn snapshot_create(&self, id: &VolumeId, snap: &str) -> Result<(), StorageError> {
        let _guard = self.lock()?;
        if self.local().diskless_tiebreaker {
            return Err(StorageError::DisklessNode);
        }
        let snap = SnapshotName::new(snap)?;
        let binding = self.volume_binding(id)?;
        let name = format!("{}_snap_{}", binding.lv, snap.as_str());
        if !valid_lv_name(&name, 127) {
            return Err(StorageError::InvalidInput("LVM snapshot LV name"));
        }
        let origin = format!("{}/{}", binding.vg, binding.lv);
        checked(
            self.runner.as_ref(),
            "lvcreate",
            &["-s", "-p", "r", "-n", &name, &origin],
        )?;
        Ok(())
    }

    fn sync_status(&self, id: &VolumeId) -> Result<ReplicationHealth, StorageError> {
        let binding = self.volume_binding(id)?;
        Ok(self.health(&resource_name(id), &binding)?.health)
    }
}

struct LiveHealth {
    family: u16,
    suspended: bool,
    diskless: bool,
    fresh_data_peers: bool,
    health: ReplicationHealth,
}

impl LiveHealth {
    fn check_promotion(&self, bootstrap: bool) -> Result<(), StorageError> {
        if self.diskless {
            return Err(StorageError::DisklessNode);
        }
        if !self.health.quorum {
            return Err(StorageError::QuorumLost);
        }
        let disk = self.health.local_disk;
        if !(disk == DiskState::UpToDate
            || bootstrap
                && disk == DiskState::Inconsistent
                && self.health.role == VolumeRole::Secondary
                && self.fresh_data_peers)
        {
            return Err(StorageError::DiskNotUpToDate(disk));
        }
        if self.suspended {
            return Err(StorageError::PromotionSuspended);
        }
        Ok(())
    }
}

fn ready_binding<'a>(
    registry: &'a mut Registry,
    id: &VolumeId,
) -> Result<&'a mut DrbdVolumeBinding, StorageError> {
    let entry = registry
        .get_mut(id)
        .ok_or_else(|| StorageError::UnknownVolume(id.clone()))?;
    if !entry.ready {
        return Err(StorageError::ProvisioningIncomplete(id.clone()));
    }
    Ok(&mut entry.binding)
}

fn insert_peer<T>(
    peers: &mut BTreeMap<u32, T>,
    peer: Option<u32>,
    value: T,
) -> Result<(), StorageError> {
    let peer = peer
        .filter(|peer| *peer <= 31)
        .ok_or(StorageError::NetlinkProtocol("invalid DRBD peer node ID"))?;
    if peers.insert(peer, value).is_some() {
        return Err(StorageError::NetlinkProtocol("duplicate DRBD peer state"));
    }
    Ok(())
}

fn peer_health(
    node: &DrbdNodeSpec,
    connection: Option<&ConnectionInfo>,
    device: Option<&PeerInfo>,
) -> PeerSyncStatus {
    let connected = connection.is_some_and(|state| state.connected);
    let disk = device.map_or(DiskState::Unknown, |state| state.disk);
    let lag_bytes = device.and_then(|state| state.lag_bytes);
    let in_sync = connected
        && device.is_some_and(|state| {
            state.established
                && if node.diskless_tiebreaker {
                    state.diskless && disk == DiskState::Diskless
                } else {
                    !state.diskless
                        && disk == DiskState::UpToDate
                        && lag_bytes.is_none_or(|lag| lag == 0)
                }
        });
    let degraded_reason = if !connected {
        Some("DRBD peer is disconnected".to_string())
    } else if !in_sync {
        Some("DRBD peer is not synchronized".to_string())
    } else {
        None
    };
    PeerSyncStatus {
        peer_id: node.node_id.to_string(),
        role: connection.map_or(VolumeRole::Unknown, |state| state.role),
        disk,
        connected,
        in_sync,
        diskless_tiebreaker: node.diskless_tiebreaker,
        lag_bytes,
        last_update: None,
        degraded_reason,
    }
}

#[cfg(test)]
mod tests;
