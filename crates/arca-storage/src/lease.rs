use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use crate::{NodeId, SignedLease, StorageError, VolumeId, persistence::DurableFile};

pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

#[derive(Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(u64::MAX, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            })
    }
}

#[derive(Default)]
pub struct FakeClock(AtomicU64);

impl FakeClock {
    pub fn new(now_ms: u64) -> Self {
        Self(AtomicU64::new(now_ms))
    }

    pub fn set(&self, now_ms: u64) {
        self.0.store(now_ms, Ordering::Relaxed);
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Clone, Default, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochState {
    pub last_observed_epoch: u64,
    #[serde(default)]
    pub last_self_authorized_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rebootstrap_epoch: Option<u64>,
    pub fenced_peers: BTreeMap<u64, BTreeSet<String>>,
}

impl EpochState {
    pub(crate) fn is_bootstrap_epoch(&self, epoch: u64) -> bool {
        self.last_observed_epoch == 0 && (epoch == 1 || self.rebootstrap_epoch == Some(epoch))
    }

    pub(crate) fn is_consecutive_self_epoch(&self, epoch: u64) -> bool {
        // The witness advances the epoch once per claim. A gap leaves the
        // intervening holders unknown to this node.
        self.last_observed_epoch > 0
            && self.last_self_authorized_epoch == Some(self.last_observed_epoch)
            && self.last_observed_epoch.checked_add(1) == Some(epoch)
    }
}

type EpochLedger = BTreeMap<VolumeId, EpochState>;
type EpochUpdate<'a> = dyn FnMut(&mut EpochState) -> Result<(), StorageError> + 'a;

pub trait EpochStore: Send + Sync {
    fn read(&self, id: &VolumeId) -> Result<EpochState, StorageError>;

    /// Run the callback once with exclusive access. Commit its changes durably
    /// before returning success, and discard its changes on callback error.
    fn update(&self, id: &VolumeId, operation: &mut EpochUpdate<'_>) -> Result<(), StorageError>;
}

#[derive(Default)]
pub struct MemoryEpochStore(Mutex<EpochLedger>);

impl EpochStore for MemoryEpochStore {
    fn read(&self, id: &VolumeId) -> Result<EpochState, StorageError> {
        let ledger = self
            .0
            .lock()
            .map_err(|_| StorageError::Persistence("epoch lock poisoned"))?;
        Ok(ledger.get(id).cloned().unwrap_or_default())
    }

    fn update(&self, id: &VolumeId, operation: &mut EpochUpdate<'_>) -> Result<(), StorageError> {
        let mut ledger = self
            .0
            .lock()
            .map_err(|_| StorageError::Persistence("epoch lock poisoned"))?;
        let mut state = ledger.get(id).cloned().unwrap_or_default();
        operation(&mut state)?;
        ledger.insert(id.clone(), state);
        Ok(())
    }
}

pub struct FileEpochStore(DurableFile);

impl FileEpochStore {
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, StorageError> {
        Ok(Self(DurableFile::open::<EpochLedger>(
            directory.as_ref(),
            "epochs.json",
        )?))
    }
}

impl EpochStore for FileEpochStore {
    fn read(&self, id: &VolumeId) -> Result<EpochState, StorageError> {
        self.0.with_lock(|file| {
            let ledger: EpochLedger = file.read()?;
            Ok(ledger.get(id).cloned().unwrap_or_default())
        })
    }

    fn update(&self, id: &VolumeId, operation: &mut EpochUpdate<'_>) -> Result<(), StorageError> {
        self.0.with_lock(|file| {
            let mut ledger: EpochLedger = file.read()?;
            operation(ledger.entry(id.clone()).or_default())?;
            file.write(&ledger)
        })
    }
}

#[derive(Clone)]
pub struct LeaseAuthority {
    witness_node_id: NodeId,
    cluster_id: String,
    this_node_id: NodeId,
    resource_prefix: String,
    clock: Arc<dyn Clock>,
    store: Arc<dyn EpochStore>,
}

impl LeaseAuthority {
    pub fn new(
        witness_node_id: NodeId,
        cluster_id: impl Into<String>,
        this_node_id: NodeId,
        resource_prefix: impl Into<String>,
        clock: Arc<dyn Clock>,
        store: Arc<dyn EpochStore>,
    ) -> Result<Self, StorageError> {
        let cluster_id = cluster_id.into();
        let resource_prefix = resource_prefix.into();
        if !valid_resource(&cluster_id)
            || !valid_resource(&resource_prefix)
            || witness_node_id == this_node_id
        {
            return Err(StorageError::InvalidInput("lease authority configuration"));
        }
        Ok(Self {
            witness_node_id,
            cluster_id,
            this_node_id,
            resource_prefix,
            clock,
            store,
        })
    }

    pub fn this_node_id(&self) -> &NodeId {
        &self.this_node_id
    }

    pub fn resource_id(&self, id: &VolumeId) -> Result<String, StorageError> {
        let resource = format!("{}:{id}", self.resource_prefix);
        if !valid_resource(&resource) {
            return Err(StorageError::InvalidInput("witness resource ID"));
        }
        Ok(resource)
    }

    pub fn verify_fence_lease(
        &self,
        id: &VolumeId,
        dead_node: &NodeId,
        lease: &SignedLease,
    ) -> Result<u64, StorageError> {
        self.verify_claims(id, lease)?;
        self.validate_fence_target(dead_node)?;
        if lease.fence_target_node_id.as_deref() != Some(dead_node.as_str()) {
            return Err(StorageError::WrongFenceTarget);
        }
        let state = self.store.read(id)?;
        self.check_time(lease)?;
        check_epoch(&state, lease.epoch)?;
        Ok(lease.epoch)
    }

    /// The caller must have confirmed physical isolation before recording it.
    pub(crate) fn record_fence(
        &self,
        id: &VolumeId,
        epoch: u64,
        dead_node: &NodeId,
    ) -> Result<(), StorageError> {
        self.validate_fence_target(dead_node)?;
        self.store.update(id, &mut |state| {
            check_epoch(state, epoch)?;
            state
                .fenced_peers
                .entry(epoch)
                .or_default()
                .insert(dead_node.to_string());
            Ok(())
        })
    }

    pub(crate) fn epoch_state(&self, id: &VolumeId) -> Result<EpochState, StorageError> {
        self.store.read(id)
    }

    /// Permit a later initial promotion after the epoch-1 lease was lost before
    /// this ledger could authorize it. The caller must read the active epoch
    /// from the authenticated witness and supply an independent fence check
    /// that confirms all other possible writers stay isolated for this lease.
    /// This only records permission for the supplied epoch. The backend still
    /// checks disk health and authorizes promotion separately.
    pub fn prepare_rebootstrap(
        &self,
        id: &VolumeId,
        lease: &SignedLease,
        verified_witness_epoch: u64,
        confirm_fence: impl FnOnce() -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        self.verify_claims(id, lease)?;
        self.check_time(lease)?;
        if lease.epoch <= 1
            || lease.epoch != verified_witness_epoch
            || lease.fence_target_node_id.is_some()
        {
            return Err(StorageError::InvalidInput(
                "re-bootstrap requires the current self-held witness epoch after epoch 1",
            ));
        }
        let check_uninitialized = |state: &EpochState| {
            if state.last_observed_epoch != 0 {
                return Err(StorageError::InvalidInput(
                    "re-bootstrap requires an uninitialized epoch ledger",
                ));
            }
            if let Some(epoch) = state.rebootstrap_epoch
                && epoch > lease.epoch
            {
                return Err(StorageError::StaleEpoch {
                    epoch: lease.epoch,
                    last_observed_epoch: epoch,
                });
            }
            Ok(())
        };
        check_uninitialized(&self.store.read(id)?)?;
        confirm_fence()?;
        self.store.update(id, &mut |state| {
            check_uninitialized(state)?;
            self.check_time(lease)?;
            state.rebootstrap_epoch = Some(lease.epoch);
            Ok(())
        })
    }

    pub fn authorize_promote(
        &self,
        id: &VolumeId,
        lease: &SignedLease,
    ) -> Result<u64, StorageError> {
        self.verify_claims(id, lease)?;
        self.store.update(id, &mut |state| {
            self.check_time(lease)?;
            check_epoch(state, lease.epoch)?;
            match &lease.fence_target_node_id {
                Some(target) => {
                    if !state
                        .fenced_peers
                        .get(&lease.epoch)
                        .is_some_and(|peers| peers.contains(target))
                    {
                        return Err(StorageError::FenceRequired {
                            epoch: lease.epoch,
                            target: target.clone(),
                        });
                    }
                }
                None if state.is_bootstrap_epoch(lease.epoch)
                    || state.is_consecutive_self_epoch(lease.epoch) => {}
                None => return Err(StorageError::FenceTargetRequired),
            }
            state.last_observed_epoch = lease.epoch;
            state.last_self_authorized_epoch = Some(lease.epoch);
            state.rebootstrap_epoch = None;
            state.fenced_peers.retain(|epoch, _| *epoch > lease.epoch);
            Ok(())
        })?;
        Ok(lease.epoch)
    }

    fn verify_claims(&self, id: &VolumeId, lease: &SignedLease) -> Result<(), StorageError> {
        arca_witness::verify_lease(self.witness_node_id.as_str(), lease)
            .map_err(StorageError::LeaseVerification)?;
        if lease.cluster_id != self.cluster_id {
            return Err(StorageError::WrongCluster);
        }
        if lease.resource_id != self.resource_id(id)? {
            return Err(StorageError::WrongResource);
        }
        if lease.holder_node_id != self.this_node_id.as_str() {
            return Err(StorageError::WrongHolder);
        }
        Ok(())
    }

    pub(crate) fn check_time(&self, lease: &SignedLease) -> Result<(), StorageError> {
        let expires = lease
            .issued_at_ms
            .checked_add(lease.ttl_ms)
            .ok_or(StorageError::LeaseTimeOverflow)?;
        let now = self.clock.now_ms();
        if now < lease.issued_at_ms {
            return Err(StorageError::LeaseNotYetValid);
        }
        if now >= expires {
            return Err(StorageError::LeaseExpired);
        }
        Ok(())
    }

    fn validate_fence_target(&self, dead_node: &NodeId) -> Result<(), StorageError> {
        if dead_node == &self.this_node_id || dead_node == &self.witness_node_id {
            return Err(StorageError::WrongFenceTarget);
        }
        Ok(())
    }
}

fn check_epoch(state: &EpochState, epoch: u64) -> Result<(), StorageError> {
    if let Some(prepared) = state.rebootstrap_epoch
        && epoch < prepared
    {
        return Err(StorageError::StaleEpoch {
            epoch,
            last_observed_epoch: prepared,
        });
    }
    if epoch <= state.last_observed_epoch {
        return Err(StorageError::StaleEpoch {
            epoch,
            last_observed_epoch: state.last_observed_epoch,
        });
    }
    Ok(())
}

fn valid_resource(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
}
