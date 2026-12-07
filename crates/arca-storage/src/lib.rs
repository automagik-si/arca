//! Witness-fenced block storage for Arca workspaces.
#![forbid(unsafe_code)]

mod ceph;
pub mod drbd;
mod lease;
mod persistence;
mod runner;
mod types;

use std::path::PathBuf;

pub use arca_witness::SignedLease;
pub use ceph::{CephRbdBackend, CephRbdConfig};
pub use drbd::{
    DrbdFenceHandlers, DrbdLvmBackend, DrbdLvmConfig, DrbdNodeSpec, DrbdVolumeBinding,
    NvmeThinPool, PeerFenceHook,
};
pub use lease::{
    Clock, EpochState, EpochStore, FakeClock, FileEpochStore, LeaseAuthority, MemoryEpochStore,
    SystemClock,
};
pub use runner::{CommandOutput, CommandRunner, OsCommandRunner};
pub use types::*;

pub trait StorageBackend: Send + Sync {
    fn create_volume(&self, id: &VolumeId, spec: &VolumeSpec)
    -> Result<VolumeHandle, StorageError>;
    fn attach_primary(&self, id: &VolumeId, lease: &SignedLease) -> Result<PathBuf, StorageError>;
    fn demote_secondary(&self, id: &VolumeId) -> Result<(), StorageError>;
    fn fence_peer(
        &self,
        id: &VolumeId,
        dead_node: &NodeId,
        lease: &SignedLease,
    ) -> Result<(), StorageError>;
    fn snapshot_create(&self, id: &VolumeId, snap: &str) -> Result<(), StorageError>;
    fn sync_status(&self, id: &VolumeId) -> Result<ReplicationHealth, StorageError>;
}

#[cfg(test)]
mod tests;
