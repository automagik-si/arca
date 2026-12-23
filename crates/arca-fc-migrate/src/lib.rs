//! Planned Firecracker migration and storage-independent volume moves.
#![forbid(unsafe_code)]

pub mod cluster_move;
pub mod cold;
pub mod delta;
pub mod handover;
pub mod host;
pub mod hot_snapshot;
pub mod live;
pub mod lz4;
pub mod transport;
pub mod v2_core;
pub use arca_uffd as uffd;

/// Final acknowledgment status for a target known to be serving.
#[derive(Debug, PartialEq, Eq)]
pub enum ServingStatus {
    Acknowledged,
    ServingUnacknowledged { cause: String },
}

/// Obtain a current witness-signed lease at switchover or rollback. A lease
/// acquired before pre-copy can expire while data is still in flight.
pub trait MigrationLease: Sync {
    fn current(&self) -> Result<arca_storage::SignedLease, String>;
}

impl<F> MigrationLease for F
where
    F: Fn() -> Result<arca_storage::SignedLease, String> + Sync,
{
    fn current(&self) -> Result<arca_storage::SignedLease, String> {
        self()
    }
}
