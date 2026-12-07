//! Planned Firecracker migration and storage-independent volume moves.
#![deny(unsafe_code)]

pub mod cluster_move;
pub mod delta;
pub mod live;
pub mod lz4;
pub mod transport;
pub mod uffd;
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod uffd_sys;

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
