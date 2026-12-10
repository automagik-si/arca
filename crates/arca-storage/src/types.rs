use std::{fmt, io};

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct VolumeId(String);

impl VolumeId {
    pub fn new(id: impl Into<String>) -> Result<Self, StorageError> {
        let id = id.into();
        let lower_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if id.len() <= 63
            && id.bytes().next().is_some_and(lower_alnum)
            && id.bytes().all(|b| lower_alnum(b) || b == b'_' || b == b'-')
        {
            Ok(Self(id))
        } else {
            Err(StorageError::InvalidInput("volume ID"))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for VolumeId {
    type Error = StorageError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<VolumeId> for String {
    fn from(value: VolumeId) -> Self {
        value.0
    }
}

impl fmt::Display for VolumeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct NodeId(String);

impl NodeId {
    pub fn new(id: impl Into<String>) -> Result<Self, StorageError> {
        let id = id.into();
        if id.len() == 64
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            Ok(Self(id))
        } else {
            Err(StorageError::InvalidInput("node ID"))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotName(String);

impl SnapshotName {
    pub fn new(snap: impl Into<String>) -> Result<Self, StorageError> {
        let snap = snap.into();
        if snap.len() <= 63 && valid_identifier(&snap) {
            Ok(Self(snap))
        } else {
            Err(StorageError::InvalidInput("snapshot name"))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub fn valid_identifier(s: &str) -> bool {
    s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && !s.contains("..")
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VolumeSpec {
    pub size_bytes: u64,
    pub pool_hint: Option<String>,
    pub replicated: bool,
}

impl VolumeSpec {
    pub fn validate(&self) -> Result<(), StorageError> {
        if (1_048_576..=(64 << 40)).contains(&self.size_bytes) {
            Ok(())
        } else {
            Err(StorageError::InvalidInput(
                "volume size must be between 1 MiB and 64 TiB",
            ))
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendKind {
    CephRbd,
    DrbdLvm,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VolumeHandle {
    pub volume_id: VolumeId,
    pub backend: BackendKind,
    pub locator: String,
    pub size_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VolumeRole {
    Primary,
    Secondary,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiskState {
    Diskless,
    Attaching,
    Detaching,
    Failed,
    Negotiating,
    Inconsistent,
    Outdated,
    Unknown,
    Consistent,
    UpToDate,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerSyncStatus {
    /// Witness identity for a DRBD peer, or mirror site UUID for Ceph.
    pub peer_id: String,
    pub role: VolumeRole,
    pub disk: DiskState,
    pub connected: bool,
    pub in_sync: bool,
    pub diskless_tiebreaker: bool,
    pub lag_bytes: Option<u64>,
    pub last_update: Option<String>,
    pub degraded_reason: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplicationHealth {
    pub role: VolumeRole,
    pub local_disk: DiskState,
    pub quorum: bool,
    pub in_sync: bool,
    pub lag_bytes: Option<u64>,
    pub peers: Vec<PeerSyncStatus>,
    pub degraded_reason: Option<String>,
}

#[derive(Debug)]
pub enum StorageError {
    InvalidInput(&'static str),
    LeaseVerification(arca_witness::VerifyError),
    LeaseExpired,
    LeaseNotYetValid,
    LeaseTimeOverflow,
    WrongCluster,
    WrongResource,
    WrongHolder,
    StaleEpoch {
        epoch: u64,
        last_observed_epoch: u64,
    },
    FenceRequired {
        epoch: u64,
        target: String,
    },
    FenceTargetRequired,
    WrongFenceTarget,
    UnknownPeer(NodeId),
    FenceUnconfirmed,
    QuorumLost,
    DiskNotUpToDate(DiskState),
    PromotionSuspended,
    DisklessNode,
    UnknownVolume(VolumeId),
    VolumeAlreadyExists(VolumeId),
    AllocationExhausted,
    /// No LVM thin pool has `requested` bytes free; `largest_free` is the best pool.
    InsufficientSpace {
        requested: u64,
        largest_free: u64,
    },
    ProvisioningIncomplete(VolumeId),
    Rollback {
        operation: Box<StorageError>,
        cleanup: Box<StorageError>,
    },
    CommandFailed {
        program: String,
        status_code: i32,
        stderr: String,
    },
    CommandTimeout(String),
    CommandOutputLimit(String),
    InvalidResponse(&'static str),
    Json(serde_json::Error),
    NetlinkProtocol(&'static str),
    NetlinkKernel(i32),
    DrbdTwoPrimaries,
    DrbdPeerNotOutdated,
    DrbdKernel(i32),
    Persistence(&'static str),
    Io(io::Error),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(field) => write!(f, "invalid storage input: {field}"),
            Self::LeaseVerification(err) => write!(f, "witness lease verification failed: {err}"),
            Self::LeaseExpired => f.write_str("witness lease has expired"),
            Self::LeaseNotYetValid => f.write_str("witness lease is not yet valid"),
            Self::LeaseTimeOverflow => f.write_str("witness lease expiry overflows"),
            Self::WrongCluster => f.write_str("witness lease is for another cluster"),
            Self::WrongResource => f.write_str("witness lease is for another resource"),
            Self::WrongHolder => f.write_str("witness lease is held by another node"),
            Self::StaleEpoch {
                epoch,
                last_observed_epoch,
            } => write!(f, "epoch {epoch} does not exceed {last_observed_epoch}"),
            Self::FenceRequired { epoch, target } => {
                write!(f, "peer {target} has not been fenced for epoch {epoch}")
            }
            Self::FenceTargetRequired => f.write_str("witness lease must name a fence target"),
            Self::WrongFenceTarget => {
                f.write_str("witness lease does not authorize fencing that node")
            }
            Self::UnknownPeer(id) => write!(f, "unknown storage peer {id}"),
            Self::FenceUnconfirmed => f.write_str("storage peer fencing could not be confirmed"),
            Self::QuorumLost => f.write_str("DRBD volume does not have quorum"),
            Self::DiskNotUpToDate(state) => write!(f, "DRBD local disk is {state:?}"),
            Self::PromotionSuspended => f.write_str("DRBD resource is suspended"),
            Self::DisklessNode => f.write_str("operation requires a local data disk"),
            Self::UnknownVolume(id) => write!(f, "unknown volume {id}"),
            Self::VolumeAlreadyExists(id) => write!(f, "volume {id} already exists"),
            Self::AllocationExhausted => f.write_str("DRBD minor or port range exhausted"),
            Self::InsufficientSpace {
                requested,
                largest_free,
            } => write!(
                f,
                "no LVM thin pool has {requested} bytes free (largest free: {largest_free} bytes)"
            ),
            Self::ProvisioningIncomplete(id) => {
                write!(f, "volume {id} has an incomplete provisioning record")
            }
            Self::Rollback { operation, cleanup } => {
                write!(f, "{operation}; rollback failed: {cleanup}")
            }
            Self::CommandFailed {
                program,
                status_code,
                stderr,
            } => write!(f, "{program} exited with status {status_code}: {stderr}"),
            Self::CommandTimeout(program) => write!(f, "{program} timed out"),
            Self::CommandOutputLimit(program) => write!(f, "{program} exceeded its output limit"),
            Self::InvalidResponse(reason) => {
                write!(f, "invalid storage command response: {reason}")
            }
            Self::Json(err) => write!(f, "invalid storage JSON: {err}"),
            Self::NetlinkProtocol(reason) => {
                write!(f, "invalid Generic Netlink exchange: {reason}")
            }
            Self::NetlinkKernel(errno) => write!(f, "netlink kernel error {errno}"),
            Self::DrbdTwoPrimaries => f.write_str("DRBD would have two primaries"),
            Self::DrbdPeerNotOutdated => {
                f.write_str("DRBD cannot promote while the peer disk is not outdated")
            }
            Self::DrbdKernel(code) => write!(f, "DRBD kernel return code {code}"),
            Self::Persistence(reason) => write!(f, "storage persistence error: {reason}"),
            Self::Io(err) => write!(f, "storage I/O error: {err}"),
        }
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::LeaseVerification(err) => Some(err),
            Self::Json(err) => Some(err),
            Self::Io(err) => Some(err),
            Self::Rollback { operation, .. } => Some(operation),
            _ => None,
        }
    }
}

impl From<io::Error> for StorageError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<rustix::io::Errno> for StorageError {
    fn from(value: rustix::io::Errno) -> Self {
        Self::Io(value.into())
    }
}

impl From<serde_json::Error> for StorageError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

pub(crate) fn with_rollback(
    error: StorageError,
    cleanup: Result<(), StorageError>,
) -> StorageError {
    match cleanup {
        Ok(()) => error,
        Err(cleanup) => StorageError::Rollback {
            operation: Box::new(error),
            cleanup: Box::new(cleanup),
        },
    }
}
