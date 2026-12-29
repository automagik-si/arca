//! Pure transitions for one authenticated migration attempt.
//!
//! Callers supply trusted attempt identities and exclusive source ownership.
//! Stores must make successful writes durable before returning. A write with unknown
//! durability must report Indeterminate and the store must recover durable
//! state before accepting subsequent operations.
#![forbid(unsafe_code)]

pub mod cert;
pub mod source;
pub mod target;
pub mod trial;

pub use cert::*;
pub use source::*;
pub use target::*;
pub use trial::*;

/// Maximum lifetime of an activation issued by either peer, in seconds.
pub const MAX_ACTIVATE_WINDOW_S: u64 = 300;

/// This protocol did not exist before 2026-12-01, so an earlier clock was never set.
pub const EARLIEST_UNIX_S: u64 = 1_796_083_200;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthError {
    SigningFailed,
    InvalidSignature,
    WrongKind,
    WrongTuple,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreError {
    Conflict,
    /// The write may have taken effect. Never undo VM exclusion on this error.
    Indeterminate,
    Unavailable,
    /// Unknown or legacy data must never be decoded as an empty store.
    UnrecognizedState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VmError {
    Unavailable,
    UnexpectedState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreError {
    Auth(AuthError),
    Store(StoreError),
    Vm(VmError),
    UnrecognizedState,
    InvalidTransition,
    Busy,
    Fenced,
    Expired,
    ImplausibleClock,
    /// Activation is durable, but no Activate certificate was issued.
    ActivatedUnsigned,
    Uncertain,
    RollbackFailed(VmError),
}

impl std::fmt::Display for CoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Auth(AuthError::SigningFailed) => "this host cannot sign with its move key",
            Self::Auth(_) => "the other host's proof is not valid for this move",
            Self::Store(StoreError::Conflict) => "another writer changed the move's record",
            Self::Store(StoreError::Indeterminate) => {
                "the move's record may not have reached the disk"
            }
            Self::Store(_) => "cannot read or write the move's record",
            Self::Vm(_) => "Firecracker did not reach the expected state",
            Self::UnrecognizedState => "the move's record has a form this version does not know",
            Self::InvalidTransition => "the move's record does not allow this step",
            Self::Busy => "another step of this move is still running",
            Self::Fenced => "another move of this workspace is not settled",
            Self::Expired => "the time for the handover is over",
            Self::ImplausibleClock => "this host's clock is too far from its last recorded time",
            Self::ActivatedUnsigned => {
                "the handover began but was not sent; settle the move to resume the guest"
            }
            Self::Uncertain => "the guest's state after the handover is not known",
            Self::RollbackFailed(_) => "the paused guest did not resume",
        })
    }
}

impl From<AuthError> for CoreError {
    fn from(error: AuthError) -> Self {
        Self::Auth(error)
    }
}

impl From<StoreError> for CoreError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::UnrecognizedState => Self::UnrecognizedState,
            other => Self::Store(other),
        }
    }
}

impl From<VmError> for CoreError {
    fn from(error: VmError) -> Self {
        Self::Vm(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VmState {
    Running,
    Paused,
    /// Independently established death. An unreachable VM is an error.
    Stopped,
}

pub trait VmControl {
    fn state(&self) -> Result<VmState, VmError>;
    fn pause(&mut self) -> Result<(), VmError>;
    /// Load with resume_vm=false. Even a partial load must never run.
    fn load_paused(&mut self) -> Result<(), VmError>;
    fn resume(&mut self) -> Result<(), VmError>;
    /// Idempotent, including when a previous stop already succeeded.
    fn stop(&mut self) -> Result<(), VmError>;
}

pub trait Clock {
    fn now_unix_s(&self) -> u64;
}

#[cfg(test)]
mod tests;
