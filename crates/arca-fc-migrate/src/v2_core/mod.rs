//! Pure transitions for one authenticated migration attempt.
//!
//! Callers supply trusted attempt identities and exclusive source ownership.
//! Stores must make successful writes durable before returning. A failed write
//! must have no effect. Indeterminate persistence requires external recovery,
//! never an ordinary failed CAS followed by rollback.
#![forbid(unsafe_code)]

pub mod cert;
pub mod source;
pub mod target;

pub use cert::*;
pub use source::*;
pub use target::*;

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
    Uncertain,
    RollbackFailed(VmError),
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
