//! Source transitions require exclusive access to one workspace throughout.
use super::{
    AttemptTuple, AuthError, CertKind, Certificate, CoreError, ProofAuthority, StoreError,
    VmControl, VmError, VmState,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuarantineReason {
    OutcomeUnknown,
    ConflictingEvidence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceMark {
    Activated(AttemptTuple),
    RollbackVerified(AttemptTuple),
    Quarantined {
        tuple: AttemptTuple,
        reason: QuarantineReason,
    },
    Retired(AttemptTuple),
}

impl SourceMark {
    pub fn tuple(&self) -> &AttemptTuple {
        match self {
            Self::Activated(tuple)
            | Self::RollbackVerified(tuple)
            | Self::Quarantined { tuple, .. }
            | Self::Retired(tuple) => tuple,
        }
    }
}

pub trait SourceStore {
    fn load(&self) -> Result<Option<SourceMark>, StoreError>;
    fn cas(
        &mut self,
        expected: Option<&SourceMark>,
        next: Option<SourceMark>,
    ) -> Result<(), StoreError>;
}

pub fn is_disk_deletable(mark: &SourceMark) -> bool {
    matches!(mark, SourceMark::Retired(_))
}

pub fn is_boot_allowed(mark: &Option<SourceMark>) -> bool {
    mark.is_none()
}

fn current(store: &impl SourceStore) -> Result<SourceMark, CoreError> {
    store.load()?.ok_or(CoreError::InvalidTransition)
}

fn resume_running(vm: &mut impl VmControl) -> Result<(), VmError> {
    vm.resume()?;
    if vm.state()? != VmState::Running {
        return Err(VmError::UnexpectedState);
    }
    Ok(())
}

// Disarm before entering CAS: unwinding from a store is not proof that
// persistence failed. Only an explicit no-write error allows rollback.
struct BeforeActivation<'a, V: VmControl> {
    vm: &'a mut V,
    armed: bool,
}

impl<V: VmControl> Drop for BeforeActivation<'_, V> {
    fn drop(&mut self) {
        if self.armed {
            let _ = resume_running(self.vm);
        }
    }
}

/// Verify the target's Ready against the caller's independently bound tuple.
/// Never expose an Activate signature until the durable interlock exists.
pub fn activate_source(
    store: &mut impl SourceStore,
    vm: &mut impl VmControl,
    auth: &impl ProofAuthority,
    tuple: AttemptTuple,
    ready: &Certificate,
) -> Result<Certificate, CoreError> {
    if store.load()?.is_some() {
        return Err(CoreError::InvalidTransition);
    }
    ready.verify(auth, &tuple.target_key, CertKind::Ready, &tuple)?;
    vm.pause()?;
    let mut guard = BeforeActivation { vm, armed: true };
    let paused = match guard.vm.state() {
        Ok(VmState::Paused) => Ok(()),
        Ok(_) => Err(VmError::UnexpectedState),
        Err(error) => Err(error),
    };
    guard.armed = false;
    if let Err(error) = paused {
        resume_running(guard.vm).map_err(CoreError::RollbackFailed)?;
        return Err(error.into());
    }
    if let Err(error) = store.cas(None, Some(SourceMark::Activated(tuple))) {
        resume_running(guard.vm).map_err(CoreError::RollbackFailed)?;
        return Err(error.into());
    }
    Ok(Certificate::sign(
        auth,
        &tuple.source_key,
        CertKind::Activate,
        tuple,
    )?)
}

pub fn build_query_outcome(
    store: &impl SourceStore,
    auth: &impl ProofAuthority,
) -> Result<Certificate, CoreError> {
    let tuple = *current(store)?.tuple();
    Ok(Certificate::sign(
        auth,
        &tuple.source_key,
        CertKind::QueryOutcome,
        tuple,
    )?)
}

pub fn apply_aborted(
    store: &mut impl SourceStore,
    vm: &mut impl VmControl,
    auth: &impl ProofAuthority,
    aborted: &Certificate,
) -> Result<(), CoreError> {
    let mark = current(store)?;
    let tuple = *mark.tuple();
    aborted.verify(auth, &tuple.target_key, CertKind::Aborted, &tuple)?;
    let verified = SourceMark::RollbackVerified(tuple);
    match mark {
        SourceMark::Activated(_) => store.cas(Some(&mark), Some(verified))?,
        SourceMark::RollbackVerified(_) => (),
        _ => return Err(CoreError::InvalidTransition),
    }
    match vm.state()? {
        VmState::Paused => resume_running(vm)?,
        // A prior resume may have succeeded before the final CAS failed.
        VmState::Running if mark == verified => (),
        VmState::Running | VmState::Stopped => return Err(VmError::UnexpectedState.into()),
    }
    store.cas(Some(&verified), None)?;
    Ok(())
}

/// The caller's VM adapter must attest independent proof of death for Stopped.
pub fn release_dead_rollback_verified(
    store: &mut impl SourceStore,
    vm: &impl VmControl,
) -> Result<(), CoreError> {
    let mark = current(store)?;
    if !matches!(mark, SourceMark::RollbackVerified(_)) || vm.state()? != VmState::Stopped {
        return Err(CoreError::InvalidTransition);
    }
    store.cas(Some(&mark), None)?;
    Ok(())
}

pub fn quarantine(store: &mut impl SourceStore, reason: QuarantineReason) -> Result<(), CoreError> {
    let mark = current(store)?;
    let SourceMark::Activated(tuple) = mark else {
        return Err(CoreError::InvalidTransition);
    };
    store.cas(Some(&mark), Some(SourceMark::Quarantined { tuple, reason }))?;
    Ok(())
}

/// The acknowledgment attests durable retirement. Keep both independent
/// results so a signing failure cannot hide a failed stop or vice versa.
#[derive(Debug, Eq, PartialEq)]
#[must_use]
pub struct Retirement {
    pub stop: Result<(), VmError>,
    pub ack: Result<Certificate, AuthError>,
}

pub fn apply_resumed(
    store: &mut impl SourceStore,
    vm: &mut impl VmControl,
    auth: &impl ProofAuthority,
    resumed: &Certificate,
) -> Result<Retirement, CoreError> {
    let mark = current(store)?;
    let tuple = *mark.tuple();
    resumed.verify(auth, &tuple.target_key, CertKind::Resumed, &tuple)?;
    match mark {
        SourceMark::Activated(_) | SourceMark::Quarantined { .. } => {
            store.cas(Some(&mark), Some(SourceMark::Retired(tuple)))?;
        }
        SourceMark::Retired(_) => (),
        SourceMark::RollbackVerified(_) => return Err(CoreError::InvalidTransition),
    }
    let stop = vm.stop();
    let ack = Certificate::sign(auth, &tuple.source_key, CertKind::RetiredAck, tuple);
    Ok(Retirement { stop, ack })
}
