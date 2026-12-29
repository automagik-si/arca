//! Source transitions require exclusive access to one workspace throughout.
use super::{
    AttemptTuple, AuthError, CertKind, Certificate, Clock, CoreError, MAX_ACTIVATE_WINDOW_S,
    ProofAuthority, StoreError, VmControl, VmError, VmState,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineReason {
    OutcomeUnknown,
    ConflictingEvidence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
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
    let result = vm.resume();
    if vm.state()? == VmState::Running {
        Ok(())
    } else {
        result.and(Err(VmError::UnexpectedState))
    }
}

// A pause or resume timeout can still have changed the VM's state.
fn undo_pause(vm: &mut impl VmControl) -> Result<(), VmError> {
    match vm.state() {
        Ok(VmState::Running) => Ok(()),
        Ok(VmState::Stopped) => Err(VmError::UnexpectedState),
        Ok(VmState::Paused) | Err(_) => resume_running(vm),
    }
}

fn can_issue(clock: &impl Clock, tuple: &AttemptTuple) -> bool {
    let now = clock.now_unix_s();
    now < tuple.not_after_unix_s
        && tuple.not_after_unix_s <= now.saturating_add(MAX_ACTIVATE_WINDOW_S)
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
            let _ = undo_pause(self.vm);
        }
    }
}

/// Verify the target's Ready against the caller's independently bound tuple.
/// Never expose an Activate signature until the durable interlock exists.
///
/// A write that surely did not happen (`Unavailable`) undoes the pause. After
/// `Conflict` or `UnrecognizedState` another writer or version owns the mark,
/// so exclusive ownership is already broken and the VM stays paused for the
/// caller to resolve. After `Indeterminate` the mark may exist.
pub fn activate_source(
    store: &mut impl SourceStore,
    vm: &mut impl VmControl,
    auth: &impl ProofAuthority,
    clock: &impl Clock,
    tuple: AttemptTuple,
    ready: &Certificate,
) -> Result<Certificate, CoreError> {
    if tuple.source_key == tuple.target_key || store.load()?.is_some() {
        return Err(CoreError::InvalidTransition);
    }
    ready.verify(auth, &tuple.target_key, CertKind::Ready, &tuple)?;
    if !can_issue(clock, &tuple) {
        return Err(CoreError::Expired);
    }
    let mut guard = BeforeActivation { vm, armed: true };
    let paused = guard.vm.pause().and_then(|()| match guard.vm.state() {
        Ok(VmState::Paused) => Ok(()),
        Ok(_) => Err(VmError::UnexpectedState),
        Err(error) => Err(error),
    });
    guard.armed = false;
    if let Err(error) = paused {
        undo_pause(guard.vm).map_err(CoreError::RollbackFailed)?;
        return Err(error.into());
    }
    if let Err(error) = store.cas(None, Some(SourceMark::Activated(tuple))) {
        if error == StoreError::Unavailable {
            undo_pause(guard.vm).map_err(CoreError::RollbackFailed)?;
        }
        return Err(error.into());
    }
    if !can_issue(clock, &tuple) {
        return Err(CoreError::ActivatedUnsigned);
    }
    Certificate::sign(auth, &tuple.source_key, CertKind::Activate, tuple)
        .map_err(|_| CoreError::ActivatedUnsigned)
}

pub fn build_query_outcome(
    store: &impl SourceStore,
    auth: &impl ProofAuthority,
) -> Result<Certificate, CoreError> {
    let (SourceMark::Activated(tuple) | SourceMark::Quarantined { tuple, .. }) = current(store)?
    else {
        return Err(CoreError::InvalidTransition);
    };
    Ok(Certificate::sign(
        auth,
        &tuple.source_key,
        CertKind::QueryOutcome,
        tuple,
    )?)
}

fn rollback_ack(auth: &impl ProofAuthority, tuple: AttemptTuple) -> Result<Certificate, CoreError> {
    Ok(Certificate::sign(
        auth,
        &tuple.source_key,
        CertKind::RollbackAck,
        tuple,
    )?)
}

/// Keep the returned acknowledgement until the target accepted it, or make
/// another with [`acknowledge_unmarked_abort`] after the window closed.
pub fn apply_aborted(
    store: &mut impl SourceStore,
    vm: &mut impl VmControl,
    auth: &impl ProofAuthority,
    aborted: &Certificate,
) -> Result<Certificate, CoreError> {
    let mark = current(store)?;
    let tuple = *mark.tuple();
    aborted.verify(auth, &tuple.target_key, CertKind::Aborted, &tuple)?;
    let verified = SourceMark::RollbackVerified(tuple);
    match mark {
        SourceMark::Activated(_)
        | SourceMark::Quarantined {
            reason: QuarantineReason::OutcomeUnknown,
            ..
        } => store.cas(Some(&mark), Some(verified))?,
        SourceMark::RollbackVerified(_) => (),
        _ => return Err(CoreError::InvalidTransition),
    }
    resume_verified(store, vm, auth, tuple, mark == verified)
}

// `retry` says that a prior resume may have succeeded before the final CAS.
fn resume_verified(
    store: &mut impl SourceStore,
    vm: &mut impl VmControl,
    auth: &impl ProofAuthority,
    tuple: AttemptTuple,
    retry: bool,
) -> Result<Certificate, CoreError> {
    match vm.state()? {
        VmState::Paused => resume_running(vm)?,
        VmState::Running if retry => (),
        VmState::Running | VmState::Stopped => return Err(VmError::UnexpectedState.into()),
    }
    store.cas(Some(&SourceMark::RollbackVerified(tuple)), None)?;
    rollback_ack(auth, tuple)
}

/// Finish what a verified certificate already decided, from the durable mark
/// alone: a rollback that was interrupted, or a retirement whose VM still has
/// to stop or whose acknowledgement has to be sent again.
pub fn finish_decided(
    store: &mut impl SourceStore,
    vm: &mut impl VmControl,
    auth: &impl ProofAuthority,
) -> Result<Finished, CoreError> {
    match current(store)? {
        SourceMark::RollbackVerified(tuple) => {
            let running = vm.state()? != VmState::Stopped;
            let ack = if running {
                resume_verified(store, vm, auth, tuple, true)?
            } else {
                release_dead_rollback_verified(store, vm, auth)?
            };
            Ok(Finished::RolledBack { running, ack })
        }
        SourceMark::Retired(tuple) => Ok(Finished::Retired(retire(vm, auth, tuple))),
        _ => Err(CoreError::InvalidTransition),
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum Finished {
    /// Without `running` the VM had died meanwhile. Its disk may boot again.
    RolledBack {
        running: bool,
        ack: Certificate,
    },
    Retired(Retirement),
}

/// Acknowledge an abort for an attempt this source holds no mark for: it failed
/// before its first write, or the acknowledgement was lost after the mark was
/// cleared. Without this the target keeps the aborted entry forever. The window
/// must be over, because until then the same Ready could still activate.
pub fn acknowledge_unmarked_abort(
    store: &impl SourceStore,
    auth: &impl ProofAuthority,
    clock: &impl Clock,
    tuple: AttemptTuple,
    aborted: &Certificate,
) -> Result<Certificate, CoreError> {
    aborted.verify(auth, &tuple.target_key, CertKind::Aborted, &tuple)?;
    if store
        .load()?
        .is_some_and(|mark| mark.tuple().migration_id == tuple.migration_id)
    {
        return Err(CoreError::InvalidTransition);
    }
    if clock.now_unix_s() <= tuple.not_after_unix_s {
        return Err(CoreError::Busy);
    }
    rollback_ack(auth, tuple)
}

/// The caller's VM adapter must attest independent proof of death for Stopped.
pub fn release_dead_rollback_verified(
    store: &mut impl SourceStore,
    vm: &impl VmControl,
    auth: &impl ProofAuthority,
) -> Result<Certificate, CoreError> {
    let mark = current(store)?;
    if !matches!(mark, SourceMark::RollbackVerified(_)) || vm.state()? != VmState::Stopped {
        return Err(CoreError::InvalidTransition);
    }
    store.cas(Some(&mark), None)?;
    rollback_ack(auth, *mark.tuple())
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
        SourceMark::Activated(_)
        | SourceMark::Quarantined {
            reason: QuarantineReason::OutcomeUnknown,
            ..
        } => {
            store.cas(Some(&mark), Some(SourceMark::Retired(tuple)))?;
        }
        SourceMark::Retired(_) => (),
        _ => return Err(CoreError::InvalidTransition),
    }
    Ok(retire(vm, auth, tuple))
}

fn retire(vm: &mut impl VmControl, auth: &impl ProofAuthority, tuple: AttemptTuple) -> Retirement {
    Retirement {
        stop: vm.stop(),
        ack: Certificate::sign(auth, &tuple.source_key, CertKind::RetiredAck, tuple),
    }
}
