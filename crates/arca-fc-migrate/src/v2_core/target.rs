//! Target transitions. The workspace lock spans every VM operation and
//! outcome decision. Ledger writes compare the complete prior entry.
use super::{
    AttemptTuple, AuthError, CertKind, Certificate, Clock, CoreError, MigrationId, ProofAuthority,
    StoreError, VmControl, VmState, WorkspaceId,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LedgerEntry {
    Admitted(AttemptTuple),
    Committed(AttemptTuple),
    Resumed(AttemptTuple),
    Aborted(AttemptTuple),
    Uncertain(AttemptTuple),
}

impl LedgerEntry {
    pub fn tuple(&self) -> &AttemptTuple {
        match self {
            Self::Admitted(tuple)
            | Self::Committed(tuple)
            | Self::Resumed(tuple)
            | Self::Aborted(tuple)
            | Self::Uncertain(tuple) => tuple,
        }
    }
}

pub trait TargetLedger {
    fn get(&self, id: &MigrationId) -> Result<Option<LedgerEntry>, StoreError>;
    fn cas(
        &mut self,
        id: &MigrationId,
        expected: Option<&LedgerEntry>,
        next: LedgerEntry,
    ) -> Result<(), StoreError>;

    fn floor(&self) -> Result<u64, StoreError>;
    /// Atomically persist and return max(current, new_floor).
    fn advance_floor(&mut self, new_floor: u64) -> Result<u64, StoreError>;
    /// Remove only expired Aborted entries covered by the durable floor.
    /// Retain entries with unfinished fenced cleanup. Serialize with writers.
    fn gc_aborted_up_to(&mut self, floor: u64) -> Result<usize, StoreError>;
    /// Compare and remove only the acknowledged post-commit entry.
    fn gc_retired(&mut self, id: &MigrationId, expected: &LedgerEntry) -> Result<(), StoreError>;

    fn try_lock_workspace(&mut self, ws: &WorkspaceId) -> Result<bool, StoreError>;
    fn unlock_workspace(&mut self, ws: &WorkspaceId);
    /// Set only if absent. Clearing must match the current fence owner.
    fn set_dest_fence(&mut self, ws: &WorkspaceId, id: &MigrationId) -> Result<(), StoreError>;
    fn clear_dest_fence(&mut self, ws: &WorkspaceId, id: &MigrationId) -> Result<(), StoreError>;
    fn dest_fence(&self, ws: &WorkspaceId) -> Result<Option<MigrationId>, StoreError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueryReply {
    Resumed(Certificate),
    Aborted(Certificate),
    Uncertain,
    Busy,
    Unknown,
}

struct WorkspaceLock<'a, L: TargetLedger> {
    ledger: &'a mut L,
    ws: WorkspaceId,
}

impl<L: TargetLedger> Drop for WorkspaceLock<'_, L> {
    fn drop(&mut self) {
        self.ledger.unlock_workspace(&self.ws);
    }
}

fn locked<L: TargetLedger, T>(
    ledger: &mut L,
    ws: WorkspaceId,
    work: impl FnOnce(&mut L) -> Result<T, CoreError>,
) -> Result<T, CoreError> {
    if !ledger.try_lock_workspace(&ws)? {
        return Err(CoreError::Busy);
    }
    let guard = WorkspaceLock { ledger, ws };
    work(guard.ledger)
}

fn check_window(
    ledger: &impl TargetLedger,
    clock: &impl Clock,
    tuple: &AttemptTuple,
) -> Result<(), CoreError> {
    if tuple.not_after_unix_s <= ledger.floor()? || clock.now_unix_s() > tuple.not_after_unix_s {
        return Err(CoreError::Expired);
    }
    Ok(())
}

fn matching(
    ledger: &impl TargetLedger,
    tuple: &AttemptTuple,
) -> Result<Option<LedgerEntry>, CoreError> {
    let entry = ledger.get(&tuple.migration_id)?;
    if entry.as_ref().is_some_and(|e| e.tuple() != tuple) {
        return Err(AuthError::WrongTuple.into());
    }
    Ok(entry)
}

fn require_fence(ledger: &impl TargetLedger, tuple: &AttemptTuple) -> Result<(), CoreError> {
    if ledger.dest_fence(&tuple.workspace_id)? != Some(tuple.migration_id) {
        return Err(CoreError::Fenced);
    }
    Ok(())
}

fn signed(
    auth: &impl ProofAuthority,
    kind: CertKind,
    tuple: AttemptTuple,
) -> Result<Certificate, CoreError> {
    Ok(Certificate::sign(auth, &tuple.target_key, kind, tuple)?)
}

pub fn init_or_restore_floor(
    ledger: &mut impl TargetLedger,
    clock: &impl Clock,
    max_activate_window: u64,
) -> Result<u64, CoreError> {
    Ok(ledger.advance_floor(clock.now_unix_s().saturating_add(max_activate_window))?)
}

/// The caller must supply a fresh attempt ID and authenticate both identities.
/// Collected records cannot establish uniqueness for a reused ID.
pub fn admit(
    ledger: &mut impl TargetLedger,
    auth: &impl ProofAuthority,
    clock: &impl Clock,
    tuple: AttemptTuple,
) -> Result<Certificate, CoreError> {
    locked(ledger, tuple.workspace_id, |ledger| {
        check_window(ledger, clock, &tuple)?;
        if ledger.dest_fence(&tuple.workspace_id)?.is_some() {
            return Err(CoreError::Fenced);
        }
        if ledger.get(&tuple.migration_id)?.is_some() {
            return Err(CoreError::InvalidTransition);
        }
        // A crash between these writes leaves exclusion in place. A missing
        // ledger entry never authorizes a query to clear that fence.
        ledger.set_dest_fence(&tuple.workspace_id, &tuple.migration_id)?;
        ledger.cas(&tuple.migration_id, None, LedgerEntry::Admitted(tuple))?;
        signed(auth, CertKind::Ready, tuple)
    })
}

fn finish_aborted(
    ledger: &mut impl TargetLedger,
    vm: &mut impl VmControl,
    auth: &impl ProofAuthority,
    tuple: AttemptTuple,
) -> Result<Certificate, CoreError> {
    // A later attempt may already own this workspace. Never touch its VM.
    if ledger.dest_fence(&tuple.workspace_id)? == Some(tuple.migration_id) {
        vm.stop()?;
        ledger.clear_dest_fence(&tuple.workspace_id, &tuple.migration_id)?;
    }
    signed(auth, CertKind::Aborted, tuple)
}

fn abort_admitted(
    ledger: &mut impl TargetLedger,
    vm: &mut impl VmControl,
    auth: &impl ProofAuthority,
    tuple: AttemptTuple,
) -> Result<Certificate, CoreError> {
    require_fence(ledger, &tuple)?;
    ledger.cas(
        &tuple.migration_id,
        Some(&LedgerEntry::Admitted(tuple)),
        LedgerEntry::Aborted(tuple),
    )?;
    finish_aborted(ledger, vm, auth, tuple)
}

fn finish_resumed(
    ledger: &mut impl TargetLedger,
    auth: &impl ProofAuthority,
    tuple: AttemptTuple,
) -> Result<Certificate, CoreError> {
    if ledger.dest_fence(&tuple.workspace_id)? == Some(tuple.migration_id) {
        ledger.clear_dest_fence(&tuple.workspace_id, &tuple.migration_id)?;
    }
    signed(auth, CertKind::Resumed, tuple)
}

fn resolve_commit(
    ledger: &mut impl TargetLedger,
    auth: &impl ProofAuthority,
    tuple: AttemptTuple,
    running: bool,
) -> Result<Certificate, CoreError> {
    let next = if running {
        LedgerEntry::Resumed(tuple)
    } else {
        LedgerEntry::Uncertain(tuple)
    };
    ledger.cas(
        &tuple.migration_id,
        Some(&LedgerEntry::Committed(tuple)),
        next,
    )?;
    if !running {
        return Err(CoreError::Uncertain);
    }
    finish_resumed(ledger, auth, tuple)
}

pub fn activate(
    ledger: &mut impl TargetLedger,
    vm: &mut impl VmControl,
    auth: &impl ProofAuthority,
    clock: &impl Clock,
    activate_cert: &Certificate,
) -> Result<Certificate, CoreError> {
    let tuple = activate_cert.tuple;
    activate_cert.verify(auth, &tuple.source_key, CertKind::Activate, &tuple)?;
    locked(ledger, tuple.workspace_id, |ledger| {
        check_window(ledger, clock, &tuple)?;
        if matching(ledger, &tuple)? != Some(LedgerEntry::Admitted(tuple)) {
            return Err(CoreError::InvalidTransition);
        }
        require_fence(ledger, &tuple)?;
        if vm.load_paused().is_err() {
            return abort_admitted(ledger, vm, auth, tuple);
        }
        // Loading can outlive the activation window. No VM may run before
        // the irrevocable CAS, including when another writer won the race.
        check_window(ledger, clock, &tuple)?;
        ledger.cas(
            &tuple.migration_id,
            Some(&LedgerEntry::Admitted(tuple)),
            LedgerEntry::Committed(tuple),
        )?;
        let resumed = vm.resume();
        let running = vm.state() == Ok(VmState::Running);
        resolve_commit(ledger, auth, tuple, resumed.is_ok() && running)
    })
}

pub fn recover_committed(
    ledger: &mut impl TargetLedger,
    vm: &impl VmControl,
    auth: &impl ProofAuthority,
    migration_id: &MigrationId,
) -> Result<Certificate, CoreError> {
    let Some(LedgerEntry::Committed(tuple)) = ledger.get(migration_id)? else {
        return Err(CoreError::InvalidTransition);
    };
    locked(ledger, tuple.workspace_id, |ledger| {
        if tuple.migration_id != *migration_id
            || matching(ledger, &tuple)? != Some(LedgerEntry::Committed(tuple))
        {
            return Err(CoreError::InvalidTransition);
        }
        require_fence(ledger, &tuple)?;
        resolve_commit(ledger, auth, tuple, vm.state() == Ok(VmState::Running))
    })
}

pub fn handle_query_outcome(
    ledger: &mut impl TargetLedger,
    vm: &mut impl VmControl,
    auth: &impl ProofAuthority,
    query_cert: &Certificate,
) -> Result<QueryReply, CoreError> {
    let tuple = query_cert.tuple;
    query_cert.verify(auth, &tuple.source_key, CertKind::QueryOutcome, &tuple)?;
    let result = locked(ledger, tuple.workspace_id, |ledger| {
        Ok(match matching(ledger, &tuple)? {
            Some(LedgerEntry::Resumed(_)) => {
                QueryReply::Resumed(finish_resumed(ledger, auth, tuple)?)
            }
            Some(LedgerEntry::Aborted(_)) => {
                QueryReply::Aborted(finish_aborted(ledger, vm, auth, tuple)?)
            }
            Some(LedgerEntry::Admitted(_)) => {
                QueryReply::Aborted(abort_admitted(ledger, vm, auth, tuple)?)
            }
            Some(LedgerEntry::Committed(_) | LedgerEntry::Uncertain(_)) => QueryReply::Uncertain,
            None => QueryReply::Unknown,
        })
    });
    match result {
        Err(CoreError::Busy) => Ok(QueryReply::Busy),
        other => other,
    }
}

pub fn handle_retired_ack(
    ledger: &mut impl TargetLedger,
    auth: &impl ProofAuthority,
    ack_cert: &Certificate,
) -> Result<(), CoreError> {
    let tuple = ack_cert.tuple;
    ack_cert.verify(auth, &tuple.source_key, CertKind::RetiredAck, &tuple)?;
    locked(ledger, tuple.workspace_id, |ledger| {
        let Some(entry) = matching(ledger, &tuple)? else {
            return Err(CoreError::InvalidTransition);
        };
        match entry {
            LedgerEntry::Committed(_) | LedgerEntry::Resumed(_) | LedgerEntry::Uncertain(_) => {
                ledger.gc_retired(&tuple.migration_id, &entry)?;
                Ok(())
            }
            _ => Err(CoreError::InvalidTransition),
        }
    })
}

pub fn gc_aborted(ledger: &mut impl TargetLedger, clock: &impl Clock) -> Result<usize, CoreError> {
    let floor = ledger.advance_floor(clock.now_unix_s())?;
    Ok(ledger.gc_aborted_up_to(floor)?)
}
