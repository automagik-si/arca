//! Target transitions. The workspace lock spans every VM operation and
//! outcome decision. Ledger writes compare the complete prior entry.
use super::{
    AttemptTuple, AuthError, CertKind, Certificate, Clock, CoreError, EARLIEST_UNIX_S,
    MAX_ACTIVATE_WINDOW_S, MigrationId, ProofAuthority, StoreError, VmControl, VmError, VmState,
    WorkspaceId,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum LedgerEntry {
    Admitted(AttemptTuple),
    Committed(AttemptTuple),
    Resumed(AttemptTuple),
    Aborted(AttemptTuple),
    RollbackAcknowledged(AttemptTuple),
    Uncertain(AttemptTuple),
}

impl LedgerEntry {
    pub fn tuple(&self) -> &AttemptTuple {
        match self {
            Self::Admitted(tuple)
            | Self::Committed(tuple)
            | Self::Resumed(tuple)
            | Self::Aborted(tuple)
            | Self::RollbackAcknowledged(tuple)
            | Self::Uncertain(tuple) => tuple,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestFence {
    pub migration_id: MigrationId,
    pub not_after_unix_s: u64,
}

impl From<&AttemptTuple> for DestFence {
    fn from(tuple: &AttemptTuple) -> Self {
        Self {
            migration_id: tuple.migration_id,
            not_after_unix_s: tuple.not_after_unix_s,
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
    /// Remove only RollbackAcknowledged entries covered by the durable floor.
    /// Retain entries with unfinished fenced cleanup. Serialize with writers.
    fn gc_aborted_up_to(&mut self, floor: u64) -> Result<usize, StoreError>;
    /// Compare and remove only a Resumed entry covered by the durable floor.
    fn gc_retired(&mut self, id: &MigrationId, expected: &LedgerEntry) -> Result<(), StoreError>;

    fn try_lock_workspace(&mut self, ws: &WorkspaceId) -> Result<bool, StoreError>;
    fn unlock_workspace(&mut self, ws: &WorkspaceId);
    /// Set only if absent. Clearing must match the current fence owner.
    fn set_dest_fence(&mut self, ws: &WorkspaceId, fence: DestFence) -> Result<(), StoreError>;
    fn clear_dest_fence(&mut self, ws: &WorkspaceId, fence: DestFence) -> Result<(), StoreError>;
    fn dest_fence(&self, ws: &WorkspaceId) -> Result<Option<DestFence>, StoreError>;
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
    now: u64,
    tuple: &AttemptTuple,
) -> Result<(), CoreError> {
    if tuple.not_after_unix_s <= ledger.floor()? || now > tuple.not_after_unix_s {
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
    if ledger.dest_fence(&tuple.workspace_id)? != Some(DestFence::from(tuple)) {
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

// An established floor is a persistent clock reference. Only an attested time
// may take it over a large forward jump, because the write is irreversible.
const MAX_FLOOR_CLOCK_JUMP_S: u64 = 30 * 24 * 60 * 60;
// A ledger without a floor has no reference, so its first clock reading must
// at least be a date this release can live to see.
const LATEST_FIRST_UNIX_S: u64 = EARLIEST_UNIX_S + 20 * 365 * 24 * 60 * 60;
const LAST_UNIX_S: u64 = 253_402_300_799; // End of civil year 9999.

fn advance_clock_floor(
    ledger: &mut impl TargetLedger,
    clock: &impl Clock,
    lookahead: u64,
) -> Result<u64, CoreError> {
    let now = clock.now_unix_s();
    let plausible = match ledger.floor()? {
        0 => (EARLIEST_UNIX_S..=LATEST_FIRST_UNIX_S).contains(&now),
        previous => {
            now <= LAST_UNIX_S - MAX_ACTIVATE_WINDOW_S
                && now.saturating_sub(previous) <= MAX_FLOOR_CLOCK_JUMP_S
        }
    };
    if !plausible {
        return Err(CoreError::ImplausibleClock);
    }
    Ok(ledger.advance_floor(now + lookahead)?)
}

/// Move the floor of a target that was idle for longer than the jump guard
/// allows. Without this such a target could never expire a fence again.
///
/// The time must not come from the wall clock alone, because a wrong value
/// blocks admissions until real time reaches it. Pass it only when a second
/// source agrees, such as a kernel that reports its clock as synchronized or
/// an owner who compared it. A time behind the floor needs no repair.
pub fn repair_floor(
    ledger: &mut impl TargetLedger,
    attested_now_unix_s: u64,
) -> Result<u64, CoreError> {
    if !(EARLIEST_UNIX_S..=LAST_UNIX_S - MAX_ACTIVATE_WINDOW_S).contains(&attested_now_unix_s)
        || attested_now_unix_s < ledger.floor()?
    {
        return Err(CoreError::ImplausibleClock);
    }
    Ok(ledger.advance_floor(attested_now_unix_s)?)
}

/// After creating or restoring a ledger. Attempts it may have forgotten end
/// with the window. Refresh the floor of a kept ledger with [`gc_aborted`]
/// before each admission, so the jump guard compares with a recent time.
pub fn init_or_restore_floor(
    ledger: &mut impl TargetLedger,
    clock: &impl Clock,
) -> Result<u64, CoreError> {
    advance_clock_floor(ledger, clock, MAX_ACTIVATE_WINDOW_S)
}

/// The caller must supply a fresh attempt ID and authenticate both identities.
/// Collected records cannot establish uniqueness for a reused ID, and a
/// source that accepts a replayed Ready can only be answered Unknown.
pub fn admit(
    ledger: &mut impl TargetLedger,
    auth: &impl ProofAuthority,
    clock: &impl Clock,
    tuple: AttemptTuple,
) -> Result<Certificate, CoreError> {
    if tuple.source_key == tuple.target_key {
        return Err(CoreError::InvalidTransition);
    }
    locked(ledger, tuple.workspace_id, |ledger| {
        let now = clock.now_unix_s();
        check_window(ledger, now, &tuple)?;
        if tuple.not_after_unix_s > now.saturating_add(MAX_ACTIVATE_WINDOW_S) {
            return Err(CoreError::Expired);
        }
        if ledger.dest_fence(&tuple.workspace_id)?.is_some() {
            return Err(CoreError::Fenced);
        }
        if ledger.get(&tuple.migration_id)?.is_some() {
            return Err(CoreError::InvalidTransition);
        }
        // A crash between these writes leaves exclusion in place. A missing
        // ledger entry never authorizes a query to clear that fence.
        ledger.set_dest_fence(&tuple.workspace_id, DestFence::from(&tuple))?;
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
    if ledger.dest_fence(&tuple.workspace_id)? == Some(DestFence::from(&tuple)) {
        vm.stop()?;
        ledger.clear_dest_fence(&tuple.workspace_id, DestFence::from(&tuple))?;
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

/// Give up an admission before its window ends, or finish the interrupted
/// cleanup of an abort. Safe even after Ready was sent: an Activate needs the
/// workspace lock and the Admitted entry, and this durably replaces the entry.
pub fn withdraw_admission(
    ledger: &mut impl TargetLedger,
    vm: &mut impl VmControl,
    auth: &impl ProofAuthority,
    id: &MigrationId,
) -> Result<Certificate, CoreError> {
    let tuple = *ledger.get(id)?.ok_or(CoreError::InvalidTransition)?.tuple();
    if tuple.migration_id != *id {
        return Err(CoreError::InvalidTransition);
    }
    locked(ledger, tuple.workspace_id, |ledger| {
        match matching(ledger, &tuple)? {
            Some(LedgerEntry::Admitted(_)) => abort_admitted(ledger, vm, auth, tuple),
            Some(LedgerEntry::Aborted(_)) => finish_aborted(ledger, vm, auth, tuple),
            _ => Err(CoreError::InvalidTransition),
        }
    })
}

/// Abort an expired admission, or finish its interrupted cleanup.
pub fn expire_admitted(
    ledger: &mut impl TargetLedger,
    vm: &mut impl VmControl,
    auth: &impl ProofAuthority,
    clock: &impl Clock,
    id: &MigrationId,
) -> Result<Certificate, CoreError> {
    let tuple = *ledger.get(id)?.ok_or(CoreError::InvalidTransition)?.tuple();
    if tuple.migration_id != *id {
        return Err(CoreError::InvalidTransition);
    }
    locked(ledger, tuple.workspace_id, |ledger| {
        match matching(ledger, &tuple)? {
            Some(LedgerEntry::Admitted(_)) => {
                if clock.now_unix_s() <= tuple.not_after_unix_s
                    && tuple.not_after_unix_s > ledger.floor()?
                {
                    return Err(CoreError::Busy);
                }
                abort_admitted(ledger, vm, auth, tuple)
            }
            Some(LedgerEntry::Aborted(_)) => finish_aborted(ledger, vm, auth, tuple),
            _ => Err(CoreError::InvalidTransition),
        }
    })
}

/// Release a fence left by an interrupted admission before the ledger CAS.
pub fn expire_orphan_fence(
    ledger: &mut impl TargetLedger,
    ws: WorkspaceId,
) -> Result<(), CoreError> {
    locked(ledger, ws, |ledger| {
        let fence = ledger
            .dest_fence(&ws)?
            .ok_or(CoreError::InvalidTransition)?;
        if ledger
            .get(&fence.migration_id)?
            .is_some_and(|entry| entry.tuple().workspace_id == ws)
        {
            return Err(CoreError::InvalidTransition);
        }
        if fence.not_after_unix_s > ledger.floor()? {
            return Err(CoreError::Busy);
        }
        Ok(ledger.clear_dest_fence(&ws, fence)?)
    })
}

fn finish_resumed(
    ledger: &mut impl TargetLedger,
    auth: &impl ProofAuthority,
    tuple: AttemptTuple,
) -> Result<Certificate, CoreError> {
    if ledger.dest_fence(&tuple.workspace_id)? == Some(DestFence::from(&tuple)) {
        ledger.clear_dest_fence(&tuple.workspace_id, DestFence::from(&tuple))?;
    }
    signed(auth, CertKind::Resumed, tuple)
}

// Commit is the point of no return: the source can never get an abort after
// it. So a guest seen running here, also one booted later from its disk after
// a power loss, is the one copy.
fn resolve_commit(
    ledger: &mut impl TargetLedger,
    auth: &impl ProofAuthority,
    entry: LedgerEntry,
    vm: &impl VmControl,
) -> Result<Certificate, CoreError> {
    let tuple = *entry.tuple();
    let next = match vm.state().map_err(|_| VmError::Unavailable)? {
        VmState::Running => LedgerEntry::Resumed(tuple),
        VmState::Paused | VmState::Stopped => LedgerEntry::Uncertain(tuple),
    };
    if next != entry {
        ledger.cas(&tuple.migration_id, Some(&entry), next)?;
    }
    if matches!(next, LedgerEntry::Uncertain(_)) {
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
        check_window(ledger, clock.now_unix_s(), &tuple)?;
        if matching(ledger, &tuple)? != Some(LedgerEntry::Admitted(tuple)) {
            return Err(CoreError::InvalidTransition);
        }
        require_fence(ledger, &tuple)?;
        if vm.load_paused().is_err() {
            return abort_admitted(ledger, vm, auth, tuple);
        }
        // Loading can outlive the activation window. No VM may run before
        // the irrevocable CAS, including when another writer won the race.
        check_window(ledger, clock.now_unix_s(), &tuple)?;
        ledger.cas(
            &tuple.migration_id,
            Some(&LedgerEntry::Admitted(tuple)),
            LedgerEntry::Committed(tuple),
        )?;
        let _ = vm.resume();
        resolve_commit(ledger, auth, LedgerEntry::Committed(tuple), vm)
    })
}

/// Settle an attempt that committed without a known outcome, from the VM's
/// observed state.
pub fn recover_committed(
    ledger: &mut impl TargetLedger,
    vm: &impl VmControl,
    auth: &impl ProofAuthority,
    migration_id: &MigrationId,
) -> Result<Certificate, CoreError> {
    let Some(entry @ (LedgerEntry::Committed(tuple) | LedgerEntry::Uncertain(tuple))) =
        ledger.get(migration_id)?
    else {
        return Err(CoreError::InvalidTransition);
    };
    locked(ledger, tuple.workspace_id, |ledger| {
        if tuple.migration_id != *migration_id || matching(ledger, &tuple)? != Some(entry) {
            return Err(CoreError::InvalidTransition);
        }
        require_fence(ledger, &tuple)?;
        resolve_commit(ledger, auth, entry, vm)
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
            Some(LedgerEntry::Aborted(_) | LedgerEntry::RollbackAcknowledged(_)) => {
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
            LedgerEntry::Resumed(_) => {
                if tuple.not_after_unix_s > ledger.floor()? {
                    return Err(CoreError::Busy);
                }
                ledger.gc_retired(&tuple.migration_id, &entry)?;
                Ok(())
            }
            _ => Err(CoreError::InvalidTransition),
        }
    })
}

pub fn handle_rollback_ack(
    ledger: &mut impl TargetLedger,
    auth: &impl ProofAuthority,
    ack: &Certificate,
) -> Result<(), CoreError> {
    let tuple = ack.tuple;
    ack.verify(auth, &tuple.source_key, CertKind::RollbackAck, &tuple)?;
    locked(ledger, tuple.workspace_id, |ledger| {
        match matching(ledger, &tuple)? {
            Some(entry @ LedgerEntry::Aborted(_)) => Ok(ledger.cas(
                &tuple.migration_id,
                Some(&entry),
                LedgerEntry::RollbackAcknowledged(tuple),
            )?),
            Some(LedgerEntry::RollbackAcknowledged(_)) => Ok(()),
            _ => Err(CoreError::InvalidTransition),
        }
    })
}

/// Refresh the floor and collect the acknowledged rollbacks it covers. Entries
/// without an acknowledgement stay: the source may still ask for the outcome.
pub fn gc_aborted(ledger: &mut impl TargetLedger, clock: &impl Clock) -> Result<usize, CoreError> {
    let floor = advance_clock_floor(ledger, clock, 0)?;
    Ok(ledger.gc_aborted_up_to(floor)?)
}
