//! The target's half of a cold move. The stopped guest boots here on trial,
//! and only a guest that was seen to run becomes this host's own.
//!
//! The source is fenced before a trial begins and cannot start its copy without
//! this host's signature. So a trial may be repeated after a power loss, and a
//! guest that may have done work here is never given up without the owner.
use super::target::{finish_aborted, finish_resumed, locked, matching, require_fence};
use super::*;

/// What the trial of a guest showed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    /// The guest runs here.
    Runs,
    /// The guest never ran here, or nobody can have reached it. It is stopped.
    NeverServed,
    /// The guest may have done work here and is stopped. Both disks stay.
    Undecided,
}

/// The owner's answer for a guest that stopped without a clear outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Keep {
    /// The disk here, with what the guest wrote here. The guest starts here.
    Target,
    /// The disk on the source. What the guest wrote here is lost.
    Source,
}

/// Take the guest over for a trial. Durable before anything may boot it.
pub fn begin_trial(
    ledger: &mut impl TargetLedger,
    auth: &impl ProofAuthority,
    clock: &impl Clock,
    activate_cert: &Certificate,
) -> Result<(), CoreError> {
    let tuple = activate_cert.tuple;
    activate_cert.verify(auth, &tuple.source_key, CertKind::Activate, &tuple)?;
    locked(ledger, tuple.workspace_id, |ledger| {
        super::target::check_window(ledger, clock.now_unix_s(), &tuple)?;
        if matching(ledger, &tuple)? != Some(LedgerEntry::Admitted(tuple)) {
            return Err(CoreError::InvalidTransition);
        }
        require_fence(ledger, &tuple)?;
        Ok(ledger.cas(
            &tuple.migration_id,
            Some(&LedgerEntry::Admitted(tuple)),
            LedgerEntry::Trying(tuple),
        )?)
    })
}

/// End a trial. `Runs` needs a guest that is seen running, and both others one
/// whose death is proven. The certificate is the source's answer.
pub fn end_trial(
    ledger: &mut impl TargetLedger,
    vm: &mut impl VmControl,
    auth: &impl ProofAuthority,
    id: &MigrationId,
    verdict: Verdict,
) -> Result<Option<Certificate>, CoreError> {
    let Some(entry @ LedgerEntry::Trying(tuple)) = ledger.get(id)? else {
        return Err(CoreError::InvalidTransition);
    };
    let (needed, next) = match verdict {
        Verdict::Runs => (VmState::Running, LedgerEntry::Resumed(tuple)),
        Verdict::NeverServed => (VmState::Stopped, LedgerEntry::Aborted(tuple)),
        Verdict::Undecided => (VmState::Stopped, LedgerEntry::Held(tuple)),
    };
    locked(ledger, tuple.workspace_id, |ledger| {
        require_fence(ledger, &tuple)?;
        if vm.state()? != needed {
            return Err(VmError::UnexpectedState.into());
        }
        ledger.cas(id, Some(&entry), next)?;
        match verdict {
            Verdict::Runs => finish_resumed(ledger, auth, tuple).map(Some),
            Verdict::NeverServed => finish_aborted(ledger, vm, auth, tuple).map(Some),
            Verdict::Undecided => Ok(None),
        }
    })
}

/// Apply the owner's answer. `Target` opens the trial again, and `Source` gives
/// the guest back, which removes the copy here.
pub fn resolve_held(
    ledger: &mut impl TargetLedger,
    vm: &mut impl VmControl,
    auth: &impl ProofAuthority,
    id: &MigrationId,
    keep: Keep,
) -> Result<Option<Certificate>, CoreError> {
    let Some(entry @ LedgerEntry::Held(tuple)) = ledger.get(id)? else {
        return Err(CoreError::InvalidTransition);
    };
    locked(ledger, tuple.workspace_id, |ledger| {
        require_fence(ledger, &tuple)?;
        if vm.state()? != VmState::Stopped {
            return Err(VmError::UnexpectedState.into());
        }
        match keep {
            Keep::Target => {
                ledger.cas(id, Some(&entry), LedgerEntry::Trying(tuple))?;
                Ok(None)
            }
            Keep::Source => {
                ledger.cas(id, Some(&entry), LedgerEntry::Aborted(tuple))?;
                finish_aborted(ledger, vm, auth, tuple).map(Some)
            }
        }
    })
}
