//! A cold move boots the guest on trial before the target owns it.
use super::*;

struct Halted<'a>(&'a mut FakeVm);

/// A stopped guest as `cold::Halted` presents it to the source's transitions.
impl VmControl for Halted<'_> {
    fn state(&self) -> Result<VmState, VmError> {
        match self.0.state()? {
            VmState::Stopped => Ok(VmState::Paused),
            _ => Err(VmError::UnexpectedState),
        }
    }
    fn pause(&mut self) -> Result<(), VmError> {
        self.state().map(|_| ())
    }
    fn load_paused(&mut self) -> Result<(), VmError> {
        Err(VmError::UnexpectedState)
    }
    fn resume(&mut self) -> Result<(), VmError> {
        Err(VmError::UnexpectedState)
    }
    fn stop(&mut self) -> Result<(), VmError> {
        Ok(())
    }
}

fn trying() -> Scenario {
    let mut s = Scenario::new();
    s.origin = FakeVm::new(VmState::Stopped);
    let ready = admit(&mut s.target, &s.auth, &s.clock, s.tuple).unwrap();
    let cert = activate_source(
        &mut s.source,
        &mut Halted(&mut s.origin),
        &s.auth,
        &s.clock,
        s.tuple,
        &ready,
    )
    .unwrap();
    begin_trial(&mut s.target, &s.auth, &s.clock, &cert).unwrap();
    assert_eq!(s.entry(), Some(LedgerEntry::Trying(s.tuple)));
    assert!(s.fenced() && !is_boot_allowed(&s.source.load().unwrap()));
    s
}

fn end(s: &mut Scenario, verdict: Verdict) -> Result<Option<Certificate>, CoreError> {
    end_trial(
        &mut s.target,
        &mut s.dest,
        &s.auth,
        &s.tuple.migration_id,
        verdict,
    )
}

fn resolve(s: &mut Scenario, keep: Keep) -> Result<Option<Certificate>, CoreError> {
    resolve_held(
        &mut s.target,
        &mut s.dest,
        &s.auth,
        &s.tuple.migration_id,
        keep,
    )
}

#[test]
fn a_guest_seen_running_belongs_to_the_target() {
    let mut s = trying();
    assert_eq!(s.query(), Ok(QueryReply::Trying));
    assert_eq!(
        end(&mut s, Verdict::Runs),
        Err(VmError::UnexpectedState.into())
    );
    s.dest = FakeVm::new(VmState::Running);
    let cert = end(&mut s, Verdict::Runs).unwrap().unwrap();
    assert_eq!((cert.kind, s.fenced()), (CertKind::Resumed, false));
    let _ = apply_resumed(&mut s.source, &mut s.origin, &s.auth, &cert).unwrap();
    assert_eq!(s.source.load(), Ok(Some(SourceMark::Retired(s.tuple))));
    assert_eq!(
        end(&mut s, Verdict::NeverServed),
        Err(CoreError::InvalidTransition)
    );
}

#[test]
fn a_guest_that_never_served_goes_back_once_it_is_dead() {
    let mut s = trying();
    s.dest = FakeVm::new(VmState::Running);
    for verdict in [Verdict::NeverServed, Verdict::Undecided] {
        assert_eq!(end(&mut s, verdict), Err(VmError::UnexpectedState.into()));
    }
    assert_eq!(s.entry(), Some(LedgerEntry::Trying(s.tuple)));
    s.dest = FakeVm::new(VmState::Stopped);
    let cert = end(&mut s, Verdict::NeverServed).unwrap().unwrap();
    assert_eq!((cert.kind, s.fenced()), (CertKind::Aborted, false));
    assert!(apply_aborted(&mut s.source, &mut s.origin, &s.auth, &cert).is_err());
    let ack = release_dead_rollback_verified(&mut s.source, &s.origin, &s.auth).unwrap();
    assert_eq!(s.source.load(), Ok(None));
    handle_rollback_ack(&mut s.target, &s.auth, &ack).unwrap();
}

#[test]
fn a_guest_that_may_have_worked_waits_for_the_owner_on_both_hosts() {
    for keep in [Keep::Target, Keep::Source] {
        let mut s = trying();
        assert_eq!(end(&mut s, Verdict::Undecided), Ok(None));
        assert_eq!(
            (s.entry(), s.fenced()),
            (Some(LedgerEntry::Held(s.tuple)), true)
        );
        // No question and no cleanup may decide it.
        assert_eq!(s.query(), Ok(QueryReply::Held));
        assert_eq!(
            withdraw_admission(&mut s.target, &mut s.dest, &s.auth, &s.tuple.migration_id),
            Err(CoreError::InvalidTransition)
        );
        assert_eq!(
            end(&mut s, Verdict::Runs),
            Err(CoreError::InvalidTransition)
        );
        assert!(!is_boot_allowed(&s.source.load().unwrap()));
        let answer = resolve(&mut s, keep).unwrap();
        match keep {
            Keep::Target => {
                assert_eq!(
                    (answer, s.entry()),
                    (None, Some(LedgerEntry::Trying(s.tuple)))
                );
            }
            Keep::Source => {
                assert_eq!(answer.unwrap().kind, CertKind::Aborted);
                assert!(!s.fenced());
            }
        }
        assert_eq!(
            resolve(&mut s, Keep::Source),
            Err(CoreError::InvalidTransition)
        );
    }
}

#[test]
fn an_open_trial_refuses_every_other_way_to_end_it() {
    let mut s = trying();
    assert_eq!(
        withdraw_admission(&mut s.target, &mut s.dest, &s.auth, &s.tuple.migration_id),
        Err(CoreError::InvalidTransition)
    );
    let cert =
        Certificate::sign(&s.auth, &s.tuple.source_key, CertKind::Activate, s.tuple).unwrap();
    assert_eq!(
        begin_trial(&mut s.target, &s.auth, &s.clock, &cert),
        Err(CoreError::InvalidTransition)
    );
    assert_eq!(
        activate(&mut s.target, &mut s.dest, &s.auth, &s.clock, &cert),
        Err(CoreError::InvalidTransition)
    );
    assert_eq!(
        resolve(&mut s, Keep::Source),
        Err(CoreError::InvalidTransition)
    );
    assert_eq!(s.entry(), Some(LedgerEntry::Trying(s.tuple)));
}
