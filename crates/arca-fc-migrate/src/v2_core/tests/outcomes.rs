use super::*;

#[test]
fn admission_and_activation_enforce_deadline_and_workspace_exclusion() {
    let mut s = Scenario::new();
    s.clock.0 = s.tuple.not_after_unix_s + 1;
    assert_eq!(s.start(), Err(CoreError::Expired));
    assert_eq!(s.target.writes.count, 0);
    s.clock.0 -= 1;
    let cert = s.start().unwrap();
    let mut later = s.tuple;
    later.migration_id.0[0] ^= 1;
    assert_eq!(
        admit(&mut s.target, &s.auth, &s.clock, later),
        Err(CoreError::Fenced)
    );
    s.clock.0 += 1;
    assert_eq!(
        activate(&mut s.target, &mut s.dest, &s.auth, &s.clock, &cert),
        Err(CoreError::Expired)
    );
    assert_eq!(s.dest.loads, 0);
    assert!(matches!(s.query(), Ok(QueryReply::Aborted(_))));
    later.not_after_unix_s += 10;
    admit(&mut s.target, &s.auth, &s.clock, later).unwrap();
    assert!(matches!(s.query(), Ok(QueryReply::Aborted(_))));
    assert_eq!(s.dest.stops, 1);
    assert_eq!(
        s.target.dest_fence(&later.workspace_id).unwrap(),
        Some(later.migration_id)
    );
    s.invariants();
}

#[test]
fn unknown_queries_never_authorize_rollback_even_with_orphan_fence() {
    for orphan in [false, true] {
        let mut s = Scenario::new();
        if orphan {
            s.target.writes.fail_at = Some(2);
            assert!(s.start().is_err());
        }
        let query = proof(CertKind::QueryOutcome, s.tuple);
        let result = handle_query_outcome(&mut s.target, &mut s.dest, &s.auth, &query);
        assert_eq!(result, Ok(QueryReply::Unknown));
        assert_eq!(s.fenced(), orphan);
        assert_eq!(s.entry(), None);
        assert_eq!(s.dest.stops, 0);
        assert_eq!(s.auth.signatures.get(), 0);
        s.invariants();
    }
}

#[test]
fn query_requires_signature_exact_tuple_and_workspace_lock() {
    let mut s = Scenario::new();
    s.start().unwrap();
    let query = build_query_outcome(&s.source, &s.auth).unwrap();
    let mut unsigned = query;
    unsigned.signature = Signature([0; 64]);
    let wrong = Certificate::sign(
        &s.auth,
        &s.tuple.target_key,
        CertKind::QueryOutcome,
        s.tuple,
    )
    .unwrap();
    let mut changed = s.tuple;
    changed.not_after_unix_s += 1;
    for invalid in [
        unsigned,
        wrong,
        proof(CertKind::Activate, s.tuple),
        proof(CertKind::QueryOutcome, changed),
    ] {
        let result = handle_query_outcome(&mut s.target, &mut s.dest, &s.auth, &invalid);
        assert!(matches!(result, Err(CoreError::Auth(_))));
        assert_eq!(s.entry(), Some(LedgerEntry::Admitted(s.tuple)));
    }
    assert!(s.target.try_lock_workspace(&s.tuple.workspace_id).unwrap());
    assert_eq!(s.query(), Ok(QueryReply::Busy));
    assert_eq!(s.dest.stops, 0);
    s.target.unlock_workspace(&s.tuple.workspace_id);
    assert!(matches!(s.query(), Ok(QueryReply::Aborted(_))));
    assert_eq!(s.dest.stops, 1);
    assert_eq!(s.entry(), Some(LedgerEntry::Aborted(s.tuple)));
    s.invariants();
}

#[test]
fn foreign_or_mismatched_evidence_cannot_change_either_side() {
    let mut s = Scenario::new();
    s.start().unwrap();
    let mut other = s.tuple;
    other.source_key.0[0] ^= 1;
    let forged = proof(CertKind::Activate, other);
    let result = activate(&mut s.target, &mut s.dest, &s.auth, &s.clock, &forged);
    assert_eq!(result, Err(CoreError::Auth(AuthError::WrongTuple)));
    assert_eq!(s.dest.loads, 0);
    for kind in [CertKind::Aborted, CertKind::Resumed] {
        let foreign = Certificate::sign(&s.auth, &s.tuple.source_key, kind, s.tuple).unwrap();
        for invalid in [foreign, proof(kind, other), proof(CertKind::Ready, s.tuple)] {
            assert!(apply_aborted(&mut s.source, &mut s.origin, &s.auth, &invalid).is_err());
            assert!(apply_resumed(&mut s.source, &mut s.origin, &s.auth, &invalid).is_err());
        }
    }
    assert_eq!(s.origin.resumes, 0);
    assert_eq!(s.origin.stops, 0);
    assert_eq!(s.source.mark, Some(SourceMark::Activated(s.tuple)));
    s.source.legacy = true;
    assert_eq!(
        build_query_outcome(&s.source, &s.auth),
        Err(CoreError::UnrecognizedState)
    );
    s.invariants();
}

#[test]
fn competing_abort_wins_cas_before_commit_and_resume() {
    let mut s = Scenario::new();
    s.target.abort_race = true;
    assert_eq!(s.transfer(), Err(CoreError::Store(StoreError::Conflict)));
    assert_eq!(s.dest.loads, 1);
    assert_eq!(s.dest.resumes, 0);
    assert_eq!(s.dest.state, VmState::Paused);
    assert_eq!(s.entry(), Some(LedgerEntry::Aborted(s.tuple)));
    assert!(s.fenced());
    assert!(matches!(s.query(), Ok(QueryReply::Aborted(_))));
    assert_eq!(s.dest.state, VmState::Stopped);
    assert!(!s.fenced());
    s.invariants();
}

#[test]
fn failed_load_persists_abort_before_stop_and_only_signs_after_cleanup() {
    let mut s = Scenario::new();
    s.dest.fail_load = true;
    s.dest.fail_stop = true;
    assert_eq!(s.transfer(), Err(CoreError::Vm(VmError::Unavailable)));
    assert_eq!(s.dest.stops, 1);
    assert_eq!(s.entry(), Some(LedgerEntry::Aborted(s.tuple)));
    assert!(s.fenced());
    assert_eq!(s.auth.signatures.get(), 2); // Ready and Activate only.
    s.clock.0 = s.tuple.not_after_unix_s;
    assert_eq!(gc_aborted(&mut s.target, &s.clock), Ok(0));
    s.dest.fail_stop = false;
    let QueryReply::Aborted(aborted) = s.query().unwrap() else {
        panic!("cleanup should finish");
    };
    aborted
        .verify(&s.auth, &s.tuple.target_key, CertKind::Aborted, &s.tuple)
        .unwrap();
    assert_eq!(s.dest.stops, 2);
    assert!(!s.fenced());
    assert_eq!(s.query(), Ok(QueryReply::Aborted(aborted)));
    assert_eq!(s.dest.stops, 2);
    s.invariants();
}

#[test]
fn query_abort_write_failures_preserve_cleanup_order() {
    for k in [3, 4] {
        let mut s = Scenario::new();
        s.start().unwrap();
        s.target.writes.fail_at = Some(k);
        assert_eq!(s.query(), Err(CoreError::Store(StoreError::Unavailable)));
        assert_eq!(s.auth.signatures.get(), 3); // No outcome signature.
        assert!(s.fenced());
        if k == 3 {
            assert_eq!(s.entry(), Some(LedgerEntry::Admitted(s.tuple)));
            assert_eq!(s.dest.stops, 0);
        } else {
            assert_eq!(s.entry(), Some(LedgerEntry::Aborted(s.tuple)));
            assert_eq!(s.dest.stops, 1);
        }
        assert!(matches!(s.query(), Ok(QueryReply::Aborted(_))));
        assert!(!s.fenced());
        s.invariants();
    }
}

#[test]
fn failed_resume_or_unreadable_state_is_uncertain_and_never_aborts() {
    for fail_resume in [true, false] {
        let mut s = Scenario::new();
        s.dest.fail_resume = fail_resume;
        s.dest.fail_state = !fail_resume;
        assert_eq!(s.transfer(), Err(CoreError::Uncertain));
        assert_eq!(s.entry(), Some(LedgerEntry::Uncertain(s.tuple)));
        assert_eq!(s.query(), Ok(QueryReply::Uncertain));
        assert_eq!(s.dest.stops, 0);
        assert!(s.fenced());
        assert_eq!(s.auth.signatures.get(), 3);
        s.invariants();
    }
}

#[test]
fn recovery_after_resume_retries_each_write_and_replays_only_ledger_outcome() {
    for k in [5, 6, 7] {
        let mut s = Scenario::new();
        s.target.writes.fail_at = Some(4);
        assert_eq!(s.transfer(), Err(CoreError::Store(StoreError::Unavailable)));
        assert_eq!(s.dest.state, VmState::Running);
        assert_eq!(s.entry(), Some(LedgerEntry::Committed(s.tuple)));
        assert_eq!(s.query(), Ok(QueryReply::Uncertain));
        assert!(s.fenced());
        s.target.writes.fail_at = Some(k);
        let id = s.tuple.migration_id;
        let result = recover_committed(&mut s.target, &s.dest, &s.auth, &id);
        if k < 7 {
            assert_eq!(result, Err(CoreError::Store(StoreError::Unavailable)));
            assert!(s.fenced());
        } else {
            assert_eq!(result.unwrap().kind, CertKind::Resumed);
        }
        if k == 5 {
            assert_eq!(s.entry(), Some(LedgerEntry::Committed(s.tuple)));
            recover_committed(&mut s.target, &s.dest, &s.auth, &id).unwrap();
        }
        s.dest.fail_state = true;
        assert!(matches!(s.query(), Ok(QueryReply::Resumed(_))));
        assert_eq!(s.entry(), Some(LedgerEntry::Resumed(s.tuple)));
        assert_eq!(s.dest.resumes, 1);
        assert!(!s.fenced());
        s.invariants();
    }
}

#[test]
fn failed_uncertain_write_recovers_without_second_resume() {
    let mut s = Scenario::new();
    s.dest.fail_resume = true;
    s.target.writes.fail_at = Some(4);
    assert!(s.transfer().is_err());
    assert_eq!(s.entry(), Some(LedgerEntry::Committed(s.tuple)));
    let id = s.tuple.migration_id;
    s.target.writes.fail_at = Some(5);
    assert!(recover_committed(&mut s.target, &s.dest, &s.auth, &id).is_err());
    assert_eq!(s.entry(), Some(LedgerEntry::Committed(s.tuple)));
    s.dest.fail_state = true;
    assert_eq!(
        recover_committed(&mut s.target, &s.dest, &s.auth, &id),
        Err(CoreError::Uncertain)
    );
    assert_eq!(s.entry(), Some(LedgerEntry::Uncertain(s.tuple)));
    assert_eq!(s.dest.resumes, 1);
    assert!(s.fenced());
    s.invariants();
}

#[test]
fn aborted_gc_advances_floor_before_deletion_and_resists_clock_rollback() {
    // Fail the floor write, fail deletion, or leave both GC calls fault-free.
    for fail_at in [Some(5), Some(6), None] {
        let mut s = Scenario::new();
        s.dest.fail_load = true;
        assert_eq!(s.transfer().unwrap().kind, CertKind::Aborted);
        s.target.writes.fail_at = fail_at;
        s.clock.0 = s.tuple.not_after_unix_s;
        let result = gc_aborted(&mut s.target, &s.clock);
        if let Some(k) = fail_at {
            assert_eq!(result, Err(CoreError::Store(StoreError::Unavailable)));
            assert_eq!(s.entry(), Some(LedgerEntry::Aborted(s.tuple)));
            assert_eq!(s.target.floor().unwrap(), if k == 5 { 0 } else { 100 });
            assert_eq!(gc_aborted(&mut s.target, &s.clock), Ok(1));
        } else {
            assert_eq!(result, Ok(1));
        }
        assert_eq!(s.entry(), None);
        s.clock.0 = 1;
        assert_eq!(gc_aborted(&mut s.target, &s.clock), Ok(0));
        assert_eq!(s.target.floor().unwrap(), 100);
        let old = proof(CertKind::Activate, s.tuple);
        assert_eq!(
            activate(&mut s.target, &mut s.dest, &s.auth, &s.clock, &old),
            Err(CoreError::Expired)
        );
        assert_eq!(
            admit(&mut s.target, &s.auth, &s.clock, s.tuple),
            Err(CoreError::Expired)
        );
        assert_eq!(s.query(), Ok(QueryReply::Unknown));
        s.invariants();
    }
}

#[test]
fn restored_floor_blocks_stale_admission_and_saturates() {
    for restored in [false, true] {
        let mut s = Scenario::new();
        if restored {
            s.start().unwrap();
        }
        s.target.writes.fail_at = Some(s.target.writes.count + 1);
        assert!(init_or_restore_floor(&mut s.target, &s.clock, 50).is_err());
        assert_eq!(s.target.floor().unwrap(), 0);
        assert_eq!(init_or_restore_floor(&mut s.target, &s.clock, 50), Ok(100));
        let old = proof(CertKind::Activate, s.tuple);
        assert_eq!(
            activate(&mut s.target, &mut s.dest, &s.auth, &s.clock, &old),
            Err(CoreError::Expired)
        );
        assert_eq!(s.dest.loads, 0);
        s.clock.0 = 5;
        assert_eq!(init_or_restore_floor(&mut s.target, &s.clock, 1), Ok(100));
        assert_eq!(
            init_or_restore_floor(&mut s.target, &s.clock, u64::MAX),
            Ok(u64::MAX)
        );
        s.invariants();
    }
}

#[test]
fn retired_gc_requires_exact_source_ack_and_post_commit_entry() {
    let tuple = attempt();
    for entry in [
        LedgerEntry::Admitted(tuple),
        LedgerEntry::Aborted(tuple),
        LedgerEntry::Committed(tuple),
        LedgerEntry::Resumed(tuple),
        LedgerEntry::Uncertain(tuple),
    ] {
        let mut ledger = CrashableTargetLedger::default();
        let auth = FakeAuthority::default();
        let id = tuple.migration_id;
        ledger.entries.insert(id, entry);
        assert_eq!(gc_aborted(&mut ledger, &FakeClock(99)), Ok(0));
        if !matches!(entry, LedgerEntry::Aborted(_)) {
            assert_eq!(gc_aborted(&mut ledger, &FakeClock(101)), Ok(0));
        }
        let wrong =
            Certificate::sign(&auth, &tuple.target_key, CertKind::RetiredAck, tuple).unwrap();
        let mut changed = tuple;
        changed.snapshot_digest.0[0] ^= 1;
        for invalid in [
            wrong,
            proof(CertKind::QueryOutcome, tuple),
            proof(CertKind::RetiredAck, changed),
        ] {
            assert!(handle_retired_ack(&mut ledger, &auth, &invalid).is_err());
            assert_eq!(ledger.get(&id).unwrap(), Some(entry));
        }
        let ack = proof(CertKind::RetiredAck, tuple);
        let result = handle_retired_ack(&mut ledger, &auth, &ack);
        if matches!(entry, LedgerEntry::Admitted(_) | LedgerEntry::Aborted(_)) {
            assert_eq!(result, Err(CoreError::InvalidTransition));
            assert_eq!(ledger.get(&id).unwrap(), Some(entry));
        } else {
            result.unwrap();
            assert_eq!(ledger.get(&id).unwrap(), None);
        }
        assert!(ledger.locks.is_empty());
    }
}
