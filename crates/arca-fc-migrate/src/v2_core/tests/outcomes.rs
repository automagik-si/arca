use super::*;

#[test]
fn admission_and_activation_enforce_deadline_and_workspace_exclusion() {
    let mut s = Scenario::new();
    s.clock.0 = s.tuple.not_after_unix_s + 1;
    assert_eq!(s.start(), Err(CoreError::Expired));
    assert_eq!(s.target.writes.count, 0);
    s.clock.0 -= 2;
    let cert = s.start().unwrap();
    let mut later = s.tuple;
    later.migration_id.0[0] ^= 1;
    assert_eq!(
        admit(&mut s.target, &s.auth, &s.clock, later),
        Err(CoreError::Fenced)
    );
    s.clock.0 += 2;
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
        Some(DestFence::from(&later))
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
fn observed_state_decides_commit_even_if_resume_times_out() {
    for running in [false, true] {
        let mut s = Scenario::new();
        s.dest.resume_error_after_effect = running;
        s.dest.fail_resume = !running;
        if running {
            assert_eq!(s.transfer().unwrap().kind, CertKind::Resumed);
            assert_eq!(s.entry(), Some(LedgerEntry::Resumed(s.tuple)));
            assert!(!s.fenced());
        } else {
            assert_eq!(s.transfer(), Err(CoreError::Uncertain));
            assert_eq!(s.entry(), Some(LedgerEntry::Uncertain(s.tuple)));
            assert_eq!(s.query(), Ok(QueryReply::Uncertain));
            assert!(s.fenced());
        }
        assert_eq!(s.dest.stops, 0);
        assert_eq!(s.dest.resumes, 1);
        s.invariants();
    }
}

#[test]
fn transient_observation_failure_preserves_committed_until_recovery() {
    let mut s = Scenario::new();
    s.dest.fail_state = true;
    assert_eq!(s.transfer(), Err(CoreError::Vm(VmError::Unavailable)));
    let id = s.tuple.migration_id;
    assert_eq!(
        recover_committed(&mut s.target, &mut s.dest, &s.auth, &id),
        Err(CoreError::Vm(VmError::Unavailable))
    );
    assert_eq!(s.entry(), Some(LedgerEntry::Committed(s.tuple)));
    assert!(s.fenced());
    assert_eq!(s.auth.signatures.get(), 2);
    s.dest.fail_state = false;
    assert_eq!(
        recover_committed(&mut s.target, &mut s.dest, &s.auth, &id)
            .unwrap()
            .kind,
        CertKind::Resumed
    );
    assert_eq!(s.dest.resumes, 1);
    s.invariants();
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
        let result = recover_committed(&mut s.target, &mut s.dest, &s.auth, &id);
        if k < 7 {
            assert_eq!(result, Err(CoreError::Store(StoreError::Unavailable)));
            assert!(s.fenced());
        } else {
            assert_eq!(result.unwrap().kind, CertKind::Resumed);
        }
        if k == 5 {
            assert_eq!(s.entry(), Some(LedgerEntry::Committed(s.tuple)));
            recover_committed(&mut s.target, &mut s.dest, &s.auth, &id).unwrap();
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
fn a_failed_uncertain_write_leaves_the_commit_and_recovers() {
    let mut s = Scenario::new();
    s.dest.fail_resume = true;
    s.target.writes.fail_at = Some(4);
    assert!(s.transfer().is_err());
    assert_eq!(s.entry(), Some(LedgerEntry::Committed(s.tuple)));
    let id = s.tuple.migration_id;
    s.target.writes.fail_at = Some(5);
    assert!(recover_committed(&mut s.target, &mut s.dest, &s.auth, &id).is_err());
    assert_eq!(s.entry(), Some(LedgerEntry::Committed(s.tuple)));
    s.dest.state = VmState::Stopped;
    assert_eq!(
        recover_committed(&mut s.target, &mut s.dest, &s.auth, &id),
        Err(CoreError::Uncertain)
    );
    assert_eq!(s.entry(), Some(LedgerEntry::Uncertain(s.tuple)));
    // Once at the switch and once more when the move was settled.
    assert_eq!(s.dest.resumes, 2);
    assert!(s.fenced());
    s.invariants();
}

#[test]
fn aborted_gc_requires_ack_and_durable_floor_even_after_a_partition() {
    for fail_floor in [true, false] {
        let mut s = Scenario::new();
        s.dest.fail_load = true;
        assert_eq!(s.transfer().unwrap().kind, CertKind::Aborted);
        let query = build_query_outcome(&s.source, &s.auth).unwrap();
        s.clock.0 = s.tuple.not_after_unix_s;
        if fail_floor {
            s.target.writes.fail_at = Some(s.target.writes.count + 1);
            assert_eq!(
                gc_aborted(&mut s.target, &s.clock),
                Err(CoreError::Store(StoreError::Unavailable))
            );
            assert_eq!(s.target.floor().unwrap(), 0);
        }
        assert_eq!(gc_aborted(&mut s.target, &s.clock), Ok(0));
        let QueryReply::Aborted(abort) = s.query().unwrap() else {
            panic!("missing abort after partition");
        };
        let ack = apply_aborted(&mut s.source, &mut s.origin, &s.auth, &abort).unwrap();
        assert_eq!(s.source.mark, None);
        assert_eq!(
            ack.verify(
                &s.auth,
                &s.tuple.source_key,
                CertKind::RollbackAck,
                &s.tuple
            ),
            Ok(())
        );
        handle_rollback_ack(&mut s.target, &s.auth, &ack).unwrap();
        handle_rollback_ack(&mut s.target, &s.auth, &ack).unwrap();
        s.target.writes.fail_at = Some(s.target.writes.count + 2);
        assert_eq!(
            gc_aborted(&mut s.target, &s.clock),
            Err(CoreError::Store(StoreError::Unavailable))
        );
        assert_eq!(s.entry(), Some(LedgerEntry::RollbackAcknowledged(s.tuple)));
        assert_eq!(s.target.floor().unwrap(), s.tuple.not_after_unix_s);
        s.clock.0 = T0 + 1;
        assert_eq!(gc_aborted(&mut s.target, &s.clock), Ok(1));
        assert_eq!(s.entry(), None);
        assert_eq!(s.target.floor().unwrap(), s.tuple.not_after_unix_s);
        assert_eq!(
            handle_query_outcome(&mut s.target, &mut s.dest, &s.auth, &query),
            Ok(QueryReply::Unknown)
        );
        assert_eq!(
            admit(&mut s.target, &s.auth, &s.clock, s.tuple),
            Err(CoreError::Expired)
        );
        assert_eq!(
            activate(
                &mut s.target,
                &mut s.dest,
                &s.auth,
                &s.clock,
                &proof(CertKind::Activate, s.tuple)
            ),
            Err(CoreError::Expired)
        );
        s.invariants();
    }
}

#[test]
fn restored_floor_blocks_stale_admission_and_refuses_implausible_clock() {
    for restored in [false, true] {
        let mut s = Scenario::new();
        if restored {
            s.start().unwrap();
        }
        s.target.writes.fail_at = Some(s.target.writes.count + 1);
        assert!(init_or_restore_floor(&mut s.target, &s.clock).is_err());
        assert_eq!(s.target.floor().unwrap(), 0);
        assert_eq!(
            init_or_restore_floor(&mut s.target, &s.clock),
            Ok(T0 + 50 + MAX_ACTIVATE_WINDOW_S)
        );
        let old = proof(CertKind::Activate, s.tuple);
        assert_eq!(
            activate(&mut s.target, &mut s.dest, &s.auth, &s.clock, &old),
            Err(CoreError::Expired)
        );
        assert_eq!(s.dest.loads, 0);
        s.clock.0 = T0 + 5;
        assert_eq!(
            init_or_restore_floor(&mut s.target, &s.clock),
            Ok(T0 + 50 + MAX_ACTIVATE_WINDOW_S)
        );
        for bad in [u64::MAX, T0 + 365 * 24 * 60 * 60] {
            s.clock.0 = bad;
            assert_eq!(
                init_or_restore_floor(&mut s.target, &s.clock),
                Err(CoreError::ImplausibleClock)
            );
            assert_eq!(
                gc_aborted(&mut s.target, &s.clock),
                Err(CoreError::ImplausibleClock)
            );
            assert_eq!(s.target.floor().unwrap(), T0 + 50 + MAX_ACTIVATE_WINDOW_S);
        }
        s.invariants();
    }
}

#[test]
fn retired_gc_requires_exact_source_ack_resumed_entry_and_floor() {
    let tuple = attempt();
    for entry in [
        LedgerEntry::Admitted(tuple),
        LedgerEntry::Aborted(tuple),
        LedgerEntry::RollbackAcknowledged(tuple),
        LedgerEntry::Committed(tuple),
        LedgerEntry::Resumed(tuple),
        LedgerEntry::Uncertain(tuple),
    ] {
        let mut ledger = CrashableTargetLedger::default();
        let auth = FakeAuthority::default();
        let id = tuple.migration_id;
        ledger.entries.insert(id, entry);
        assert_eq!(gc_aborted(&mut ledger, &FakeClock(T0 + 99)), Ok(0));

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
        if !matches!(entry, LedgerEntry::Resumed(_)) {
            assert_eq!(result, Err(CoreError::InvalidTransition));
            assert_eq!(ledger.get(&id).unwrap(), Some(entry));
        } else {
            assert_eq!(result, Err(CoreError::Busy));
            assert_eq!(gc_aborted(&mut ledger, &FakeClock(T0 + 100)), Ok(0));
            handle_retired_ack(&mut ledger, &auth, &ack).unwrap();
            assert_eq!(ledger.get(&id).unwrap(), None);
        }
        // Covered by the floor, only an acknowledged rollback may go.
        if !matches!(entry, LedgerEntry::Resumed(_)) {
            let acknowledged = matches!(entry, LedgerEntry::RollbackAcknowledged(_));
            assert_eq!(
                gc_aborted(&mut ledger, &FakeClock(T0 + 100)),
                Ok(usize::from(acknowledged))
            );
            assert_eq!(ledger.get(&id).unwrap(), (!acknowledged).then_some(entry));
            if !acknowledged {
                assert_eq!(
                    handle_retired_ack(&mut ledger, &auth, &ack),
                    Err(CoreError::InvalidTransition)
                );
                assert_eq!(ledger.get(&id).unwrap(), Some(entry));
            }
        }
        assert!(ledger.locks.is_empty());
    }
}

#[test]
fn an_idle_target_recovers_its_floor_and_its_orphan_fence() {
    const DAY: u64 = 24 * 60 * 60;
    let mut s = Scenario::new();
    init_or_restore_floor(&mut s.target, &s.clock).unwrap();
    let idle_from = s.target.floor().unwrap();
    // 31 idle days later an admission stops between its fence and its ledger entry.
    s.clock.0 = idle_from + 31 * DAY;
    s.tuple.not_after_unix_s = s.clock.0 + 100;
    s.target.writes.fail_at = Some(s.target.writes.count + 2);
    assert!(s.start().is_err());
    assert_eq!(s.entry(), None);
    let ws = s.tuple.workspace_id;
    s.clock.0 = s.tuple.not_after_unix_s;
    for _ in 0..2 {
        assert_eq!(
            gc_aborted(&mut s.target, &s.clock),
            Err(CoreError::ImplausibleClock)
        );
        assert_eq!(
            init_or_restore_floor(&mut s.target, &s.clock),
            Err(CoreError::ImplausibleClock)
        );
        assert_eq!(
            release_orphan_fence(&mut s.target, ws, false),
            Err(CoreError::Busy)
        );
    }
    // An attested time is still held to the range a clock can have, and never moves the floor back.
    for bad in [0, T0 - 1, u64::MAX, idle_from - 1] {
        assert_eq!(
            repair_floor(&mut s.target, bad),
            Err(CoreError::ImplausibleClock)
        );
        assert_eq!(s.target.floor().unwrap(), idle_from);
    }
    s.target.writes.fail_at = Some(s.target.writes.count + 1);
    assert_eq!(
        repair_floor(&mut s.target, s.clock.0),
        Err(CoreError::Store(StoreError::Unavailable))
    );
    assert_eq!(repair_floor(&mut s.target, s.clock.0), Ok(s.clock.0));
    release_orphan_fence(&mut s.target, ws, false).unwrap();
    assert!(!s.fenced());
    // The ordinary calls work again, and so does the workspace.
    s.clock.0 += 1;
    gc_aborted(&mut s.target, &s.clock).unwrap();
    s.tuple.migration_id.0[0] ^= 1;
    s.tuple.not_after_unix_s = s.clock.0 + 100;
    assert_eq!(s.transfer().unwrap().kind, CertKind::Resumed);
    s.invariants();
}

#[test]
fn a_fresh_ledger_refuses_a_clock_that_was_never_set() {
    const YEAR: u64 = 365 * 24 * 60 * 60;
    for bad in [0, T0 - 1, T0 + 74 * YEAR, u64::MAX] {
        let mut ledger = CrashableTargetLedger::default();
        for result in [
            init_or_restore_floor(&mut ledger, &FakeClock(bad)).map(|_| ()),
            gc_aborted(&mut ledger, &FakeClock(bad)).map(|_| ()),
        ] {
            assert_eq!(result, Err(CoreError::ImplausibleClock));
        }
        assert_eq!(ledger.floor().unwrap(), 0);
        assert_eq!(ledger.writes.count, 0);
    }
    let mut ledger = CrashableTargetLedger::default();
    init_or_restore_floor(&mut ledger, &FakeClock(T0 + 5 * YEAR)).unwrap();
}

#[test]
fn retired_attempt_cannot_be_readmitted_or_loaded_twice() {
    let mut s = Scenario::new();
    assert_eq!(s.complete(), Err(CoreError::Busy));
    assert_eq!(s.source.mark, Some(SourceMark::Retired(s.tuple)));
    assert_eq!(s.entry(), Some(LedgerEntry::Resumed(s.tuple)));
    let activate_cert = s.issued_activate.unwrap();
    for now in [s.clock.0, s.tuple.not_after_unix_s] {
        s.clock.0 = now;
        assert_eq!(
            admit(&mut s.target, &s.auth, &s.clock, s.tuple),
            Err(CoreError::InvalidTransition)
        );
        assert_eq!(
            activate(
                &mut s.target,
                &mut s.dest,
                &s.auth,
                &s.clock,
                &activate_cert
            ),
            Err(CoreError::InvalidTransition)
        );
    }
    gc_aborted(&mut s.target, &s.clock).unwrap();
    let ack = proof(CertKind::RetiredAck, s.tuple);
    s.target.writes.fail_at = Some(s.target.writes.count + 1);
    assert_eq!(
        handle_retired_ack(&mut s.target, &s.auth, &ack),
        Err(CoreError::Store(StoreError::Unavailable))
    );
    handle_retired_ack(&mut s.target, &s.auth, &ack).unwrap();
    s.clock.0 -= 1;
    assert_eq!(
        admit(&mut s.target, &s.auth, &s.clock, s.tuple),
        Err(CoreError::Expired)
    );
    assert_eq!(
        activate(
            &mut s.target,
            &mut s.dest,
            &s.auth,
            &s.clock,
            &activate_cert
        ),
        Err(CoreError::Expired)
    );
    assert_eq!(s.dest.loads, 1);
    assert_eq!(s.dest.resumes, 1);
    s.invariants();
}

#[test]
fn admission_and_issuance_enforce_shared_window_and_distinct_keys() {
    for self_migration in [false, true] {
        let mut s = Scenario::new();
        s.tuple.not_after_unix_s = s.clock.0 + MAX_ACTIVATE_WINDOW_S;
        let error = if self_migration {
            s.tuple.source_key = s.tuple.target_key;
            CoreError::InvalidTransition
        } else {
            s.tuple.not_after_unix_s += 1;
            CoreError::Expired
        };
        assert_eq!(admit(&mut s.target, &s.auth, &s.clock, s.tuple), Err(error));
        let ready = proof(CertKind::Ready, s.tuple);
        assert_eq!(
            activate_source(
                &mut s.source,
                &mut s.origin,
                &s.auth,
                &s.clock,
                s.tuple,
                &ready
            ),
            Err(error)
        );
        assert_eq!(s.target.writes.count, 0);
        assert_eq!(s.origin.state, VmState::Running);
        assert_eq!(s.source.writes.count, 0);
        assert_eq!(s.auth.signatures.get(), 0);
    }
    let mut s = Scenario::new();
    s.tuple.not_after_unix_s = s.clock.0 + MAX_ACTIVATE_WINDOW_S;
    let ready = admit(&mut s.target, &s.auth, &s.clock, s.tuple).unwrap();
    assert_eq!(
        activate_source(
            &mut s.source,
            &mut s.origin,
            &s.auth,
            &FakeClock(s.tuple.not_after_unix_s),
            s.tuple,
            &ready
        ),
        Err(CoreError::Expired)
    );
    activate_source(
        &mut s.source,
        &mut s.origin,
        &s.auth,
        &s.clock,
        s.tuple,
        &ready,
    )
    .unwrap();
    init_or_restore_floor(&mut s.target, &s.clock).unwrap();
    assert_eq!(s.target.floor().unwrap(), s.tuple.not_after_unix_s);
}

#[test]
fn an_admission_is_not_an_orphan_fence_and_can_be_withdrawn() {
    let mut s = Scenario::new();
    s.source.writes.fail_at = Some(1);
    assert_eq!(s.start(), Err(CoreError::Store(StoreError::Unavailable)));
    assert!(s.fenced());
    assert_eq!(
        release_orphan_fence(&mut s.target, s.tuple.workspace_id, true),
        Err(CoreError::InvalidTransition)
    );
    let id = s.tuple.migration_id;
    let abort = withdraw_admission(&mut s.target, &mut s.dest, &s.auth, &id).unwrap();
    assert_eq!(abort.kind, CertKind::Aborted);
    assert_eq!(s.entry(), Some(LedgerEntry::Aborted(s.tuple)));
    assert!(!s.fenced());
    assert_eq!(s.origin.state, VmState::Running);
    s.invariants();
}

#[test]
fn an_orphan_fence_needs_the_lock_and_a_proof_or_the_end_of_its_window() {
    let mut s = Scenario::new();
    s.target.writes.fail_at = Some(2);
    assert!(s.start().is_err());
    let ws = s.tuple.workspace_id;
    assert_eq!(s.entry(), None);
    assert_eq!(
        s.target.dest_fence(&ws).unwrap(),
        Some(DestFence::from(&s.tuple))
    );
    s.clock.0 = s.tuple.not_after_unix_s;
    assert_eq!(
        release_orphan_fence(&mut s.target, ws, false),
        Err(CoreError::Busy)
    );
    gc_aborted(&mut s.target, &s.clock).unwrap();
    assert!(s.target.try_lock_workspace(&ws).unwrap());
    assert_eq!(
        release_orphan_fence(&mut s.target, ws, false),
        Err(CoreError::Busy)
    );
    s.target.unlock_workspace(&ws);
    let fence = s.target.dest_fence(&ws).unwrap().unwrap();
    release_orphan_fence(&mut s.target, ws, false).unwrap();
    assert!(!s.fenced());
    s.target.floor = 0;
    s.target.set_dest_fence(&ws, fence).unwrap();
    release_orphan_fence(&mut s.target, ws, true).unwrap();
    assert!(!s.fenced());
    assert_eq!(s.auth.signatures.get(), 0);
    s.invariants();
}

#[test]
fn a_load_that_outlives_the_window_is_withdrawn_and_never_resumed() {
    let mut s = Scenario::new();
    let cert = s.start().unwrap();
    let clock = TickingClock::from(s.tuple.not_after_unix_s);
    assert_eq!(
        activate(&mut s.target, &mut s.dest, &s.auth, &clock, &cert),
        Err(CoreError::Expired)
    );
    assert_eq!(s.entry(), Some(LedgerEntry::Admitted(s.tuple)));
    assert_eq!(s.dest.state, VmState::Paused);
    let id = s.tuple.migration_id;
    // Interrupt the abort CAS, then interrupt fence removal on its retry.
    for offset in [1, 2] {
        s.target.writes.fail_at = Some(s.target.writes.count + offset);
        assert_eq!(
            withdraw_admission(&mut s.target, &mut s.dest, &s.auth, &id),
            Err(CoreError::Store(StoreError::Unavailable))
        );
        assert!(s.fenced());
        s.invariants();
    }
    let abort = withdraw_admission(&mut s.target, &mut s.dest, &s.auth, &id).unwrap();
    assert_eq!(abort.kind, CertKind::Aborted);
    assert_eq!(s.dest.state, VmState::Stopped);
    assert_eq!(s.dest.resumes, 0);
    assert!(!s.fenced());
    s.invariants();
}

#[test]
fn interrupted_target_abort_and_source_rollback_recover_together() {
    for target_write in [1, 2] {
        for source_write in [1, 2] {
            let mut s = Scenario::new();
            s.start().unwrap();
            s.target.writes.fail_at = Some(s.target.writes.count + target_write);
            assert_eq!(s.query(), Err(CoreError::Store(StoreError::Unavailable)));
            s.invariants();
            let QueryReply::Aborted(abort) = s.query().unwrap() else {
                panic!("expected durable abort");
            };
            s.source.writes.fail_at = Some(s.source.writes.count + source_write);
            assert_eq!(
                apply_aborted(&mut s.source, &mut s.origin, &s.auth, &abort),
                Err(CoreError::Store(StoreError::Unavailable))
            );
            s.invariants();
            let ack = apply_aborted(&mut s.source, &mut s.origin, &s.auth, &abort).unwrap();
            let mut other = s.tuple;
            other.snapshot_digest.0[0] ^= 1;
            for invalid in [
                proof(CertKind::RetiredAck, s.tuple),
                proof(CertKind::RollbackAck, other),
            ] {
                assert!(handle_rollback_ack(&mut s.target, &s.auth, &invalid).is_err());
                assert_eq!(s.entry(), Some(LedgerEntry::Aborted(s.tuple)));
            }
            handle_rollback_ack(&mut s.target, &s.auth, &ack).unwrap();
            assert_eq!(gc_aborted(&mut s.target, &s.clock), Ok(0));
            s.clock.0 = s.tuple.not_after_unix_s;
            assert_eq!(gc_aborted(&mut s.target, &s.clock), Ok(1));
            assert_eq!(s.origin.resumes, 1);
            assert_eq!(s.dest.resumes, 0);
            s.invariants();
        }
    }
}

#[test]
fn an_uncertain_commit_settles_once_the_guest_runs_here() {
    let mut s = Scenario::new();
    s.dest.fail_resume = true;
    assert_eq!(s.transfer(), Err(CoreError::Uncertain));
    let id = s.tuple.migration_id;
    let writes = s.target.writes.count;
    assert_eq!(
        recover_committed(&mut s.target, &mut s.dest, &s.auth, &id),
        Err(CoreError::Uncertain)
    );
    assert_eq!(s.target.writes.count, writes);
    assert!(withdraw_admission(&mut s.target, &mut s.dest, &s.auth, &id).is_err());
    assert_eq!(s.dest.stops, 0);
    // The host lost power, and the guest was booted from its disk.
    s.dest.state = VmState::Running;
    let resumed = recover_committed(&mut s.target, &mut s.dest, &s.auth, &id).unwrap();
    assert_eq!(resumed.kind, CertKind::Resumed);
    assert!(!s.fenced());
    let retired = apply_resumed(&mut s.source, &mut s.origin, &s.auth, &resumed).unwrap();
    retired.stop.unwrap();
    assert_eq!(s.origin.state, VmState::Stopped);
}

#[test]
fn a_committed_guest_that_is_still_paused_goes_on_when_the_move_is_settled() {
    // The target's helper was killed between the commit and the resume.
    let mut s = Scenario::new();
    s.dest.fail_resume = true;
    assert_eq!(s.transfer(), Err(CoreError::Uncertain));
    assert_eq!(s.dest.state, VmState::Paused);
    s.dest.fail_resume = false;
    let id = s.tuple.migration_id;
    let resumed = recover_committed(&mut s.target, &mut s.dest, &s.auth, &id).unwrap();
    assert_eq!(resumed.kind, CertKind::Resumed);
    assert_eq!(s.dest.state, VmState::Running);
    assert!(!s.fenced());
    s.invariants();
}

#[test]
fn a_withdrawn_admission_can_never_be_activated() {
    let mut s = Scenario::new();
    let cert = s.start().unwrap();
    let id = s.tuple.migration_id;
    // Interrupt the abort entry, then the removal of the fence.
    for offset in [1, 2] {
        s.target.writes.fail_at = Some(s.target.writes.count + offset);
        assert_eq!(
            withdraw_admission(&mut s.target, &mut s.dest, &s.auth, &id),
            Err(CoreError::Store(StoreError::Unavailable))
        );
        assert!(s.fenced());
        s.invariants();
    }
    let abort = withdraw_admission(&mut s.target, &mut s.dest, &s.auth, &id).unwrap();
    assert_eq!(abort.kind, CertKind::Aborted);
    assert!(!s.fenced());
    assert_eq!(
        activate(&mut s.target, &mut s.dest, &s.auth, &s.clock, &cert),
        Err(CoreError::InvalidTransition)
    );
    assert_eq!(s.dest.loads, 0);
    apply_aborted(&mut s.source, &mut s.origin, &s.auth, &abort).unwrap();
    assert_eq!(s.origin.state, VmState::Running);
    s.invariants();
    s.tuple.migration_id.0[0] ^= 1;
    let unknown = s.tuple.migration_id;
    assert_eq!(
        withdraw_admission(&mut s.target, &mut s.dest, &s.auth, &unknown),
        Err(CoreError::InvalidTransition)
    );
}
