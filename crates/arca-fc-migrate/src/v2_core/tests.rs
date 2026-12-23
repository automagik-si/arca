use super::*;
use fakes::*;

mod fakes;
mod outcomes;
mod trial;

/// The start of the tests' clock: the first second a fresh ledger accepts.
const T0: u64 = EARLIEST_UNIX_S;

const KINDS: [CertKind; 7] = [
    CertKind::Ready,
    CertKind::Activate,
    CertKind::Resumed,
    CertKind::Aborted,
    CertKind::QueryOutcome,
    CertKind::RetiredAck,
    CertKind::RollbackAck,
];

fn attempt() -> AttemptTuple {
    AttemptTuple {
        workspace_id: WorkspaceId::try_from("svc_0123456789abcdef0123456789abcdef").unwrap(),
        migration_id: MigrationId([1; 16]),
        source_key: KeyId([2; 32]),
        target_key: KeyId([3; 32]),
        snapshot_digest: Digest32([4; 32]),
        not_after_unix_s: T0 + 100,
    }
}

fn proof(kind: CertKind, tuple: AttemptTuple) -> Certificate {
    let signer = match kind {
        CertKind::Ready | CertKind::Resumed | CertKind::Aborted => tuple.target_key,
        CertKind::Activate
        | CertKind::QueryOutcome
        | CertKind::RetiredAck
        | CertKind::RollbackAck => tuple.source_key,
    };
    Certificate::sign(&FakeAuthority::default(), &signer, kind, tuple).unwrap()
}

#[test]
fn workspace_id_rejects_noncanonical_bytes() {
    let valid = *attempt().workspace_id.as_bytes();
    assert!(WorkspaceId::new(&valid[..35]).is_err());
    assert!(WorkspaceId::new(&[b'a'; 37]).is_err());
    let invalid_bytes = [
        (0, b'S'),
        (3, b'-'),
        (4, b'A'),
        (35, b'g'),
        (7, 0),
        (9, 0xff),
    ];
    for (index, byte) in invalid_bytes {
        let mut invalid = valid;
        invalid[index] = byte;
        assert!(WorkspaceId::new(&invalid).is_err());
    }
}

#[test]
fn canonical_layout_and_every_bit_are_bound_for_all_kinds() {
    let auth = FakeAuthority::default();
    let mut tuple = attempt();
    tuple.not_after_unix_s = 0x0102_0304_0506_0708;
    for (index, kind) in KINDS.into_iter().enumerate() {
        let cert = proof(kind, tuple);
        let bytes = canonical_signing_bytes(kind, &tuple);
        assert_eq!(bytes, canonical_signing_bytes(kind, &tuple));
        assert_eq!(bytes.len(), 176);
        assert_eq!(&bytes[..19], b"arca-fc-migrate-v2:");
        assert_eq!(bytes[19], index as u8 + 1);
        assert_eq!(&bytes[20..56], tuple.workspace_id.as_bytes());
        assert_eq!(&bytes[56..72], &[1; 16]);
        assert_eq!(&bytes[72..104], &[2; 32]);
        assert_eq!(&bytes[104..136], &[3; 32]);
        assert_eq!(&bytes[136..168], &[4; 32]);
        assert_eq!(&bytes[168..], &[1, 2, 3, 4, 5, 6, 7, 8]);
        let (signer, other) = match kind {
            CertKind::Ready | CertKind::Resumed | CertKind::Aborted => {
                (tuple.target_key, tuple.source_key)
            }
            _ => (tuple.source_key, tuple.target_key),
        };
        cert.verify(&auth, &signer, kind, &tuple).unwrap();
        assert_eq!(
            cert.verify(&auth, &other, kind, &tuple),
            Err(AuthError::InvalidSignature)
        );
        for expected in KINDS {
            if expected != kind {
                assert_eq!(
                    cert.verify(&auth, &signer, expected, &tuple),
                    Err(AuthError::WrongKind)
                );
            }
        }
        for bit in 0..CANONICAL_LEN * 8 {
            let mut changed = bytes;
            changed[bit / 8] ^= 1 << (bit % 8);
            assert!(auth.verify(&signer, &changed, &cert.signature).is_err());
        }
        for bit in 0..256 {
            let mut wrong_key = signer;
            wrong_key.0[bit / 8] ^= 1 << (bit % 8);
            assert!(cert.verify(&auth, &wrong_key, kind, &tuple).is_err());
        }
        for bit in 0..512 {
            let mut forged = cert;
            forged.signature.0[bit / 8] ^= 1 << (bit % 8);
            assert!(forged.verify(&auth, &signer, kind, &tuple).is_err());
        }
        let mut different = tuple;
        different.snapshot_digest.0[0] ^= 1;
        assert_eq!(
            cert.verify(&auth, &signer, kind, &different),
            Err(AuthError::WrongTuple)
        );
    }
}

struct Scenario {
    tuple: AttemptTuple,
    auth: FakeAuthority,
    clock: FakeClock,
    source: CrashableSourceStore,
    target: CrashableTargetLedger,
    origin: FakeVm,
    dest: FakeVm,
    issued_activate: Option<Certificate>,
}

impl Scenario {
    fn new() -> Self {
        let auth = FakeAuthority::default();
        let target = CrashableTargetLedger {
            events: auth.events.clone(),
            ..Default::default()
        };
        Self {
            tuple: attempt(),
            auth,
            clock: FakeClock(T0 + 50),
            source: CrashableSourceStore::default(),
            target,
            origin: FakeVm::new(VmState::Running),
            dest: FakeVm::new(VmState::Stopped),
            issued_activate: None,
        }
    }

    fn start(&mut self) -> Result<Certificate, CoreError> {
        let ready = admit(&mut self.target, &self.auth, &self.clock, self.tuple)?;
        let cert = activate_source(
            &mut self.source,
            &mut self.origin,
            &self.auth,
            &self.clock,
            self.tuple,
            &ready,
        )?;
        self.issued_activate = Some(cert);
        Ok(cert)
    }

    fn transfer(&mut self) -> Result<Certificate, CoreError> {
        let cert = self.start()?;
        activate(
            &mut self.target,
            &mut self.dest,
            &self.auth,
            &self.clock,
            &cert,
        )
    }

    fn complete(&mut self) -> Result<(), CoreError> {
        let cert = self.transfer()?;
        match cert.kind {
            CertKind::Resumed => {
                let retired = apply_resumed(&mut self.source, &mut self.origin, &self.auth, &cert)?;
                retired.stop?;
                let ack = retired.ack?;
                handle_retired_ack(&mut self.target, &self.auth, &ack)
            }
            CertKind::Aborted => {
                let ack = apply_aborted(&mut self.source, &mut self.origin, &self.auth, &cert)?;
                handle_rollback_ack(&mut self.target, &self.auth, &ack)
            }
            _ => panic!("unexpected outcome"),
        }
    }

    fn entry(&self) -> Option<LedgerEntry> {
        self.target.get(&self.tuple.migration_id).unwrap()
    }

    fn fenced(&self) -> bool {
        self.target.dest_fence(&self.tuple.workspace_id).unwrap()
            == Some(DestFence::from(&self.tuple))
    }

    fn query(&mut self) -> Result<QueryReply, CoreError> {
        let query = build_query_outcome(&self.source, &self.auth)?;
        handle_query_outcome(&mut self.target, &mut self.dest, &self.auth, &query)
    }

    fn invariants(&self) {
        assert!(self.target.locks.is_empty());
        for entry in self.target.entries.values() {
            if matches!(
                entry,
                LedgerEntry::Admitted(_) | LedgerEntry::Committed(_) | LedgerEntry::Uncertain(_)
            ) {
                let tuple = entry.tuple();
                assert_eq!(
                    self.target.dest_fence(&tuple.workspace_id).unwrap(),
                    Some(DestFence::from(tuple))
                );
            }
        }
        // Reconstruct durable state at the instant of signing, including GC.
        let mut entries = std::collections::BTreeMap::new();
        for event in self.auth.events.borrow().iter() {
            match event {
                Event::Write(entry) => {
                    entries.insert(entry.tuple().migration_id, *entry);
                }
                Event::Collect(id) => {
                    entries.remove(id);
                }
                Event::Sign(key, msg) if *key == self.tuple.target_key => {
                    for kind in [CertKind::Resumed, CertKind::Aborted] {
                        if msg[19] == kind as u8 {
                            assert!(entries.values().any(|entry| {
                                matches!(
                                    (entry, kind),
                                    (LedgerEntry::Resumed(_), CertKind::Resumed)
                                        | (
                                            LedgerEntry::Aborted(_)
                                                | LedgerEntry::RollbackAcknowledged(_),
                                            CertKind::Aborted
                                        )
                                ) && msg.as_slice() == canonical_signing_bytes(kind, entry.tuple())
                            }));
                        }
                    }
                }
                Event::Sign(..) => (),
            }
        }
        let mut committed = false;
        let mut resumed = false;
        for entry in &self.target.history {
            match entry {
                LedgerEntry::Committed(_) => committed = true,
                LedgerEntry::Resumed(_) => {
                    assert!(committed);
                    resumed = true;
                }
                LedgerEntry::Uncertain(_) => assert!(committed),
                LedgerEntry::RollbackAcknowledged(_)
                | LedgerEntry::Aborted(_)
                | LedgerEntry::Admitted(_)
                | LedgerEntry::Trying(_)
                | LedgerEntry::Held(_) => assert!(!committed),
            }
        }
        let source_eligible = self.origin.state == VmState::Running
            || is_boot_allowed(&self.source.mark)
            || matches!(self.source.mark, Some(SourceMark::RollbackVerified(_)));
        assert!(!(source_eligible && (committed || self.dest.state == VmState::Running)));
        if committed {
            assert_eq!(self.origin.resumes, 0);
        }
        if self.dest.resumes > 0 {
            assert!(committed);
        }
        if let Some(mark) = self.source.mark {
            assert_eq!(
                is_disk_deletable(&mark),
                matches!(mark, SourceMark::Retired(_))
            );
            if is_disk_deletable(&mark) {
                assert!(resumed);
            }
        }
    }
}

#[test]
fn every_durable_write_in_success_and_abort_paths_can_fail() {
    // Include an uninterrupted control after the last possible write.
    for fail_load in [false, true] {
        let source_writes = if fail_load { 3 } else { 2 };
        let target_writes = 5;
        for fail_source in [false, true] {
            let writes = if fail_source {
                source_writes
            } else {
                target_writes
            };
            for k in 1..=writes + 1 {
                let mut s = Scenario::new();
                s.dest.fail_load = fail_load;
                if fail_source {
                    s.source.writes.fail_at = Some(k);
                } else {
                    s.target.writes.fail_at = Some(k);
                }
                let result = s.complete();
                s.invariants();
                if k <= writes {
                    assert_eq!(result, Err(CoreError::Store(StoreError::Unavailable)));
                    if fail_source {
                        assert_eq!(s.source.writes.count, k);
                    } else {
                        assert_eq!(s.target.writes.count, k);
                    }
                } else {
                    if fail_load {
                        result.unwrap();
                    } else {
                        assert_eq!(result, Err(CoreError::Busy));
                    }
                    assert_eq!(s.target.writes.count, target_writes);
                    assert_eq!(s.source.writes.count, source_writes);
                    assert!(!s.fenced());
                    if fail_load {
                        assert_eq!(s.source.mark, None);
                        assert_eq!(s.origin.state, VmState::Running);
                        assert_eq!(s.entry(), Some(LedgerEntry::RollbackAcknowledged(s.tuple)));
                    } else {
                        assert_eq!(s.source.mark, Some(SourceMark::Retired(s.tuple)));
                        assert_eq!(s.entry(), Some(LedgerEntry::Resumed(s.tuple)));
                    }
                }
            }
        }
    }
}

#[test]
fn invalid_ready_never_pauses_and_failed_pause_observation_rolls_back() {
    let mut s = Scenario::new();
    let mut changed = s.tuple;
    changed.migration_id.0[0] ^= 1;
    let ready = proof(CertKind::Ready, changed);
    assert_eq!(
        activate_source(
            &mut s.source,
            &mut s.origin,
            &s.auth,
            &s.clock,
            s.tuple,
            &ready
        ),
        Err(CoreError::Auth(AuthError::WrongTuple))
    );
    assert_eq!(s.origin.state, VmState::Running);
    assert_eq!(s.origin.resumes, 0);
    s.origin.fail_paused_state = true;
    assert_eq!(s.start(), Err(CoreError::Vm(VmError::Unavailable)));
    assert_eq!(s.origin.resumes, 1);
    assert_eq!(s.origin.state, VmState::Running);
    assert_eq!(s.source.writes.count, 0);
    assert_eq!(s.source.mark, None);
    s.invariants();
}

#[test]
fn before_activation_errors_resume_but_signing_failure_keeps_activation() {
    for fail_store in [true, false] {
        let mut s = Scenario::new();
        let ready = admit(&mut s.target, &s.auth, &s.clock, s.tuple).unwrap();
        s.source.writes.fail_at = fail_store.then_some(1);
        s.auth.fail_sign = !fail_store;
        let result = activate_source(
            &mut s.source,
            &mut s.origin,
            &s.auth,
            &s.clock,
            s.tuple,
            &ready,
        );
        if fail_store {
            assert_eq!(result, Err(CoreError::Store(StoreError::Unavailable)));
            assert_eq!(s.source.mark, None);
            assert_eq!(s.entry(), Some(LedgerEntry::Admitted(s.tuple)));
            assert!(s.fenced());
            assert_eq!(s.origin.resumes, 1);
            assert_eq!(s.origin.state, VmState::Running);
        } else {
            assert_eq!(result, Err(CoreError::ActivatedUnsigned));
            assert_eq!(s.source.mark, Some(SourceMark::Activated(s.tuple)));
            assert_eq!(s.origin.resumes, 0);
            assert_eq!(s.origin.state, VmState::Paused);
        }
        s.invariants();
    }
}

#[test]
fn rollback_requires_durable_verified_mark_before_resume_and_retries_clear() {
    for k in [2, 3] {
        let mut s = Scenario::new();
        s.start().unwrap();
        let QueryReply::Aborted(abort) = s.query().unwrap() else {
            panic!("admission should abort");
        };
        s.source.writes.fail_at = Some(k);
        assert!(apply_aborted(&mut s.source, &mut s.origin, &s.auth, &abort).is_err());
        if k == 2 {
            assert_eq!(s.source.mark, Some(SourceMark::Activated(s.tuple)));
            assert_eq!(s.origin.resumes, 0);
            assert_eq!(s.origin.state, VmState::Paused);
        } else {
            assert_eq!(s.source.mark, Some(SourceMark::RollbackVerified(s.tuple)));
            assert_eq!(s.origin.resumes, 1);
            assert_eq!(s.origin.state, VmState::Running);
        }
        apply_aborted(&mut s.source, &mut s.origin, &s.auth, &abort).unwrap();
        assert_eq!(s.origin.resumes, 1);
        assert_eq!(s.source.mark, None);
        s.invariants();
    }
}

#[test]
fn only_verified_rollback_with_proven_death_allows_cold_release() {
    let mut s = Scenario::new();
    s.dest.fail_load = true;
    let abort = s.transfer().unwrap();
    assert!(release_dead_rollback_verified(&mut s.source, &s.origin, &s.auth).is_err());
    s.origin.fail_resume = true;
    assert!(apply_aborted(&mut s.source, &mut s.origin, &s.auth, &abort).is_err());
    assert_eq!(s.source.mark, Some(SourceMark::RollbackVerified(s.tuple)));
    assert!(!is_boot_allowed(&s.source.mark));
    assert!(release_dead_rollback_verified(&mut s.source, &s.origin, &s.auth).is_err());
    s.origin.fail_state = true;
    assert!(release_dead_rollback_verified(&mut s.source, &s.origin, &s.auth).is_err());
    s.origin.fail_state = false;
    s.origin.state = VmState::Stopped;
    s.source.writes.fail_at = Some(3);
    assert!(release_dead_rollback_verified(&mut s.source, &s.origin, &s.auth).is_err());
    assert_eq!(s.source.mark, Some(SourceMark::RollbackVerified(s.tuple)));
    let ack = release_dead_rollback_verified(&mut s.source, &s.origin, &s.auth).unwrap();
    handle_rollback_ack(&mut s.target, &s.auth, &ack).unwrap();
    assert_eq!(s.source.mark, None);
    assert!(is_boot_allowed(&s.source.mark));
    s.invariants();
}

#[test]
fn quarantine_blocks_reuse_and_retirement_preserves_both_failures() {
    let mut s = Scenario::new();
    let resumed = s.transfer().unwrap();
    let reason = QuarantineReason::OutcomeUnknown;
    s.source.writes.fail_at = Some(2);
    assert!(quarantine(&mut s.source, reason).is_err());
    assert_eq!(s.source.mark, Some(SourceMark::Activated(s.tuple)));
    quarantine(&mut s.source, reason).unwrap();
    assert!(!is_disk_deletable(&s.source.mark.unwrap()));
    assert!(!is_boot_allowed(&s.source.mark));
    assert!(build_query_outcome(&s.source, &s.auth).is_ok());
    s.source.writes.fail_at = Some(4);
    assert!(apply_resumed(&mut s.source, &mut s.origin, &s.auth, &resumed).is_err());
    assert_eq!(s.origin.stops, 0);
    assert!(matches!(
        s.source.mark,
        Some(SourceMark::Quarantined { .. })
    ));
    s.origin.fail_stop = true;
    s.auth.fail_sign = true;
    let result = apply_resumed(&mut s.source, &mut s.origin, &s.auth, &resumed).unwrap();
    assert_eq!(result.stop, Err(VmError::Unavailable));
    assert_eq!(result.ack, Err(AuthError::SigningFailed));
    assert_eq!(s.source.mark, Some(SourceMark::Retired(s.tuple)));
    s.auth.fail_sign = false;
    let stopped_late = apply_resumed(&mut s.source, &mut s.origin, &s.auth, &resumed).unwrap();
    assert_eq!(stopped_late.stop, Err(VmError::Unavailable));
    assert_eq!(stopped_late.ack.unwrap().kind, CertKind::RetiredAck);
    s.origin.fail_stop = false;
    let retry = apply_resumed(&mut s.source, &mut s.origin, &s.auth, &resumed).unwrap();
    retry.stop.unwrap();
    retry
        .ack
        .unwrap()
        .verify(&s.auth, &s.tuple.source_key, CertKind::RetiredAck, &s.tuple)
        .unwrap();
    s.invariants();
}

#[test]
fn quarantine_reason_controls_rollback_and_retirement() {
    for reason in [
        QuarantineReason::ConflictingEvidence,
        QuarantineReason::OutcomeUnknown,
    ] {
        let mut s = Scenario::new();
        s.start().unwrap();
        quarantine(&mut s.source, reason).unwrap();
        let QueryReply::Aborted(abort) = s.query().unwrap() else {
            panic!("expected abort")
        };
        let result = apply_aborted(&mut s.source, &mut s.origin, &s.auth, &abort);
        if reason == QuarantineReason::ConflictingEvidence {
            assert_eq!(result, Err(CoreError::InvalidTransition));
            assert_eq!(
                apply_resumed(
                    &mut s.source,
                    &mut s.origin,
                    &s.auth,
                    &proof(CertKind::Resumed, s.tuple)
                ),
                Err(CoreError::InvalidTransition)
            );
            assert_eq!(
                s.source.mark,
                Some(SourceMark::Quarantined {
                    tuple: s.tuple,
                    reason
                })
            );
            assert_eq!(s.origin.resumes, 0);
            assert_eq!(s.origin.stops, 0);
        } else {
            handle_rollback_ack(&mut s.target, &s.auth, &result.unwrap()).unwrap();
            assert_eq!(s.source.mark, None);
            assert_eq!(s.origin.state, VmState::Running);
        }
        s.invariants();
    }
}

#[test]
fn resolved_source_marks_cannot_sign_queries() {
    let mut s = Scenario::new();
    for mark in [
        SourceMark::Retired(s.tuple),
        SourceMark::RollbackVerified(s.tuple),
    ] {
        s.source.mark = Some(mark);
        assert_eq!(
            build_query_outcome(&s.source, &s.auth),
            Err(CoreError::InvalidTransition)
        );
    }
    assert_eq!(s.auth.signatures.get(), 0);
}

#[test]
fn pause_timeout_rolls_back_but_indeterminate_activation_stays_paused() {
    for indeterminate in [false, true] {
        let mut s = Scenario::new();
        s.origin.pause_error_after_effect = !indeterminate;
        s.source.indeterminate_at = indeterminate.then_some(1);
        let result = s.start();
        if indeterminate {
            assert_eq!(result, Err(CoreError::Store(StoreError::Indeterminate)));
            assert_eq!(s.source.mark, Some(SourceMark::Activated(s.tuple)));
            assert_eq!(s.origin.state, VmState::Paused);
            assert_eq!(s.origin.resumes, 0);
        } else {
            assert_eq!(result, Err(CoreError::Vm(VmError::Unavailable)));
            assert_eq!(s.source.mark, None);
            assert_eq!(s.origin.state, VmState::Running);
            assert_eq!(s.origin.resumes, 1);
        }
        assert_eq!(s.auth.signatures.get(), 1);
        s.invariants();
    }
}

#[test]
fn window_lapsing_between_pause_and_activation_keeps_the_mark_unsigned() {
    let mut s = Scenario::new();
    let ready = admit(&mut s.target, &s.auth, &s.clock, s.tuple).unwrap();
    // The first reading is the last second of the window, the second one is past it.
    let clock = TickingClock::from(s.tuple.not_after_unix_s - 1);
    assert_eq!(
        activate_source(
            &mut s.source,
            &mut s.origin,
            &s.auth,
            &clock,
            s.tuple,
            &ready
        ),
        Err(CoreError::ActivatedUnsigned)
    );
    assert_eq!(s.source.mark, Some(SourceMark::Activated(s.tuple)));
    assert_eq!(s.origin.state, VmState::Paused);
    assert_eq!(s.origin.resumes, 0);
    assert_eq!(s.auth.signatures.get(), 1); // Ready only.
    // No Activate exists, so the target can only answer that it aborted.
    let QueryReply::Aborted(abort) = s.query().unwrap() else {
        panic!("an unsigned activation should abort");
    };
    apply_aborted(&mut s.source, &mut s.origin, &s.auth, &abort).unwrap();
    assert_eq!(s.origin.state, VmState::Running);
    s.invariants();
}

#[test]
fn only_a_failed_write_undoes_the_pause() {
    for (error, resumed) in [
        (StoreError::Unavailable, true),
        (StoreError::Conflict, false),
        (StoreError::UnrecognizedState, false),
        (StoreError::Indeterminate, false),
    ] {
        let mut s = Scenario::new();
        let ready = admit(&mut s.target, &s.auth, &s.clock, s.tuple).unwrap();
        s.source.refuse_cas = Some(error);
        assert_eq!(
            activate_source(
                &mut s.source,
                &mut s.origin,
                &s.auth,
                &s.clock,
                s.tuple,
                &ready
            ),
            Err(error.into())
        );
        let state = if resumed {
            VmState::Running
        } else {
            VmState::Paused
        };
        assert_eq!(s.origin.state, state, "{error:?}");
        assert_eq!(s.auth.signatures.get(), 1); // Ready only.
    }
}

#[test]
fn a_source_without_a_mark_acknowledges_an_abort_once_the_window_closed() {
    // The source failed before its first write, or lost the acknowledgement after it cleared the mark.
    for lost_ack in [false, true] {
        let mut s = Scenario::new();
        s.dest.fail_load = true;
        let abort = if lost_ack {
            let abort = s.transfer().unwrap();
            apply_aborted(&mut s.source, &mut s.origin, &s.auth, &abort).unwrap();
            abort
        } else {
            s.source.writes.fail_at = Some(1);
            assert!(s.start().is_err());
            s.clock.0 = s.tuple.not_after_unix_s + 1;
            let id = s.tuple.migration_id;
            withdraw_admission(&mut s.target, &mut s.dest, &s.auth, &id).unwrap()
        };
        assert_eq!(s.source.mark, None);
        s.clock.0 = s.tuple.not_after_unix_s;
        // The same Ready could still activate this source.
        assert_eq!(
            acknowledge_unmarked_abort(&s.source, &s.auth, &s.clock, s.tuple, &abort),
            Err(CoreError::Busy)
        );
        s.clock.0 += 1;
        let mut other = s.tuple;
        other.migration_id.0[0] ^= 1;
        for (tuple, cert) in [
            (s.tuple, proof(CertKind::Ready, s.tuple)),
            (other, abort),
            (s.tuple, proof(CertKind::Aborted, other)),
        ] {
            assert!(matches!(
                acknowledge_unmarked_abort(&s.source, &s.auth, &s.clock, tuple, &cert),
                Err(CoreError::Auth(_))
            ));
        }
        let ack =
            acknowledge_unmarked_abort(&s.source, &s.auth, &s.clock, s.tuple, &abort).unwrap();
        handle_rollback_ack(&mut s.target, &s.auth, &ack).unwrap();
        assert_eq!(gc_aborted(&mut s.target, &s.clock), Ok(1));
        assert_eq!(s.entry(), None);
        // A mark of this attempt means its rollback is not finished. Another attempt's mark does not matter.
        for (mark, refused) in [(s.tuple, true), (other, false)] {
            s.source.mark = Some(SourceMark::Activated(mark));
            let result = acknowledge_unmarked_abort(&s.source, &s.auth, &s.clock, s.tuple, &abort);
            assert_eq!(result == Err(CoreError::InvalidTransition), refused);
        }
    }
}

#[test]
fn stored_records_round_trip_and_refuse_anything_else() {
    let tuple = attempt();
    let marks = [
        SourceMark::Activated(tuple),
        SourceMark::Quarantined {
            tuple,
            reason: QuarantineReason::ConflictingEvidence,
        },
    ];
    for mark in marks {
        let text = serde_json::to_string(&mark).unwrap();
        assert_eq!(serde_json::from_str::<SourceMark>(&text).unwrap(), mark);
    }
    let cert = proof(CertKind::Aborted, tuple);
    let text = serde_json::to_string(&cert).unwrap();
    assert!(text.contains(&"02".repeat(32)) && text.contains("\"aborted\""));
    assert_eq!(serde_json::from_str::<Certificate>(&text).unwrap(), cert);
    let entry = serde_json::to_string(&LedgerEntry::Uncertain(tuple)).unwrap();
    assert_eq!(
        serde_json::from_str::<LedgerEntry>(&entry).unwrap(),
        LedgerEntry::Uncertain(tuple)
    );
    for bad in [
        entry.replace("uncertain", "running"),
        entry.replace(&"02".repeat(32), &"0A".repeat(32)),
        entry.replace(&"02".repeat(32), &"02".repeat(31)),
        entry.replace("svc_0", "svc-0"),
        entry.replace("not_after_unix_s", "not_after"),
        entry.replacen("{\"workspace", "{\"extra\":1,\"workspace", 1),
    ] {
        assert!(serde_json::from_str::<LedgerEntry>(&bad).is_err(), "{bad}");
    }
}

#[test]
fn an_interrupted_decision_finishes_from_the_mark_alone() {
    // The rollback stopped before the resume, after it, or with the VM dead.
    for state in [VmState::Paused, VmState::Running, VmState::Stopped] {
        let mut s = Scenario::new();
        s.dest.fail_load = true;
        let abort = s.transfer().unwrap();
        assert_eq!(
            finish_decided(&mut s.source, &mut s.origin, &s.auth),
            Err(CoreError::InvalidTransition)
        );
        assert_eq!(s.origin.state, VmState::Paused);
        s.origin.fail_resume = true;
        assert!(apply_aborted(&mut s.source, &mut s.origin, &s.auth, &abort).is_err());
        s.origin.fail_resume = false;
        s.origin.state = state;
        let Finished::RolledBack { running, ack } =
            finish_decided(&mut s.source, &mut s.origin, &s.auth).unwrap()
        else {
            panic!("expected a rollback");
        };
        assert_eq!(running, state != VmState::Stopped);
        assert_eq!(s.origin.state == VmState::Running, running);
        handle_rollback_ack(&mut s.target, &s.auth, &ack).unwrap();
        assert_eq!(s.source.mark, None);
        s.invariants();
    }
    let mut s = Scenario::new();
    let resumed = s.transfer().unwrap();
    s.origin.fail_stop = true;
    let first = apply_resumed(&mut s.source, &mut s.origin, &s.auth, &resumed).unwrap();
    assert!(first.stop.is_err());
    s.origin.fail_stop = false;
    let Finished::Retired(again) = finish_decided(&mut s.source, &mut s.origin, &s.auth).unwrap()
    else {
        panic!("expected a retirement");
    };
    assert_eq!(again.stop, Ok(()));
    assert_eq!(again.ack, first.ack);
    assert_eq!(s.source.mark, Some(SourceMark::Retired(s.tuple)));
    s.invariants();
}
