use super::*;
use arca_approval::{
    ARCA_NAMESPACE, ApprovalVerifier, ArcaAction, FileSignCounts, MemNonces, PasskeyVerifier,
    parse_passkeys,
};
use arca_kernel::canon::{canonical_json, params_digest};
use arca_provider::{
    broker::{BrokerDouble, Card, Fault, Observation as Readback, Proposal},
    elastic::{ScopeKey, WakeLimits, WitnessLease},
    journal::{Error, Journal, Phase},
    reconcile::RECONCILE_INTERVAL_MS as TICK,
};
use serde_json::json;
use std::{
    fs,
    path::PathBuf,
    sync::{
        Barrier,
        atomic::{AtomicU64, Ordering},
    },
    thread,
};
#[path = "../../../arca-approval/tests/common/webauthn.rs"]
mod webauthn;
use webauthn::{Assert, SoftPasskey, passkey_approval};

const CANARY: &str = "privateSentinel";
const LIMITS: WakeLimits = WakeLimits {
    max_items: 3,
    max_bytes: 12,
    ttl_ms: 100,
    per_tenant: 2,
};

struct Rig {
    dir: PathBuf,
    inputs: Inputs,
    plan: AbsorbPlan,
    envelope: Envelope,
    trust: Trusted,
    scope: ScopeKey,
}
impl Drop for Rig {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).unwrap();
    }
}
impl Rig {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "journal-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let inputs = inputs(vec![resource(CANARY, &[])]);
        let plan = plan(&inputs, &Fake).unwrap();
        let trust = Trusted(NodeKey::generate());
        let envelope = plan.sign(&trust.0).unwrap();
        let scope = ScopeKey::new(&named(CANARY), E2, Some(&id("replica"))).unwrap();
        Self {
            dir,
            inputs,
            plan,
            envelope,
            trust,
            scope,
        }
    }
    fn open(&self, now: u64) -> Journal<At> {
        Journal::open(&self.dir.join("db"), At(now)).unwrap()
    }
    fn begin(&self, cap: u64) -> (Journal<At>, WitnessLease) {
        let mut j = self.open(NOW);
        j.set_budget(&key().scope.tenant, cap).unwrap();
        let lease = j.acquire(&self.scope, 10 * TICK).unwrap();
        (j, lease)
    }
    fn proposal(&self, n: u8) -> Proposal<'_> {
        Proposal {
            plan: &self.plan,
            envelope: &self.envelope,
            current: &self.inputs,
            trust: &self.trust,
            workload: &self.plan.mapping[0].key,
            action: ArcaAction::ProviderProvision,
            op_id: Digest::of(&[n]),
        }
    }
    fn owner(&self) -> ApprovalVerifier<PasskeyVerifier, MemNonces> {
        let line = SoftPasskey::from_seed(1).line(ARCA_NAMESPACE);
        let passkeys = PasskeyVerifier::new(
            parse_passkeys(line.as_bytes()).unwrap(),
            FileSignCounts::open(&self.dir.join("counts")).unwrap(),
        );
        ApprovalVerifier::new("fixture".into(), passkeys, MemNonces::default())
    }
}

fn signed(card: &Card, nonce: u8) -> String {
    let statement = canonical_json(&json!({
        "host":"fixture","action":card.args["action"],"target":card.target,
        "paramsDigest":params_digest(&card.args).unwrap(),
        "issuedAt":"1970-01-01T00:00:01.000Z","expiresAt":"1970-01-01T00:10:01.000Z",
        "nonce":Digest::of(&[nonce]),
    }))
    .unwrap();
    let proof =
        SoftPasskey::from_seed(1).assert(&Assert::over(ARCA_NAMESPACE, statement.as_bytes()));
    passkey_approval(&statement, &proof)
}

#[test]
fn simultaneous_reservations_share_one_durable_cap_including_spend() {
    let rig = Rig::new();
    let (mut j, lease) = rig.begin(62);
    let p = rig.proposal(0);
    let card = j.reserve(&lease, &p).unwrap();
    let mut broker = BrokerDouble::default();
    assert_eq!(
        j.dispatch(&lease, &p, &mut rig.owner(), &signed(&card, 0), &mut broker),
        Ok(Phase::Committed)
    );
    let barrier = Barrier::new(8);
    let results = thread::scope(|s| {
        let tasks: Vec<_> = (1..=8)
            .map(|n| {
                let mut conn = rig.open(NOW);
                let p = rig.proposal(n);
                let (go, fence) = (&barrier, &lease);
                s.spawn(move || {
                    go.wait();
                    conn.reserve(fence, &p).map(|c| c.external_op_id)
                })
            })
            .collect();
        tasks
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == Err(Error::BudgetExceeded))
            .count(),
        7
    );
    let winner = results.into_iter().find_map(Result::ok).unwrap();
    assert_eq!(j.operation(&winner).unwrap().reserved_micros, 31);
    assert_eq!(
        j.operation(&card.external_op_id).unwrap().committed_micros,
        31
    );
    assert_eq!(j.set_budget(&key().scope.tenant, 63), Err(Error::Conflict));
}

#[test]
fn crashes_on_both_sides_of_dispatch_recover_by_readback_only() {
    for fault in [Fault::CrashBeforeDispatch, Fault::CrashAfterDispatch] {
        let rig = Rig::new();
        let (mut j, lease) = rig.begin(62);
        let p = rig.proposal(0);
        let card = j.reserve(&lease, &p).unwrap();
        let ext = &card.external_op_id;
        let mut broker = BrokerDouble::default();
        broker.fault = fault;
        assert_eq!(
            j.dispatch(&lease, &p, &mut rig.owner(), &signed(&card, 0), &mut broker),
            Err(Error::Interrupted)
        );
        drop(j);
        let mut restarted = rig.open(NOW);
        assert_eq!(restarted.operation(ext).unwrap().phase, Phase::Dispatched);
        assert_eq!(
            restarted.dispatch(&lease, &p, &mut rig.owner(), &signed(&card, 0), &mut broker),
            Err(Error::Conflict)
        );
        // Another valid card using the spent nonce must fail after restart.
        let other = rig.proposal(1);
        let other_card = restarted.reserve(&lease, &other).unwrap();
        assert_eq!(
            restarted.dispatch(
                &lease,
                &other,
                &mut rig.owner(),
                &signed(&other_card, 0),
                &mut broker
            ),
            Err(Error::Denied)
        );
        let before = matches!(fault, Fault::CrashBeforeDispatch);
        if before {
            broker.observe(ext, Readback::Absent);
        }
        let mut later = rig.open(NOW + TICK);
        later.reconcile(&lease, &mut broker).unwrap();
        let row = later.operation(ext).unwrap();
        assert_eq!(row.reserved_micros, 0);
        assert_eq!(
            row.phase,
            if before {
                Phase::Released
            } else {
                Phase::Committed
            }
        );
        assert_eq!(row.receipt_digest.is_some(), !before);
        assert_eq!(
            later.operation(&other_card.external_op_id).unwrap().phase,
            Phase::Aborted
        );
        assert_eq!(broker.dispatches, usize::from(!before));
    }
}

#[test]
fn late_success_and_residuals_never_trigger_a_second_dispatch() {
    let rig = Rig::new();
    let (mut j, lease) = rig.begin(31);
    let p = rig.proposal(0);
    let card = j.reserve(&lease, &p).unwrap();
    let ext = &card.external_op_id;
    let mut broker = BrokerDouble::default();
    broker.fault = Fault::Timeout;
    assert_eq!(
        j.dispatch(&lease, &p, &mut rig.owner(), &signed(&card, 0), &mut broker),
        Ok(Phase::Ambiguous)
    );
    assert_eq!(
        rig.open(NOW + TICK - 1).reconcile(&lease, &mut broker),
        Ok(0)
    );
    for (n, (observed, phase)) in [
        (Readback::Unknown, Phase::Ambiguous),
        (Readback::Confirmed(proof()), Phase::Committed),
        (Readback::Confirmed(proof()), Phase::Committed),
        (Readback::ResidualDisk, Phase::Releasing),
        (Readback::ResidualReservation, Phase::Releasing),
        (Readback::Unknown, Phase::Releasing),
        (Readback::Absent, Phase::Released),
    ]
    .into_iter()
    .enumerate()
    {
        broker.observe(ext, observed);
        let mut db = rig.open(NOW + (n as u64 + 1) * TICK);
        assert_eq!(db.reconcile(&lease, &mut broker), Ok(1));
        assert_eq!(db.reconcile(&lease, &mut broker), Ok(0));
        let row = db.operation(ext).unwrap();
        assert_eq!(row.phase, phase);
        assert_eq!(row.residual_disk, (3..=5).contains(&n));
        assert_eq!(row.residual_reservation, (4..=5).contains(&n));
        assert_eq!(row.reserved_micros + row.committed_micros, 31);
        if n > 0 {
            assert_eq!(row.receipt_digest, Some(proof()));
        }
    }
    assert_eq!(broker.dispatches, 1);
}

#[test]
fn disabled_connector_releases_only_on_positive_absence_even_after_takeover() {
    let rig = Rig::new();
    let (mut j, lease) = rig.begin(31);
    let p = rig.proposal(0);
    let card = j.reserve(&lease, &p).unwrap();
    let ext = &card.external_op_id;
    let mut broker = BrokerDouble::default();
    broker.fault = Fault::Disabled;
    assert_eq!(
        j.dispatch(&lease, &p, &mut rig.owner(), &signed(&card, 0), &mut broker),
        Ok(Phase::NeedsOperator)
    );
    let mut later = rig.open(NOW + 10 * TICK);
    let next = later.acquire(&rig.scope, 3 * TICK).unwrap();
    assert_eq!(next.fence(), (2, 2));
    assert_eq!(later.reconcile(&lease, &mut broker), Err(Error::Fenced));
    later.reconcile(&next, &mut broker).unwrap();
    assert_eq!(later.operation(ext).unwrap().reserved_micros, 31);
    broker.observe(ext, Readback::Absent);
    rig.open(NOW + 11 * TICK)
        .reconcile(&next, &mut broker)
        .unwrap();
    assert_eq!(later.operation(ext).unwrap().reserved_micros, 0);
    assert_eq!(later.operation(ext).unwrap().phase, Phase::Released);
}

#[test]
fn proof_scope_and_fence_fail_closed_without_disclosure() {
    let mut rig = Rig::new();
    let (mut j, lease) = rig.begin(62);
    rig.envelope.signature[0] ^= 1;
    assert!(matches!(
        j.reserve(&lease, &rig.proposal(0)),
        Err(Error::Denied)
    ));
    rig.envelope.signature[0] ^= 1;
    let p = rig.proposal(0);
    let wrong = ScopeKey::new(&named("other"), E2, Some(&id("replica"))).unwrap();
    let other = j.acquire(&wrong, TICK).unwrap();
    assert!(matches!(j.reserve(&other, &p), Err(Error::Denied)));
    let card = j.reserve(&lease, &p).unwrap();
    let mut broker = BrokerDouble::default();
    let error = j
        .dispatch(&lease, &p, &mut rig.owner(), CANARY, &mut broker)
        .unwrap_err();
    assert_eq!(error, Error::Denied);
    let expired =
        rig.open(2000)
            .dispatch(&lease, &p, &mut rig.owner(), &signed(&card, 1), &mut broker);
    assert!(expired.is_err());
    assert_eq!(broker.dispatches, 0);
    j.dispatch(&lease, &p, &mut rig.owner(), &signed(&card, 1), &mut broker)
        .unwrap();
    let row = j.operation(&card.external_op_id).unwrap();
    assert!(!format!("{error:?}{row:?}{broker:?}{lease:?}{}", card.args).contains(CANARY));
    for file in fs::read_dir(&rig.dir).unwrap() {
        let bytes = fs::read(file.unwrap().path()).unwrap();
        assert!(!bytes.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()));
    }
    let db = rusqlite::Connection::open(rig.dir.join("db")).unwrap();
    db.execute("UPDATE witness SET epoch=2", []).unwrap();
    assert_eq!(j.validate(&lease), Err(Error::Fenced));
    db.execute("UPDATE witness SET generation=2,epoch=1", [])
        .unwrap();
    assert_eq!(j.validate(&lease), Err(Error::Fenced));
    db.execute("DELETE FROM witness", []).unwrap();
    assert_eq!(j.validate(&lease), Err(Error::Fenced));
    assert!(matches!(j.acquire(&rig.scope, TICK), Err(Error::Fenced)));
    assert!(matches!(
        j.reserve(&lease, &rig.proposal(1)),
        Err(Error::Fenced)
    ));
}

#[test]
fn simultaneous_singleton_wakes_share_a_generation_and_survive_restart() {
    let rig = Rig::new();
    rig.open(NOW).set_wake_limits(LIMITS).unwrap();
    let scope = ScopeKey::new(&key(), E0, None).unwrap();
    let barrier = Barrier::new(2);
    let wakes = thread::scope(|s| {
        let tasks: Vec<_> = (0..2)
            .map(|n| {
                let mut conn = rig.open(NOW);
                let (go, key) = (&barrier, &scope);
                s.spawn(move || {
                    go.wait();
                    conn.enqueue(key, &Digest::of(&[n]), 4, NOW).unwrap()
                })
            })
            .collect();
        tasks
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Vec<_>>()
    });
    let mut j = rig.open(NOW);
    let pending = j.pending(&scope).unwrap();
    assert_eq!(pending.len(), 2);
    let lease = j.acquire(&scope, 50).unwrap();
    for wake in &wakes {
        assert_eq!(wake.generation, lease.fence().0);
        assert!(pending.contains(wake));
    }
    assert!(matches!(j.acquire(&scope, 50), Err(Error::Conflict)));
    assert_eq!(
        j.enqueue(&scope, &proof(), 1, NOW),
        Err(Error::RetryAfter { ms: 100 })
    );
    let op = &wakes[0].op_id;
    j.complete(&lease, op, &proof()).unwrap();
    let mut later = rig.open(NOW + 50);
    let next = later.acquire(&scope, 50).unwrap();
    assert_eq!(next.fence(), (2, 2));
    assert_eq!(
        later.complete(&lease, &wakes[1].op_id, &proof()),
        Err(Error::Fenced)
    );
    assert_eq!(
        later.enqueue(&scope, op, 4, NOW).unwrap().result,
        Some(proof())
    );
    assert_eq!(later.pending(&scope).unwrap()[0].generation, 2);
    assert!(rig.open(NOW + 100).pending(&scope).unwrap().is_empty());
}

#[test]
fn queue_rejects_expired_or_excess_bytes_and_items_before_admission() {
    let rig = Rig::new();
    let mut j = rig.open(NOW);
    j.set_wake_limits(LIMITS).unwrap();
    assert_eq!(
        j.set_wake_limits(WakeLimits {
            max_bytes: 24,
            ..LIMITS
        }),
        Err(Error::Conflict)
    );
    let mut other = key();
    other.scope.tenant = id("beta");
    let first = ScopeKey::new(&key(), E1, Some(&id("one"))).unwrap();
    let second = ScopeKey::new(&key(), E1, Some(&id("two"))).unwrap();
    let third = ScopeKey::new(&other, E1, Some(&id("two"))).unwrap();
    for scope in [&first, &second, &third] {
        j.acquire(scope, TICK).unwrap();
    }
    assert_eq!(
        j.enqueue(&first, &proof(), 8, NOW - 100),
        Err(Error::RetryAfter { ms: 0 })
    );
    assert!(j.pending(&first).unwrap().is_empty());
    j.enqueue(&first, &proof(), 8, NOW).unwrap();
    assert_eq!(
        j.enqueue(&second, &Digest::of(b"b"), 5, NOW),
        Err(Error::RetryAfter { ms: 100 })
    );
    j.enqueue(&second, &Digest::of(b"b"), 1, NOW).unwrap();
    j.enqueue(&third, &proof(), 1, NOW).unwrap();
    assert_eq!(
        j.enqueue(&third, &Digest::of(b"c"), 1, NOW),
        Err(Error::RetryAfter { ms: 100 })
    );
    assert_eq!(j.pending(&third).unwrap().len(), 1);
    assert!(matches!(
        j.acquire(&rig.scope, u64::MAX),
        Err(Error::Overflow)
    ));
}

#[test]
fn planning_grants_no_authority_and_reservation_binds_the_exact_card() {
    let rig = Rig::new();
    let (mut j, lease) = rig.begin(62);
    let p = rig.proposal(1);
    let card = j.plan(&lease, &p).unwrap();
    let ext = &card.external_op_id;
    let row = rig.open(NOW).operation(ext).unwrap();
    assert_eq!(row.phase, Phase::Planned);
    assert_eq!(row.reserved_micros, 0);
    let mut broker = BrokerDouble::default();
    let mut owner = rig.owner();
    let approval = signed(&card, 1);
    assert_eq!(
        j.dispatch(&lease, &p, &mut owner, &approval, &mut broker),
        Err(Error::Conflict)
    );
    assert_eq!(j.reserve(&lease, &p).unwrap().external_op_id, *ext);
    let mut wrong = j.reserve(&lease, &rig.proposal(2)).unwrap();
    assert_eq!(
        j.dispatch(&lease, &p, &mut owner, &signed(&wrong, 1), &mut broker),
        Err(Error::Denied)
    );
    wrong.target = "other".into();
    wrong.args = card.args.clone();
    assert_eq!(
        j.dispatch(&lease, &p, &mut owner, &signed(&wrong, 1), &mut broker),
        Err(Error::Denied)
    );
    assert_eq!(broker.dispatches, 0);
    assert_eq!(
        j.dispatch(&lease, &p, &mut owner, &approval, &mut broker),
        Ok(Phase::Committed)
    );
}

#[test]
fn release_requires_its_own_passkey_and_a_confirmed_receipt() {
    let rig = Rig::new();
    let (mut j, lease) = rig.begin(62);
    let mut p = rig.proposal(0);
    let provision = j.reserve(&lease, &p).unwrap();
    p.action = ArcaAction::ProviderRelease;
    let release = j.reserve(&lease, &p).unwrap();
    let mut broker = BrokerDouble::default();
    let mut owner = rig.owner();
    assert_eq!(
        j.dispatch(&lease, &p, &mut owner, &signed(&provision, 1), &mut broker),
        Err(Error::Denied)
    );
    assert_eq!(broker.dispatches, 0);
    assert_eq!(
        j.dispatch(&lease, &p, &mut owner, &signed(&release, 1), &mut broker),
        Ok(Phase::Released)
    );
    let row = j.operation(&release.external_op_id).unwrap();
    assert!(row.receipt_digest.is_some());
    assert_eq!(row.reserved_micros, 0);
}

#[test]
fn a_resolver_cannot_replace_signature_verification() {
    struct Untrusted;
    impl PlanVerifier for Untrusted {
        fn trusted_key(&self, _: &Id, _: NodeId) -> Option<[u8; 32]> {
            None
        }
        fn verify_digest(&self, _: &Id, _: &Envelope) -> bool {
            true
        }
    }
    let rig = Rig::new();
    let (mut j, lease) = rig.begin(31);
    let request = Proposal {
        trust: &Untrusted,
        ..rig.proposal(0)
    };
    assert!(matches!(j.reserve(&lease, &request), Err(Error::Denied)));
}
