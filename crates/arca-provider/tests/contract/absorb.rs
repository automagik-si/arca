use super::*;
use ElasticityTier::*;
use Field::{Known, Unknown};
use arca_kernel::identity::NodeId;
use arca_provider::{
    planner::*,
    proof::{EfficiencyProof, Measurements, Payback, Range, Window},
};

fn named(name: &str) -> ResourceKey {
    ResourceKey {
        external_id: id(name),
        ..key()
    }
}

fn resource(name: &str, dependencies: &[&str]) -> Resource {
    Resource {
        observation: Observation {
            key: named(name),
            revision: proof(),
            observed_ms: NOW - 1,
            ownership: Known(proof()),
            cost_micros: Known(100),
            dependencies: dependencies.iter().map(|d| named(d)).collect(),
        },
        shared: false,
        role: Role::Service,
    }
}

fn service(p: &HostPolicy) -> Service {
    Service {
        policy: verified(p),
        quotes: vec![quote(p, 0, "local", 20)],
        classification_evidence: Some(Classification {
            tier: p.spec.placement().elasticity,
            evidence: proof(),
            recovery: Some(proof()),
        }),
        cold_p95_ms: Known(80),
        idle_timeout_ms: 5000,
        queue_limits: QueueLimits {
            bytes: 4096,
            wait_ms: 500,
        },
    }
}

fn inputs(resources: Vec<Resource>) -> Inputs {
    let default = service(&policy());
    Inputs {
        services: resources
            .iter()
            .map(|r| (r.observation.key.clone(), default.clone()))
            .collect(),
        inventory: Snapshot {
            scope: key().scope,
            revision: proof(),
            status: Inventory::Complete,
            resources,
        },
        plugins: [(id("fixture"), proof())].into(),
        measurements: Measurements {
            period: Window {
                start_ms: 0,
                end_ms: NOW,
            },
            currency: id("USD"),
            one_time: Known(103),
            overlap: Known(12),
            useful_units: 200,
            utilization_bp: Known(Range {
                low: 200,
                high: 9000,
            }),
            idle_w: Unknown(Reason::Unmeasured),
            before_wh: Known(Range { low: 80, high: 100 }),
            after_wh: Known(Range { low: 50, high: 90 }),
            carbon_g: Unknown(Reason::Missing),
            assumptions: [id("equal-load")].into(),
            provenance: vec![proof(), Digest::of(b"meter")],
        },
        valid_until_ms: 1950,
    }
}

fn app() -> Inputs {
    inputs(vec![resource("http", &[])])
}

fn graph() -> Inputs {
    let mut producer = resource("producer", &["queue"]);
    producer.role = Role::Producer;
    inputs(vec![
        resource("ws", &["queue", "db"]),
        resource("domain", &["ws"]),
        producer,
        resource("queue", &[]),
        resource("db", &["storage"]),
        resource("storage", &[]),
    ])
}

#[test]
fn providers_first_producers_last_and_retirement_in_reverse() {
    use Step::*;
    let p = plan(&graph(), &Fake).unwrap();
    assert_eq!(
        p.steps,
        [
            Restore(named("queue")),
            Restore(named("producer")),
            Restore(named("storage")),
            Restore(named("db")),
            Restore(named("ws")),
            Restore(named("domain")),
            Enable(named("producer")),
            Retire(named("domain")),
            Retire(named("ws")),
            Retire(named("db")),
            Retire(named("storage")),
            Retire(named("producer")),
            Retire(named("queue")),
        ]
    );
    assert_eq!(p.proof.monthly_saved(), Known(414));
}

#[test]
fn partial_shared_or_unowned_inventory_prevents_teardown() {
    let mut i = graph();
    i.inventory.status = Inventory::Partial;
    let p = plan(&i, &Fake).unwrap();
    assert!(p.holds.contains(&Hold::PartialInventory));
    assert!(matches!(p.proof.before, Unknown(_)));
    assert!(!p.steps.iter().any(|s| matches!(s, Step::Retire(_))));
    assert!(matches!(p.proof.monthly_saved(), Unknown(_)));

    i.inventory.status = Inventory::Complete;
    i.inventory.resources[4].shared = true;
    i.inventory.resources[1].observation.ownership = Unknown(Reason::Denied);
    let p = plan(&i, &Fake).unwrap();
    for (name, reason) in [
        ("db", Hold::SharedAsset),
        ("storage", Hold::RetainedConsumer),
        ("domain", Hold::OwnershipUnknown),
        ("ws", Hold::RetainedConsumer),
    ] {
        let d = p.mapping.iter().find(|d| d.key == named(name)).unwrap();
        assert!(d.hold_reasons.contains(&reason));
        assert!(!p.steps.contains(&Step::Retire(named(name))));
    }
    assert_eq!(p.proof.retained, Known(500));
    assert_eq!(p.proof.before, Known(600));
    assert_eq!(p.proof.after, Known(686));
    assert_eq!(p.proof.monthly_saved(), Known(-86));
}

#[test]
fn cycles_and_unresolved_dependencies_block_the_graph() {
    let mut i = graph();
    for (edge, reason) in [("ws", Hold::Cycle), ("missing", Hold::MissingDependency)] {
        i.inventory.resources[5].observation.dependencies = vec![named(edge)];
        let p = plan(&i, &Fake).unwrap();
        assert_eq!(p.holds, [reason]);
        assert!(p.steps.is_empty());
        assert!(matches!(p.proof.monthly_saved(), Unknown(_)));
    }
    i.inventory.resources[1].observation.key = named("db");
    assert_eq!(plan(&i, &Fake), Err(Failure::Conflict));
}

#[test]
fn raw_disk_binds_import_digest_verbatim_and_needs_owned_execution() {
    let original = "76c969153d1e71c4d86726ac6f682c5940bffc90aad904e40c25f93f79983507";
    let mut vm = resource("vm", &[]);
    vm.role = Role::DiskVm(Digest::from_hex(original).unwrap());
    let mut i = inputs(vec![vm]);
    let denied = plan(&i, &Fake).unwrap();
    assert!(denied.steps.is_empty());
    assert_eq!(
        denied.mapping[0].alternatives[0].reason,
        Exclusion::IncompatibleDisk
    );
    let mut p = policy();
    placement::host(&mut p, true);
    p.sources[0].connector = Connector::Owner;
    p.targets[0].shape.machine = Machine::BareMetal;
    p.targets[0].shape.execution = Execution::Firecracker;
    p.targets[0].physical_attestation = Some(proof());
    i.services.insert(named("vm"), service(&p));
    let result = plan(&i, &Fake).unwrap();
    assert_eq!(
        result.steps,
        [Step::Restore(named("vm")), Step::Retire(named("vm"))]
    );
    let trusted = Trusted(NodeKey::generate());
    let envelope = result.sign(&trusted.0).unwrap();
    i.inventory.resources[0].role = Role::DiskVm(proof());
    assert_eq!(
        verify_plan(&result, &envelope, &i, &trusted, &Fake),
        Err(Failure::Conflict)
    );
    let json = serde_json::to_value(&result).unwrap();
    assert_eq!(
        json["inventory"]["resources"][0]["role"]["disk_vm"],
        original
    );
}

#[test]
fn wake_requires_tier_specific_recovery_and_a_bounded_cold_start() {
    let mut i = app();
    for (tier, wake, lease) in [
        (E0, WakeMode::Proxy, LeaseScope::Singleton),
        (E1, WakeMode::Shard, LeaseScope::Shard),
        (E2, WakeMode::Trigger, LeaseScope::Replica),
    ] {
        let mut p = policy();
        let placement = &mut placement::endpoint(&mut p).placement;
        placement.elasticity = tier;
        if tier == E0 {
            placement.scale.max = 1;
        }
        i.services.insert(named("http"), service(&p));
        let d = &plan(&i, &Fake).unwrap().mapping[0];
        assert_eq!(
            (d.tier, d.wake_mode, d.lease_scope, d.min_safe_replicas),
            (tier, wake, lease, 0)
        );
        assert!(d.selected_quote.is_some());
        i.services.get_mut(&named("http")).unwrap().cold_p95_ms = Known(501);
        let d = &plan(&i, &Fake).unwrap().mapping[0];
        assert_eq!((d.wake_mode, d.min_safe_replicas), (WakeMode::Disabled, 1));
        assert!(d.hold_reasons.contains(&Hold::UnsafeScaleIn));
        assert!(d.selected_quote.is_none());
    }
    i.services
        .get_mut(&named("http"))
        .unwrap()
        .classification_evidence = None;
    let d = &plan(&i, &Fake).unwrap().mapping[0];
    assert_eq!(
        (d.tier, d.min_safe_replicas, d.wake_mode),
        (E0, 1, WakeMode::Disabled)
    );
    let mut p = policy();
    let placement = &mut placement::endpoint(&mut p).placement;
    placement.elasticity = E0;
    placement.scale.min = 1;
    placement.scale.max = 1;
    let mut warm = service(&p);
    warm.classification_evidence = None;
    i.services.insert(named("http"), warm);
    let d = &plan(&i, &Fake).unwrap().mapping[0];
    assert!(d.selected_quote.is_some() && d.hold_reasons.contains(&Hold::UnsafeScaleIn));
}

#[test]
fn residency_and_full_transfer_cost_change_the_signed_choice() {
    let mut p = policy();
    let mut remote = p.targets[0].clone();
    remote.country = country("US");
    remote.key.region = id("central");
    p.targets.push(remote);
    let pick = |p: &HostPolicy, transfer| {
        let mut i = app();
        let mut s = service(p);
        let mut q = quote(p, 1, "remote", 5);
        q.tariff.transfer_micros = Known(transfer);
        s.quotes.push(q);
        i.services.insert(named("http"), s);
        plan(&i, &Fake).unwrap().mapping.remove(0)
    };
    let strict = pick(&p, 0);
    assert_eq!(strict.selected_quote.unwrap().id, id("local"));
    assert_eq!(
        strict.alternatives[0].reason,
        Exclusion::Rejected(Failure::PolicyDenied)
    );
    placement::endpoint(&mut p).placement.residency_policy = ResidencyPolicy::EnterpriseDpaAny;
    assert_eq!(pick(&p, 0).selected_quote.unwrap().id, id("remote"));
    assert_eq!(pick(&p, 50).selected_quote.unwrap().id, id("local"));
}

struct Trusted(NodeKey);
impl PlanVerifier for Trusted {
    fn trusted_key(&self, tenant: &Id, _: NodeId) -> Option<[u8; 32]> {
        (*tenant == key().scope.tenant).then(|| self.0.public())
    }
}
struct At(u64);
impl Clock for At {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

#[test]
fn shuffled_sets_sign_identically_but_ordered_steps_are_bound() {
    let mut i = graph();
    let s = i.services.get_mut(&named("ws")).unwrap();
    let mut unknown = quote(&policy(), 0, "unknown", 0);
    unknown.tariff.credit_micros = Unknown(Reason::Missing);
    s.quotes.extend([unknown, quote(&policy(), 0, "next", 40)]);
    let trusted = Trusted(NodeKey::generate());
    let mut p = plan(&i, &Fake).unwrap();
    let envelope = p.sign(&trusted.0).unwrap();
    i.inventory.resources[0].observation.dependencies.reverse();
    i.inventory.resources.reverse();
    i.services.get_mut(&named("ws")).unwrap().quotes.reverse();
    i.measurements.provenance.reverse();
    let same = plan(&i, &Fake).unwrap();
    assert_eq!(p.canonical().unwrap(), same.canonical().unwrap());
    assert_eq!(same.sign(&trusted.0).unwrap(), envelope);
    verify_plan(&same, &envelope, &i, &trusted, &Fake).unwrap();
    let d = same.mapping.iter().find(|d| d.key == named("ws")).unwrap();
    assert_eq!(d.alternatives[0].reason, Exclusion::LowerRank);
    assert_eq!(d.unknown_costs, [UnknownCost::Offer(id("unknown"))]);
    p.steps.swap(0, 1);
    assert_ne!(p.digest().unwrap(), envelope.plan_digest);
    assert_eq!(
        verify_plan(&p, &envelope, &i, &trusted, &Fake),
        Err(Failure::PolicyDenied)
    );
    assert_eq!(
        verify_plan(&p, &p.sign(&trusted.0).unwrap(), &i, &trusted, &Fake),
        Err(Failure::Conflict)
    );
}

#[test]
fn canonical_http_vector_and_strict_decoding() {
    let mut p = plan(&app(), &Fake).unwrap();
    let bytes = p.canonical().unwrap();
    assert_eq!(serde_json::from_slice::<AbsorbPlan>(&bytes).unwrap(), p);
    let text = String::from_utf8(bytes).unwrap();
    for replacement in [
        r#""schema":1,"schema":1"#,
        r#""schema":1.0"#,
        r#""schema":1,"extra":1"#,
    ] {
        let invalid = text.replace(r#""schema":1"#, replacement);
        assert!(serde_json::from_str::<AbsorbPlan>(&invalid).is_err());
    }
    let digest = p.digest().unwrap();
    p.proof.useful_units = 1 << 53;
    assert_eq!(p.digest(), Err(Failure::Incomplete));
    assert_eq!(
        digest.to_hex(),
        "9e7648d5663c6774da2dd09c07b698bf006d8471c4394f8a8e020107d79d1113"
    );
}

#[test]
fn replay_requires_live_tenant_trust_ttl_and_unchanged_inputs() {
    let i = app();
    let p = plan(&i, &Fake).unwrap();
    let trusted = Trusted(NodeKey::generate());
    let envelope = p.sign(&trusted.0).unwrap();
    let check = |i: &Inputs, now| verify_plan(&p, &envelope, i, &trusted, &At(now));
    check(&i, NOW + 1).unwrap();
    assert_eq!(check(&i, 1900), Err(Failure::StaleQuote));
    assert_eq!(check(&i, 1950), Err(Failure::PolicyDenied));
    assert_eq!(check(&i, NOW - 1), Err(Failure::PolicyDenied));
    let other = Trusted(NodeKey::generate());
    assert!(verify_plan(&p, &envelope, &i, &other, &Fake).is_err());
    let mut bad = envelope.clone();
    bad.signature[0] ^= 1;
    assert!(verify_plan(&p, &bad, &i, &trusted, &Fake).is_err());
    let mut wrong_id = envelope.clone();
    wrong_id.key_id = other.0.id();
    assert!(verify_plan(&p, &wrong_id, &i, &trusted, &Fake).is_err());
    let mut tampered = p.clone();
    tampered.proof.after = Known(1);
    assert!(verify_plan(&tampered, &envelope, &i, &trusted, &Fake).is_err());
    for change in 0..7 {
        let mut current = i.clone();
        match change {
            0 => current.inventory.scope.tenant = id("other"),
            1 => current.inventory.scope.connection = id("new"),
            2 => current.inventory.revision = Digest::of(b"new"),
            3 => current.inventory.resources[0].shared = true,
            4 => {
                current.plugins.insert(id("fixture"), Digest::of(b"new"));
            }
            5 => {
                let mut p = policy();
                p.purpose = id("changed");
                current.services.insert(named("http"), service(&p));
            }
            _ => current.services.get_mut(&named("http")).unwrap().quotes[0].expires_ms = NOW,
        }
        assert!(check(&current, NOW).is_err());
    }
}

#[test]
fn stale_quotes_and_unmeasured_costs_never_imply_free_service() {
    let mut i = app();
    for expired in [true, false] {
        let mut s = service(&policy());
        if expired {
            s.quotes[0].expires_ms = NOW;
        } else {
            s.quotes[0].inventory_rev = Digest::of(b"old");
        }
        i.services.insert(named("http"), s);
        let p = plan(&i, &Fake).unwrap();
        assert_eq!(
            p.mapping[0].alternatives[0].reason,
            Exclusion::Rejected(Failure::StaleQuote)
        );
        assert!(p.steps.is_empty());
        assert!(matches!(p.proof.monthly_saved(), Unknown(_)));
    }
    let mut i = app();
    i.inventory.resources[0].observation.cost_micros = Unknown(Reason::Denied);
    let p = plan(&i, &Fake).unwrap();
    assert_eq!(p.proof.monthly_saved(), Unknown(Reason::Denied));
    assert_eq!(p.proof.payback_months(), Unknown(Reason::Denied));
    assert_eq!(
        p.mapping[0].unknown_costs,
        [UnknownCost::Current(Reason::Denied)]
    );
}

#[test]
fn exact_monthly_cash_flow_energy_ranges_and_checked_overflow() {
    let mut m = app().measurements;
    let proof = EfficiencyProof::new(&m, Known(100), Known(31), Known(20)).unwrap();
    assert_eq!((proof.before, proof.after), (Known(120), Known(51)));
    assert_eq!(proof.monthly_saved(), Known(69));
    assert_eq!(
        proof.payback_months(),
        Known(Some(Payback {
            one_time_micros: 103,
            saved_micros_per_month: 69
        }))
    );
    assert_eq!(proof.saved_wh(), Known((-10, 50)));
    for after in [100, 101] {
        let proof = EfficiencyProof::new(&m, Known(100), Known(after), Known(0)).unwrap();
        assert_eq!(proof.payback_months(), Known(None));
    }
    let unknown = EfficiencyProof::new(&m, Known(100), Known(0), Unknown(Reason::Missing)).unwrap();
    assert_eq!(unknown.monthly_saved(), Unknown(Reason::Missing));
    assert!(EfficiencyProof::new(&m, Known(u64::MAX), Known(0), Known(1)).is_err());
    m.utilization_bp = Known(Range {
        low: 0,
        high: 10001,
    });
    assert!(EfficiencyProof::new(&m, Known(0), Known(0), Known(0)).is_err());
    let mut i = graph();
    i.inventory.resources[0].observation.cost_micros = Known(u64::MAX);
    assert_eq!(plan(&i, &Fake), Err(Failure::Incomplete));
}

#[path = "execution.rs"]
mod execution;
