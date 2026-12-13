use super::*;

pub(super) fn endpoint(p: &mut HostPolicy) -> &mut EndpointSpec {
    let Spec::Endpoint(e) = &mut p.spec else {
        panic!()
    };
    e
}
pub(super) fn host(p: &mut HostPolicy, persistent_state: bool) {
    let mut placement = p.spec.placement().clone();
    placement.scale.min = 1;
    placement.scale.max = 1;
    placement.elasticity = ElasticityTier::E0;
    p.spec = Spec::Host(HostSpec {
        image: proof(),
        architecture: id("arm64"),
        cores: 2,
        memory_mib: 2048,
        disk_gib: 10,
        network: proof(),
        persistent_state,
        placement,
    });
}
fn assess(p: &HostPolicy) -> Result<RankedOffer, Failure> {
    verified(p).evaluate(&quote(p, 0, "offer", 10), NOW)
}
fn denied(p: &HostPolicy) {
    assert_eq!(assess(p), Err(Failure::PolicyDenied));
}

#[tokio::test]
async fn zero_minimum_native_burst_bounded_event_spot_and_machine() {
    use MicroVMExtension as Ext;
    let catalog = [
        (Ext::Http, Machine::ManagedSandbox, "http-burst"),
        (Ext::Event, Machine::Function, "bounded-event"),
        (
            Ext::Task {
                interruptible: true,
            },
            Machine::Container,
            "spot-task",
        ),
        (Ext::Machine, Machine::HostVm, "ephemeral-machine"),
    ];
    let mut p = policy();
    let template = p.targets.remove(0);
    for (extension, machine, label) in &catalog {
        let mut target = template.clone();
        target.key.external_id = id(label);
        target.shape.execution = Execution::Native(extension.clone());
        target.shape.machine = *machine;
        p.targets.push(target);
    }
    for (extension, _, label) in &catalog {
        endpoint(&mut p).extension = extension.clone();
        let mut quotes: Vec<_> = catalog
            .iter()
            .enumerate()
            .map(|(i, (_, _, sku))| quote(&p, i, sku, 50))
            .collect();
        let mut nested = template.clone();
        nested.shape.execution = Execution::Native(extension.clone());
        nested.shape.nested = true;
        p.targets.push(nested);
        quotes.push(quote(&p, catalog.len(), "cheaper", 0));
        let v = verified(&p);
        let c = context(&v);
        let client = MockClient::new(
            Mock {
                quotes,
                ..Mock::default()
            },
            c.scope.clone(),
            v.clone(),
            Broker,
            Fake,
        )
        .unwrap();
        let offers = client.quote(&c, &p.spec).await.unwrap();
        let d = v.rank(&offers, NOW).unwrap();
        assert_eq!(d.placement.scale.min, 0);
        assert_eq!(d.ranked.len(), 1);
        assert_eq!(d.ranked[0].id, id(label));
        assert!(d.rejected.contains(&(id("cheaper"), Failure::PolicyDenied)));
        p.targets.pop();
    }
    endpoint(&mut p).extension = Ext::Task {
        interruptible: false,
    };
    let spot = quote(&p, 2, "spot-task", 1);
    assert_eq!(
        verified(&p).evaluate(&spot, NOW),
        Err(Failure::PolicyDenied)
    );
}

#[test]
fn anchor_needs_persistent_state_and_physical_execution_needs_owner_attestation() {
    let mut p = policy();
    host(&mut p, false);
    p.targets[0].shape.machine = Machine::HostVm;
    p.targets[0].shape.execution = Execution::OciAnchor;
    denied(&p);
    host(&mut p, true);
    assess(&p).unwrap();
    p.targets[0].shape.execution = Execution::Firecracker;
    denied(&p);
    p.targets[0].shape.machine = Machine::BareMetal;
    p.targets[0].shape.kvm = true;
    p.targets[0].physical_attestation = Some(proof());
    denied(&p);
    p.sources[0].connector = Connector::Owner;
    p.sources[0].ceiling = DataTier::LocalPrivate;
    assess(&p).unwrap();
    p.targets[0].physical_attestation = None;
    denied(&p);
}

#[test]
fn public_hardware_and_unapproved_accelerators_fail_even_in_signed_catalog() {
    for change in 0..4 {
        let mut p = policy();
        let s = &mut p.targets[0].shape;
        match change {
            0 => s.kvm = true,
            1 => s.machine = Machine::BareMetal,
            2 => s.nested = true,
            _ => s.accelerator = Some(id("device")),
        }
        denied(&p);
    }
    let mut p = policy();
    p.targets[0].shape.machine = Machine::NativeGpu;
    endpoint(&mut p).extension = MicroVMExtension::Inference;
    p.targets[0].shape.execution = Execution::Native(MicroVMExtension::Inference);
    endpoint(&mut p).accelerator = Some(id("gpu"));
    denied(&p);
    p.targets[0].shape.accelerator = Some(id("gpu"));
    assess(&p).unwrap();
}

#[test]
fn signed_identity_cannot_be_substituted_or_promote_a_synthetic_source() {
    for connector in [
        Connector::Marketplace,
        Connector::RentalGpu,
        Connector::Notebook,
        Connector::Unreviewed,
    ] {
        let mut p = policy();
        p.sources[0].connector = connector;
        p.sources[0].ceiling = DataTier::LocalPrivate;
        assert_eq!(p.sources[0].ceiling(), DataTier::SyntheticOnly);
        denied(&p);
        endpoint(&mut p).placement.required_tier = DataTier::SyntheticOnly;
        assess(&p).unwrap();
        let signer = NodeKey::generate();
        let signature = signer.sign(&p.digest().unwrap().0);
        p.sources[0].connector = Connector::Owner;
        assert!(matches!(
            p.verify(&signer.public(), &signature),
            Err(Failure::PolicyDenied)
        ));
    }
    let mut p = policy();
    endpoint(&mut p).placement.required_tier = DataTier::LocalPrivate;
    denied(&p);
    p.sources[0].connector = Connector::Owner;
    p.sources[0].ceiling = DataTier::LocalPrivate;
    p.targets[0].identity_and_private_path = None;
    denied(&p);
}

#[test]
fn same_text_request_crosses_borders_only_with_live_authority() {
    let mut p = policy();
    let mut other = p.sources[0].clone();
    other.scope.connection = id("second");
    other.scope.provider_account = id("another");
    let mut us = p.targets[0].clone();
    us.key.scope = other.scope.clone();
    us.key.region = id("central");
    us.country = country("US");
    us.latency_p95_ms = Field::Known(200);
    p.sources.push(other);
    p.targets.push(us);
    let winner = |p: &HostPolicy, transfer| {
        let mut cheap = quote(p, 1, "remote", 20);
        cheap.tariff.transfer_micros = Field::Known(transfer);
        verified(p)
            .rank(&[cheap, quote(p, 0, "local", 50)], NOW)
            .unwrap()
            .ranked[0]
            .id
            .clone()
    };
    assert_eq!(winner(&p, 0), id("local"));
    endpoint(&mut p).placement.residency_policy = ResidencyPolicy::EnterpriseDpaAny;
    assert_eq!(winner(&p, 0), id("remote"));
    assert_eq!(winner(&p, 60), id("local"));
    p.targets[1].agreement.as_mut().unwrap().expires_ms = NOW;
    assert_eq!(winner(&p, 0), id("local"));
    let a = p.targets[1].agreement.as_mut().unwrap();
    a.expires_ms = NOW + 1;
    a.transfer_authority = None;
    assert_eq!(winner(&p, 0), id("local"));
    p.targets[1].agreement = None;
    assert_eq!(winner(&p, 0), id("local"));
}

#[test]
fn voice_measurement_and_elasticity_are_independent() {
    let mut p = policy();
    endpoint(&mut p).placement.latency_class = LatencyClass::RealtimeVoice;
    assess(&p).unwrap();
    p.targets[0].latency_p95_ms = Field::Known(151);
    denied(&p);
    p.targets[0].latency_p95_ms = Field::Unknown(Reason::Unmeasured);
    denied(&p);
    let plan = &mut endpoint(&mut p).placement;
    plan.latency_class = LatencyClass::AsyncBatch;
    plan.elasticity = ElasticityTier::E1;
    assess(&p).unwrap();
    endpoint(&mut p).placement.elasticity = ElasticityTier::E0;
    denied(&p);
    endpoint(&mut p).placement.scale.max = 1;
    assess(&p).unwrap();
    p.targets[0].valid_until_ms = NOW;
    denied(&p);
}

#[test]
fn order_is_total_and_unknown_billing_is_never_free() {
    let p = policy();
    let v = verified(&p);
    let a = quote(&p, 0, "a", 10);
    let b = quote(&p, 0, "b", 10);
    let mut c = quote(&p, 0, "c", 10);
    c.migrations = 0;
    for offers in [[a.clone(), b.clone(), c.clone()], [c, b, a.clone()]] {
        let d = v.rank(&offers, NOW).unwrap();
        assert_eq!(
            d.ranked.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            ["c", "a", "b"]
        );
        assert_eq!(d.ranked[0].effective_micros, 21);
    }
    assert!(matches!(
        v.rank(&[a.clone(), a.clone()], NOW),
        Err(Failure::Conflict)
    ));
    assert_eq!(v.evaluate(&a, a.expires_ms), Err(Failure::StaleQuote));
    let mut bad = a.clone();
    bad.quota = Field::Unknown(Reason::Denied);
    assert_eq!(v.evaluate(&bad, NOW), Err(Failure::QuotaUnknown));
    bad.quota = Field::Known(0);
    assert_eq!(v.evaluate(&bad, NOW), Err(Failure::NoCapacity));
    let mut bad = a.clone();
    bad.tariff.credit_micros = Field::Unknown(Reason::Missing);
    assert_eq!(v.evaluate(&bad, NOW), Err(Failure::Incomplete));
    let mut bad = a;
    bad.tariff.compute_micros = Field::Unknown(Reason::Denied);
    assert_eq!(v.evaluate(&bad, NOW), Err(Failure::Incomplete));
    bad.tariff.compute_micros = Field::Known(u64::MAX);
    assert_eq!(v.evaluate(&bad, NOW), Err(Failure::Incomplete));
    bad.tariff.compute_micros = Field::Known(500);
    assert_eq!(v.evaluate(&bad, NOW), Err(Failure::BudgetExceeded));
    bad.reliability_bp -= 1;
    assert_eq!(v.evaluate(&bad, NOW), Err(Failure::PolicyDenied));
}

#[test]
fn dedicated_inventory_has_one_failure_domain() {
    let mut p = policy();
    p.sources[0].connector = Connector::DedicatedCompare;
    p.targets[0].country = country("DE");
    p.targets[0].shape.machine = Machine::BareMetal;
    let mut q = quote(&p, 0, "dual", 0);
    q.usage = OfferUse::CompareOnly;
    assert!(verified(&p).rank(&[q], NOW).unwrap().ranked.is_empty());
    let make = |location| {
        DedicatedHost::new(
            key(),
            &country(location),
            &[country("DE")],
            8,
            [id("gpu")].into(),
        )
    };
    assert!(matches!(make("US"), Err(Failure::PolicyDenied)));
    let mut host = make("DE").unwrap();
    host.claim(id("pool"), 5, None).unwrap();
    host.claim(id("broker"), 2, Some(id("gpu"))).unwrap();
    assert_eq!(
        host.claim(id("other"), 1, Some(id("gpu"))),
        Err(Failure::Conflict)
    );
    host.drain(&id("pool")).unwrap();
    assert!(!host.can_release());
    host.claim(id("pool"), 5, None).unwrap();
    host.lost();
    assert!(!host.active(&id("pool")) && !host.active(&id("broker")));
    assert_eq!(host.claim(id("new"), 1, None), Err(Failure::NoCapacity));
}
