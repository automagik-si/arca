use arca_kernel::identity::NodeKey;
use arca_provider::{
    ComputeSourceV1, ManagedServiceV1, MockClient, ProviderV1, StdioClient,
    client::Clock,
    mock::{DedicatedHost, Mock},
    policy::*,
    registry::*,
    wire::*,
};

#[path = "contract/absorb.rs"]
mod absorb;
#[path = "contract/placement.rs"]
mod placement;
#[path = "contract/reads.rs"]
mod reads;
#[path = "contract/stdio.rs"]
mod stdio;

const NOW: u64 = 1000;
struct Fake;
impl Clock for Fake {
    fn now_ms(&self) -> u64 {
        NOW
    }
}
struct Broker;
impl GrantBroker for Broker {
    fn permits(&self, c: &Context, _: Method, now: u64) -> bool {
        c.grant_ref.as_str() == "local-sentinel" && now == NOW
    }
}
fn id(s: &str) -> Id {
    s.to_owned().try_into().unwrap()
}
fn country(s: &str) -> Country {
    s.to_owned().try_into().unwrap()
}
fn proof() -> Digest {
    Digest::of(b"fixture")
}
fn key() -> ResourceKey {
    ResourceKey {
        scope: Scope {
            tenant: id("alpha"),
            connection: id("first"),
            provider_account: id("account"),
        },
        region: id("south"),
        kind: id("service"),
        external_id: id("unit"),
    }
}
fn policy() -> HostPolicy {
    let placement = PlacementPolicy {
        latency_class: LatencyClass::InteractiveText,
        residency_policy: ResidencyPolicy::StrictCountry(country("BR")),
        elasticity: ElasticityTier::E2,
        required_tier: DataTier::EnterpriseDPA,
        evidence: proof(),
        quality: id("standard"),
        reliability_bp: 9990,
        currency: id("USD"),
        deadline_ms: 900,
        scale: ScaleEnvelope {
            min: 0,
            max: 4,
            concurrency: 8,
        },
        ceiling_micros: 500,
    };
    HostPolicy {
        tenant: key().scope.tenant,
        purpose: id("compare"),
        spec: Spec::Endpoint(EndpointSpec {
            extension: MicroVMExtension::Http,
            revision: proof(),
            trigger: id("request"),
            timeout_ms: 900,
            architecture: id("arm64"),
            private_ingress: true,
            private_egress: true,
            identity: proof(),
            accelerator: None,
            placement,
        }),
        sources: vec![Source {
            scope: key().scope,
            plugin: id("fixture"),
            image: proof(),
            connector: Connector::EnterpriseCloud,
            ceiling: DataTier::EnterpriseDPA,
            methods: [
                Method::Discover,
                Method::Observe,
                Method::Poll,
                Method::Quote,
                Method::Inventory,
            ]
            .into(),
        }],
        targets: vec![Target {
            key: key(),
            shape: Shape {
                machine: Machine::ManagedSandbox,
                execution: Execution::Native(MicroVMExtension::Http),
                nested: false,
                kvm: false,
                accelerator: None,
            },
            country: country("BR"),
            agreement: Some(Agreement {
                dpa: proof(),
                expires_ms: 2000,
                transfer_authority: Some(proof()),
            }),
            identity_and_private_path: Some(proof()),
            physical_attestation: None,
            latency_p95_ms: Field::Known(150),
            valid_until_ms: 2000,
        }],
        expires_ms: 2000,
    }
}
fn verified(p: &HostPolicy) -> VerifiedPolicy {
    let signer = NodeKey::generate();
    let signature = signer.sign(&p.digest().unwrap().0);
    p.clone().verify(&signer.public(), &signature).unwrap()
}
fn context(p: &VerifiedPolicy) -> Context {
    Context {
        scope: key().scope,
        purpose: id("compare"),
        grant_ref: id("local-sentinel"),
        policy_rev: p.revision().clone(),
        deadline_ms: 2000,
    }
}
fn quote(p: &HostPolicy, index: usize, name: &str, cost: u64) -> Quote {
    let t = &p.targets[index];
    let placement = p.spec.placement();
    Quote {
        id: id(name),
        key: t.key.clone(),
        inventory_rev: proof(),
        spec: p.spec.digest().unwrap(),
        shape: t.shape.clone(),
        usage: OfferUse::Eligible,
        scale: placement.scale,
        quality: placement.quality.clone(),
        reliability_bp: 9990,
        completion_ms: Field::Known(850),
        tariff: Tariff {
            currency: id("USD"),
            compute_micros: Field::Known(cost),
            transfer_micros: Field::Known(10),
            overhead_micros: Field::Known(2),
            credit_micros: Field::Known(1),
        },
        quota: Field::Known(8),
        energy_wh: Field::Unknown(Reason::Unmeasured),
        migrations: 1,
        observed_ms: 900,
        expires_ms: 1900,
        evidence: proof(),
    }
}
