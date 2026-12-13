//! One synthetic service per tenant. Both fixtures deliberately reuse the
//! account and service identifiers so those alone can never select a resource.
use arca_kernel::identity::NodeId;
use arca_provider::{
    MockClient,
    client::Clock,
    mock::Mock,
    planner::{Classification, Inputs, PlanSigner, PlanVerifier, QueueLimits, Service, Snapshot},
    policy::{Connector, HostPolicy, Source, Target, VerifiedPolicy},
    proof::{Measurements, Window},
    registry::GrantBroker,
    wire::{
        Field::{Known, Unknown},
        *,
    },
};
use ring::signature::{Ed25519KeyPair, KeyPair};

const NOW: u64 = 1000;
const UNTIL: u64 = 2000;

pub(super) struct MockClock;
impl Clock for MockClock {
    fn now_ms(&self) -> u64 {
        NOW
    }
}

pub(super) struct Grant(Scope);
impl GrantBroker for Grant {
    fn permits(&self, c: &Context, _: Method, now: u64) -> bool {
        c.scope == self.0 && c.grant_ref.as_str() == "fixture-only" && now == NOW
    }
}

// Publicly reproducible test signatures. Never load a node identity or
// register these signers in the node trust store.
pub(super) struct FixtureSigner {
    tenant: Id,
    pair: Ed25519KeyPair,
    public: [u8; 32],
}

impl FixtureSigner {
    fn new(tenant: Id) -> Result<Self, Failure> {
        let seed = Digest::of(format!("offline mock v1/{}", tenant.as_str()).as_bytes());
        let pair = Ed25519KeyPair::from_seed_unchecked(&seed.0).map_err(|_| Failure::Incomplete)?;
        let public = pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| Failure::Incomplete)?;
        Ok(Self {
            tenant,
            pair,
            public,
        })
    }
}

impl PlanSigner for FixtureSigner {
    fn key_id(&self) -> NodeId {
        NodeId::of_public(&self.public)
    }
    fn sign_digest(&self, digest: &Digest) -> Result<[u8; 64], Failure> {
        self.pair
            .sign(&digest.0)
            .as_ref()
            .try_into()
            .map_err(|_| Failure::Incomplete)
    }
}
impl PlanVerifier for FixtureSigner {
    fn trusted_key(&self, tenant: &Id, key_id: NodeId) -> Option<[u8; 32]> {
        (tenant == &self.tenant && key_id == self.key_id()).then_some(self.public)
    }
}

pub(super) struct Fixture {
    pub client: MockClient<Grant, MockClock>,
    pub context: Context,
    pub policy: VerifiedPolicy,
    pub signer: FixtureSigner,
    pub key: ResourceKey,
    pub revision: Digest,
}

fn id(value: &str) -> Result<Id, Failure> {
    value.to_owned().try_into().map_err(|_| Failure::Incomplete)
}

fn policy(key: &ResourceKey, evidence: &Digest) -> Result<HostPolicy, Failure> {
    let country: Country = "BR"
        .to_owned()
        .try_into()
        .map_err(|_| Failure::Incomplete)?;
    let placement = PlacementPolicy {
        latency_class: LatencyClass::InteractiveText,
        residency_policy: ResidencyPolicy::StrictCountry(country.clone()),
        elasticity: ElasticityTier::E2,
        required_tier: DataTier::SyntheticOnly,
        evidence: evidence.clone(),
        quality: id("standard")?,
        reliability_bp: 9990,
        currency: id("USD")?,
        deadline_ms: 900,
        scale: ScaleEnvelope {
            min: 0,
            max: 4,
            concurrency: 8,
        },
        ceiling_micros: 500,
    };
    Ok(HostPolicy {
        tenant: key.scope.tenant.clone(),
        purpose: id("compare")?,
        spec: Spec::Endpoint(EndpointSpec {
            extension: MicroVMExtension::Http,
            revision: evidence.clone(),
            trigger: id("request")?,
            timeout_ms: 900,
            architecture: id("arm64")?,
            private_ingress: true,
            private_egress: true,
            identity: evidence.clone(),
            accelerator: None,
            placement,
        }),
        sources: vec![Source {
            scope: key.scope.clone(),
            plugin: id("mock")?,
            image: Digest::of(b"mock-v1"),
            connector: Connector::Unreviewed,
            ceiling: DataTier::SyntheticOnly,
            methods: [
                Method::Discover,
                Method::Observe,
                Method::Poll,
                Method::Quote,
            ]
            .into(),
        }],
        targets: vec![Target {
            key: key.clone(),
            shape: Shape {
                machine: Machine::ManagedSandbox,
                execution: Execution::Native(MicroVMExtension::Http),
                nested: false,
                kvm: false,
                accelerator: None,
            },
            country,
            agreement: None,
            identity_and_private_path: None,
            physical_attestation: None,
            latency_p95_ms: Known(90),
            valid_until_ms: UNTIL,
        }],
        expires_ms: UNTIL,
    })
}

impl Fixture {
    pub fn new(tenant: &str, source: &str) -> Result<Self, Failure> {
        let scope = Scope {
            tenant: id(tenant)?,
            connection: id(source)?,
            provider_account: id("sample")?,
        };
        let key = ResourceKey {
            scope: scope.clone(),
            region: id("south")?,
            kind: id("service")?,
            external_id: id("unit")?,
        };
        let revision = Digest::of(format!("inventory/{tenant}/{source}").as_bytes());
        let signer = FixtureSigner::new(scope.tenant.clone())?;
        let host = policy(&key, &revision)?;
        let placement = host.spec.placement();
        let quote = Quote {
            id: id("local")?,
            key: key.clone(),
            inventory_rev: revision.clone(),
            spec: host.spec.digest()?,
            shape: host.targets[0].shape.clone(),
            usage: OfferUse::Eligible,
            scale: placement.scale,
            quality: placement.quality.clone(),
            reliability_bp: placement.reliability_bp,
            completion_ms: Known(850),
            tariff: Tariff {
                currency: placement.currency.clone(),
                compute_micros: Known(20),
                transfer_micros: Known(10),
                overhead_micros: Known(2),
                credit_micros: Known(0),
            },
            quota: Known(8),
            energy_wh: Unknown(Reason::Unmeasured),
            migrations: 1,
            observed_ms: NOW,
            expires_ms: UNTIL,
            evidence: revision.clone(),
        };
        let context = Context {
            scope: scope.clone(),
            purpose: host.purpose.clone(),
            grant_ref: id("fixture-only")?,
            policy_rev: host.digest()?,
            deadline_ms: UNTIL,
        };
        let policy = host.verify(&signer.public, &signer.sign_digest(&context.policy_rev)?)?;
        let observation = Observation {
            key: key.clone(),
            revision: revision.clone(),
            observed_ms: NOW,
            ownership: Known(revision.clone()),
            cost_micros: Known(100),
            dependencies: vec![],
        };
        let page = Page {
            snapshot: id("sample")?,
            next: None,
            partial: false,
            resources: vec![observation.clone()],
        };
        let mock = Mock {
            pages: [(None, Ok(page))].into(),
            observations: [(key.clone(), observation)].into(),
            quotes: vec![quote],
            progress: Some(Progress {
                operation: revision.clone(),
                complete: true,
            }),
            ..Mock::default()
        };
        let client = MockClient::new(mock, scope.clone(), policy.clone(), Grant(scope), MockClock)?;
        Ok(Self {
            client,
            context,
            policy,
            signer,
            key,
            revision,
        })
    }

    pub fn inputs(&self, inventory: Snapshot, quotes: Vec<Quote>) -> Result<Inputs, Failure> {
        let service = Service {
            policy: self.policy.clone(),
            quotes,
            classification_evidence: Some(Classification {
                tier: ElasticityTier::E2,
                evidence: self.revision.clone(),
                recovery: Some(self.revision.clone()),
            }),
            cold_p95_ms: Known(80),
            idle_timeout_ms: 5000,
            queue_limits: QueueLimits {
                bytes: 4096,
                wait_ms: 500,
            },
        };
        Ok(Inputs {
            inventory,
            plugins: [(id("mock")?, Digest::of(b"mock-v1"))].into(),
            services: [(self.key.clone(), service)].into(),
            measurements: Measurements {
                period: Window {
                    start_ms: 0,
                    end_ms: NOW,
                },
                currency: id("USD")?,
                one_time: Known(103),
                overlap: Known(12),
                useful_units: 200,
                utilization_bp: Unknown(Reason::Unmeasured),
                idle_w: Unknown(Reason::Unmeasured),
                before_wh: Unknown(Reason::Unmeasured),
                after_wh: Unknown(Reason::Unmeasured),
                carbon_g: Unknown(Reason::Unmeasured),
                assumptions: [id("equal-load")?].into(),
                provenance: vec![self.revision.clone()],
            },
            valid_until_ms: UNTIL,
        })
    }
}
