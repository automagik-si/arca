use super::{
    mock::{self, CANARY},
    webauthn::{Assert, SoftPasskey, passkey_approval},
};
use arca_approval::{
    ARCA_NAMESPACE, ApprovalVerifier, ArcaAction, FileSignCounts, MemNonces, PasskeyVerifier,
    parse_passkeys,
};
use arca_kernel::{
    canon::{canonical_json, params_digest},
    identity::{NodeId, NodeKey},
};
use arca_provider::{
    broker::{Card, Proposal},
    client::Clock,
    elastic::{ScopeKey, WitnessLease},
    journal::{Error, Journal, Phase},
    planner::*,
    policy::*,
    proof::{Measurements, Window},
    reconcile::RECONCILE_INTERVAL_MS as TICK,
    registry::Inventory,
    wire::{
        Field::{Known, Unknown},
        *,
    },
};
use arca_provider_aws::lifecycle::*;
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

pub struct At(pub u64);
impl Clock for At {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

struct Trust(NodeKey);
impl PlanVerifier for Trust {
    fn trusted_key(&self, tenant: &Id, key: NodeId) -> Option<[u8; 32]> {
        (tenant.as_str() == "test" && key == self.0.id()).then(|| self.0.public())
    }
}

pub fn id(raw: &str) -> Id {
    raw.to_owned().try_into().unwrap()
}
fn proof() -> Digest {
    Digest::of(b"fixture")
}

fn inputs(key: &ResourceKey, spec: Spec) -> Inputs {
    let p = spec.placement().clone();
    let (machine, execution, accelerator) = match &spec {
        Spec::Host(_) => (Machine::HostVm, Execution::OciAnchor, None),
        Spec::Endpoint(e) => (
            if e.accelerator.is_some() {
                Machine::NativeGpu
            } else if key.kind.as_str() == "lambda" {
                Machine::Function
            } else {
                Machine::Container
            },
            Execution::Native(e.extension.clone()),
            e.accelerator.clone(),
        ),
    };
    let shape = Shape {
        machine,
        execution,
        accelerator,
        nested: false,
        kvm: false,
    };
    let host = HostPolicy {
        tenant: key.scope.tenant.clone(),
        purpose: id("deploy"),
        spec: spec.clone(),
        expires_ms: 2000,
        sources: vec![Source {
            scope: key.scope.clone(),
            plugin: id("aws"),
            image: proof(),
            connector: Connector::EnterpriseCloud,
            ceiling: DataTier::SyntheticOnly,
            methods: [Method::Quote, Method::Inventory].into(),
        }],
        targets: vec![Target {
            key: key.clone(),
            shape: shape.clone(),
            country: "BR".to_owned().try_into().unwrap(),
            agreement: None,
            identity_and_private_path: Some(proof()),
            physical_attestation: None,
            latency_p95_ms: Known(20),
            valid_until_ms: 2000,
        }],
    };
    let signer = NodeKey::generate();
    let signature = signer.sign(&host.digest().unwrap().0);
    let policy = host.verify(&signer.public(), &signature).unwrap();
    let quote = Quote {
        id: id("offer"),
        key: key.clone(),
        inventory_rev: proof(),
        spec: spec.digest().unwrap(),
        shape,
        usage: OfferUse::Eligible,
        scale: p.scale,
        quality: p.quality,
        reliability_bp: p.reliability_bp,
        completion_ms: Known(40),
        tariff: Tariff {
            currency: id("USD"),
            compute_micros: Known(30),
            transfer_micros: Known(1),
            overhead_micros: Known(0),
            credit_micros: Known(0),
        },
        quota: Known(10),
        energy_wh: Unknown(Reason::Unmeasured),
        migrations: 0,
        observed_ms: 900,
        expires_ms: 1900,
        evidence: proof(),
    };
    let service = Service {
        policy,
        quotes: vec![quote],
        classification_evidence: Some(Classification {
            tier: p.elasticity,
            evidence: proof(),
            recovery: Some(proof()),
        }),
        cold_p95_ms: Known(20),
        idle_timeout_ms: 1000,
        queue_limits: QueueLimits {
            bytes: 2048,
            wait_ms: 100,
        },
    };
    let resource = Resource {
        observation: Observation {
            key: key.clone(),
            revision: proof(),
            observed_ms: 900,
            ownership: Known(proof()),
            cost_micros: Known(100),
            dependencies: vec![],
        },
        shared: false,
        role: Role::Service,
    };
    let unknown = Unknown(Reason::Unmeasured);
    Inputs {
        services: [(key.clone(), service)].into(),
        inventory: Snapshot {
            scope: key.scope.clone(),
            revision: proof(),
            status: Inventory::Complete,
            resources: vec![resource],
        },
        plugins: [(id("aws"), proof())].into(),
        valid_until_ms: 1800,
        measurements: Measurements {
            period: Window {
                start_ms: 0,
                end_ms: 1000,
            },
            currency: id("USD"),
            one_time: Known(10),
            overlap: Known(2),
            useful_units: 100,
            utilization_bp: unknown,
            idle_w: unknown,
            before_wh: unknown,
            after_wh: unknown,
            carbon_g: unknown,
            assumptions: Default::default(),
            provenance: vec![proof()],
        },
    }
}

pub struct Rig {
    _runtime: tokio::runtime::Runtime,
    pub work: PathBuf,
    pub server: mock::Server,
    pub signer: NodeKey,
    pub intent: Intent,
    pub spec: Spec,
    pub journal: Journal<At>,
    pub lease: WitnessLease,
    pub config: Value,
    trust: Trust,
}

impl Drop for Rig {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.work).unwrap();
    }
}

impl Rig {
    pub fn new(kind: &str) -> Self {
        Self::with_takeover(kind, false)
    }

    pub fn with_takeover(kind: &str, takeover: bool) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let work = std::env::temp_dir().join(format!(
            "native-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&work).unwrap();
        fs::set_permissions(&work, fs::Permissions::from_mode(0o700)).unwrap();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (server, addr) = runtime.block_on(mock::start());
        server.lock().unwrap().native.enabled = true;
        let scope = Scope {
            tenant: id("test"),
            connection: id("first"),
            provider_account: id("111122223333"),
        };
        let (product, machine, gpu) = match kind {
            "t4g" | "c7g" | "c8g" => ("graviton_anchor", Some(format!("{kind}.large")), None),
            "g7e" | "g6e" | "g6" => (
                "regional_gpu",
                Some(format!("{kind}.2xlarge")),
                Some(match kind {
                    "g7e" => "nvidia-rtx-pro-6000",
                    "g6e" => "nvidia-l40s",
                    _ => "nvidia-l4",
                }),
            ),
            _ => (kind, None, None),
        };
        let key = ResourceKey {
            scope: scope.clone(),
            region: id("us-east-1"),
            kind: id(product),
            external_id: id(kind),
        };
        let issuer = format!("http://{addr}/oidc");
        let config = json!({"scope":scope,"purpose":"deploy","test_loopback":addr,"region":"us-east-1",
            "federation":{"issuer":issuer,"jwks_uri":format!("http://{addr}/jwks"),"role":"lifecycle",
            "lifecycle":{"role_arn":"arn:aws:iam::111122223333:role/reader","allowed_regions":["us-east-1","us-west-2"],"subject":"scanner","audience":"control"},
            "runtime":{"role_arn":"arn:aws:iam::111122223333:role/worker","allowed_regions":["us-east-1"],"subject":"job","audience":"workload"}}});
        let claims = json!({"iss":issuer,"sub":"scanner","aud":"control","account_id":"111122223333","region":"us-east-1","role":"lifecycle",
            "exp":SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()+600,"nonce":CANARY});
        let jwt = mock::issue(&server, "first", "ES256", claims, true);
        let path = work.join("subject.jwt");
        fs::write(&path, jwt).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        let placement = PlacementPolicy {
            latency_class: LatencyClass::AsyncBatch,
            residency_policy: ResidencyPolicy::StrictCountry("BR".to_owned().try_into().unwrap()),
            elasticity: ElasticityTier::E2,
            required_tier: DataTier::SyntheticOnly,
            evidence: proof(),
            quality: id("test"),
            reliability_bp: 9900,
            currency: id("USD"),
            deadline_ms: 500,
            scale: ScaleEnvelope {
                min: u32::from(machine.is_some()),
                max: 2,
                concurrency: 4,
            },
            ceiling_micros: 100,
        };

        let spec = match kind {
            "t4g" | "c7g" | "c8g" => Spec::Host(HostSpec {
                image: proof(),
                architecture: id("arm64"),
                cores: 2,
                memory_mib: 4096,
                disk_gib: 40,
                network: proof(),
                persistent_state: true,
                placement,
            }),
            _ => Spec::Endpoint(EndpointSpec {
                extension: if machine.is_some() {
                    MicroVMExtension::Machine
                } else {
                    MicroVMExtension::Http
                },
                revision: proof(),
                trigger: id("request"),
                timeout_ms: 500,
                architecture: id("amd64"),
                private_ingress: true,
                private_egress: true,
                identity: proof(),
                accelerator: gpu.map(id),
                placement,
            }),
        };
        let intent = Intent {
            target: key.clone(),
            nonce: proof(),
            image: format!("fixture/worker@sha256:{}", proof().to_hex()),
            subnet: "subnet-12345678".into(),
            security_group: "sg-12345678".into(),
            desired: 0,
            public_ip: false,
            nested: false,
            kvm: false,
            previous: None,
            vm: machine.map(|m| Vm {
                machine: m,
                instance_id: None,
                zone: "us-east-1a".into(),
                ami: "ami-12345678".into(),
                persistent_state: true,
                capacity: gpu.map(|gpu| Capacity {
                    accelerator: gpu.into(),
                    count: 1,
                }),
            }),
        };
        let scope_key = ScopeKey::new(&key, ElasticityTier::E2, Some(&id("one"))).unwrap();
        if takeover {
            Journal::open(&work.join("db"), At(999))
                .unwrap()
                .acquire(&scope_key, 1)
                .unwrap();
        }
        let mut journal = Journal::open(&work.join("db"), At(1000)).unwrap();
        journal.set_budget(&scope.tenant, 100).unwrap();
        let lease = journal.acquire(&scope_key, 10 * TICK).unwrap();
        Self {
            _runtime: runtime,
            work,
            server,
            config,
            signer: NodeKey::generate(),
            trust: Trust(NodeKey::generate()),
            intent,
            spec,
            journal,
            lease,
        }
    }

    pub fn prepare(&mut self, action: ArcaAction) -> StepFixture {
        if action == ArcaAction::ProviderRelease {
            let key = &mut self.intent.target;
            let name = self.intent.previous.as_ref().unwrap().name();
            let resource = if let Some(vm) = &mut self.intent.vm {
                key.kind = id("ec2");
                vm.instance_id = Some("i-12345678".into());
                "i-12345678".into()
            } else if key.kind.as_str() == "lambda" {
                format!("arn:aws:lambda:us-east-1:111122223333:function:{name}")
            } else {
                key.kind = id("ecs-service");
                format!("arn:aws:ecs:us-east-1:111122223333:service/default/{name}")
            };
            key.external_id = id(&blake3::hash(resource.as_bytes()).to_hex());
            self.lease = self
                .journal
                .acquire(
                    &ScopeKey::new(key, ElasticityTier::E2, Some(&id("one"))).unwrap(),
                    10 * TICK,
                )
                .unwrap();
        }
        let inputs = inputs(&self.intent.target, self.spec.clone());
        let plan = plan(&inputs, &At(1000)).unwrap();
        let envelope = plan.sign(&self.trust.0).unwrap();
        let policy = inputs.services[&self.intent.target].policy.clone();
        self.config["policy_rev"] = json!(policy.revision());
        let path = self.work.join("aws.json");
        fs::write(&path, self.config.to_string()).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        let broker = AwsLifecycleBroker::new(&self.work, self.signer.public()).unwrap();
        let op_id = self.intent.op_id().unwrap();
        let proposal = Proposal {
            plan: &plan,
            envelope: &envelope,
            current: &inputs,
            trust: &self.trust,
            workload: &self.intent.target,
            action,
            op_id: op_id.clone(),
        };
        let card = self.journal.reserve(&self.lease, &proposal).unwrap();
        StepFixture {
            inputs,
            plan,
            envelope,
            action,
            op_id,
            policy,
            card,
            broker,
        }
    }

    pub fn dispatch(&mut self, step: &mut StepFixture, valid: bool) -> Result<Phase, Error> {
        let proposal = Proposal {
            plan: &step.plan,
            envelope: &step.envelope,
            current: &step.inputs,
            trust: &self.trust,
            workload: &self.intent.target,
            action: step.action,
            op_id: step.op_id.clone(),
        };
        let passkey = SoftPasskey::from_seed(1);
        let keys = parse_passkeys(passkey.line(ARCA_NAMESPACE).as_bytes()).unwrap();
        let verifier = PasskeyVerifier::new(
            keys,
            FileSignCounts::open(&self.work.join("counts")).unwrap(),
        );
        let mut owner = ApprovalVerifier::new("fixture".into(), verifier, MemNonces::default());
        let card = &step.card;
        let statement = canonical_json(
            &json!({"host":"fixture","action":card.args["action"],"target":card.target,
            "paramsDigest":params_digest(&card.args).unwrap(),"issuedAt":"1970-01-01T00:00:01.000Z",
            "expiresAt":"1970-01-01T00:10:01.000Z","nonce":card.external_op_id}),
        )
        .unwrap();
        let proof = passkey.assert(&Assert::over(ARCA_NAMESPACE, statement.as_bytes()));
        let approval = passkey_approval(&statement, &proof);
        self.journal.dispatch(
            &self.lease,
            &proposal,
            &mut owner,
            if valid { &approval } else { CANARY },
            &mut step.broker,
        )
    }

    pub fn apply(&mut self, action: ArcaAction, phase: Phase) -> StepFixture {
        let mut step = self.prepare(action);
        step.bind(self).unwrap();
        assert_eq!(self.dispatch(&mut step, true), Ok(phase));
        let external = step.card.external_op_id.clone();
        self.intent.previous = Some(Owner {
            image: self.intent.image.clone(),
            created: self
                .intent
                .previous
                .as_ref()
                .map_or_else(|| external.clone(), |old| old.created.clone()),
            external,
            fence: self.lease.fence(),
        });
        step
    }

    pub fn reconcile(
        &self,
        step: &mut StepFixture,
        elapsed: u64,
    ) -> arca_provider::journal::Operation {
        let mut journal = Journal::open(&self.work.join("db"), At(1000 + elapsed)).unwrap();
        journal.reconcile(&self.lease, &mut step.broker).unwrap();
        journal.operation(&step.card.external_op_id).unwrap()
    }
}

pub struct StepFixture {
    inputs: Inputs,
    plan: AbsorbPlan,
    envelope: Envelope,
    action: ArcaAction,
    op_id: Digest,
    pub policy: VerifiedPolicy,
    pub card: Card,
    pub broker: AwsLifecycleBroker,
}
impl StepFixture {
    pub fn bind(&mut self, rig: &Rig) -> Result<Digest, Error> {
        let signature = rig.signer.sign(&rig.intent.attestation().unwrap().0);
        self.broker.bind(
            &self.card.args,
            &self.policy,
            rig.intent.clone(),
            &signature,
        )
    }
}
