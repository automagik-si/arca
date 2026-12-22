pub mod mock;
use arca_kernel::identity::NodeKey;
use arca_provider::{StdioClient, client::Clock, policy::*, registry::GrantBroker, wire::*};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

pub const NAME: &str = "arca-provider-aws";
pub const BIN: &str = env!("CARGO_BIN_EXE_arca-provider-aws");

pub fn id(s: &str) -> Id {
    s.to_owned().try_into().unwrap()
}
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap()
}
pub struct Local;
impl Clock for Local {
    fn now_ms(&self) -> u64 {
        now()
    }
}
impl GrantBroker for Local {
    fn permits(&self, c: &Context, _: Method, _: u64) -> bool {
        c.grant_ref.as_str() == "test"
    }
}

pub fn endpoint() -> Spec {
    let proof = Digest::of(b"sample");
    Spec::Endpoint(EndpointSpec {
        extension: MicroVMExtension::Http,
        revision: proof.clone(),
        trigger: id("request"),
        timeout_ms: 500,
        architecture: id("amd64"),
        private_ingress: true,
        private_egress: true,
        identity: proof.clone(),
        accelerator: None,
        placement: PlacementPolicy {
            latency_class: LatencyClass::AsyncBatch,
            residency_policy: ResidencyPolicy::EnterpriseDpaAny,
            elasticity: ElasticityTier::E2,
            required_tier: DataTier::SyntheticOnly,
            evidence: proof,
            quality: id("test"),
            reliability_bp: 9900,
            currency: id("BRL"),
            deadline_ms: 1000,
            scale: ScaleEnvelope {
                min: 0,
                max: 2,
                concurrency: 4,
            },
            ceiling_micros: 5_000_000,
        },
    })
}

pub fn rate(spec: &Spec, product: &str) -> Value {
    let money = |amount: &str| json!({"currency":"BRL","amount":amount});
    json!({"spec":spec.digest().unwrap(),"product":product,"region":"us-east-1",
        "compute":money("2.000123"),"transfer":money("0.000001"),
        "network":{"az_count":2,"nat_hourly":money("0.04"),"nat_gb":money("0.02"),
            "alb_hourly":money("0.023"),"lcu":[money("0.001"),money("0.004"),money("0.002"),money("0")]},
        "payer":"444455556666","linked":"111122223333",
        "adjustment":{"verified":true,"credit":money("1"),"discount":money("0.1"),
            "payer":"444455556666","linked":"111122223333"},
        "completion_ms":500,"quota":3,"observed_ms":now(),"expires_ms":now()+120000})
}

pub struct Fixture {
    pub work: PathBuf,
    pub server: mock::Server,
    pub config: Value,
    pub claims: Value,
    pub ctx: Context,
    host: HostPolicy,
    policy: VerifiedPolicy,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.work);
    }
}

impl Fixture {
    pub async fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        // A CI runner may mount its temporary directory on a separate device.
        let mut parent = std::env::temp_dir();
        if fs::metadata(&parent).unwrap().dev() != fs::metadata(BIN).unwrap().dev() {
            parent = std::path::Path::new(BIN).parent().unwrap().to_owned();
        }
        let work = parent.join(format!(
            "aws-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&work).unwrap();
        fs::set_permissions(&work, fs::Permissions::from_mode(0o700)).unwrap();
        let (server, addr) = mock::start().await;
        let scope = Scope {
            tenant: id("test"),
            connection: id("first"),
            provider_account: id("111122223333"),
        };
        let methods: Capabilities = [
            Method::Discover,
            Method::Observe,
            Method::Poll,
            Method::CapacityObserve,
            Method::Quote,
            Method::Inventory,
        ]
        .into();
        static IMAGE: std::sync::OnceLock<Digest> = std::sync::OnceLock::new();
        let image = IMAGE
            .get_or_init(|| {
                fs::set_permissions(BIN, fs::Permissions::from_mode(0o700)).unwrap();
                Digest::of(&fs::read(BIN).unwrap())
            })
            .clone();
        let spec = endpoint();
        let host = HostPolicy {
            tenant: scope.tenant.clone(),
            purpose: id("compare"),
            spec: spec.clone(),
            sources: vec![Source {
                scope: scope.clone(),
                plugin: id(NAME),
                image: image.clone(),
                connector: Connector::EnterpriseCloud,
                ceiling: DataTier::SyntheticOnly,
                methods: methods.clone(),
            }],
            targets: vec![],
            expires_ms: now() + 120000,
        };
        let key = NodeKey::generate();
        let signature = key.sign(&host.digest().unwrap().0);
        let policy = host.clone().verify(&key.public(), &signature).unwrap();
        let ctx = Context {
            scope: scope.clone(),
            purpose: id("compare"),
            policy_rev: policy.revision().clone(),
            grant_ref: id("test"),
            deadline_ms: now() + 120000,
        };
        let issuer = format!("http://{addr}/oidc");
        let config = json!({"scope":scope,"purpose":ctx.purpose,"policy_rev":ctx.policy_rev,"test_loopback":addr,"region":"us-east-1",
            "federation":{"issuer":issuer,"jwks_uri":format!("http://{addr}/jwks"),"role":"lifecycle",
                "lifecycle":{"role_arn":"arn:aws:iam::111122223333:role/reader","allowed_regions":["us-east-1"],"subject":"scanner","audience":"control"},
                "runtime":{"role_arn":"arn:aws:iam::111122223333:role/worker","allowed_regions":["us-west-2"],"subject":"job","audience":"workload"}},
            "rates":[rate(&spec,"lambda")]});
        let claims = json!({"iss":issuer,"sub":"scanner","aud":"control","account_id":"111122223333","region":"us-east-1","role":"lifecycle",
            "exp":now()/1000+600,"nbf":0,"nonce":mock::CANARY});
        mock::issue(&server, "first", "ES256", claims.clone(), true);
        let fixture = Self {
            work,
            server,
            config,
            claims,
            ctx,
            host,
            policy,
        };
        let _ = rustls::crypto::ring::default_provider().install_default();
        let token = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(issuer)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        fixture.write("subject.jwt", &token);
        fixture.install(&image, &methods);
        fixture
    }

    pub fn bind(&mut self, spec: &Spec) {
        self.host.spec = spec.clone();
        let key = NodeKey::generate();
        let signature = key.sign(&self.host.digest().unwrap().0);
        self.policy = self.host.clone().verify(&key.public(), &signature).unwrap();
        self.ctx.policy_rev = self.policy.revision().clone();
        self.config["policy_rev"] = json!(self.ctx.policy_rev);
    }

    fn install(&self, image: &Digest, methods: &Capabilities) {
        // A link where it can be one: the build output and the temporary folder may be on different mounts.
        let installed = self.work.join(NAME);
        match fs::hard_link(BIN, &installed) {
            Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
                fs::copy(BIN, &installed).unwrap();
            }
            linked => linked.unwrap(),
        }
        self.write("arca-provider-aws.toml",&format!(
            "name = \"{NAME}\"\nexecutable = \"{NAME}\"\nprotocol = \"{PROTOCOL}\"\nsha256 = \"{}\"\ncapabilities = {}\n",
            image.to_hex(),json!(methods)));
    }

    pub fn write(&self, name: &str, contents: &str) {
        let file = self.work.join(name);
        fs::write(&file, contents).unwrap();
        fs::set_permissions(file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    pub async fn start(&self) -> Result<StdioClient<Local, Local>, Failure> {
        self.write("aws.json", &self.config.to_string());
        StdioClient::start(
            &self.work,
            &self.work,
            self.ctx.scope.clone(),
            self.policy.clone(),
            Local,
            Local,
        )
        .await
    }
}
