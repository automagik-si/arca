//! v1 uses snake_case strings and single-key objects for variants with payloads.
pub use arca_kernel::canon::Digest;
pub use arca_plugin_host::discovery::Manifest;
use arca_plugin_host::discovery::Protocol;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const PROTOCOL: &str = "arca-provider/v1";
pub const SCHEMA: u32 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum Method {
    #[serde(rename = "inventory.discover")]
    Discover,
    #[serde(rename = "inventory.observe")]
    Observe,
    #[serde(rename = "inventory.poll")]
    Poll,
    #[serde(rename = "capacity.observe")]
    CapacityObserve,
    #[serde(rename = "quote.get")]
    Quote,
    #[serde(rename = "inventory.get")]
    Inventory,
}

pub type Capabilities = BTreeSet<Method>;

pub(crate) fn declared(manifest: &Manifest) -> Option<Capabilities> {
    let methods: Capabilities = manifest
        .capabilities
        .iter()
        .map(|s| serde_json::from_value(serde_json::Value::String(s.clone())).ok())
        .collect::<Option<_>>()?;
    (!methods.is_empty() && methods.len() == manifest.capabilities.len()).then_some(methods)
}

pub struct ProviderProtocol;
impl Protocol for ProviderProtocol {
    const IMAGE_NAME: &'static str = "arca-provider";
    fn accepts(m: &Manifest) -> bool {
        m.protocol == PROTOCOL && m.name == m.executable && declared(m).is_some()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Initialize {
    pub protocol: String,
    pub schema: u32,
    pub capabilities: Vec<Method>,
}

impl Initialize {
    pub fn negotiate(self, declared: &Capabilities) -> Result<Capabilities, Failure> {
        let actual: Capabilities = self.capabilities.iter().copied().collect();
        if self.protocol != PROTOCOL
            || self.schema != SCHEMA
            || actual.len() != self.capabilities.len()
            || !actual.is_subset(declared)
        {
            return Err(Failure::Unsupported);
        }
        Ok(actual)
    }
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Id(String);
impl Id {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for Id {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        if s.is_empty()
            || s.len() > 128
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        {
            return Err("invalid identifier");
        }
        Ok(Self(s))
    }
}
impl std::fmt::Debug for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Id(..)")
    }
}
pub type OpId = Digest;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Country(String);
impl TryFrom<String> for Country {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        if s.len() != 2 || !s.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err("invalid country");
        }
        Ok(Self(s))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataTier {
    LocalPrivate,
    #[serde(rename = "enterprise_dpa")]
    EnterpriseDPA,
    SyntheticOnly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Machine {
    HostVm,
    BareMetal,
    NativeGpu,
    Accelerator,
    ManagedSandbox,
    Container,
    Function,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Missing,
    Denied,
    Unmeasured,
    Unavailable,
    Unverified,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OfferUse {
    Eligible,
    CompareOnly,
    Denied(Reason),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Field<T> {
    Known(T),
    Unknown(Reason),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatencyClass {
    RealtimeVoice,
    InteractiveText,
    AsyncBatch,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResidencyPolicy {
    StrictCountry(Country),
    EnterpriseDpaAny,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElasticityTier {
    E0,
    E1,
    E2,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    NeedsConsent,
    Unsupported,
    Incomplete,
    QuotaUnknown,
    NoCapacity,
    PolicyDenied,
    StaleQuote,
    BudgetExceeded,
    Conflict,
    RetryAfter(u64),
    OutcomeUnknown(OpId),
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub tenant: Id,
    pub connection: Id,
    pub provider_account: Id,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceKey {
    pub scope: Scope,
    pub region: Id,
    pub kind: Id,
    pub external_id: Id,
}

/// Local only. The broker owns credentials and resolves the grant on every read.
pub struct Context {
    pub scope: Scope,
    pub purpose: Id,
    pub grant_ref: Id,
    pub policy_rev: Digest,
    pub deadline_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScaleEnvelope {
    pub min: u32,
    pub max: u32,
    pub concurrency: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementPolicy {
    pub latency_class: LatencyClass,
    pub residency_policy: ResidencyPolicy,
    pub elasticity: ElasticityTier,
    pub required_tier: DataTier,
    pub evidence: Digest,
    pub quality: Id,
    pub reliability_bp: u16,
    pub currency: Id,
    pub deadline_ms: u64,
    pub scale: ScaleEnvelope,
    pub ceiling_micros: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum MicroVMExtension {
    Http,
    Event,
    Task { interruptible: bool },
    Inference,
    Machine,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointSpec {
    pub extension: MicroVMExtension,
    pub revision: Digest,
    pub trigger: Id,
    pub timeout_ms: u64,
    pub architecture: Id,
    pub private_ingress: bool,
    pub private_egress: bool,
    pub identity: Digest,
    pub accelerator: Option<Id>,
    pub placement: PlacementPolicy,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSpec {
    pub image: Digest,
    pub architecture: Id,
    pub cores: u32,
    pub memory_mib: u64,
    pub disk_gib: u64,
    pub network: Digest,
    pub persistent_state: bool,
    pub placement: PlacementPolicy,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Spec {
    Endpoint(EndpointSpec),
    Host(HostSpec),
}
impl Spec {
    pub fn placement(&self) -> &PlacementPolicy {
        match self {
            Self::Endpoint(s) => &s.placement,
            Self::Host(s) => &s.placement,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Execution {
    Native(MicroVMExtension),
    OciAnchor,
    Firecracker,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shape {
    pub machine: Machine,
    pub execution: Execution,
    pub nested: bool,
    pub kvm: bool,
    pub accelerator: Option<Id>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tariff {
    pub currency: Id,
    pub compute_micros: Field<u64>,
    pub transfer_micros: Field<u64>,
    pub overhead_micros: Field<u64>,
    pub credit_micros: Field<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Quote {
    pub id: Id,
    pub key: ResourceKey,
    pub inventory_rev: Digest,
    pub spec: Digest,
    pub shape: Shape,
    pub usage: OfferUse,
    pub scale: ScaleEnvelope,
    pub quality: Id,
    pub reliability_bp: u16,
    pub completion_ms: Field<u64>,
    pub tariff: Tariff,
    pub quota: Field<u32>,
    pub energy_wh: Field<u64>,
    pub migrations: u32,
    pub observed_ms: u64,
    pub expires_ms: u64,
    pub evidence: Digest,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageQuery {
    pub snapshot: Option<Id>,
    pub cursor: Option<Id>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub key: ResourceKey,
    pub revision: Digest,
    pub observed_ms: u64,
    pub ownership: Field<Digest>,
    pub cost_micros: Field<u64>,
    pub dependencies: Vec<ResourceKey>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub snapshot: Id,
    /// Only explicit null completes a snapshot. Missing pagination state is a fault.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub next: Option<Id>,
    pub partial: bool,
    pub resources: Vec<Observation>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceGraph {
    pub root: ResourceKey,
    pub resources: Vec<Observation>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Progress {
    pub operation: OpId,
    pub complete: bool,
}
