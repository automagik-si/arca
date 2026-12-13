//! The operator signs the request and independent evidence for each permitted destination.
//! A quote can narrow those permissions but cannot supply evidence for them.
use crate::wire::*;
use arca_kernel::{canon::canonical_json, identity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Connector {
    Owner,
    EnterpriseCloud,
    DedicatedCompare,
    Marketplace,
    RentalGpu,
    Notebook,
    Unreviewed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub scope: Scope,
    pub plugin: Id,
    pub image: Digest,
    pub connector: Connector,
    pub ceiling: DataTier,
    pub methods: Capabilities,
}

impl Source {
    pub fn ceiling(&self) -> DataTier {
        use DataTier::*;
        match self.connector {
            Connector::Owner => self.ceiling,
            Connector::EnterpriseCloud if self.ceiling != SyntheticOnly => EnterpriseDPA,
            Connector::EnterpriseCloud
            | Connector::DedicatedCompare
            | Connector::Marketplace
            | Connector::RentalGpu
            | Connector::Notebook
            | Connector::Unreviewed => SyntheticOnly,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agreement {
    pub dpa: Digest,
    pub expires_ms: u64,
    pub transfer_authority: Option<Digest>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub key: ResourceKey,
    pub shape: Shape,
    pub country: Country,
    pub agreement: Option<Agreement>,
    pub identity_and_private_path: Option<Digest>,
    pub physical_attestation: Option<Digest>,
    pub latency_p95_ms: Field<u64>,
    pub valid_until_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPolicy {
    pub tenant: Id,
    pub purpose: Id,
    pub spec: Spec,
    pub sources: Vec<Source>,
    pub targets: Vec<Target>,
    pub expires_ms: u64,
}

fn digest(domain: &[u8], value: &impl Serialize) -> Result<Digest, Failure> {
    let value = serde_json::to_value(value).map_err(|_| Failure::Incomplete)?;
    if !exact(&value) {
        return Err(Failure::Incomplete);
    }
    let json = canonical_json(&value).map_err(|_| Failure::Incomplete)?;
    Ok(Digest::of(&[domain, json.as_bytes()].concat()))
}

// Canonical JSON uses binary64 numbers.
pub(crate) fn exact(value: &serde_json::Value) -> bool {
    use serde_json::Value;
    match value {
        Value::Number(n) => n.as_u64().is_some_and(|v| v < 1 << 53),
        Value::Array(a) => a.iter().all(exact),
        Value::Object(o) => o.values().all(exact),
        _ => true,
    }
}

impl Spec {
    pub fn digest(&self) -> Result<Digest, Failure> {
        digest(b"arca-provider/v1/spec\0", self)
    }
}

#[derive(Clone)]
pub struct VerifiedPolicy {
    policy: HostPolicy,
    revision: Digest,
    spec: Digest,
}

impl HostPolicy {
    pub fn digest(&self) -> Result<Digest, Failure> {
        digest(b"arca-provider/v1/policy\0", self)
    }

    /// The trust root comes from the operator, never the manifest or the peer.
    pub fn verify(
        self,
        trusted: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<VerifiedPolicy, Failure> {
        let revision = self.digest()?;
        if !identity::verify(trusted, &revision.0, signature) {
            return Err(Failure::PolicyDenied);
        }
        let mut connections = BTreeSet::new();
        let mut targets = BTreeSet::new();
        for source in &self.sources {
            if source.scope.tenant != self.tenant || !connections.insert(&source.scope.connection) {
                return Err(Failure::Conflict);
            }
        }
        for target in &self.targets {
            if !targets.insert(&target.key)
                || !self.sources.iter().any(|s| s.scope == target.key.scope)
            {
                return Err(Failure::Conflict);
            }
        }
        Ok(VerifiedPolicy {
            spec: self.spec.digest()?,
            policy: self,
            revision,
        })
    }
}

impl Tariff {
    pub fn effective_micros(&self) -> Result<u64, Failure> {
        let known = |value| match value {
            Field::Known(n) => Ok(n),
            Field::Unknown(_) => Err(Failure::Incomplete),
        };
        let compute: u64 = known(self.compute_micros)?;
        let transfer = known(self.transfer_micros)?;
        let overhead = known(self.overhead_micros)?;
        let credit = known(self.credit_micros)?;
        compute
            .checked_add(transfer)
            .and_then(|v| v.checked_add(overhead))
            .and_then(|v| v.checked_sub(credit))
            .ok_or(Failure::Incomplete)
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct RankedOffer {
    pub id: Id,
    pub key: ResourceKey,
    pub effective_micros: u64,
    pub migrations: u32,
}

#[derive(Debug, Serialize)]
pub struct Decision {
    pub revision: Digest,
    pub placement: PlacementPolicy,
    /// First is the winner. An empty list is a hold.
    pub ranked: Vec<RankedOffer>,
    pub rejected: Vec<(Id, Failure)>,
}

impl VerifiedPolicy {
    pub(crate) fn sources(&self) -> &[Source] {
        &self.policy.sources
    }

    pub fn revision(&self) -> &Digest {
        &self.revision
    }
    pub fn spec(&self) -> &Spec {
        &self.policy.spec
    }

    pub(crate) fn source(&self, scope: &Scope) -> Result<&Source, Failure> {
        self.policy
            .sources
            .iter()
            .find(|s| s.scope == *scope)
            .ok_or(Failure::PolicyDenied)
    }

    pub(crate) fn valid_for(&self, now: u64) -> Result<u64, Failure> {
        self.policy
            .expires_ms
            .checked_sub(now)
            .filter(|v| *v > 0)
            .ok_or(Failure::NeedsConsent)
    }

    pub(crate) fn remaining(&self, c: &Context, now: u64) -> Result<u64, Failure> {
        if c.policy_rev != self.revision || c.purpose != self.policy.purpose {
            return Err(Failure::PolicyDenied);
        }
        let valid_for = self.valid_for(now)?;
        c.deadline_ms
            .checked_sub(now)
            .map(|v| v.min(valid_for))
            .filter(|v| *v > 0)
            .ok_or(Failure::NeedsConsent)
    }

    pub fn evaluate(&self, q: &Quote, now: u64) -> Result<RankedOffer, Failure> {
        let p = self.spec().placement();
        let source = self.source(&q.key.scope)?;
        let t = self
            .policy
            .targets
            .iter()
            .find(|t| t.key == q.key)
            .ok_or(Failure::PolicyDenied)?;
        if now >= self.policy.expires_ms
            || now >= t.valid_until_ms
            || !source.methods.contains(&Method::Quote)
            || q.spec != self.spec
            || q.shape != t.shape
            || q.usage != OfferUse::Eligible
            || source.connector == Connector::DedicatedCompare
        {
            return Err(Failure::PolicyDenied);
        }
        if q.observed_ms > now || now >= q.expires_ms {
            return Err(Failure::StaleQuote);
        }
        t.authorize(source, self.spec())?;
        t.residency(p, now)?;
        if p.latency_class == LatencyClass::RealtimeVoice
            && !matches!(t.latency_p95_ms, Field::Known(0..=150))
        {
            return Err(Failure::PolicyDenied);
        }
        if p.scale != q.scale
            || p.scale.min > p.scale.max
            || p.scale.max == 0
            || p.scale.concurrency == 0
            || (p.elasticity == ElasticityTier::E0 && p.scale.max != 1)
            || q.quality != p.quality
            || q.reliability_bp != p.reliability_bp
            || p.reliability_bp > 10000
            || q.tariff.currency != p.currency
            || !matches!(q.completion_ms, Field::Known(ms) if ms <= p.deadline_ms)
        {
            return Err(Failure::PolicyDenied);
        }
        match q.quota {
            Field::Unknown(_) => return Err(Failure::QuotaUnknown),
            Field::Known(n) if n < q.scale.max => return Err(Failure::NoCapacity),
            _ => {}
        }
        let effective_micros = q.tariff.effective_micros()?;
        if effective_micros > p.ceiling_micros {
            return Err(Failure::BudgetExceeded);
        }
        Ok(RankedOffer {
            id: q.id.clone(),
            key: q.key.clone(),
            effective_micros,
            migrations: q.migrations,
        })
    }

    pub fn rank(&self, quotes: &[Quote], now: u64) -> Result<Decision, Failure> {
        let mut seen = BTreeSet::new();
        let mut ranked = Vec::new();
        let mut rejected = Vec::new();
        for q in quotes {
            if !seen.insert(&q.id) {
                return Err(Failure::Conflict);
            }
            match self.evaluate(q, now) {
                Ok(o) => ranked.push(o),
                Err(reason) => rejected.push((q.id.clone(), reason)),
            }
        }
        ranked.sort_by(|a, b| {
            (a.effective_micros, a.migrations, &a.id).cmp(&(
                b.effective_micros,
                b.migrations,
                &b.id,
            ))
        });
        rejected.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(Decision {
            revision: self.revision.clone(),
            placement: self.spec().placement().clone(),
            ranked,
            rejected,
        })
    }
}

impl Target {
    fn authorize(&self, source: &Source, spec: &Spec) -> Result<(), Failure> {
        let shape = &self.shape;
        let physical = source.connector == Connector::Owner
            && shape.machine == Machine::BareMetal
            && self.physical_attestation.is_some();
        if shape.nested
            || (!physical
                && (shape.kvm
                    || shape.machine == Machine::BareMetal
                    || shape.execution == Execution::Firecracker))
        {
            return Err(Failure::PolicyDenied);
        }
        let tier = spec.placement().required_tier;
        if tier != DataTier::SyntheticOnly
            && (self.identity_and_private_path.is_none()
                || (tier != source.ceiling() && source.ceiling() != DataTier::LocalPrivate))
        {
            return Err(Failure::PolicyDenied);
        }
        let compatible = match (spec, &shape.execution) {
            (Spec::Host(h), Execution::OciAnchor) => {
                h.persistent_state && shape.machine == Machine::HostVm && h.placement.scale.min > 0
            }
            (Spec::Host(_), Execution::Firecracker) => physical,
            (Spec::Endpoint(e), Execution::Native(ext)) => {
                e.extension == *ext
                    && e.timeout_ms > 0
                    && e.accelerator == shape.accelerator
                    && (!matches!(shape.machine, Machine::NativeGpu | Machine::Accelerator)
                        || e.accelerator.is_some())
                    && (tier == DataTier::SyntheticOnly || (e.private_ingress && e.private_egress))
                    && (shape.machine != Machine::HostVm || *ext == MicroVMExtension::Machine)
            }
            _ => false,
        };
        if !compatible {
            return Err(Failure::PolicyDenied);
        }
        Ok(())
    }

    fn residency(&self, p: &PlacementPolicy, now: u64) -> Result<(), Failure> {
        let agreement = self.agreement.as_ref().filter(|a| now < a.expires_ms);
        if p.required_tier == DataTier::EnterpriseDPA && agreement.is_none() {
            return Err(Failure::PolicyDenied);
        }
        match &p.residency_policy {
            ResidencyPolicy::StrictCountry(c) if *c == self.country => Ok(()),
            ResidencyPolicy::EnterpriseDpaAny
                if agreement.is_some_and(|a| a.transfer_authority.is_some()) =>
            {
                Ok(())
            }
            _ => Err(Failure::PolicyDenied),
        }
    }
}
