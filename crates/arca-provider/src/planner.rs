//! Offline absorption proposals. Steps describe ordering only and grant no authority.
mod graph;
mod signing;
pub use signing::{Algorithm, Envelope, PlanSigner, PlanVerifier, verify_plan};

use crate::{
    client::Clock,
    policy::VerifiedPolicy,
    proof::{EfficiencyProof, Measurements, add},
    registry::Inventory,
    wire::*,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub scope: Scope,
    pub revision: Digest,
    pub status: Inventory,
    pub resources: Vec<Resource>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    pub observation: Observation,
    /// Includes assets with consumers outside this snapshot.
    pub shared: bool,
    pub role: Role,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Service,
    Producer,
    /// Original arca.import/v1 ImportPlan::digest(), supplied by the importer.
    DiskVm(Digest),
}

#[derive(Clone)]
pub struct Inputs {
    pub inventory: Snapshot,
    pub plugins: BTreeMap<Id, Digest>,
    pub services: BTreeMap<ResourceKey, Service>,
    pub measurements: Measurements,
    pub valid_until_ms: u64,
}

#[derive(Clone)]
pub struct Service {
    pub policy: VerifiedPolicy,
    pub quotes: Vec<Quote>,
    pub classification_evidence: Option<Classification>,
    pub cold_p95_ms: Field<u64>,
    pub idle_timeout_ms: u64,
    pub queue_limits: QueueLimits,
}

/// A host-verified classification and optional recovery test for this tier.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Classification {
    pub tier: ElasticityTier,
    pub evidence: Digest,
    pub recovery: Option<Digest>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueueLimits {
    pub bytes: u64,
    pub wait_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WakeMode {
    Disabled,
    Proxy,
    Shard,
    Trigger,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseScope {
    Singleton,
    Shard,
    Replica,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Hold {
    PartialInventory,
    MissingDependency,
    Cycle,
    SharedAsset,
    OwnershipUnknown,
    RetainedConsumer,
    UnsafeScaleIn,
    NoEligibleQuote,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exclusion {
    Rejected(Failure),
    UnsafeScale,
    IncompatibleDisk,
    LowerRank,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alternative {
    pub quote: Quote,
    pub reason: Exclusion,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownCost {
    Current(Reason),
    Offer(Id),
    Replacement,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub key: ResourceKey,
    pub policy: Digest,
    pub placement: PlacementPolicy,
    pub classification_evidence: Option<Classification>,
    pub tier: ElasticityTier,
    pub wake_mode: WakeMode,
    pub min_safe_replicas: u32,
    pub lease_scope: LeaseScope,
    pub idle_timeout_ms: u64,
    pub queue_limits: QueueLimits,
    pub cold_p95_ms: Field<u64>,
    pub hold_reasons: Vec<Hold>,
    pub selected_quote: Option<Quote>,
    pub alternatives: Vec<Alternative>,
    pub unknown_costs: Vec<UnknownCost>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Restore(ResourceKey),
    Enable(ResourceKey),
    Retire(ResourceKey),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbsorbPlan {
    pub schema: u32,
    pub inventory: Snapshot,
    pub plugins: Vec<(Id, Digest)>,
    pub as_of_ms: u64,
    pub valid_until_ms: u64,
    pub mapping: Vec<Decision>,
    pub steps: Vec<Step>,
    pub holds: Vec<Hold>,
    pub proof: EfficiencyProof,
}

impl Service {
    fn decide(&self, inputs: &Inputs, resource: &Resource, now: u64) -> Result<Decision, Failure> {
        let inventory = &inputs.inventory;
        let placement = self.policy.spec().placement();
        self.policy.valid_for(now)?;
        if self.policy.sources().is_empty()
            || placement.currency != inputs.measurements.currency
            || self.policy.sources().iter().any(|source| {
                source.scope.tenant != inventory.scope.tenant
                    || inputs.plugins.get(&source.plugin) != Some(&source.image)
            })
        {
            return Err(Failure::PolicyDenied);
        }
        let mut holds = Vec::new();
        let mut unknown = Vec::new();
        let observation = &resource.observation;
        if inventory.status == Inventory::Partial {
            holds.push(Hold::PartialInventory);
        }
        if resource.shared {
            holds.push(Hold::SharedAsset);
        }
        if matches!(observation.ownership, Field::Unknown(_)) {
            holds.push(Hold::OwnershipUnknown);
        }
        if let Field::Unknown(r) = observation.cost_micros {
            unknown.push(UnknownCost::Current(r));
        }

        let classification = self
            .classification_evidence
            .as_ref()
            .filter(|c| c.tier == placement.elasticity);
        let tier = classification.map_or(ElasticityTier::E0, |c| c.tier);
        let (wake, lease_scope) = match tier {
            ElasticityTier::E0 => (WakeMode::Proxy, LeaseScope::Singleton),
            ElasticityTier::E1 => (WakeMode::Shard, LeaseScope::Shard),
            ElasticityTier::E2 => (WakeMode::Trigger, LeaseScope::Replica),
        };
        let safe = classification.is_some_and(|c| c.recovery.is_some())
            && self.idle_timeout_ms > 0
            && self.queue_limits.bytes > 0
            && matches!(self.cold_p95_ms, Field::Known(ms)
                if ms <= placement.deadline_ms && ms <= self.queue_limits.wait_ms);
        if !safe {
            holds.push(Hold::UnsafeScaleIn);
        }
        let min_safe_replicas = placement.scale.min.max(u32::from(!safe));

        let (selected_quote, alternatives) = self.select(
            inventory,
            &resource.role,
            now,
            tier,
            min_safe_replicas,
            &mut unknown,
        )?;
        if selected_quote.is_none() {
            holds.push(Hold::NoEligibleQuote);
            unknown.push(UnknownCost::Replacement);
        }
        Ok(Decision {
            key: observation.key.clone(),
            policy: self.policy.revision().clone(),
            placement: placement.clone(),
            classification_evidence: self.classification_evidence.clone(),
            tier,
            wake_mode: if safe { wake } else { WakeMode::Disabled },
            min_safe_replicas,
            lease_scope,
            idle_timeout_ms: self.idle_timeout_ms,
            queue_limits: self.queue_limits,
            cold_p95_ms: self.cold_p95_ms,
            hold_reasons: holds,
            selected_quote,
            alternatives,
            unknown_costs: unknown,
        })
    }

    fn select(
        &self,
        inventory: &Snapshot,
        role: &Role,
        now: u64,
        tier: ElasticityTier,
        min_safe_replicas: u32,
        unknown: &mut Vec<UnknownCost>,
    ) -> Result<(Option<Quote>, Vec<Alternative>), Failure> {
        let ranked = self.policy.rank(&self.quotes, now)?;
        let mut excluded: BTreeMap<_, _> = ranked
            .rejected
            .into_iter()
            .map(|(id, reason)| (id, Exclusion::Rejected(reason)))
            .collect();
        let mut offers: Vec<_> = self.quotes.iter().collect();
        offers.sort_by(|a, b| a.id.cmp(&b.id));
        for q in &offers {
            if q.key.scope.tenant != inventory.scope.tenant {
                return Err(Failure::PolicyDenied);
            }
            if q.tariff.effective_micros().is_err() {
                unknown.push(UnknownCost::Offer(q.id.clone()));
            }
            if q.inventory_rev != inventory.revision {
                excluded.insert(q.id.clone(), Exclusion::Rejected(Failure::StaleQuote));
            } else if matches!(role, Role::DiskVm(_)) && q.shape.execution != Execution::Firecracker
            {
                excluded
                    .entry(q.id.clone())
                    .or_insert(Exclusion::IncompatibleDisk);
            } else if tier != self.policy.spec().placement().elasticity
                || q.scale.min < min_safe_replicas
            {
                // Never price a warm deployment using a zero-minimum offer.
                excluded
                    .entry(q.id.clone())
                    .or_insert(Exclusion::UnsafeScale);
            }
        }
        let winner = ranked.ranked.iter().find(|o| !excluded.contains_key(&o.id));
        let mut selected_quote = None;
        let mut alternatives = Vec::new();
        for q in offers {
            if winner.is_some_and(|w| w.id == q.id) {
                selected_quote = Some(q.clone());
            } else {
                let reason = excluded.remove(&q.id).unwrap_or(Exclusion::LowerRank);
                alternatives.push(Alternative {
                    quote: q.clone(),
                    reason,
                });
            }
        }
        Ok((selected_quote, alternatives))
    }
}

pub fn plan(inputs: &Inputs, clock: &impl Clock) -> Result<AbsorbPlan, Failure> {
    build(inputs, clock.now_ms())
}

fn build(inputs: &Inputs, now: u64) -> Result<AbsorbPlan, Failure> {
    let mut inventory = inputs.inventory.clone();
    if now >= inputs.valid_until_ms
        || inventory.resources.is_empty()
        || inventory.resources.len() != inputs.services.len()
    {
        return Err(Failure::Incomplete);
    }
    inventory
        .resources
        .sort_by(|a, b| a.observation.key.cmp(&b.observation.key));
    let mut mapping = Vec::new();
    for resource in &mut inventory.resources {
        let o = &mut resource.observation;
        if !o.in_scope(&inventory.scope) || o.observed_ms > now {
            return Err(Failure::PolicyDenied);
        }
        o.dependencies.sort();
        o.dependencies.dedup();
        let service = inputs.services.get(&o.key).ok_or(Failure::Incomplete)?;
        mapping.push(service.decide(inputs, resource, now)?);
    }
    let (steps, holds) = graph::schedule(&inventory, &mut mapping)?;
    let retired: BTreeSet<_> = steps
        .iter()
        .filter_map(|step| match step {
            Step::Retire(key) => Some(key),
            _ => None,
        })
        .collect();
    let mut avoidable = Field::Known(0);
    let mut retained = Field::Known(0);
    let mut incremental = Field::Known(0);
    for (resource, decision) in inventory.resources.iter().zip(&mapping) {
        let bucket = if retired.contains(&decision.key) {
            &mut avoidable
        } else {
            &mut retained
        };
        *bucket = add(*bucket, resource.observation.cost_micros)?;
        let cost = match &decision.selected_quote {
            Some(q) => Field::Known(q.tariff.effective_micros()?),
            None => Field::Unknown(Reason::Unavailable),
        };
        incremental = add(incremental, cost)?;
    }
    if inventory.status == Inventory::Partial {
        retained = Field::Unknown(Reason::Unverified);
    }
    if !holds.is_empty() {
        incremental = Field::Unknown(Reason::Unverified);
    }
    let proof = EfficiencyProof::new(&inputs.measurements, avoidable, incremental, retained)?;
    Ok(AbsorbPlan {
        schema: 1,
        inventory,
        plugins: inputs
            .plugins
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        as_of_ms: now,
        valid_until_ms: inputs.valid_until_ms,
        mapping,
        steps,
        holds,
        proof,
    })
}
