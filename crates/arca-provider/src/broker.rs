//! The only path from a signed proposal to an offline effect.
use crate::{
    client::Clock,
    elastic::{ScopeKey, WitnessLease},
    journal::{Error, Journal, Phase, Reservation, load},
    planner::{AbsorbPlan, Envelope, Inputs, PlanVerifier, Step, verify_plan},
    reconcile::record,
    wire::{Digest, Id, OpId, ResourceKey},
};
use arca_approval::{
    ApprovalVerifier, ArcaAction, MemNonces, PasskeyVerifier, iso_ms, parse_statement,
    split_approval,
};
use arca_kernel::{canon::canonical_json, identity::NodeId};
use rusqlite::params;
use serde_json::{Value, json};
use std::collections::HashMap;

/// Current inputs contain independently verified host policies.
pub struct Proposal<'a> {
    pub plan: &'a AbsorbPlan,
    pub envelope: &'a Envelope,
    pub current: &'a Inputs,
    pub trust: &'a (dyn PlanVerifier + Sync),
    pub workload: &'a ResourceKey,
    pub action: ArcaAction,
    pub op_id: OpId,
}

pub struct Card {
    pub target: String,
    pub args: Value,
    pub external_op_id: Digest,
    step: Digest,
    micros: u64,
}

struct At(u64);
impl Clock for At {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

// The caller supplies trust roots. Always use the built-in signature check
// even when the supplied resolver overrides PlanVerifier::verify_digest.
struct PlanKeys<'a>(&'a (dyn PlanVerifier + Sync));
impl PlanVerifier for PlanKeys<'_> {
    fn trusted_key(&self, tenant: &Id, key_id: NodeId) -> Option<[u8; 32]> {
        self.0.trusted_key(tenant, key_id)
    }
}

impl Proposal<'_> {
    fn card(&self, lease: &WitnessLease, now: u64) -> Result<Card, Error> {
        use ArcaAction::*;
        verify_plan(
            self.plan,
            self.envelope,
            self.current,
            &PlanKeys(self.trust),
            &At(now),
        )
        .map_err(|_| Error::Denied)?;
        let d = self
            .plan
            .mapping
            .iter()
            .find(|d| &d.key == self.workload)
            .ok_or(Error::Denied)?;
        if lease.key.workload != ScopeKey::workload_id(self.workload)?
            || lease.key.tier != d.tier
            || !self.plan.holds.is_empty()
            || !d.hold_reasons.is_empty()
        {
            return Err(Error::Denied);
        }
        let quote = d.selected_quote.as_ref().ok_or(Error::Denied)?;
        let (step, resource) = match self.action {
            ProviderProvision | ProviderScale => (Step::Restore(d.key.clone()), &quote.key),
            ProviderRelease | AbsorbRetire => (Step::Retire(d.key.clone()), &d.key),
            AbsorbSwitch => (Step::Enable(d.key.clone()), &d.key),
            _ => return Err(Error::Denied),
        };
        if !self.plan.steps.contains(&step) {
            return Err(Error::Denied);
        }
        let target = ScopeKey::workload_id(resource)?.to_hex();
        let step = Digest::of(
            &serde_json::to_vec(&(self.action.as_str(), &lease.key.scope))
                .map_err(|_| Error::Denied)?,
        );
        let micros = quote.tariff.effective_micros().map_err(|_| Error::Denied)?;
        let args = json!({
            "tenant": lease.key.tenant, "scope": lease.key.scope, "op": self.op_id,
            "action":self.action.as_str(), "target":target,"step":step,
            "policy":d.policy,"plan":self.envelope.plan_digest,"micros":micros.to_string(),
            "generation":lease.generation.to_string(),"epoch":lease.epoch.to_string()
        });
        let external_op_id =
            Digest::of(canonical_json(&args).map_err(|_| Error::Denied)?.as_bytes());
        Ok(Card {
            target,
            args,
            external_op_id,
            step,
            micros,
        })
    }
}

/// A one-use capability. Never serialized, cloned or returned to the caller.
pub struct AuthorizedEffect {
    external: Digest,
    action: ArcaAction,
    fence: (u64, u64),
}
impl AuthorizedEffect {
    pub fn external_op_id(&self) -> &Digest {
        &self.external
    }
    pub fn action(&self) -> ArcaAction {
        self.action
    }
    pub fn fence(&self) -> (u64, u64) {
        self.fence
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Observation {
    Unknown,
    Disabled,
    Absent,
    Confirmed(Digest),
    ResidualDisk,
    ResidualReservation,
}

pub trait EffectBroker {
    fn dispatch(&mut self, effect: &AuthorizedEffect) -> Result<Observation, Error>;
    fn readback(&mut self, external: &Digest) -> Observation;
}

impl<C: Clock> Journal<C> {
    /// Persist a proposal without consuming capacity. Only reserve can
    /// promote this exact step, under its original fence, into a hold.
    pub fn plan(&mut self, lease: &WitnessLease, proposal: &Proposal<'_>) -> Result<Card, Error> {
        self.stage(lease, proposal, Phase::Planned)
    }

    pub fn reserve(
        &mut self,
        lease: &WitnessLease,
        proposal: &Proposal<'_>,
    ) -> Result<Card, Error> {
        self.stage(lease, proposal, Phase::Reserved)
    }

    fn stage(
        &mut self,
        lease: &WitnessLease,
        proposal: &Proposal<'_>,
        phase: Phase,
    ) -> Result<Card, Error> {
        let (tx, now) = self.write()?;
        let card = proposal.card(lease, now)?;
        Reservation {
            op_id: &proposal.op_id,
            step_key: &card.step,
            external: &card.external_op_id,
            plan: &proposal.envelope.plan_digest,
            closing: matches!(
                proposal.action,
                ArcaAction::ProviderRelease | ArcaAction::AbsorbRetire
            ),
            micros: if phase == Phase::Planned {
                0
            } else {
                card.micros
            },
            expires_ms: proposal.plan.valid_until_ms,
        }
        .insert(&tx, lease, now, phase)?;
        tx.commit()?;
        Ok(card)
    }

    pub fn dispatch(
        &mut self,
        lease: &WitnessLease,
        proposal: &Proposal<'_>,
        owner: &mut ApprovalVerifier<PasskeyVerifier, MemNonces>,
        approval: &str,
        broker: &mut impl EffectBroker,
    ) -> Result<Phase, Error> {
        let (tx, now) = self.write()?;
        lease.validate(&tx, now)?;
        let card = proposal.card(lease, now)?;
        let external = &card.external_op_id;
        let row = load(&tx, external)?;
        if row.phase != Phase::Reserved
            || row.reserved_micros != card.micros
            || row.updated_ms > now
            || (row.generation, row.fencing_epoch) != lease.fence()
            || now >= row.expires_ms
        {
            return Err(Error::Conflict);
        }
        let spent = owner
            .check_passkey(proposal.action, &card.target, &card.args, approval, now)
            .map_err(|_| Error::Denied)?;
        let nonce = Digest::of(spent.nonce.as_bytes());
        let (statement, _) = split_approval(approval).map_err(|_| Error::Denied)?;
        let expires = iso_ms(
            &parse_statement(&statement)
                .map_err(|_| Error::Denied)?
                .expires_at,
        )
        .and_then(|v| u64::try_from(v).ok())
        .ok_or(Error::Denied)?;
        // The unique nonce and write-ahead dispatch intent commit together.
        // After this point every restart can only read back this external id.
        let changed = tx.execute(
            "UPDATE OR IGNORE operations SET approval_nonce=?,phase=?,updated_ms=?
            WHERE external_op_id=? AND phase=? AND scope=? AND plan_digest=? AND approval_nonce IS NULL",
            params![
                nonce.0, Phase::Dispatched as u8, now, external.0, Phase::Reserved as u8,
                lease.key.scope.0, proposal.envelope.plan_digest.0,
            ],
        )?;
        if changed != 1 {
            return Err(Error::Denied);
        }
        tx.commit()?;

        // Serialize the offline effect with takeover and readback. A crash
        // rolls back the receipt only, leaving the durable intent intact.
        let (tx, now) = self.write()?;
        lease.validate(&tx, now)?;
        let row = load(&tx, external)?;
        if now >= expires || now >= row.expires_ms || now < row.updated_ms {
            return Err(Error::Expired);
        }
        if row.phase != Phase::Dispatched
            || row.reserved_micros != card.micros
            || (row.generation, row.fencing_epoch) != lease.fence()
            || proposal.card(lease, now)?.external_op_id != *external
        {
            return Err(Error::Conflict);
        }
        let outcome = broker.dispatch(&AuthorizedEffect {
            external: external.clone(),
            action: proposal.action,
            fence: lease.fence(),
        })?;
        let phase = record(&tx, lease, &row, outcome, now)?;
        tx.commit()?;
        Ok(phase)
    }
}

#[derive(Default, Debug, Clone, Copy)]
pub enum Fault {
    #[default]
    None,
    CrashBeforeDispatch,
    CrashAfterDispatch,
    Timeout,
    Disabled,
}

#[derive(Default, Debug)]
pub struct BrokerDouble {
    pub fault: Fault,
    pub dispatches: usize,
    observations: HashMap<Digest, Observation>,
}

impl BrokerDouble {
    pub fn observe(&mut self, external: &Digest, outcome: Observation) {
        self.observations.insert(external.clone(), outcome);
    }
}

impl EffectBroker for BrokerDouble {
    fn dispatch(&mut self, effect: &AuthorizedEffect) -> Result<Observation, Error> {
        if matches!(self.fault, Fault::CrashBeforeDispatch) {
            return Err(Error::Interrupted);
        }
        self.dispatches = self.dispatches.checked_add(1).ok_or(Error::Overflow)?;
        let observed = match self.fault {
            Fault::Disabled => Observation::Disabled,
            Fault::Timeout => Observation::Unknown,
            _ => Observation::Confirmed(Digest::of(&effect.external.0)),
        };
        self.observe(&effect.external, observed.clone());
        if matches!(self.fault, Fault::CrashAfterDispatch) {
            return Err(Error::Interrupted);
        }
        Ok(observed)
    }

    fn readback(&mut self, external: &Digest) -> Observation {
        self.observations
            .get(external)
            .cloned()
            .unwrap_or(Observation::Unknown)
    }
}
