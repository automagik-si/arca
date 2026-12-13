use super::{AbsorbPlan, Inputs, build};
use crate::{
    client::Clock,
    policy::exact,
    wire::{Digest, Failure, Id},
};
use arca_kernel::{
    canon::canonical_json,
    identity::{self, NodeId, NodeKey},
};
use serde::{Deserialize, Serialize};

pub trait PlanSigner {
    fn key_id(&self) -> NodeId;
    fn sign_digest(&self, digest: &Digest) -> Result<[u8; 64], Failure>;
}

impl PlanSigner for NodeKey {
    fn key_id(&self) -> NodeId {
        self.id()
    }

    fn sign_digest(&self, digest: &Digest) -> Result<[u8; 64], Failure> {
        Ok(self.sign(&digest.0))
    }
}

/// Resolve only currently trusted planning keys for the requested tenant.
pub trait PlanVerifier {
    fn trusted_key(&self, tenant: &Id, key_id: NodeId) -> Option<[u8; 32]>;

    fn verify_digest(&self, tenant: &Id, envelope: &Envelope) -> bool {
        let Some(public) = self.trusted_key(tenant, envelope.key_id) else {
            return false;
        };
        let Ok(signature) = envelope.signature.as_slice().try_into() else {
            return false;
        };
        NodeId::of_public(&public) == envelope.key_id
            && identity::verify(&public, &envelope.plan_digest.0, signature)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Algorithm {
    Ed25519,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub key_id: NodeId,
    pub algorithm: Algorithm,
    pub plan_digest: Digest,
    pub signature: Vec<u8>,
}

impl AbsorbPlan {
    /// The planner normalizes sets before signing. Never reorder the step sequence.
    pub fn canonical(&self) -> Result<Vec<u8>, Failure> {
        let value = serde_json::to_value(self).map_err(|_| Failure::Incomplete)?;
        if !exact(&value) {
            return Err(Failure::Incomplete);
        }
        canonical_json(&value)
            .map(String::into_bytes)
            .map_err(|_| Failure::Incomplete)
    }

    pub fn digest(&self) -> Result<Digest, Failure> {
        let mut bytes = b"arca.absorb/v1\0".to_vec();
        bytes.extend(self.canonical()?);
        Ok(Digest::of(&bytes))
    }

    pub fn sign(&self, signer: &impl PlanSigner) -> Result<Envelope, Failure> {
        let plan_digest = self.digest()?;
        Ok(Envelope {
            key_id: signer.key_id(),
            algorithm: Algorithm::Ed25519,
            signature: signer.sign_digest(&plan_digest)?.to_vec(),
            plan_digest,
        })
    }
}

/// Replay against independent current inputs, never ones read from the signed
/// document. Recheck selected routes at the current time as well as at issuance.
pub fn verify_plan(
    plan: &AbsorbPlan,
    envelope: &Envelope,
    current: &Inputs,
    keys: &impl PlanVerifier,
    clock: &impl Clock,
) -> Result<(), Failure> {
    let now = clock.now_ms();
    let scope = &current.inventory.scope;
    if &plan.inventory.scope != scope || now < plan.as_of_ms || now >= plan.valid_until_ms {
        return Err(Failure::PolicyDenied);
    }
    if plan.digest()? != envelope.plan_digest || !keys.verify_digest(&scope.tenant, envelope) {
        return Err(Failure::PolicyDenied);
    }
    if build(current, plan.as_of_ms)? != *plan {
        return Err(Failure::Conflict);
    }
    for decision in &plan.mapping {
        let policy = &current.services[&decision.key].policy;
        policy.valid_for(now)?;
        if let Some(quote) = &decision.selected_quote {
            policy.evaluate(quote, now)?;
        }
    }
    Ok(())
}
