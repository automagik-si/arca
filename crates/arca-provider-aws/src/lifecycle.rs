//! Synchronous journal adapter. Register the signed operation's inputs before
//! dispatch, or restore them for readback after a restart. Registration never
//! grants write authority.
mod api;
mod ec2;
mod native;
mod profile;

use crate::{
    Config,
    aws::{Export, Http},
    sts::AccessMode,
};
use api::{Api, Fault, Result as ApiResult};
use arca_approval::ArcaAction::{self, ProviderProvision, ProviderRelease, ProviderScale};
use arca_kernel::{canon::canonical_json, identity};
use arca_provider::{
    broker::{AuthorizedEffect, EffectBroker, Observation},
    journal::Error,
    policy::VerifiedPolicy,
    wire::{Digest, Spec},
};
use profile::Profile;
pub use profile::{Capacity, Intent, Owner, Vm};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};
use tokio::runtime::{Builder, Handle};

struct Operation {
    intent: Intent,
    action: ArcaAction,
    owner: Owner,
    spec: Spec,
    profile: Profile,
    attestation: Digest,
    recovery: Recovery,
}

// These transitions originate in dispatch. Binding a card for readback never
// arms deletion, including after a restart.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Recovery {
    Observe,
    PrerequisiteOnly,
    Rejected,
    Cleanup,
    Closed,
}

pub struct AwsLifecycleBroker {
    work: PathBuf,
    config: Config,
    signer: [u8; 32],
    operations: HashMap<Digest, Operation>,
}

impl AwsLifecycleBroker {
    pub fn new(work: &Path, trusted_image_signer: [u8; 32]) -> Result<Self, Error> {
        crate::check_environment().map_err(|_| Error::Denied)?;
        let config = Config::load(work).map_err(|_| Error::Denied)?;
        config
            .federation
            .runtime_role(&config.scope.provider_account, &config.region)
            .map_err(|_| Error::Denied)?;
        Http::new(config.test_loopback).map_err(|_| Error::Denied)?;
        Ok(Self {
            work: work.into(),
            config,
            signer: trusted_image_signer,
            operations: HashMap::new(),
        })
    }

    /// Supply Card::args, including the digest of the exact intent as the
    /// proposal op_id. Recompute the external id rather than trusting a caller
    /// supplied association between a capability and an arbitrary request.
    pub fn bind(
        &mut self,
        args: &Value,
        policy: &VerifiedPolicy,
        intent: Intent,
        signature: &[u8; 64],
    ) -> Result<Digest, Error> {
        let external = Digest::of(canonical_json(args).map_err(|_| Error::Denied)?.as_bytes());
        let target = Digest::of(&serde_json::to_vec(&intent.target).map_err(|_| Error::Denied)?);
        let action = [ProviderProvision, ProviderScale, ProviderRelease]
            .into_iter()
            .find(|action| args["action"] == action.as_str())
            .ok_or(Error::Denied)?;
        let number = |key: &str| {
            args[key]
                .as_str()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or(Error::Denied)
        };
        let fence = (number("generation")?, number("epoch")?);
        let attestation = intent.attestation()?;
        if intent.target.scope != self.config.scope
            || intent.target.region != self.config.region
            || self.config.policy_rev != *policy.revision()
            || args["policy"] != json!(policy.revision())
            || args["target"] != target.to_hex()
            || args["op"] != json!(intent.op_id()?)
            || !identity::verify(&self.signer, &attestation.0, signature)
            || self.operations.contains_key(&external)
        {
            return Err(Error::Denied);
        }
        let profile = intent.validate(policy.spec(), action, fence)?;
        let created = intent
            .previous
            .as_ref()
            .map_or_else(|| external.clone(), |o| o.created.clone());
        let owner = Owner {
            created,
            image: intent.image.clone(),
            external: external.clone(),
            fence,
        };
        self.operations.insert(
            external.clone(),
            Operation {
                profile,
                intent,
                action,
                owner,
                attestation,
                spec: policy.spec().clone(),
                recovery: Recovery::Observe,
            },
        );
        Ok(external)
    }

    fn execute(&mut self, external: &Digest, dispatch: bool) -> Observation {
        // A synchronous journal can also be driven from a Tokio blocking
        // worker. Never nest a runtime on that thread.
        if Handle::try_current().is_ok() {
            return std::thread::scope(|scope| {
                std::thread::Builder::new()
                    .spawn_scoped(scope, || self.blocking_execute(external, dispatch))
                    .ok()
                    .and_then(|thread| thread.join().ok())
                    .unwrap_or(Observation::Unknown)
            });
        }
        self.blocking_execute(external, dispatch)
    }

    fn blocking_execute(&mut self, external: &Digest, dispatch: bool) -> Observation {
        let Some(op) = self.operations.get_mut(external) else {
            return Observation::Unknown;
        };

        let Ok(runtime) = Builder::new_current_thread().enable_all().build() else {
            return Observation::Unknown;
        };
        runtime.block_on(async {
            let Ok(http) = Http::new(self.config.test_loopback) else {
                return Observation::Unknown;
            };
            let region = &self.config.region;
            let scope = &self.config.scope.provider_account;
            let federation = &mut self.config.federation;
            let Ok(creds) = federation
                .exchange(&http, scope, region, &self.work, AccessMode::Lifecycle)
                .await
            else {
                return Observation::Unknown;
            };
            let Ok(role) = federation.runtime_role(scope, region) else {
                return Observation::Unknown;
            };
            let mut api = Api {
                export: Export::new(&http, region, &creds),
                role,
            };
            let observed = op
                .run(&mut api, dispatch)
                .await
                .unwrap_or(Observation::Unknown);
            if observed == Observation::Absent {
                op.recovery = Recovery::Closed;
            }
            observed
        })
    }
}

impl EffectBroker for AwsLifecycleBroker {
    fn dispatch(&mut self, effect: &AuthorizedEffect) -> Result<Observation, Error> {
        let external = effect.external_op_id();
        let op = self.operations.get(external).ok_or(Error::Denied)?;
        if op.action != effect.action() || op.owner.fence != effect.fence() {
            return Err(Error::Denied);
        }
        Ok(self.execute(external, true))
    }

    fn readback(&mut self, external: &Digest) -> Observation {
        self.execute(external, false)
    }
}

impl Operation {
    fn tags(&self, owner: &Owner) -> ApiResult<std::collections::BTreeMap<&'static str, String>> {
        let attestation = self
            .intent
            .attest(&owner.image)
            .map_err(|_| Fault::Unknown)?;
        Ok(std::collections::BTreeMap::from([
            ("arca:op", owner.external.to_hex()),
            ("arca:fence", format!("{}-{}", owner.fence.0, owner.fence.1)),
            ("arca:attestation", attestation.to_hex()),
            (
                "arca:image",
                profile::pinned(&owner.image)
                    .map_err(|_| Fault::Unknown)?
                    .to_hex(),
            ),
        ]))
    }

    fn receipt(&self) -> Observation {
        Observation::Confirmed(Digest::of(
            &[self.owner.external.0, self.attestation.0].concat(),
        ))
    }

    async fn run(&mut self, api: &mut Api<'_>, dispatch: bool) -> ApiResult<Observation> {
        if dispatch {
            let write = match self.profile {
                Profile::Anchor | Profile::Gpu => self.write_vm(api).await,
                Profile::Lambda => self.write_lambda(api).await,
                Profile::Spot => self.write_spot(api).await,
            };
            match write {
                Err(Fault::Stock) if self.action == ProviderProvision => {
                    self.recovery = Recovery::Cleanup
                }
                Err(Fault::Stock) if self.action == ProviderScale => {
                    self.recovery = Recovery::Rejected
                }
                other => other?,
            }
        }
        match self.profile {
            Profile::Anchor | Profile::Gpu => self.observe_vm(api).await,
            Profile::Lambda => self.observe_lambda(api).await,
            Profile::Spot => self.observe_spot(api).await,
        }
    }
}
