//! Operator-supplied, expiring SKU totals are bound to one exact spec.
//! The grant supplies measured capacity and timing, never the request.
use crate::{Result, id, now_ms};
use arca_provider::wire::*;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    spec: Spec,
    digest: Digest,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Money {
    currency_code: Id,
    units: String,
    nanos: u32,
}

impl Money {
    fn micros(&self, currency: &Id) -> Result<u64> {
        if self.currency_code != *currency
            || currency.as_str().len() != 3
            || !currency.as_str().bytes().all(|b| b.is_ascii_uppercase())
            || !self.units.bytes().all(|b| b.is_ascii_digit())
            || self.nanos >= 1_000_000_000
            || !self.nanos.is_multiple_of(1000)
        {
            return Err(Failure::Incomplete);
        }
        self.units
            .parse::<u64>()
            .ok()
            .and_then(|u| u.checked_mul(1_000_000))
            .and_then(|u| u.checked_add(u64::from(self.nanos / 1000)))
            .filter(|v| *v < 1 << 53)
            .ok_or(Failure::Incomplete)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Credit {
    verified: bool,
    amount: Money,
}

#[derive(Deserialize, Serialize, Copy, Clone)]
#[serde(rename_all = "snake_case")]
enum Product {
    RunCpu,
    RunGpu,
    E2,
    C4a,
    RegionalGpu,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rate {
    spec: Digest,
    product: Product,
    region: Id,
    compute: Money,
    transfer: Money,
    overhead: Money,
    credit: Option<Credit>,
    quota: u32,
    completion_ms: u64,
    observed_ms: u64,
    expires_ms: u64,
}

impl Rate {
    fn tariff(&self, currency: &Id) -> Result<Tariff> {
        let compute = self.compute.micros(currency)?;
        let transfer = self.transfer.micros(currency)?;
        let overhead = self.overhead.micros(currency)?;
        let gross = compute
            .checked_add(transfer)
            .and_then(|v| v.checked_add(overhead))
            .filter(|v| *v < 1 << 53)
            .ok_or(Failure::Incomplete)?;
        let credit_micros = match &self.credit {
            None => Field::Unknown(Reason::Missing),
            Some(c) => {
                let amount = c.amount.micros(currency)?;
                if !c.verified {
                    Field::Unknown(Reason::Unverified)
                } else if amount > gross {
                    return Err(Failure::Incomplete);
                } else {
                    Field::Known(amount)
                }
            }
        };
        Ok(Tariff {
            currency: currency.clone(),
            compute_micros: Field::Known(compute),
            transfer_micros: Field::Known(transfer),
            overhead_micros: Field::Known(overhead),
            credit_micros,
        })
    }

    fn shape(&self, spec: &Spec) -> Result<(&'static str, Shape)> {
        use Product::*;
        let scale = spec.placement().scale;
        if scale.max == 0 || scale.min > scale.max || scale.concurrency == 0 {
            return Err(Failure::PolicyDenied);
        }
        let (kind, machine, execution, accelerator) = match spec {
            Spec::Host(h)
                if h.persistent_state && scale.min > 0 && h.cores > 0 && h.memory_mib > 0 =>
            {
                let kind = match (self.product, h.architecture.as_str()) {
                    (E2, "amd64" | "x86_64") => "e2",
                    (C4a, "arm64" | "aarch64") => "c4a",
                    _ => return Err(Failure::PolicyDenied),
                };
                (kind, Machine::HostVm, Execution::OciAnchor, None)
            }
            Spec::Endpoint(e)
                if matches!(e.architecture.as_str(), "amd64" | "x86_64") && e.timeout_ms > 0 =>
            {
                let private = e.private_ingress && e.private_egress;
                let burst = scale.min == 0 && e.extension != MicroVMExtension::Machine;
                let (kind, machine) = match (self.product, &e.accelerator) {
                    (RunCpu, None) if burst => ("run-cpu", Machine::Container),
                    (RunGpu, Some(gpu))
                        if burst
                            && private
                            && matches!(gpu.as_str(), "nvidia-l4" | "nvidia-rtx-pro-6000") =>
                    {
                        ("run-gpu", Machine::NativeGpu)
                    }
                    (RegionalGpu, Some(gpu))
                        if private
                            && e.extension == MicroVMExtension::Machine
                            && matches!(
                                gpu.as_str(),
                                "nvidia-l4"
                                    | "nvidia-tesla-a100"
                                    | "nvidia-h100-80gb"
                                    | "nvidia-rtx-pro-6000"
                            ) =>
                    {
                        ("regional-gpu", Machine::NativeGpu)
                    }
                    _ => return Err(Failure::PolicyDenied),
                };
                (
                    kind,
                    machine,
                    Execution::Native(e.extension.clone()),
                    e.accelerator.clone(),
                )
            }
            _ => return Err(Failure::PolicyDenied),
        };
        Ok((
            kind,
            Shape {
                machine,
                execution,
                accelerator,
                nested: false,
                kvm: false,
            },
        ))
    }
}

pub fn offers(scope: &Scope, rates: &[Rate], query: Query) -> Result<Vec<Quote>> {
    if query.spec.digest()? != query.digest {
        return Err(Failure::PolicyDenied);
    }
    let p = query.spec.placement();
    let now = now_ms()?;
    let mut offers = Vec::new();
    for rate in rates.iter().filter(|rate| rate.spec == query.digest) {
        if rate.observed_ms > now
            || now >= rate.expires_ms
            || rate.expires_ms >= 1 << 53
            || rate.completion_ms >= 1 << 53
        {
            return Err(Failure::StaleQuote);
        }
        let (kind, shape) = rate.shape(&query.spec)?;
        let tariff = rate.tariff(&p.currency)?;
        let evidence = Digest::of(&serde_json::to_vec(rate).map_err(|_| Failure::Incomplete)?);
        let key = ResourceKey {
            scope: scope.clone(),
            region: rate.region.clone(),
            kind: id(kind)?,
            external_id: id(kind)?,
        };
        offers.push(Quote {
            id: id(&evidence.to_hex())?,
            key,
            inventory_rev: evidence.clone(),
            spec: query.digest.clone(),
            shape,
            usage: if matches!(tariff.credit_micros, Field::Known(_)) {
                OfferUse::Eligible
            } else {
                OfferUse::CompareOnly
            },
            scale: p.scale,
            quality: p.quality.clone(),
            reliability_bp: p.reliability_bp,
            completion_ms: Field::Known(rate.completion_ms),
            tariff,
            quota: Field::Known(rate.quota),
            energy_wh: Field::Unknown(Reason::Unmeasured),
            migrations: 0,
            observed_ms: rate.observed_ms,
            expires_ms: rate.expires_ms,
            evidence,
        });
    }
    if offers.is_empty() {
        return Err(Failure::NoCapacity);
    }
    Ok(offers)
}
