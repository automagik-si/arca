//! Operator-supplied, expiring SKU totals are bound to one exact spec.
//! The grant supplies measured capacity and timing, never the request.
use crate::{Result, id, now_ms, sts::account};
use arca_provider::wire::*;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    spec: Spec,
    digest: Digest,
}
const BAD: Failure = Failure::Incomplete;
const DENIED: Failure = Failure::PolicyDenied;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Money {
    currency: Id,
    amount: String,
}

impl Money {
    fn micros(&self, currency: &Id) -> Result<u64> {
        let (whole, fraction) = match self.amount.split_once('.') {
            Some((_, "")) => return Err(BAD),
            Some(parts) => parts,
            None => (self.amount.as_str(), ""),
        };
        if self.currency != *currency
            || currency.as_str().len() != 3
            || !currency.as_str().bytes().all(|b| b.is_ascii_uppercase())
            || whole.is_empty()
            || fraction.len() > 6
            || !whole
                .bytes()
                .chain(fraction.bytes())
                .all(|b| b.is_ascii_digit())
        {
            return Err(BAD);
        }
        format!("{whole}{fraction:0<6}")
            .parse::<u64>()
            .ok()
            .filter(|n| *n < 1 << 53)
            .ok_or(BAD)
    }
}

// One linked account's hourly allocation. Payer-wide adjustments cannot
// be counted until both their allocation and provenance are verified.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Adjustment {
    payer: Id,
    linked: Id,
    verified: bool,
    credit: Option<Money>,
    discount: Option<Money>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Network {
    az_count: u32,
    nat_hourly: Money,
    nat_gb: Money,
    alb_hourly: Money,
    // Hourly charges for connections, active connections, bytes and rules.
    lcu: [Money; 4],
}

#[derive(Deserialize, Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Product {
    Lambda,
    FargateSpot,
    GravitonAnchor,
    RegionalGpu,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rate {
    spec: Digest,
    product: Product,
    family: Option<Id>,
    pub region: Id,
    compute: Money,
    transfer: Money,
    network: Network,
    payer: Id,
    pub linked: Id,
    adjustment: Option<Adjustment>,
    quota: u32,
    completion_ms: u64,
    observed_ms: u64,
    expires_ms: u64,
    #[serde(default)]
    nested: bool,
    #[serde(default)]
    kvm: bool,
}

impl Rate {
    fn tariff(&self, scope: &Scope, currency: &Id) -> Result<Tariff> {
        if self.linked != scope.provider_account || !account(self.payer.as_str()) {
            return Err(DENIED);
        }
        let compute = self.compute.micros(currency)?;
        let transfer = self.transfer.micros(currency)?;
        let net = &self.network;
        let nat = net
            .nat_hourly
            .micros(currency)?
            .checked_mul(u64::from(net.az_count))
            .ok_or(BAD)?;
        let mut lcu = 0;
        for dimension in &net.lcu {
            lcu = lcu.max(dimension.micros(currency)?);
        }
        let overhead = [
            nat,
            net.nat_gb.micros(currency)?,
            net.alb_hourly.micros(currency)?,
            lcu,
        ]
        .into_iter()
        .try_fold(0u64, u64::checked_add)
        .ok_or(BAD)?;
        let gross = compute
            .checked_add(transfer)
            .and_then(|n| n.checked_add(overhead))
            .filter(|n| *n < 1 << 53)
            .ok_or(BAD)?;
        let credit_micros = match &self.adjustment {
            None => Field::Unknown(Reason::Missing),
            Some(a) => {
                let credit = a.credit.as_ref().map(|m| m.micros(currency)).transpose()?;
                let discount = a
                    .discount
                    .as_ref()
                    .map(|m| m.micros(currency))
                    .transpose()?;
                if !a.verified || a.linked != self.linked || a.payer != self.payer {
                    Field::Unknown(Reason::Unverified)
                } else if let (Some(c), Some(d)) = (credit, discount) {
                    Field::Known(c.checked_add(d).filter(|n| *n <= gross).ok_or(BAD)?)
                } else {
                    Field::Unknown(Reason::Missing)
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
        if self.kvm
            || self.nested
            || scale.max == 0
            || scale.min > scale.max
            || scale.concurrency == 0
        {
            return Err(DENIED);
        }
        let family = self.family.as_ref().map(Id::as_str);
        let (kind, machine, execution, accelerator) = match spec {
            Spec::Host(h)
                if matches!(self.product, GravitonAnchor)
                    && matches!(family, Some("t4g" | "c7g" | "c8g"))
                    && matches!(h.architecture.as_str(), "arm64" | "aarch64")
                    && h.persistent_state
                    && scale.min > 0
                    && h.cores > 0
                    && h.memory_mib > 0 =>
            {
                (
                    "graviton_anchor",
                    Machine::HostVm,
                    Execution::OciAnchor,
                    None,
                )
            }
            Spec::Endpoint(e) if e.timeout_ms > 0 => {
                let x86 = matches!(e.architecture.as_str(), "amd64" | "x86_64");
                let burst = scale.min == 0
                    && (x86 || matches!(e.architecture.as_str(), "arm64" | "aarch64"));
                let (kind, machine) =
                    match (self.product, family, e.accelerator.as_ref().map(Id::as_str)) {
                        (Lambda, None, None)
                            if burst
                                && matches!(
                                    e.extension,
                                    MicroVMExtension::Event | MicroVMExtension::Http
                                ) =>
                        {
                            ("lambda", Machine::Function)
                        }
                        (FargateSpot, None, None)
                            if burst
                                && matches!(
                                    e.extension,
                                    MicroVMExtension::Task {
                                        interruptible: true
                                    } | MicroVMExtension::Http
                                ) =>
                        {
                            ("fargate_spot", Machine::Container)
                        }
                        (RegionalGpu, Some("g7e"), Some("nvidia-rtx-pro-6000"))
                        | (RegionalGpu, Some("g6e"), Some("nvidia-l40s"))
                        | (RegionalGpu, Some("g6"), Some("nvidia-l4"))
                            if x86
                                && e.private_ingress
                                && e.private_egress
                                && e.extension == MicroVMExtension::Machine =>
                        {
                            ("regional_gpu", Machine::NativeGpu)
                        }
                        _ => return Err(DENIED),
                    };
                (
                    kind,
                    machine,
                    Execution::Native(e.extension.clone()),
                    e.accelerator.clone(),
                )
            }
            _ => return Err(DENIED),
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
        let tariff = rate.tariff(scope, &p.currency)?;
        let evidence = Digest::of(&serde_json::to_vec(rate).map_err(|_| Failure::Incomplete)?);
        let key = ResourceKey {
            scope: scope.clone(),
            region: rate.region.clone(),
            kind: id(kind)?,
            external_id: rate.family.clone().unwrap_or(id(kind)?),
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
