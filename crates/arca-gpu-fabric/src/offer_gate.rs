//! Pre-boot admission and selection. All prices are integer USD micros.
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct HostGatePolicy {
    pub max_storage_micros_per_hr: u64,
    pub max_inet_down_micros_per_gb: u64,
    pub min_inet_down_mbps: u64,
    pub min_reliability_bps: u16,
    pub require_verified: bool,
    pub preferred_regions: Vec<String>,
    pub fallback_regions: Vec<String>,
    pub preferred_region_max_premium_pct: u16,
}

impl Default for HostGatePolicy {
    fn default() -> Self {
        Self {
            max_storage_micros_per_hr: 50_000,
            max_inet_down_micros_per_gb: 5_000,
            min_inet_down_mbps: 500,
            min_reliability_bps: 9800,
            require_verified: true,
            preferred_regions: Vec::new(),
            fallback_regions: Vec::new(),
            preferred_region_max_premium_pct: 15,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OfferCandidate {
    pub id: String,
    pub provider: String,
    pub region: String,
    pub compute_micros_per_hr: u64,
    pub storage_micros_per_hr: u64,
    pub inet_down_micros_per_gb: u64,
    pub inet_down_mbps: u64,
    pub reliability_bps: u16,
    pub verified: bool,
    pub warm_volume_match: bool,
}

impl OfferCandidate {
    fn hourly(&self) -> Option<u64> {
        self.compute_micros_per_hr
            .checked_add(self.storage_micros_per_hr)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum GateRejection {
    UnverifiedHost,
    StorageCostTooHigh,
    TransferCostTooHigh,
    BandwidthTooLow,
    ReliabilityTooLow,
    Overflow,
}

pub fn evaluate_offer(
    offer: &OfferCandidate,
    p: &HostGatePolicy,
) -> Result<(), Vec<GateRejection>> {
    use GateRejection::*;
    let mut errors = Vec::new();
    if p.require_verified && !offer.verified {
        errors.push(UnverifiedHost);
    }
    if offer.storage_micros_per_hr > p.max_storage_micros_per_hr {
        errors.push(StorageCostTooHigh);
    }
    if offer.inet_down_micros_per_gb > p.max_inet_down_micros_per_gb {
        errors.push(TransferCostTooHigh);
    }
    if offer.inet_down_mbps < p.min_inet_down_mbps {
        errors.push(BandwidthTooLow);
    }
    if !(p.min_reliability_bps..=10_000).contains(&offer.reliability_bps) {
        errors.push(ReliabilityTooLow);
    }
    if offer.hourly().is_none() {
        errors.push(Overflow);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct OfferSelection {
    pub offer: OfferCandidate,
    pub all_in_micros: u64,
    pub baseline_micros: u64,
}

/// The premium is relative to the global minimum, including for warm offers.
/// Within that bound prefer a warm volume, then ordered preferences, then
/// the cheapest fallback region. IDs break equal-price ties.
pub fn select_best_offer(offers: &[OfferCandidate], p: &HostGatePolicy) -> Option<OfferSelection> {
    let eligible = offers.iter().filter_map(|offer| {
        evaluate_offer(offer, p).ok()?;
        Some((offer, offer.hourly()?))
    });
    let baseline_micros = eligible.clone().map(|(_, cost)| cost).min()?;
    let ceiling = u128::from(baseline_micros)
        .checked_mul(100u128.checked_add(p.preferred_region_max_premium_pct.into())?)?;
    let (offer, all_in_micros) = eligible
        .filter(|(_, cost)| {
            u128::from(*cost)
                .checked_mul(100)
                .is_some_and(|v| v <= ceiling)
        })
        .min_by_key(|(offer, cost)| {
            let region = p
                .preferred_regions
                .iter()
                .position(|r| r == &offer.region)
                .unwrap_or_else(|| {
                    if p.fallback_regions.contains(&offer.region) {
                        p.preferred_regions.len()
                    } else {
                        usize::MAX
                    }
                });
            (!offer.warm_volume_match, region, *cost, &offer.id)
        })?;
    Some(OfferSelection {
        offer: offer.clone(),
        all_in_micros,
        baseline_micros,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(region: &str, hourly: u64) -> OfferCandidate {
        OfferCandidate {
            id: region.into(),
            provider: "mock".into(),
            region: region.into(),
            compute_micros_per_hr: hourly - 50_000,
            storage_micros_per_hr: 50_000,
            inet_down_micros_per_gb: 5000,
            inet_down_mbps: 500,
            reliability_bps: 9800,
            verified: true,
            warm_volume_match: false,
        }
    }

    #[test]
    fn traps_are_rejected_even_for_warm_preferred_hosts() {
        let p = HostGatePolicy {
            preferred_regions: vec!["BR".into()],
            ..Default::default()
        };
        let mut br = candidate("BR", 100_000);
        assert_eq!(evaluate_offer(&br, &p), Ok(()));
        br.warm_volume_match = true;
        br.verified = false;
        br.storage_micros_per_hr += 1;
        br.inet_down_micros_per_gb += 1;
        br.inet_down_mbps -= 1;
        br.reliability_bps -= 1;
        br.compute_micros_per_hr = u64::MAX;
        use GateRejection::*;
        assert_eq!(
            evaluate_offer(&br, &p),
            Err(vec![
                UnverifiedHost,
                StorageCostTooHigh,
                TransferCostTooHigh,
                BandwidthTooLow,
                ReliabilityTooLow,
                Overflow
            ])
        );
        let mut cheap = candidate("BR", 60_000);
        cheap.verified = false;
        assert_eq!(
            select_best_offer(&[br, cheap, candidate("US-EAST", 100_000)], &p)
                .unwrap()
                .offer
                .region,
            "US-EAST"
        );
    }

    #[test]
    fn premium_is_inclusive_and_never_compounds() {
        let mut p: HostGatePolicy =
            serde_json::from_str(r#"{"preferredRegions":["BR"],"fallbackRegions":["US-EAST"]}"#)
                .unwrap();
        for (cost, expected) in [
            (115_000, "BR"),
            (115_001, "US-EAST"),
            (116_000, "US-EAST"),
            (200_000, "US-EAST"),
        ] {
            let result =
                select_best_offer(&[candidate("BR", cost), candidate("US-EAST", 100_000)], &p)
                    .unwrap();
            assert_eq!(result.offer.region, expected);
            assert_eq!(result.baseline_micros, 100_000);
        }
        let mut warm = candidate("US-FL", 110_000);
        warm.warm_volume_match = true;
        let offers = [
            candidate("BR", 105_000),
            candidate("US-EAST", 100_000),
            warm,
        ];
        assert_eq!(
            select_best_offer(&offers, &p).unwrap().offer.region,
            "US-FL"
        );
        p.preferred_region_max_premium_pct = 0;
        assert_eq!(
            select_best_offer(&offers, &p).unwrap().offer.region,
            "US-EAST"
        );
        assert_eq!(
            select_best_offer(&[candidate("B", u64::MAX), candidate("A", u64::MAX)], &p)
                .unwrap()
                .offer
                .id,
            "A"
        );
    }
}
