//! Compute placement policy for operator-supplied backend postures.
use crate::{
    policy::Connector,
    wire::{Country, DataTier},
};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputeProfileId {
    BrSovereignProd,
    #[serde(rename = "br_sovereign_24x7_small")]
    BrSovereign24x7Small,
    DevEvalCheap,
}

/// Declaration order is the routing preference.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackendTier {
    Tier0,
    Tier0_5,
    Tier1,
    Fallback,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeProfile {
    pub id: ComputeProfileId,
    pub required_custody: DataTier,
    /// An empty list allows any residency, including an unknown country.
    pub allowed_countries: Vec<Country>,
    pub allowed_connectors: Vec<Connector>,
    pub allowed_tiers: Vec<BackendTier>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendPosture {
    pub connector: Connector,
    pub claimed_custody: DataTier,
    pub country: Option<Country>,
    pub tier: BackendTier,
    pub dpa_verified: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlacementError {
    CustodyExceedsConnectorCeiling,
    MissingDpaVerification,
    InsufficientCustody,
    ConnectorNotAllowed,
    TierNotAllowed,
    MissingVerifiedCountry,
    CountryNotAllowed,
}

impl PlacementError {
    pub fn message(self) -> &'static str {
        match self {
            Self::CustodyExceedsConnectorCeiling => "custody exceeds connector ceiling",
            Self::MissingDpaVerification => "enterprise_dpa requires verified dpa",
            Self::InsufficientCustody => "insufficient custody",
            Self::ConnectorNotAllowed => "connector not allowed",
            Self::TierNotAllowed => "tier not allowed",
            Self::MissingVerifiedCountry => "missing verified country",
            Self::CountryNotAllowed => "country not allowed",
        }
    }
}

impl fmt::Display for PlacementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for PlacementError {}

impl ComputeProfile {
    pub fn builtin(id: ComputeProfileId) -> Self {
        use BackendTier::*;
        use ComputeProfileId::*;
        use Connector::*;

        match id {
            BrSovereignProd | BrSovereign24x7Small => Self {
                id,
                required_custody: DataTier::EnterpriseDPA,
                allowed_countries: vec![Country::try_from("BR".to_owned()).expect("valid country")],
                allowed_connectors: vec![Owner, EnterpriseCloud],
                allowed_tiers: if id == BrSovereignProd {
                    vec![Tier0, Tier1, Fallback]
                } else {
                    vec![Tier0, Tier1]
                },
            },
            DevEvalCheap => Self {
                id,
                required_custody: DataTier::SyntheticOnly,
                allowed_countries: vec![],
                allowed_connectors: vec![
                    Owner,
                    EnterpriseCloud,
                    DedicatedCompare,
                    Marketplace,
                    RentalGpu,
                    Notebook,
                ],
                allowed_tiers: vec![Tier0, Tier0_5, Tier1, Fallback],
            },
        }
    }
}

pub fn effective_custody(
    connector: Connector,
    claimed_custody: DataTier,
    dpa_verified: bool,
) -> Result<DataTier, PlacementError> {
    use Connector::*;
    use DataTier::*;
    use PlacementError::*;

    match connector {
        Owner => Ok(claimed_custody),
        EnterpriseCloud => match claimed_custody {
            LocalPrivate => Err(CustodyExceedsConnectorCeiling),
            EnterpriseDPA if !dpa_verified => Err(MissingDpaVerification),
            _ => Ok(claimed_custody),
        },
        DedicatedCompare | Marketplace | RentalGpu | Notebook | Unreviewed => match claimed_custody
        {
            SyntheticOnly => Ok(SyntheticOnly),
            EnterpriseDPA | LocalPrivate => Err(CustodyExceedsConnectorCeiling),
        },
    }
}

pub fn custody_satisfies(effective: DataTier, required: DataTier) -> bool {
    use DataTier::*;
    match effective {
        LocalPrivate => true,
        EnterpriseDPA => matches!(required, EnterpriseDPA | SyntheticOnly),
        SyntheticOnly => required == SyntheticOnly,
    }
}

pub fn evaluate_placement(
    profile: &ComputeProfile,
    backend: &BackendPosture,
) -> Result<(), PlacementError> {
    use PlacementError::*;
    let effective = effective_custody(
        backend.connector,
        backend.claimed_custody,
        backend.dpa_verified,
    )?;
    if !custody_satisfies(effective, profile.required_custody) {
        return Err(InsufficientCustody);
    }
    if !profile.allowed_connectors.contains(&backend.connector) {
        return Err(ConnectorNotAllowed);
    }
    if !profile.allowed_tiers.contains(&backend.tier) {
        return Err(TierNotAllowed);
    }
    if !profile.allowed_countries.is_empty() {
        let country = backend.country.as_ref().ok_or(MissingVerifiedCountry)?;
        if !profile.allowed_countries.contains(country) {
            return Err(CountryNotAllowed);
        }
    }
    Ok(())
}
