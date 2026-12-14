use arca_provider::{
    compute_profile::{BackendTier::*, ComputeProfileId::*, PlacementError::*, *},
    policy::Connector::*,
    wire::DataTier::*,
};
use serde_json::{from_value, json, to_value};

#[test]
fn every_connector_enforces_its_ceiling() {
    for verified in [false, true] {
        for claim in [SyntheticOnly, EnterpriseDPA, LocalPrivate] {
            assert_eq!(effective_custody(Owner, claim, verified), Ok(claim));
            for connector in [
                DedicatedCompare,
                Marketplace,
                RentalGpu,
                Notebook,
                Unreviewed,
            ] {
                let expected = if claim == SyntheticOnly {
                    Ok(SyntheticOnly)
                } else {
                    Err(CustodyExceedsConnectorCeiling)
                };
                assert_eq!(
                    effective_custody(connector, claim, verified),
                    expected,
                    "{connector:?}"
                );
            }
        }
        assert_eq!(
            effective_custody(EnterpriseCloud, SyntheticOnly, verified),
            Ok(SyntheticOnly)
        );
        assert_eq!(
            effective_custody(EnterpriseCloud, LocalPrivate, verified),
            Err(CustodyExceedsConnectorCeiling)
        );
    }
    assert_eq!(
        effective_custody(EnterpriseCloud, EnterpriseDPA, false),
        Err(MissingDpaVerification)
    );
    assert_eq!(
        effective_custody(EnterpriseCloud, EnterpriseDPA, true),
        Ok(EnterpriseDPA)
    );
    for (effective, row) in [
        (LocalPrivate, [true, true, true]),
        (EnterpriseDPA, [false, true, true]),
        (SyntheticOnly, [false, false, true]),
    ] {
        assert_eq!(
            [LocalPrivate, EnterpriseDPA, SyntheticOnly]
                .map(|required| custody_satisfies(effective, required)),
            row
        );
    }
}

#[test]
fn placement_fails_closed_in_policy_order() {
    let prod = ComputeProfile::builtin(BrSovereignProd);
    let small = ComputeProfile::builtin(BrSovereign24x7Small);
    let dev = ComputeProfile::builtin(DevEvalCheap);
    let mut backend = BackendPosture {
        connector: Notebook,
        claimed_custody: EnterpriseDPA,
        country: None,
        tier: Tier0_5,
        dpa_verified: false,
    };
    assert_eq!(
        evaluate_placement(&prod, &backend),
        Err(CustodyExceedsConnectorCeiling)
    );
    backend.claimed_custody = SyntheticOnly;
    assert_eq!(
        evaluate_placement(&prod, &backend),
        Err(InsufficientCustody)
    );
    assert_eq!(evaluate_placement(&dev, &backend), Ok(()));
    backend.connector = Unreviewed;
    assert_eq!(evaluate_placement(&dev, &backend), Err(ConnectorNotAllowed));
    backend.connector = EnterpriseCloud;
    backend.claimed_custody = EnterpriseDPA;
    assert_eq!(
        evaluate_placement(&prod, &backend),
        Err(MissingDpaVerification)
    );
    backend.dpa_verified = true;
    assert_eq!(evaluate_placement(&prod, &backend), Err(TierNotAllowed));
    backend.tier = Tier1;
    assert_eq!(
        evaluate_placement(&prod, &backend),
        Err(MissingVerifiedCountry)
    );
    backend.country = Some("US".to_owned().try_into().unwrap());
    assert_eq!(evaluate_placement(&prod, &backend), Err(CountryNotAllowed));
    backend.country = Some("BR".to_owned().try_into().unwrap());
    assert_eq!(evaluate_placement(&small, &backend), Ok(()));
    backend.tier = Fallback;
    assert_eq!(evaluate_placement(&prod, &backend), Ok(()));
    assert_eq!(evaluate_placement(&small, &backend), Err(TierNotAllowed));
    backend.tier = Tier0;
    backend.connector = Owner;
    backend.claimed_custody = LocalPrivate;
    assert_eq!(evaluate_placement(&prod, &backend), Ok(()));
    let mut wire = to_value(backend).unwrap();
    wire["extra"] = json!(true);
    assert!(from_value::<BackendPosture>(wire).is_err());
}

#[test]
fn profile_wire_names_are_closed_and_tiers_ordered() {
    for (id, name) in [
        (BrSovereignProd, "br_sovereign_prod"),
        (BrSovereign24x7Small, "br_sovereign_24x7_small"),
        (DevEvalCheap, "dev_eval_cheap"),
    ] {
        let profile = ComputeProfile::builtin(id);
        let mut v = to_value(&profile).unwrap();
        assert_eq!(v["id"], name);
        assert_eq!(from_value::<ComputeProfile>(v.clone()).unwrap(), profile);
        v["extra"] = json!(true);
        assert!(from_value::<ComputeProfile>(v).is_err());
    }
    let tiers = [Tier0, Tier0_5, Tier1, Fallback];
    assert!(tiers.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(
        json!(tiers),
        json!(["tier0", "tier0_5", "tier1", "fallback"])
    );
    assert!(from_value::<BackendTier>(json!("tier0.5")).is_err());
    assert!(from_value::<ComputeProfileId>(json!("dev")).is_err());
}
