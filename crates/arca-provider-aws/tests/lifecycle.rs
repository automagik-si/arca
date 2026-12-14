#![forbid(unsafe_code)]
#[path = "support/journal.rs"]
mod journal;
#[allow(dead_code)]
#[path = "support/mock.rs"]
mod mock;
#[path = "../../arca-approval/tests/common/webauthn.rs"]
mod webauthn;

use arca_approval::ArcaAction::*;
use arca_provider::{
    broker::{EffectBroker, Observation},
    journal::{Error, Phase},
    reconcile::RECONCILE_INTERVAL_MS as TICK,
    wire::{Digest, Spec},
};
use arca_provider_aws::lifecycle::AwsLifecycleBroker;
use journal::{Rig, id};
use serde_json::json;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap()
}

#[test]
fn signed_native_requests() {
    for kind in [
        "lambda",
        "fargate_spot",
        "t4g",
        "c7g",
        "c8g",
        "g7e",
        "g6e",
        "g6",
    ] {
        let mut rig = Rig::new(kind);
        let step = rig.apply(ProviderProvision, Phase::Committed);
        let state = rig.server.lock().unwrap();
        assert_eq!(state.signed, state.reads);
        assert_eq!(state.exchanges, 1);
        assert!(!state.native.leaked);
        let get = |op: &str| &state.native.calls.iter().find(|c| c.0 == op).unwrap().1;
        let external = step.card.external_op_id.to_hex();
        match kind {
            "lambda" => {
                let input = get("CreateFunction");
                assert_eq!(input["Code"]["ImageUri"], rig.intent.image);
                assert_eq!(input["Role"], "arn:aws:iam::111122223333:role/worker");
                assert_eq!(input["VpcConfig"]["SubnetIds"], json!([rig.intent.subnet]));
                assert_eq!(input["Tags"]["arca:op"], external);
                assert_eq!(input["Tags"]["arca:fence"], "1-1");
                assert_eq!(
                    get("PutFunctionConcurrency")["ReservedConcurrentExecutions"],
                    2
                );
            }
            "fargate_spot" => {
                let task = get("RegisterTaskDefinition");
                let service = get("CreateService");
                assert_eq!(service["desiredCount"], 0);
                assert_eq!(
                    service["capacityProviderStrategy"][0]["capacityProvider"],
                    "FARGATE_SPOT"
                );
                assert_eq!(
                    service["networkConfiguration"]["awsvpcConfiguration"]["assignPublicIp"],
                    "DISABLED"
                );
                assert_eq!(service["clientToken"], &external[..36]);
                assert_eq!(task["containerDefinitions"][0]["image"], rig.intent.image);
                assert_eq!(task["tags"], service["tags"]);
            }
            _ => {
                let vm = get("RunInstances");
                assert_eq!(vm["ClientToken"], external);
                assert_eq!(vm["InstanceType"], rig.intent.vm.as_ref().unwrap().machine);
                assert_eq!(vm["NetworkInterface.1.AssociatePublicIpAddress"], "false");
                assert_eq!(vm["NetworkInterface.1.SubnetId"], rig.intent.subnet);
                assert_eq!(vm["TagSpecification.2.ResourceType"], "volume");
                assert_eq!(get("DescribeInstances")["Filter.1.Value.1"], external);
                if kind.starts_with('g') {
                    let reservation = get("CreateCapacityReservation");
                    assert_eq!(reservation["ClientToken"], external);
                    assert_eq!(
                        reservation["TagSpecifications.1.ResourceType"],
                        "capacity-reservation"
                    );
                    assert_eq!(reservation["InstanceMatchCriteria"], "targeted");
                    assert_eq!(reservation["AvailabilityZone"], "us-east-1a");
                    assert_eq!(
                        vm["CapacityReservationSpecification.CapacityReservationTarget.CapacityReservationId"],
                        "cr-12345678"
                    );
                }
            }
        }
    }
}

#[test]
fn native_update_scale_and_release() {
    for kind in ["lambda", "fargate_spot"] {
        let mut rig = Rig::new(kind);
        rig.apply(ProviderProvision, Phase::Committed);
        let Spec::Endpoint(e) = &mut rig.spec else {
            unreachable!()
        };
        e.placement.scale.max = 4;
        if kind == "lambda" {
            e.revision = Digest::of(b"revision");
            rig.intent.image = format!("fixture/worker@sha256:{}", e.revision.to_hex());
        } else {
            rig.intent.desired = 3
        }
        rig.apply(ProviderScale, Phase::Committed);
        rig.apply(ProviderRelease, Phase::Released);
        let state = rig.server.lock().unwrap();
        let cloud = &state.native;
        assert!(cloud.task.is_null() && cloud.service.is_null() && cloud.function.is_null());
        assert!(cloud.calls.iter().any(|(op, v)| if kind == "lambda" {
            op == "UpdateFunctionCode" && v["RevisionId"] == "first"
        } else {
            op == "UpdateService" && v["desiredCount"] == 3
        }));
    }
}

#[test]
fn lambda_timeout_change_blocks_scale_before_writes_and_allows_release() {
    let mut rig = Rig::new("lambda");
    rig.apply(ProviderProvision, Phase::Committed);
    let committed = rig.spec.clone();
    let before = rig.server.lock().unwrap().native.calls.len();
    let Spec::Endpoint(e) = &mut rig.spec else {
        unreachable!()
    };
    e.timeout_ms = 1501;

    // Dispatch without advancing the committed owner on an ambiguous scale.
    let mut scale = rig.prepare(ProviderScale);
    scale.bind(&rig).unwrap();
    assert_eq!(rig.dispatch(&mut scale, true), Ok(Phase::Ambiguous));
    let row = rig.journal.operation(&scale.card.external_op_id).unwrap();
    assert_eq!(row.reserved_micros, 31);
    {
        let state = rig.server.lock().unwrap();
        let cloud = &state.native;
        // Count even requests rejected before the mock could record an operation.
        assert_eq!(state.reads, cloud.calls.len());
        let calls = &cloud.calls[before..];
        assert!(!calls.is_empty() && calls.iter().all(|(op, _)| op == "GetFunction"));
        assert_eq!(cloud.function["Configuration"]["Timeout"], 1);
    }

    rig.spec = committed;
    rig.apply(ProviderRelease, Phase::Released);
    assert!(rig.server.lock().unwrap().native.function.is_null());
}

#[test]
fn lambda_release_requires_typed_absence() {
    for fault in ["coral", "namespace", "other", "no-header"] {
        let mut rig = Rig::new("lambda");
        rig.apply(ProviderProvision, Phase::Committed);
        rig.server.lock().unwrap().fault = fault;
        let absent = matches!(fault, "coral" | "namespace");
        let phase = if absent {
            Phase::Released
        } else {
            Phase::Ambiguous
        };
        let mut step = rig.apply(ProviderRelease, phase);
        let external = &step.card.external_op_id;
        let row = rig.journal.operation(external).unwrap();
        if absent {
            assert_eq!(step.broker.readback(external), Observation::Absent);
            assert_eq!((row.reserved_micros, row.committed_micros), (0, 0));
        } else {
            assert_eq!(step.broker.readback(external), Observation::Unknown);
            assert_eq!(row.reserved_micros, 31);
        }
    }
}

#[test]
fn lambda_capacity_sources_independently_trigger_absence_check() {
    for fault in ["capacity-header", "capacity-message", "capacity-body"] {
        let mut rig = Rig::new("lambda");
        rig.server.lock().unwrap().fault = fault;
        let step = rig.apply(ProviderProvision, Phase::Released);
        let row = rig.journal.operation(&step.card.external_op_id).unwrap();
        assert_eq!((row.reserved_micros, row.committed_micros), (0, 0));
        assert_eq!(
            rig.server.lock().unwrap().native.calls.last().unwrap().0,
            "GetFunction"
        );
    }
}

#[test]
fn readback_rejects_timeout_and_root_volume_drift() {
    for kind in ["lambda", "t4g"] {
        let mut rig = Rig::new(kind);
        let mut step = rig.apply(ProviderProvision, Phase::Committed);
        {
            let mut state = rig.server.lock().unwrap();
            if kind == "lambda" {
                state.native.function["Configuration"]["Timeout"] = json!(2);
            } else {
                state.native.disk["BlockDeviceMapping.1.Ebs.VolumeSize"] = json!("41");
            }
        }
        assert_eq!(
            step.broker.readback(&step.card.external_op_id),
            Observation::Unknown
        );
    }
}

#[test]
fn denied_before_federation() {
    for fault in [
        "nested",
        "kvm",
        "metal",
        "family",
        "arch",
        "stateless",
        "public",
        "subnet",
        "signature",
        "unsigned",
        "tag",
        "digest",
        "substitute",
        "warm",
        "egress",
        "desired",
        "capacity",
        "accelerator",
        "region",
    ] {
        let mut rig = Rig::new(match fault {
            "warm" | "tag" | "subnet" => "lambda",
            "desired" | "egress" | "digest" => "fargate_spot",
            "capacity" | "accelerator" | "region" => "g7e",
            _ => "t4g",
        });
        match fault {
            "nested" => rig.intent.nested = true,
            "kvm" => rig.intent.kvm = true,
            "metal" => rig.intent.vm.as_mut().unwrap().machine = "t4g.metal".into(),
            "family" => rig.intent.vm.as_mut().unwrap().machine = "m8i.large".into(),
            "arch" => {
                if let Spec::Host(h) = &mut rig.spec {
                    h.architecture = id("x86_64")
                }
            }
            "stateless" => rig.intent.vm.as_mut().unwrap().persistent_state = false,
            "public" => rig.intent.public_ip = true,
            "subnet" => rig.intent.subnet.clear(),
            "warm" => {
                if let Spec::Endpoint(e) = &mut rig.spec {
                    e.placement.scale.min = 1
                }
            }
            "egress" => {
                if let Spec::Endpoint(e) = &mut rig.spec {
                    e.private_egress = false
                }
            }
            "desired" => rig.intent.desired = 3,
            "capacity" => rig.intent.vm.as_mut().unwrap().capacity = None,
            "accelerator" => {
                rig.intent
                    .vm
                    .as_mut()
                    .unwrap()
                    .capacity
                    .as_mut()
                    .unwrap()
                    .accelerator = "nvidia-l4".into()
            }
            "region" => rig.intent.vm.as_mut().unwrap().zone = "us-west-2a".into(),
            "tag" => rig.intent.image = "fixture/worker:latest".into(),
            "digest" => {
                rig.intent.image =
                    format!("fixture/worker@sha256:{}", Digest::of(b"other").to_hex())
            }
            _ => (),
        }
        let mut step = rig.prepare(ProviderProvision);
        let mut sig = rig.signer.sign(&rig.intent.attestation().unwrap().0);
        match fault {
            "signature" => sig[0] ^= 1,
            "unsigned" => sig = [0; 64],
            "substitute" => rig.intent.subnet = "subnet-87654321".into(),
            _ => (),
        }
        assert_eq!(
            step.broker
                .bind(&step.card.args, &step.policy, rig.intent.clone(), &sig),
            Err(Error::Denied),
            "{fault}"
        );
        assert_eq!(rig.dispatch(&mut step, true), Err(Error::Denied));
        assert_eq!(rig.server.lock().unwrap().requests, 0);
    }
}

#[test]
fn rejected_identity_configuration_never_reaches_jwks() {
    for (pointer, value) in [
        (
            "/federation/lifecycle/role_arn",
            json!("arn:aws:iam::444455556666:role/reader"),
        ),
        ("/federation/runtime/subject", json!("scanner")),
        ("/federation/runtime/audience", json!("control")),
        (
            "/federation/runtime/role_arn",
            json!("arn:aws:iam::111122223333:role/reader"),
        ),
        ("/federation/role", json!("runtime")),
        ("/region", json!("us-west-1")),
        ("/purpose", json!("AWS_ACCESS_KEY_ID")),
    ] {
        let mut rig = Rig::new("t4g");
        rig.prepare(ProviderProvision);
        *rig.config.pointer_mut(pointer).unwrap() = value;
        std::fs::write(rig.work.join("aws.json"), rig.config.to_string()).unwrap();
        assert!(matches!(
            AwsLifecycleBroker::new(&rig.work, rig.signer.public()),
            Err(Error::Denied)
        ));
        assert_eq!(rig.server.lock().unwrap().requests, 0);
    }
}

#[test]
fn timeout_recovers_after_restart_only_on_verified_readback() {
    let mut rig = Rig::new("g7e");
    rig.server.lock().unwrap().fault = "timeout";
    let mut step = rig.prepare(ProviderProvision);
    let external = step.bind(&rig).unwrap();
    assert_eq!(rig.dispatch(&mut step, false), Err(Error::Denied));
    assert_eq!(rig.server.lock().unwrap().requests, 0);
    assert_eq!(rig.dispatch(&mut step, true), Ok(Phase::Ambiguous));
    assert_eq!(rig.dispatch(&mut step, true), Err(Error::Conflict));
    let count = rig.server.lock().unwrap().requests;
    assert_eq!(rig.reconcile(&mut step, TICK - 1).phase, Phase::Ambiguous);
    assert_eq!(rig.server.lock().unwrap().requests, count);
    step.broker = AwsLifecycleBroker::new(&rig.work, rig.signer.public()).unwrap();
    step.bind(&rig).unwrap();
    for (i, fault) in [
        "arca:attestation",
        "arca:op",
        "arca:fence",
        "image",
        "public",
        "partial",
        "unavailable",
    ]
    .into_iter()
    .enumerate()
    {
        rig.server.lock().unwrap().fault = fault;
        let row = rig.reconcile(&mut step, (i as u64 + 1) * TICK);
        assert_eq!(row.phase, Phase::Ambiguous, "{fault}");
        assert_eq!(row.reserved_micros, 31);
        assert!(row.receipt_digest.is_none());
    }
    rig.server.lock().unwrap().fault = "";
    let row = rig.reconcile(&mut step, 8 * TICK);
    assert_eq!(row.phase, Phase::Committed);
    assert_eq!(row.committed_micros, 31);
    assert_eq!(
        step.broker.readback(&external),
        Observation::Confirmed(row.receipt_digest.unwrap())
    );
    let state = rig.server.lock().unwrap();
    assert_eq!(
        state
            .native
            .calls
            .iter()
            .filter(|c| c.0 == "RunInstances")
            .count(),
        1
    );
    assert!(!state.native.leaked);
}

#[test]
fn lost_function_create_and_tampered_readback() {
    let mut rig = Rig::new("lambda");
    rig.server.lock().unwrap().fault = "timeout";
    let mut step = rig.apply(ProviderProvision, Phase::Ambiguous);
    let good = rig.server.lock().unwrap().native.function.clone();
    for pointer in [
        "/Tags/arca:attestation",
        "/Tags/arca:fence",
        "/Code/ResolvedImageUri",
        "/Configuration/Role",
    ] {
        let mut bad = good.clone();
        *bad.pointer_mut(pointer).unwrap() = json!(mock::CANARY);
        rig.server.lock().unwrap().native.function = bad;
        assert_eq!(
            step.broker.readback(&step.card.external_op_id),
            Observation::Unknown
        );
    }
    rig.server.lock().unwrap().native.function = good;
    assert_eq!(rig.reconcile(&mut step, TICK).phase, Phase::Committed);
    assert_eq!(
        rig.server
            .lock()
            .unwrap()
            .native
            .calls
            .iter()
            .filter(|c| c.0 == "CreateFunction")
            .count(),
        1
    );
}

#[test]
fn no_stock_releases_hold_only_after_independent_absence() {
    for (kind, code) in [
        ("c7g", "InsufficientInstanceCapacity"),
        ("g6", "InsufficientCapacity"),
        ("g6e", "CapacityLimitExceeded"),
    ] {
        let mut rig = Rig::new(kind);
        rig.server.lock().unwrap().fault = code;
        let mut step = rig.apply(
            ProviderProvision,
            if kind == "c7g" {
                Phase::Released
            } else {
                Phase::Releasing
            },
        );
        let row = rig.reconcile(&mut step, TICK);
        assert_eq!(row.phase, Phase::Released);
        assert_eq!((row.reserved_micros, row.committed_micros), (0, 0));
        assert!(rig.server.lock().unwrap().native.reservation.is_null());
    }
}

#[test]
fn residuals_hold_budget_and_retry_until_absent() {
    let mut rig = Rig::new("g7e");
    rig.apply(ProviderProvision, Phase::Committed);
    rig.server.lock().unwrap().fault = "linger";
    let mut step = rig.apply(ProviderRelease, Phase::Releasing);
    let external = &step.card.external_op_id;
    let row = rig.journal.operation(external).unwrap();
    assert!(row.residual_disk && !row.residual_reservation);
    assert_eq!(row.reserved_micros, 31);
    rig.server.lock().unwrap().fault = "unavailable";
    assert_eq!(rig.reconcile(&mut step, TICK).phase, Phase::Releasing);
    rig.server.lock().unwrap().fault = "";
    assert_eq!(rig.reconcile(&mut step, 2 * TICK).phase, Phase::Releasing);
    rig.server.lock().unwrap().fault = "linger";
    let row = rig.reconcile(&mut step, 3 * TICK);
    assert!(row.residual_reservation);
    assert_eq!(row.reserved_micros, 31);
    rig.server.lock().unwrap().fault = "";
    assert_eq!(rig.reconcile(&mut step, 4 * TICK).phase, Phase::Releasing);
    let row = rig.reconcile(&mut step, 5 * TICK);
    assert_eq!(row.phase, Phase::Released);
    assert!(!row.residual_disk && !row.residual_reservation);
    assert_eq!(row.reserved_micros, 0);
    let state = rig.server.lock().unwrap();
    for op in ["DeleteVolume", "CancelCapacityReservation"] {
        let calls: Vec<_> = state.native.calls.iter().filter(|c| c.0 == op).collect();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0], calls[1]);
    }
}

#[test]
fn binding_release_does_not_arm_cleanup() {
    let mut rig = Rig::new("g6");
    rig.apply(ProviderProvision, Phase::Committed);
    let mut step = rig.prepare(ProviderRelease);
    let external = step.bind(&rig).unwrap();
    rig.server.lock().unwrap().native.instance = json!(null);
    assert_eq!(step.broker.readback(&external), Observation::ResidualDisk);
    rig.server.lock().unwrap().native.disk = json!(null);
    assert_eq!(
        step.broker.readback(&external),
        Observation::ResidualReservation
    );
    assert!(
        !rig.server
            .lock()
            .unwrap()
            .native
            .calls
            .iter()
            .any(|c| matches!(
                c.0.as_str(),
                "TerminateInstances" | "DeleteVolume" | "CancelCapacityReservation"
            ))
    );
}

#[test]
fn errors_and_journal_never_expose_secrets() {
    let mut rig = Rig::new("lambda");
    rig.server.lock().unwrap().fault = "deny";
    let mut step = rig.apply(ProviderProvision, Phase::Ambiguous);
    rig.server.lock().unwrap().fault = "sts";
    let row = rig.reconcile(&mut step, TICK);
    assert_eq!(row.phase, Phase::Ambiguous);
    assert!(row.receipt_digest.is_none());
    let state = rig.server.lock().unwrap();
    for marker in [mock::CANARY, &state.jwt, "AWS4-HMAC-SHA256", "Signature="] {
        assert!(!format!("{row:?}").contains(marker));
        for path in ["db", "db-wal"] {
            let bytes = std::fs::read(rig.work.join(path)).unwrap();
            assert!(!bytes.windows(marker.len()).any(|w| w == marker.as_bytes()));
        }
    }
}

#[test]
fn takeover_fence_is_independent_of_release_lease() {
    let mut rig = Rig::with_takeover("fargate_spot", true);
    rig.apply(ProviderProvision, Phase::Committed);
    assert_eq!(rig.lease.fence(), (2, 2));
    let mut stale = Rig::new("fargate_spot");
    stale.intent.previous = rig.intent.previous.clone();
    assert_eq!(
        stale.prepare(ProviderScale).bind(&stale),
        Err(Error::Denied)
    );
    assert_eq!(stale.server.lock().unwrap().requests, 0);
    rig.apply(ProviderRelease, Phase::Released);
    assert_eq!(rig.lease.fence(), (1, 1));
}

#[test]
fn lost_spot_update_requires_private_service_and_attested_definition() {
    let mut rig = Rig::new("fargate_spot");
    rig.apply(ProviderProvision, Phase::Committed);
    rig.intent.desired = 1;
    rig.server.lock().unwrap().fault = "timeout";
    let mut step = rig.apply(ProviderScale, Phase::Ambiguous);
    let task = rig.server.lock().unwrap().native.task.clone();
    let service = rig.server.lock().unwrap().native.service.clone();
    for pointer in [
        "/taskDefinition/containerDefinitions/0/image",
        "/tags/0/value",
    ] {
        let mut bad = task.clone();
        *bad.pointer_mut(pointer).unwrap() = json!(mock::CANARY);
        rig.server.lock().unwrap().native.task = bad;
        assert_eq!(
            step.broker.readback(&step.card.external_op_id),
            Observation::Unknown
        );
    }
    rig.server.lock().unwrap().native.task = task;
    rig.server.lock().unwrap().native.service["networkConfiguration"]["awsvpcConfiguration"]["assignPublicIp"] =
        json!("ENABLED");
    assert_eq!(
        step.broker.readback(&step.card.external_op_id),
        Observation::Unknown
    );
    rig.server.lock().unwrap().native.service = service;
    assert_eq!(rig.reconcile(&mut step, TICK).phase, Phase::Committed);
    assert_eq!(
        rig.server
            .lock()
            .unwrap()
            .native
            .calls
            .iter()
            .filter(|c| c.0 == "UpdateService")
            .count(),
        1
    );
}

#[test]
fn release_never_deletes_on_mismatched_identity_or_arms_later_cleanup() {
    let mut rig = Rig::new("c8g");
    rig.apply(ProviderProvision, Phase::Committed);
    rig.server.lock().unwrap().fault = "arca:fence";
    let mut release = rig.apply(ProviderRelease, Phase::Ambiguous);
    {
        let mut state = rig.server.lock().unwrap();
        state.fault = "";
        state.native.instance = json!(null);
    }
    let row = rig.reconcile(&mut release, TICK);
    assert!(row.residual_disk);
    assert!(
        !rig.server
            .lock()
            .unwrap()
            .native
            .calls
            .iter()
            .any(|c| matches!(c.0.as_str(), "TerminateInstances" | "DeleteVolume"))
    );
}
