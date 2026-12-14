#![forbid(unsafe_code)]
#[path = "support/journal.rs"]
mod journal;
#[path = "support/mock.rs"]
mod mock;
#[path = "../../arca-approval/tests/common/webauthn.rs"]
mod webauthn;
use arca_approval::ArcaAction::*;
use arca_provider::{journal::Phase, wire::Spec};
use journal::Rig;

#[test]
fn native_requests() {
    for kind in ["run-cpu", "run-gpu", "e2", "c4a", "regional-gpu"] {
        let mut rig = Rig::new(kind);
        let step = rig.apply(ProviderProvision, Phase::Committed);
        let state = rig.server.lock().unwrap();
        let (method, url, body) = state.writes.last().unwrap();
        assert_eq!(method, "POST");
        assert_eq!(
            body["labels"]["arca-op"],
            step.card.external_op_id.to_hex()[..48]
        );
        assert_eq!(body["labels"]["arca-fence"], "1-1");
        assert!(!state.leaked && !body.to_string().contains(mock::CANARY));
        if let Some(vm) = &rig.intent.vm {
            assert_eq!(
                url.path(),
                "/compute/v1/projects/sample/zones/test-1-a/instances"
            );
            assert_eq!(
                url.query()
                    .unwrap()
                    .strip_prefix("requestId=")
                    .unwrap()
                    .len(),
                36
            );
            assert_eq!(
                body["machineType"],
                format!("zones/test-1-a/machineTypes/{}", vm.machine)
            );
            assert_eq!(body["networkInterfaces"][0]["stackType"], "IPV4_ONLY");
            assert_eq!(body["disks"][0]["autoDelete"], false);
            assert!(!body.to_string().contains("accessConfigs"));
            assert!(!body.to_string().contains("enableNestedVirtualization"));
            assert_eq!(
                body["disks"][0]["initializeParams"]["labels"],
                body["labels"]
            );
            assert_eq!(
                body["disks"][0]["initializeParams"]["diskType"],
                if kind == "e2" {
                    "zones/test-1-a/diskTypes/pd-balanced"
                } else {
                    "zones/test-1-a/diskTypes/hyperdisk-balanced"
                }
            );
            assert_eq!(body["metadata"]["items"][0]["value"], rig.intent.image);
            if vm.capacity.is_some() {
                let (_, url, reservation) = &state.writes[0];
                assert!(url.path().ends_with("/reservations"));
                assert!(
                    reservation["description"]
                        .as_str()
                        .unwrap()
                        .contains(&step.card.external_op_id.to_hex())
                );
                assert_eq!(
                    body["reservationAffinity"]["values"][0],
                    reservation["name"]
                );
                let properties = &reservation["specificReservation"]["instanceProperties"];
                assert_eq!(properties["machineType"], vm.machine);
                assert!(properties.get("guestAccelerators").is_none());
                assert!(body.get("guestAccelerators").is_none());
                assert_eq!(body["scheduling"]["onHostMaintenance"], "TERMINATE");
            }
        } else {
            assert_eq!(url.path(), "/v2/projects/sample/locations/test-1/services");
            assert_eq!(body["ingress"], "INGRESS_TRAFFIC_INTERNAL_ONLY");
            let t = &body["template"];
            assert_eq!(t["containers"][0]["image"], rig.intent.image);
            assert_eq!(t["scaling"]["minInstanceCount"], 0);
            assert_eq!(t["scaling"]["maxInstanceCount"], 2);
            assert_eq!(t["vpcAccess"]["egress"], "ALL_TRAFFIC");
            assert_eq!(t["labels"], body["labels"]);
            if kind == "run-gpu" {
                assert_eq!(t["nodeSelector"]["accelerator"], "nvidia-rtx-pro-6000");
                assert_eq!(
                    t["containers"][0]["resources"]["limits"]["nvidia.com/gpu"],
                    "1"
                );
            }
        }
    }
}

use arca_provider::{
    broker::{EffectBroker, Observation},
    journal::Error,
    reconcile::RECONCILE_INTERVAL_MS as TICK,
    wire::Digest,
};
use arca_provider_gcp::lifecycle::GcpLifecycleBroker;
use serde_json::json;

#[test]
fn scale_and_release_follow_the_same_service_and_latest_fence() {
    for kind in ["run-cpu", "run-gpu"] {
        let mut rig = Rig::new(kind);
        rig.apply(ProviderProvision, Phase::Committed);
        let Spec::Endpoint(endpoint) = &mut rig.spec else {
            unreachable!()
        };
        endpoint.placement.scale.max = 4;
        let scaled = rig.apply(ProviderScale, Phase::Committed);
        rig.apply(ProviderRelease, Phase::Released);
        let state = rig.server.lock().unwrap();
        assert!(state.resources.is_empty());
        let [create, patch, delete] = state.writes.as_slice() else {
            panic!("unexpected writes")
        };
        assert_eq!(patch.0, "PATCH");
        assert_eq!(
            patch.2["template"]["scaling"],
            json!({"minInstanceCount":0,"maxInstanceCount":4})
        );
        assert_eq!(
            patch.2["labels"]["arca-op"],
            scaled.card.external_op_id.to_hex()[..48]
        );
        assert_eq!(delete.0, "DELETE");
        assert_eq!(delete.1.path(), patch.1.path());
        assert!(
            delete.1.path().ends_with(
                create
                    .1
                    .query()
                    .unwrap()
                    .strip_prefix("serviceId=")
                    .unwrap()
            )
        );
    }
}

#[test]
fn release_uses_a_fresh_inventory_fence_after_takeover() {
    let mut rig = Rig::with_takeover("run-cpu", true);
    rig.apply(ProviderProvision, Phase::Committed);
    assert_eq!(rig.intent.previous.as_ref().unwrap().fence, (2, 2));

    let mut stale = Rig::new("run-cpu");
    stale.intent.previous = rig.intent.previous.clone();
    assert_eq!(stale.lease.fence(), (1, 1));
    assert_eq!(
        stale.prepare(ProviderScale).bind(&stale),
        Err(Error::Denied)
    );
    assert_eq!(stale.server.lock().unwrap().requests, 0);

    rig.apply(ProviderRelease, Phase::Released);
    assert_eq!(rig.lease.fence(), (1, 1));
    let state = rig.server.lock().unwrap();
    assert_eq!(state.writes[0].2["labels"]["arca-fence"], "2-2");
    assert_eq!(state.writes[1].0, "DELETE");
    assert!(state.resources.is_empty());
}

#[test]
fn release_rejects_an_incomplete_owner_fence() {
    for fence in [(0, 1), (1, 0)] {
        let mut rig = Rig::new("run-cpu");
        rig.apply(ProviderProvision, Phase::Committed);
        rig.intent.previous.as_mut().unwrap().fence = fence;
        assert_eq!(rig.prepare(ProviderRelease).bind(&rig), Err(Error::Denied));
    }
}

#[test]
fn unsuitable_profiles_and_substitutions_fail_before_federation() {
    for fault in [
        "nested",
        "kvm",
        "metal",
        "bare",
        "cpu",
        "arch",
        "public",
        "stateless",
        "tag",
        "digest",
        "unsigned",
        "substitute",
        "signature",
        "region",
        "capacity",
        "gpu",
        "warm",
        "egress",
    ] {
        let mut rig = Rig::new(match fault {
            "capacity" | "region" => "regional-gpu",
            "gpu" | "warm" | "egress" => "run-gpu",
            _ => "e2",
        });
        match fault {
            "nested" => rig.intent.nested = true,
            "kvm" => rig.intent.kvm = true,
            "metal" | "bare" | "cpu" => {
                rig.intent.vm.as_mut().unwrap().machine = match fault {
                    "metal" => "e2-standard-2.metal",
                    "bare" => "c4-standard-192-metal",
                    _ => "n2-standard-2",
                }
                .into()
            }
            "arch" => {
                if let Spec::Host(h) = &mut rig.spec {
                    h.architecture = journal::id("aarch64")
                }
            }
            "public" => rig.intent.public_ip = true,
            "stateless" => rig.intent.vm.as_mut().unwrap().persistent_state = false,
            "tag" => rig.intent.image = "fixture/worker:latest".into(),
            "digest" => {
                rig.intent.image = format!(
                    "fixture/worker@sha256:{}",
                    Digest::of(b"different").to_hex()
                )
            }
            "region" => rig.intent.vm.as_mut().unwrap().zone = "other-a".into(),
            "capacity" => rig.intent.vm.as_mut().unwrap().capacity = None,
            "gpu" | "warm" | "egress" => {
                if let Spec::Endpoint(e) = &mut rig.spec {
                    match fault {
                        "warm" => e.placement.scale.min = 1,
                        "gpu" => e.accelerator = Some(journal::id("unsupported")),
                        _ => e.private_egress = false,
                    }
                }
            }
            _ => (),
        }
        let mut step = rig.prepare(ProviderProvision);
        let mut signature = rig.signer.sign(&rig.intent.attestation().unwrap().0);
        match fault {
            "unsigned" => signature = [0; 64],
            "signature" => signature[0] ^= 1,
            "substitute" => rig.intent.subnet = "other".into(),
            _ => (),
        }
        assert_eq!(
            step.broker.bind(
                &step.card.args,
                &step.policy,
                rig.intent.clone(),
                &signature
            ),
            Err(Error::Denied),
            "{fault}"
        );
        assert_eq!(rig.dispatch(&mut step, true), Err(Error::Denied));
        assert_eq!(rig.server.lock().unwrap().requests, 0, "{fault}");
    }
}

#[test]
fn authorization_and_diagnostics_are_confined_to_their_channel() {
    let mut rig = Rig::new("run-cpu");
    let mut step = rig.prepare(ProviderProvision);
    let external = step.bind(&rig).unwrap();
    assert_eq!(rig.dispatch(&mut step, false), Err(Error::Denied));
    assert_eq!(rig.server.lock().unwrap().requests, 0);
    rig.server.lock().unwrap().fault = "conflict";
    assert_eq!(rig.dispatch(&mut step, true), Ok(Phase::Ambiguous));
    assert_eq!(rig.dispatch(&mut step, true), Err(Error::Conflict));
    rig.server.lock().unwrap().fault = "unavailable";
    let row = rig.reconcile(&mut step, TICK);
    assert_eq!(row.phase, Phase::Ambiguous);
    assert_eq!(row.reserved_micros, 31);
    assert!(row.receipt_digest.is_none());
    assert_eq!(step.broker.readback(&external), Observation::Unknown);
    assert!(!format!("{row:?}").contains(mock::CANARY));
    let state = rig.server.lock().unwrap();
    assert!(!state.leaked);
    assert_eq!(state.writes.len(), 1);
    for path in ["db", "db-wal"] {
        let bytes = std::fs::read(rig.work.join(path)).unwrap();
        assert!(
            !bytes
                .windows(mock::CANARY.len())
                .any(|b| b == mock::CANARY.as_bytes())
        );
    }
}

#[test]
fn timed_out_insert_recovers_after_restart_only_from_matching_readback() {
    let mut rig = Rig::new("run-gpu");
    rig.server.lock().unwrap().fault = "timeout";
    let mut step = rig.prepare(ProviderProvision);
    let external = step.bind(&rig).unwrap();
    assert_eq!(rig.dispatch(&mut step, true), Ok(Phase::Ambiguous));
    let requests = rig.server.lock().unwrap().requests;
    assert_eq!(rig.reconcile(&mut step, TICK - 1).phase, Phase::Ambiguous);
    assert_eq!(requests, rig.server.lock().unwrap().requests);
    step.broker = GcpLifecycleBroker::new(&rig.work, rig.signer.public()).unwrap();
    step.bind(&rig).unwrap();
    let good = rig
        .server
        .lock()
        .unwrap()
        .resources
        .values()
        .next()
        .unwrap()
        .clone();
    for (n, pointer) in [
        "/template/annotations/arca-attestation",
        "/template/containers/0/image",
        "/labels/arca-op",
        "/labels/arca-fence",
    ]
    .into_iter()
    .enumerate()
    {
        let mut bad = good.clone();
        *bad.pointer_mut(pointer).unwrap() = json!(mock::CANARY);
        *rig.server
            .lock()
            .unwrap()
            .resources
            .values_mut()
            .next()
            .unwrap() = bad;
        let row = rig.reconcile(&mut step, (n as u64 + 1) * TICK);
        assert_eq!(row.phase, Phase::Ambiguous);
        assert!(row.receipt_digest.is_none());
    }
    *rig.server
        .lock()
        .unwrap()
        .resources
        .values_mut()
        .next()
        .unwrap() = good;
    let row = rig.reconcile(&mut step, 5 * TICK);
    assert_eq!(row.phase, Phase::Committed);
    assert_eq!(row.committed_micros, 31);
    assert_eq!(
        step.broker.readback(&external),
        Observation::Confirmed(row.receipt_digest.unwrap())
    );
    assert_eq!(rig.server.lock().unwrap().writes.len(), 1);
}

#[test]
fn exhausted_stock_releases_budget_only_after_absence() {
    for kind in ["e2", "regional-gpu"] {
        let mut rig = Rig::new(kind);
        rig.server.lock().unwrap().fault = "stock";
        let mut step = rig.apply(
            ProviderProvision,
            if kind == "e2" {
                Phase::Released
            } else {
                Phase::Releasing
            },
        );
        let row = rig.reconcile(&mut step, TICK);
        assert_eq!(row.phase, Phase::Released);
        assert_eq!((row.reserved_micros, row.committed_micros), (0, 0));
        assert!(rig.server.lock().unwrap().resources.is_empty());
    }
}

#[test]
fn cleanup_holds_budget_and_retries_each_owned_residual_with_stable_request_ids() {
    let mut rig = Rig::new("regional-gpu");
    rig.apply(ProviderProvision, Phase::Committed);
    rig.server.lock().unwrap().fault = "linger";
    let mut step = rig.apply(ProviderRelease, Phase::Releasing);
    let row = rig.journal.operation(&step.card.external_op_id).unwrap();
    assert!(row.residual_disk && !row.residual_reservation);
    assert_eq!(row.reserved_micros, 31);
    rig.server.lock().unwrap().fault = "unavailable";
    assert_eq!(rig.reconcile(&mut step, TICK).phase, Phase::Releasing);
    rig.server.lock().unwrap().fault = "";
    assert!(rig.reconcile(&mut step, 2 * TICK).residual_disk);
    let row = rig.reconcile(&mut step, 3 * TICK);
    assert!(row.residual_reservation);
    assert_eq!(row.phase, Phase::Releasing);
    assert_eq!(row.reserved_micros, 31);
    let row = rig.reconcile(&mut step, 4 * TICK);
    assert_eq!(row.phase, Phase::Released);
    assert_eq!(row.reserved_micros, 0);
    assert!(!row.residual_disk && !row.residual_reservation);
    let state = rig.server.lock().unwrap();
    assert!(state.resources.is_empty());
    let deletes: Vec<_> = state
        .writes
        .iter()
        .filter(|w| w.0 == "DELETE")
        .map(|w| &w.1)
        .collect();
    assert_eq!(deletes.len(), 4);
    assert!(deletes[0].path().contains("/instances/"));
    assert!(deletes[1].path().contains("/disks/"));
    assert_eq!(deletes[1], deletes[2]);
    assert!(deletes[3].path().contains("/reservations/"));
}

#[test]
fn release_cannot_delete_a_foreign_resource_or_adopt_a_tampered_image() {
    let mut rig = Rig::new("e2");
    let mut created = rig.apply(ProviderProvision, Phase::Committed);
    {
        let mut state = rig.server.lock().unwrap();
        let (_, vm) = state
            .resources
            .iter_mut()
            .find(|(path, _)| path.contains("/instances/"))
            .unwrap();
        vm["metadata"]["items"][0]["value"] = json!("different");
    }
    assert_eq!(
        created.broker.readback(&created.card.external_op_id),
        Observation::Unknown
    );
    rig.apply(ProviderRelease, Phase::Ambiguous);
    assert_eq!(rig.server.lock().unwrap().writes.len(), 1);
}

#[test]
fn restored_card_cannot_initiate_cleanup_and_foreign_disks_are_never_deleted() {
    let mut rig = Rig::new("e2");
    rig.apply(ProviderProvision, Phase::Committed);
    let mut step = rig.prepare(ProviderRelease);
    let external = step.bind(&rig).unwrap();
    rig.server
        .lock()
        .unwrap()
        .resources
        .retain(|path, _| path.contains("/disks/"));
    assert_eq!(step.broker.readback(&external), Observation::ResidualDisk);
    {
        let mut state = rig.server.lock().unwrap();
        assert_eq!(state.writes.len(), 1);
        let disk = state.resources.values_mut().next().unwrap();
        disk["labels"]["arca-fence"] = json!("2-2");
    }
    assert_eq!(rig.dispatch(&mut step, true), Ok(Phase::Ambiguous));
    assert_eq!(rig.server.lock().unwrap().writes.len(), 1);
}

#[test]
fn private_accelerator_families_match_their_reserved_capacity() {
    for (machine, gpu, count, disk) in [
        ("g2-standard-4", "nvidia-l4", 1, "pd-balanced"),
        ("g2-standard-48", "nvidia-l4", 4, "pd-balanced"),
        ("a2-highgpu-1g", "nvidia-tesla-a100", 1, "pd-balanced"),
        ("a3-highgpu-8g", "nvidia-h100-80gb", 8, "hyperdisk-balanced"),
    ] {
        let mut rig = Rig::new("regional-gpu");
        let vm = rig.intent.vm.as_mut().unwrap();
        vm.machine = machine.into();
        let cap = vm.capacity.as_mut().unwrap();
        cap.accelerator = gpu.into();
        cap.count = count;
        let Spec::Endpoint(e) = &mut rig.spec else {
            unreachable!()
        };
        e.accelerator = Some(journal::id(gpu));
        let mut created = rig.apply(ProviderProvision, Phase::Committed);
        let mut state = rig.server.lock().unwrap();
        let properties = &state.writes[0].2["specificReservation"]["instanceProperties"];
        assert_eq!(properties["machineType"], machine);
        assert!(properties.get("guestAccelerators").is_none());
        let instance = &state.writes[1].2;
        assert!(instance.get("guestAccelerators").is_none());
        assert_eq!(instance["scheduling"]["onHostMaintenance"], "TERMINATE");
        assert_eq!(
            instance["disks"][0]["initializeParams"]["diskType"],
            format!("zones/test-1-a/diskTypes/{disk}")
        );
        let path = format!(
            "{}/{}",
            state.writes[1].1.path(),
            instance["name"].as_str().unwrap()
        );
        let row = state.resources.get_mut(&path).unwrap();
        assert_eq!(row["guestAccelerators"][0]["acceleratorCount"], count);
        row["guestAccelerators"][0]["acceleratorCount"] = json!(count + 1);
        drop(state);
        assert_eq!(
            created.broker.readback(&created.card.external_op_id),
            Observation::Unknown
        );
    }
}

#[test]
fn exhausted_scale_leaves_the_approved_service_untouched() {
    let mut rig = Rig::new("run-gpu");
    rig.apply(ProviderProvision, Phase::Committed);
    let before = rig.server.lock().unwrap().resources.clone();
    rig.server.lock().unwrap().fault = "stock";
    let Spec::Endpoint(e) = &mut rig.spec else {
        unreachable!()
    };
    e.placement.scale.max = 4;
    let step = rig.apply(ProviderScale, Phase::Released);
    let row = rig.journal.operation(&step.card.external_op_id).unwrap();
    assert_eq!((row.reserved_micros, row.committed_micros), (0, 0));
    assert_eq!(rig.server.lock().unwrap().resources, before);
}
