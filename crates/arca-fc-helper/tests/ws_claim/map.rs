//! `ws-map`: the claim before the map, the token's one mapping pinned and bound, and every way a map is refused or
//! settled. These look only at the map's answer, the claim file and the fake kernel.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::sync::mpsc;
use std::time::Duration;

use arca_fc_helper::ws_claim::ws_map;
use serde_json::{Value, json};

use crate::lab::{
    FakeRbd, Lab, MapEnd, UNRELATED, boot_n, id_of, image, image_of, other_id, svc_id,
    wait_for_a_waiter,
};

#[test]
fn a_map_binds_the_one_mapping_that_holds_its_token_and_answers_no_token() {
    let lab = Lab::new();
    let svc = svc_id();
    let mine = image(&svc);
    // An unrelated mapping at 0: the map's own lands at 1. The image lacks its exclusive lock.
    lab.rbd.add(UNRELATED, None, false);
    let id = format!("{:012x}", 0x0c0f_fee2_u64);
    lab.rbd
        .world()
        .images
        .insert(mine.clone(), (id.clone(), false));
    let answer = lab.map(&svc);
    assert_eq!(
        answer,
        Ok(
            json!({ "device": "/dev/rbd1", "diskseq": 2, "image": mine, "imageId": id, "generation": 1 })
        )
    );
    assert_eq!(
        lab.rbd.calls(),
        [
            format!("info {mine}"),
            format!("enable {mine}"),
            format!("info {mine}"),
            format!("map {mine}"),
            "pin 1".to_string(),
        ]
    );
    let token = lab.token(&svc);
    assert_eq!(
        lab.claim(&svc),
        Some(json!({
            "svc": svc, "generation": 1, "image": mine, "imageId": id, "boot": boot_n(1),
            "mapToken": token, "device": 1, "diskseq": 2, "removing": null, "fence": null,
        }))
    );
    assert!(!answer.expect("map").to_string().contains(&token));
    for (path, mode) in [
        (lab.state_dir(), 0o700),
        (lab.claims(), 0o700),
        (lab.state_dir().join("ws.lock"), 0o600),
        (lab.claim_path(&svc), 0o600),
    ] {
        let meta = fs::symlink_metadata(&path).expect("there");
        assert_eq!(meta.mode() & 0o777, mode, "{}", path.display());
    }
    let files: Vec<_> = fs::read_dir(lab.claims())
        .expect("claims")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("name")
        })
        .collect();
    assert_eq!(files, [format!("{svc}.json")]);
    // A live claim is the map's: a second map, of this incarnation or another, is refused before any rbd step.
    let calls = lab.rbd.calls().len();
    assert!(lab.map(&svc).is_err_and(|why| why.contains("live claim")));
    let other = ws_map(&lab.host(), &svc, 2, "incus", &image_of(&svc, 2));
    assert!(other.is_err_and(|why| why.contains("live claim")));
    assert_eq!(lab.rbd.calls().len(), calls);
    assert_eq!(lab.rbd.removed(), []);
}

#[test]
fn a_map_of_another_workspace_s_volume_takes_no_step() {
    let lab = Lab::new();
    let svc = svc_id();
    for (pool, image) in [
        ("incus", image(&other_id())),
        ("incus", UNRELATED.to_string()),
        ("rbd", image(&svc)),
    ] {
        assert!(
            ws_map(&lab.host(), &svc, 1, pool, &image).is_err(),
            "{pool}/{image}"
        );
    }
    assert_eq!(lab.rbd.calls(), Vec::<String>::new());
    assert!(!lab.state_dir().exists(), "nothing made");
}

#[test]
fn two_maps_of_one_workspace_at_once_have_one_winner() {
    let lab = Lab::new();
    let svc = svc_id();
    let (begun, begun_rx) = mpsc::channel();
    let (go, go_rx) = mpsc::channel();
    lab.rbd.world().gate = Some((begun, go_rx));
    let (first, second, reached, waited) = std::thread::scope(|scope| {
        let first = scope.spawn(|| lab.map(&svc));
        // Not fatal here: the outcomes below are what this test is about.
        let reached = begun_rx.recv_timeout(Duration::from_secs(20)).is_ok();
        let second = scope.spawn(|| ws_map(&lab.host(), &svc, 2, "incus", &image(&svc)));
        let waited = reached && wait_for_a_waiter(&lab.state_dir().join("ws.lock"));
        let _ = go.send(());
        (
            first.join().expect("first"),
            second.join().expect("second"),
            reached,
            waited,
        )
    });
    assert_eq!(
        first.map(|answer| answer["device"].clone()),
        Ok(json!("/dev/rbd0"))
    );
    assert!(second.is_err_and(|why| why.contains("live claim")));
    let maps = lab
        .rbd
        .calls()
        .iter()
        .filter(|call| call.starts_with("map"))
        .count();
    assert_eq!(maps, 1);
    assert_eq!(lab.claim(&svc).expect("claim")["generation"], 1);
    assert!(
        reached && waited,
        "the second map waited on the host lock while the first was in rbd"
    );
}

#[test]
fn a_mapping_after_the_map_that_is_not_the_one_claimed_is_a_hard_anomaly_and_nothing_is_removed() {
    for (case, end, reason) in [
        (
            "the mapping holds no token",
            MapEnd::Untagged,
            "foreign_mapping",
        ),
        ("two mappings hold the token", MapEnd::Twice, "token_twice"),
        (
            "the mapping is read-only",
            MapEnd::ReadOnly,
            "bad_attributes",
        ),
        (
            "a concurrent read-only map of the image",
            MapEnd::Maps,
            "foreign_mapping",
        ),
    ] {
        let lab = Lab::new();
        let svc = svc_id();
        lab.rbd.world().map_end = end;
        if case.starts_with("a concurrent") {
            lab.rbd.world().before_map = Some(Box::new(|rbd: &FakeRbd| {
                rbd.add(&image(&svc_id()), None, true);
            }));
        }
        let refused = lab.map(&svc);
        assert!(
            refused
                .as_ref()
                .is_err_and(|why| why.contains("hard_anomaly")),
            "{case}: {refused:?}"
        );
        let fence = lab.fence(&svc);
        assert_eq!(
            (&fence["kind"], &fence["reason"]),
            (&json!("hard_anomaly"), &json!(reason)),
            "{case}"
        );
        let claim = lab.claim(&svc).expect("claim");
        assert_eq!(
            (&claim["device"], &claim["diskseq"]),
            (&Value::Null, &Value::Null),
            "{case}"
        );
        assert_eq!(lab.rbd.removed(), [], "{case}");
        assert!(lab.rbd.image_at(0).is_some(), "{case}");
        let calls = lab.rbd.calls().len();
        assert!(lab.map(&svc).is_err(), "{case}: a second map");
        assert_eq!(lab.rbd.calls().len(), calls, "{case}: no rbd step");
    }
}

#[test]
fn a_mapping_of_the_workspace_before_the_map_is_a_lasting_hard_anomaly() {
    let svc = svc_id();
    // The image itself, another incarnation of it, its old name with no incarnation: each with no token and no claim.
    for (case, name) in [
        ("the image", image(&svc)),
        ("another incarnation", image_of(&svc, 2)),
        (
            "the old name",
            format!("custom_arcak-t-abcdefgh_ws-{svc}.block"),
        ),
    ] {
        let lab = Lab::new();
        let (id, _) = lab.rbd.add(&name, None, false);
        let refused = lab.map(&svc);
        assert!(
            refused
                .as_ref()
                .is_err_and(|why| why.contains("no claim of the helper")),
            "{case}: {refused:?}"
        );
        assert!(lab.rbd.calls().is_empty(), "{case}: no rbd step");
        let fence = lab.fence(&svc);
        assert_eq!(
            (&fence["kind"], &fence["reason"]),
            (&json!("hard_anomaly"), &json!("claimless_mapping"))
        );
        assert_eq!(fence["seen"]["device"], id, "{case}");
        // It lasts after the mapping is gone.
        lab.rbd.drop_mapping(id);
        assert!(lab.map(&svc).is_err(), "{case}: after it is gone");
        assert_eq!(lab.rbd.removed(), [], "{case}");
    }
    // The image's id mapped under another name (a rename): seen once rbd names the id, before the map.
    let lab = Lab::new();
    let renamed = "custom_arcak-t-abcdefgh_renamed.block";
    let id = id_of(&lab.rbd.world(), renamed);
    lab.rbd.world().images.insert(image(&svc), (id, true));
    lab.rbd.add(renamed, None, false);
    assert!(
        lab.map(&svc)
            .is_err_and(|why| why.contains("no claim of the helper"))
    );
    assert!(!lab.rbd.calls().iter().any(|call| call.starts_with("map")));
    assert_eq!(lab.fence(&svc)["reason"], "claimless_mapping");
}

#[test]
fn a_failed_map_is_settled_by_the_inventory() {
    let svc = svc_id();
    // Nothing mapped: withdrawn, the token kept out of the error.
    let lab = Lab::new();
    lab.rbd.add(UNRELATED, None, false);
    lab.rbd.world().map_end = MapEnd::FailsBefore;
    let refused = lab.map(&svc).expect_err("failed");
    assert!(
        refused.contains("<map token>") && refused.contains("map failed"),
        "{refused}"
    );
    assert_eq!(lab.claim(&svc), None);
    assert_eq!(lab.rbd.image_at(0).as_deref(), Some(UNRELATED));
    // Another mapper maps the image while the map fails: a hard anomaly.
    let lab = Lab::new();
    lab.rbd.world().map_end = MapEnd::FailsBefore;
    lab.rbd.world().before_map = Some(Box::new(|rbd: &FakeRbd| {
        rbd.add(&image(&svc_id()), None, false);
    }));
    assert!(lab.map(&svc).is_err_and(|why| why.contains("hard_anomaly")));
    assert_eq!(lab.fence(&svc)["reason"], "foreign_mapping");
    assert_eq!(lab.rbd.removed(), []);
    // rbd fails after the kernel made the mapping: the map's own, a crash orphan, never bound.
    let lab = Lab::new();
    lab.rbd.world().map_end = MapEnd::FailsAfter;
    assert!(
        lab.map(&svc)
            .is_err_and(|why| why.contains("udev wait failed"))
    );
    let fence = lab.fence(&svc);
    assert_eq!(
        (&fence["kind"], &fence["reason"], &fence["seen"]),
        (
            &json!("crash_orphan"),
            &json!("map_failed_after_add"),
            &json!({ "device": 0, "diskseq": 1 })
        )
    );
    assert_eq!(lab.claim(&svc).expect("claim")["device"], Value::Null);
    assert_eq!(lab.rbd.removed(), []);
}

#[test]
fn a_mapping_that_changes_or_cannot_be_held_while_it_is_bound_is_never_bound() {
    let svc = svc_id();
    for case in ["token", "diskseq", "pin"] {
        let lab = Lab::new();
        match case {
            "token" => {
                lab.rbd.world().during_pin = Some(Box::new(|rbd: &FakeRbd| {
                    let config = rbd.devices.join("0/config_info");
                    fs::write(&config, "192.0.2.1:6789 name=incus incus x -\n").expect("config");
                }));
            }
            "diskseq" => lab.rbd.world().pin_diskseq = Some(99),
            _ => lab.rbd.world().pin_fails = true,
        }
        let reason = if case == "pin" {
            "pin_failed"
        } else {
            "changed_under_pin"
        };
        let refused = lab.map(&svc);
        assert!(
            refused.as_ref().is_err_and(|why| why.contains(reason)),
            "{case}: {refused:?}"
        );
        assert_eq!(
            lab.claim(&svc).expect("claim")["device"],
            Value::Null,
            "{case}"
        );
        assert_eq!(lab.fence(&svc)["kind"], "hard_anomaly", "{case}");
        assert_eq!(lab.rbd.removed(), [], "{case}");
    }
}

#[test]
fn a_map_tells_a_failure_before_its_bound_claim_is_in_place_from_one_after() {
    let svc = svc_id();
    // Its pending claim's folder sync fails: refused before rbd runs.
    let lab = Lab::new();
    lab.rbd.world().claims_sync_fails_after = Some(1);
    assert!(
        lab.map(&svc)
            .is_err_and(|why| why.contains("Input/output error"))
    );
    assert!(
        !lab.rbd.calls().iter().any(|call| call.starts_with("map")),
        "no map after an unsynced claim"
    );
    // The bound claim cannot be staged: the claim on disk stays pending.
    let lab = Lab::new();
    lab.rbd.world().during_pin = Some(Box::new(|rbd: &FakeRbd| {
        let claims = rbd
            .devices
            .ancestors()
            .nth(4)
            .expect("top")
            .join("lib/arca-ws/run");
        fs::create_dir(claims.join(format!(".{}.part", svc_id()))).expect("stage");
    }));
    let refused = lab.map(&svc).expect_err("not staged");
    assert!(refused.contains("stays pending"), "{refused}");
    assert_eq!(lab.claim(&svc).expect("claim")["device"], Value::Null);
    // The bound claim is renamed into place and only its folder sync fails: answered bound all the same.
    let lab = Lab::new();
    lab.rbd.world().claims_sync_fails_after = Some(2);
    let refused = lab.map(&svc).expect_err("not synced");
    assert!(
        refused.contains("renamed into place") && refused.contains("all the same"),
        "{refused}"
    );
    assert_eq!(lab.claim(&svc).expect("claim")["device"], 0);
    // A fence that cannot be recorded durably is an error that says so.
    let lab = Lab::new();
    lab.rbd.world().map_end = MapEnd::Untagged;
    lab.rbd.world().claims_sync_fails_after = Some(2);
    let refused = lab.map(&svc).expect_err("unrecorded");
    assert!(
        refused.contains("could not be recorded durably"),
        "{refused}"
    );
    // Every stage file is the helper's own: a mode the helper never makes is no business of it.
    assert_eq!(
        fs::metadata(lab.claims())
            .expect("claims")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
}
