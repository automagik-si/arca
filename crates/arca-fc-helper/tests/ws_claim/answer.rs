//! `ws-state`, which a volume's deletion is gated on, and `ws-forget`, the operator's repair of a hard fence.

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};

use arca_fc_helper::ws_claim::{Refusal, ws_state};
use serde_json::{Value, json};

use crate::lab::{
    Lab, MapEnd, TENANT, UNRELATED, boot_n, fifo, id_of, image, image_of, incarnation, no_token,
    other_id, svc_id,
};

const ALERT: &str = "possible wrong removal";

/// The keys every `ws-state` answer has, whatever its state.
const KEYS: [&str; 12] = [
    "target",
    "covers",
    "state",
    "image",
    "imageId",
    "generation",
    "boot",
    "bound",
    "removing",
    "fence",
    "handle",
    "mapped",
];

fn complete(answer: &Value, case: &str) {
    for key in KEYS {
        assert!(answer.get(key).is_some(), "{case}: no {key} in {answer}");
    }
    let target = &answer["target"];
    for key in ["svc", "pool", "poolNs", "image"] {
        assert!(target.get(key).is_some(), "{case}: no target {key}");
    }
}

#[test]
fn the_state_answer_names_its_target_and_is_absent_only_on_a_whole_inventory() {
    let lab = Lab::new();
    let svc = svc_id();
    let absent = lab.state(&svc).expect("state");
    assert_eq!(absent["state"], "absent");
    assert_eq!(
        absent["target"],
        json!({ "svc": svc, "pool": "incus", "poolNs": "", "image": image(&svc) })
    );
    assert_eq!(absent["covers"]["pool"], "incus");
    assert_eq!(absent["mapped"], json!([]));
    complete(&absent, "absent");
    // It is not read-only: it took the host lock, making and syncing the state folder.
    assert!(lab.state_dir().join("ws.lock").exists());
    assert!(lab.rbd.syncs().contains(&lab.claims()));
    // A claimless mapping of the workspace, by any tenant's or incarnation's name: an anomaly, recorded once seen.
    let other_tenant = format!("custom_arcak-t-zyxwvuts_ws-{svc}-{}.block", incarnation(5));
    let (id, diskseq) = lab.rbd.add(&other_tenant, None, true);
    let anomaly = lab.state(&svc).expect("state");
    assert_eq!(anomaly["state"], "anomaly");
    complete(&anomaly, "anomaly");
    let image_id = id_of(&lab.rbd.world(), &other_tenant);
    assert_eq!(
        anomaly["mapped"],
        json!([{
            "device": format!("/dev/rbd{id}"), "diskseq": diskseq, "pool": "incus", "poolNs": "",
            "image": other_tenant, "imageId": image_id, "ro": true, "claimed": false,
        }])
    );
    assert_eq!(anomaly["fence"]["reason"], "claimless_mapping");
    // Gone, it is still an anomaly until the operator forgets it.
    lab.rbd.drop_mapping(id);
    assert_eq!(lab.state(&svc).expect("state")["state"], "anomaly");
    assert!(lab.map(&svc).is_err());
    let token = lab.fence_token(&svc);
    assert_eq!(lab.forget(&svc, &token), Ok(json!({ "forgotten": svc })));
    assert_eq!(lab.state(&svc).expect("state")["state"], "absent");
    // A claim of another incarnation is the service's claim: never absent beside it.
    lab.map(&svc).expect("map");
    let other: Value = serde_json::from_str(
        &ws_state(&lab.host(), &svc, "incus", &image_of(&svc, 2)).expect("state"),
    )
    .expect("json");
    assert_eq!(other["state"], "claimed");
    // An inventory that cannot be read whole is an error, never absent.
    let lab = Lab::new();
    lab.rbd.add(UNRELATED, None, false);
    fs::remove_file(lab.rbd.devices.join("0/config_info")).expect("config");
    assert!(lab.state(&svc).is_err());
    fs::remove_dir_all(&lab.rbd.devices).expect("devices");
    fs::write(&lab.rbd.devices, "").expect("not a folder");
    assert!(lab.state(&svc).is_err());
    // Another workspace's volume, the old name, another pool: refused before anything.
    for (pool, name) in [
        ("incus", image(&other_id())),
        ("incus", format!("custom_arcak-t-{TENANT}_ws-{svc}.block")),
        ("rbd", image(&svc)),
    ] {
        assert!(
            ws_state(&lab.host(), &svc, pool, &name).is_err(),
            "{pool}/{name}"
        );
    }
}

#[test]
fn the_state_answer_shows_the_claim_its_lifetime_and_a_removal_under_way_never_the_map_token() {
    let lab = Lab::new();
    let svc = svc_id();
    lab.map(&svc).expect("map");
    let claimed = lab.state(&svc).expect("state");
    complete(&claimed, "claimed");
    assert_eq!(
        (
            &claimed["state"],
            &claimed["image"],
            &claimed["generation"],
            &claimed["boot"]
        ),
        (
            &json!("claimed"),
            &json!(image(&svc)),
            &json!(1),
            &json!(boot_n(1))
        )
    );
    assert_eq!(
        claimed["imageId"],
        json!(id_of(&lab.rbd.world(), &image(&svc)))
    );
    assert_eq!(
        (&claimed["bound"], &claimed["removing"]),
        (&json!({ "device": 0, "diskseq": 1 }), &Value::Null)
    );
    assert_eq!(claimed["mapped"][0]["claimed"], true);
    assert!(
        !claimed.to_string().contains(&lab.token(&svc)),
        "never the map token"
    );
    // A removal under way (cut short before the kernel removed): shown, not bound.
    lab.rbd.world().die_in_remove = Some(false);
    lab.dies(|| lab.unmap(&svc));
    let removing = lab.state(&svc).expect("state");
    assert_eq!(
        (&removing["bound"], &removing["removing"]),
        (
            &json!({ "device": 0, "diskseq": 1 }),
            &json!({ "device": 0, "diskseq": 1 })
        )
    );
    assert_eq!(lab.unmap(&svc), Ok(json!({ "unmapped": "/dev/rbd0" })));
    assert_eq!(lab.state(&svc).expect("state")["state"], "absent");
    // An in-use claim and a crash orphan: fenced, with the fence's token.
    let lab = Lab::new();
    lab.map(&svc).expect("map");
    lab.rbd.world().refuse = Some(Refusal::Busy);
    assert!(lab.unmap(&svc).is_err());
    let in_use = lab.state(&svc).expect("state");
    assert_eq!(
        (&in_use["state"], &in_use["fence"]["kind"]),
        (&json!("fenced"), &json!("in_use"))
    );
    assert_eq!(in_use["fence"]["token"], json!(lab.fence_token(&svc)));
    // An untagged mapping of the workspace beside the claim's: an anomaly in the answer, recorded as one.
    lab.rbd.add(&image(&svc), None, true);
    let anomaly = lab.state(&svc).expect("state");
    assert_eq!(
        (&anomaly["state"], &anomaly["fence"]["reason"]),
        (&json!("anomaly"), &json!("foreign_mapping"))
    );
    assert_eq!(anomaly["mapped"].as_array().map(Vec::len), Some(2));
}

#[test]
fn a_bound_claim_renamed_into_place_but_not_synced_is_answered_bound_and_unmaps() {
    let lab = Lab::new();
    let svc = svc_id();
    lab.rbd.world().claims_sync_fails_after = Some(2);
    assert!(lab.map(&svc).is_err());
    let state = lab.state(&svc).expect("state");
    assert_eq!(
        (&state["state"], &state["bound"]),
        (&json!("claimed"), &json!({ "device": 0, "diskseq": 1 }))
    );
    assert_eq!(lab.unmap(&svc), Ok(json!({ "unmapped": "/dev/rbd0" })));
}

#[test]
fn an_unconfirmed_removal_carries_its_alert_until_the_operator_forgets_it() {
    let lab = Lab::new();
    let svc = svc_id();
    lab.map(&svc).expect("map");
    lab.rbd.world().lose_events = true;
    assert!(lab.unmap(&svc).is_err_and(|why| why.contains(ALERT)));
    lab.rbd.world().lose_events = false;
    let state = lab.state(&svc).expect("state");
    assert_eq!(
        (&state["state"], &state["fence"]["reason"]),
        (&json!("anomaly"), &json!("removal_unconfirmed"))
    );
    assert!(
        state["fence"]["alert"]
            .as_str()
            .is_some_and(|alert| alert.contains(ALERT)),
        "{state}"
    );
    let swept = lab.sweep().expect("sweep");
    assert!(
        swept["fenced"][0]["fence"]["alert"]
            .as_str()
            .is_some_and(|alert| alert.contains(ALERT)),
        "{swept}"
    );
    // Neither a release, a reboot, a sweep nor a map clears it.
    let token = lab.fence_token(&svc);
    assert!(lab.release(&svc, 1, &token).is_err());
    lab.reboot();
    lab.sweep().expect("sweep");
    assert!(lab.map(&svc).is_err());
    assert!(lab.state(&svc).expect("state")["fence"]["alert"].is_string());
    // The operator, with its token.
    assert!(lab.forget(&svc, &no_token()).is_err());
    assert_eq!(lab.forget(&svc, &token), Ok(json!({ "forgotten": svc })));
    assert_eq!(lab.state(&svc).expect("state")["state"], "absent");
}

#[test]
fn a_hard_anomaly_survives_every_command_and_only_the_operator_forgets_it_once_unmapped() {
    let lab = Lab::new();
    let svc = svc_id();
    lab.rbd.world().map_end = MapEnd::Untagged;
    assert!(lab.map(&svc).is_err());
    lab.rbd.world().map_end = MapEnd::Maps;
    let token = lab.fence_token(&svc);
    lab.all_refuse(&svc, "hard");
    lab.reboot();
    lab.all_refuse(&svc, "hard after a reboot");
    // The wrong token, or the workspace still mapped: refused; nothing is ever unmapped.
    assert!(lab.forget(&svc, &no_token()).is_err());
    assert!(
        lab.forget(&svc, &token)
            .is_err_and(|why| why.contains("still maps"))
    );
    lab.rbd.drop_mapping(0);
    assert_eq!(lab.forget(&svc, &token), Ok(json!({ "forgotten": svc })));
    assert_eq!(lab.claim(&svc), None);
    assert_eq!(lab.rbd.removed(), []);
    // Forget is for hard fences only.
    let lab = Lab::new();
    lab.crashed_map(&svc);
    lab.sweep().expect("sweep");
    assert!(lab.forget(&svc, &lab.fence_token(&svc)).is_err());
    assert!(lab.claim(&svc).is_some());
    assert!(lab.forget(&other_id(), &no_token()).is_err());
}

#[test]
fn an_unreadable_claim_refuses_every_command_and_only_the_operator_removes_it_once_unmapped() {
    let lab = Lab::new();
    let svc = svc_id();
    lab.map(&svc).expect("map");
    let good = lab.claim(&svc).expect("claim");
    let path = lab.claim_path(&svc);
    let spoilt = |field: &str, value: Option<Value>| {
        let mut claim = good.clone();
        match value {
            Some(value) => claim[field] = value,
            None => drop(claim.as_object_mut().expect("object").remove(field)),
        }
        claim.to_string()
    };
    let broken_fence = {
        let mut claim = good.clone();
        claim["fence"] = json!({ "kind": "crash_orphan", "reason": "busy", "seen": null, "token": no_token(), "at": 1 });
        claim.to_string()
    };
    for (case, text, mode) in [
        ("open to others", good.to_string(), 0o644),
        (
            "another workspace's image",
            spoilt("image", Some(json!(image(&other_id())))),
            0o600,
        ),
        ("no device key", spoilt("device", None), 0o600),
        ("no fence key", spoilt("fence", None), 0o600),
        (
            "half a lifetime",
            spoilt("device", Some(Value::Null)),
            0o600,
        ),
        ("unknown field", spoilt("extra", Some(json!(1))), 0o600),
        ("a fence that breaks its rules", broken_fence, 0o600),
        ("broken", "{".to_string(), 0o600),
        ("too big", format!("{}{}", good, " ".repeat(5000)), 0o600),
        ("a fifo", String::new(), 0),
        ("a link", String::new(), 0),
        ("a second name", String::new(), 0),
    ] {
        let _ = fs::remove_file(&path);
        match case {
            "a fifo" => fifo(&path),
            "a link" | "a second name" => {
                let real = lab.top.0.join("elsewhere.json");
                let _ = fs::remove_file(&real);
                fs::write(&real, good.to_string()).expect("write");
                fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).expect("mode");
                if case == "a link" {
                    symlink(&real, &path).expect("link");
                } else {
                    fs::hard_link(&real, &path).expect("link");
                }
            }
            _ => {
                fs::write(&path, text).expect("write");
                fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("mode");
            }
        }
        let calls = lab.rbd.calls().len();
        for refused in [
            lab.map(&svc).map(drop),
            lab.unmap(&svc).map(drop),
            lab.release(&svc, 1, &no_token()).map(drop),
            lab.forget(&svc, &no_token()).map(drop),
        ] {
            assert!(
                refused.is_err_and(|why| why.contains("cannot be read")),
                "{case}"
            );
        }
        let swept = lab.sweep().expect("sweep");
        assert_eq!(swept["fenced"][0]["kind"], "unreadable", "{case}: {swept}");
        let state = lab.state(&svc).expect("state");
        assert_eq!(state["state"], "unreadable", "{case}");
        assert!(state["handle"].is_string(), "{case}");
        complete(&state, case);
        assert_eq!(lab.rbd.calls().len(), calls, "{case}: no rbd step");
        assert!(
            fs::symlink_metadata(&path).is_ok(),
            "{case}: the file stays"
        );
    }
    assert_eq!(lab.rbd.removed(), []);
    // The operator names what is there now; it goes only once nothing of the workspace is mapped.
    let handle = lab.state(&svc).expect("state")["handle"]
        .as_str()
        .expect("handle")
        .to_string();
    assert!(
        lab.forget(&svc, &handle)
            .is_err_and(|why| why.contains("still maps"))
    );
    lab.rbd.drop_mapping(0);
    assert_eq!(lab.forget(&svc, &handle), Ok(json!({ "forgotten": svc })));
    assert!(fs::symlink_metadata(&path).is_err());
    assert_eq!(lab.rbd.removed(), []);
}

#[test]
fn a_folder_sync_that_fails_is_an_error_in_every_command() {
    let svc = svc_id();
    let lab = Lab::new();
    let token = format!("{:032x}", 3_u128);
    lab.rbd.world().every_sync_fails = true;
    for (verb, answer) in [
        ("map", lab.map(&svc).map(drop)),
        ("unmap", lab.unmap(&svc).map(drop)),
        ("sweep", lab.sweep().map(drop)),
        ("release", lab.release(&svc, 1, &token).map(drop)),
        ("state", lab.state(&svc).map(drop)),
        ("forget", lab.forget(&svc, &token).map(drop)),
    ] {
        assert!(
            answer.is_err_and(|why| why.contains("Input/output error")),
            "{verb}"
        );
    }
    assert!(!lab.rbd.calls().iter().any(|call| call.starts_with("map")));
    // A claimless mapping that cannot be recorded durably: the state answer is an error, never absent or anomaly.
    let lab = Lab::new();
    lab.state(&svc).expect("the folders made");
    lab.rbd.add(&image(&svc), None, false);
    lab.rbd.world().claims_sync_fails_after = Some(1);
    assert!(
        lab.state(&svc)
            .is_err_and(|why| why.contains("could not be recorded durably"))
    );
    // A withdrawal that cannot be made durable: the unmap is an error.
    let lab = Lab::new();
    lab.map(&svc).expect("map");
    lab.rbd.world().claims_sync_fails_after = Some(2);
    assert!(lab.unmap(&svc).is_err_and(|why| why.contains("not synced")));
    assert_eq!(lab.rbd.removed(), [(0, 1)]);
}
