//! `ws-sweep`, `ws-release` and reboots: every claim state settled by the transition table, a crash orphan released
//! only by its token, a removal that may not have been confirmed always a hard fence with its alert.

use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};

use arca_fc_helper::ws_claim::{Refusal, ws_sweep};
use serde_json::{Value, json};

use crate::lab::{
    FakeRbd, Lab, UNRELATED, boot_n, fifo, image, image_of, no_token, other_id, svc_id,
    wait_for_a_waiter,
};

const ALERT: &str = "possible wrong removal";

/// A crash orphan the sweep fenced, of the map's own mapping at 0: its fence token.
fn orphan(lab: &Lab) -> String {
    lab.crashed_map(&svc_id());
    lab.sweep().expect("sweep");
    lab.fence_token(&svc_id())
}

#[test]
fn a_crash_orphan_is_only_released_with_its_boot_generation_and_token() {
    let lab = Lab::new();
    let svc = svc_id();
    lab.rbd.add(UNRELATED, None, false);
    lab.crashed_map(&svc);
    let diskseq = lab.rbd.diskseq(1).expect("the crashed map's mapping");
    // The sweep proves it the map's own and fences it; it unmaps nothing.
    let swept = lab.sweep().expect("sweep");
    assert_eq!(swept["swept"], json!([]));
    let fence = &swept["fenced"][0]["fence"];
    assert_eq!(
        (&fence["kind"], &fence["reason"], &fence["seen"]),
        (
            &json!("crash_orphan"),
            &json!("map_interrupted"),
            &json!({ "device": 1, "diskseq": diskseq })
        )
    );
    assert!(
        !swept.to_string().contains(&lab.token(&svc)),
        "never the map token"
    );
    assert_eq!(lab.rbd.removed(), []);
    let token = lab.fence_token(&svc);
    // Another token, another generation, another boot: refused.
    assert!(lab.release(&svc, 1, &no_token()).is_err());
    assert!(lab.release(&svc, 2, &token).is_err());
    lab.reboot();
    assert!(lab.release(&svc, 1, &token).is_err(), "another boot");
    fs::write(lab.top.0.join("boot_id"), format!("{}\n", boot_n(1))).expect("boot");
    assert!(lab.map(&svc).is_err() && lab.unmap(&svc).is_err());
    assert_eq!(lab.rbd.removed(), []);
    // Busy: it stays a crash orphan with the same token, and a later release removes it.
    lab.rbd.world().refuse = Some(Refusal::Busy);
    assert!(
        lab.release(&svc, 1, &token)
            .is_err_and(|why| why.contains("in use"))
    );
    assert_eq!(
        (lab.fence(&svc)["kind"].clone(), lab.fence_token(&svc)),
        (json!("crash_orphan"), token.clone())
    );
    assert_eq!(lab.claim(&svc).expect("kept")["removing"], Value::Null);
    assert_eq!(
        lab.release(&svc, 1, &token),
        Ok(json!({ "released": svc, "unmapped": "/dev/rbd1" }))
    );
    assert_eq!(lab.rbd.removed(), [(1, diskseq)]);
    assert_eq!(lab.claim(&svc), None);
    assert_eq!(lab.rbd.image_at(0).as_deref(), Some(UNRELATED));
    assert_eq!(lab.sweep(), Ok(json!({ "swept": [], "fenced": [] })));
}

#[test]
fn a_release_escalates_a_foreign_mapping_before_it_removes_anything() {
    let svc = svc_id();
    // Another incarnation of the workspace mapped beside the orphan's own mapping.
    let lab = Lab::new();
    let token = orphan(&lab);
    let (other, _) = lab.rbd.add(&image_of(&svc, 2), None, false);
    assert!(
        lab.release(&svc, 1, &token)
            .is_err_and(|why| why.contains("foreign_mapping"))
    );
    let fence = lab.fence(&svc);
    assert_eq!(
        (&fence["kind"], &fence["seen"]["device"]),
        (&json!("hard_anomaly"), &json!(other))
    );
    assert_eq!(lab.rbd.removed(), []);
    // The same while a release cut short is resumed.
    let lab = Lab::new();
    let token = orphan(&lab);
    lab.rbd.world().die_in_remove = Some(false);
    lab.dies(|| lab.release(&svc, 1, &token));
    lab.rbd.add(&image(&svc), None, true);
    assert!(
        lab.release(&svc, 1, &token)
            .is_err_and(|why| why.contains("foreign_mapping"))
    );
    assert_eq!(lab.fence(&svc)["kind"], "hard_anomaly");
    assert_eq!(lab.rbd.removed(), []);
    // Its token moved to another lifetime: never removed.
    let lab = Lab::new();
    let token = orphan(&lab);
    let config = fs::read_to_string(lab.rbd.devices.join("0/config_info")).expect("config");
    lab.rbd.drop_mapping(0);
    lab.rbd.add_at(0, &image(&svc), None, false);
    fs::write(lab.rbd.devices.join("0/config_info"), config).expect("config");
    assert!(
        lab.release(&svc, 1, &token)
            .is_err_and(|why| why.contains("wrong_lifetime"))
    );
    assert_eq!(lab.rbd.removed(), []);
    // Nothing of it mapped: withdrawn, nothing removed.
    let lab = Lab::new();
    let token = orphan(&lab);
    lab.rbd.drop_mapping(0);
    assert_eq!(
        lab.release(&svc, 1, &token),
        Ok(json!({ "released": svc, "unmapped": null }))
    );
    assert_eq!(lab.rbd.removed(), []);
    // A claim that names a crash orphan for any other reason is no claim the helper wrote: unreadable, refused.
    let lab = Lab::new();
    let token = orphan(&lab);
    let path = lab.claim_path(&svc);
    let text = fs::read_to_string(&path)
        .expect("claim")
        .replace("map_interrupted", "removal_unconfirmed");
    fs::write(&path, text).expect("claim");
    assert!(
        lab.release(&svc, 1, &token)
            .is_err_and(|why| why.contains("cannot be read"))
    );
    assert_eq!(lab.rbd.removed(), []);
}

#[test]
fn a_pending_claim_is_withdrawn_only_when_nothing_of_its_workspace_is_mapped() {
    let svc = svc_id();
    // The map never ran: withdrawn.
    let lab = Lab::new();
    lab.map_dies_before_rbd(&svc);
    assert!(lab.claim(&svc).is_some());
    assert_eq!(
        lab.sweep(),
        Ok(json!({ "swept": [{ "svc": svc, "unmapped": null }], "fenced": [] }))
    );
    assert_eq!(lab.claim(&svc), None);
    // Its mapping unmapped by someone else and the image mapped again without the token: never adopted.
    let lab = Lab::new();
    lab.crashed_map(&svc);
    lab.rbd.drop_mapping(0);
    lab.rbd.add_at(0, &image(&svc), None, false);
    assert_eq!(
        lab.sweep().expect("sweep")["fenced"][0]["fence"]["reason"],
        "foreign_mapping"
    );
    assert_eq!(lab.rbd.removed(), []);
    lab.all_refuse(&svc, "a foreign remap");
    // A failed publication while the mapping was held: the claim stays pending, and the sweep proves it the map's.
    let lab = Lab::new();
    let stage = lab.claims().join(format!(".{svc}.part"));
    let at = stage.clone();
    lab.rbd.world().during_pin = Some(Box::new(move |_: &FakeRbd| fifo(&at)));
    assert!(
        lab.map(&svc)
            .is_err_and(|why| why.contains("stays pending"))
    );
    assert_eq!(lab.claim(&svc).expect("pending")["device"], Value::Null);
    fs::remove_file(&stage).expect("stage");
    assert_eq!(
        lab.sweep().expect("sweep")["fenced"][0]["fence"]["kind"],
        "crash_orphan"
    );
    assert_eq!(lab.rbd.removed(), []);
}

#[test]
fn a_sweep_checks_every_live_claim_and_never_touches_a_claimless_mapping() {
    let svc = svc_id();
    // Unrelated and other workspaces' claimless mappings: no command of this workspace touches them.
    let lab = Lab::new();
    lab.rbd.add(UNRELATED, None, false);
    lab.rbd.add(&image(&other_id()), None, false);
    lab.map(&svc).expect("map");
    assert_eq!(lab.sweep(), Ok(json!({ "swept": [], "fenced": [] })));
    assert_eq!(
        lab.claim(&other_id()),
        None,
        "no claim recorded for a mapping no claim names"
    );
    assert_eq!(lab.unmap(&svc), Ok(json!({ "unmapped": "/dev/rbd2" })));
    assert_eq!(lab.rbd.removed(), [(2, 3)]);
    assert_eq!(lab.rbd.image_at(1), Some(image(&other_id())));
    // A bound claim whose mapping someone else removed, the number reused: fenced by the sweep, nothing removed.
    let lab = Lab::new();
    lab.map(&svc).expect("map");
    lab.rbd.drop_mapping(0);
    lab.rbd.add_at(0, UNRELATED, None, false);
    let swept = lab.sweep().expect("sweep");
    assert_eq!(
        swept["fenced"][0]["fence"]["reason"], "token_missing",
        "{swept}"
    );
    assert_eq!(lab.rbd.removed(), []);
    assert_eq!(lab.rbd.image_at(0).as_deref(), Some(UNRELATED));
    // A crash orphan with nothing of it mapped is kept for its release.
    let lab = Lab::new();
    let token = orphan(&lab);
    lab.rbd.drop_mapping(0);
    let swept = lab.sweep().expect("sweep");
    assert_eq!(swept["fenced"][0]["fence"]["token"], token, "{swept}");
    // A withdrawal that cannot be made durable is the sweep's answer: an error.
    let lab = Lab::new();
    lab.map_dies_before_rbd(&svc);
    lab.rbd.world().claims_sync_fails_after = Some(1);
    assert!(lab.sweep().is_err_and(|why| why.contains("not synced")));
}

#[test]
fn an_rbd_that_outlives_its_helper_keeps_the_host_lock_until_it_ends() {
    let lab = Lab::new();
    let pipe = lab.top.0.join("hold");
    fifo(&pipe);
    {
        let mut world = lab.rbd.world();
        world.child_fifo = Some(pipe.clone());
        world.crash = true;
    }
    lab.dies(|| lab.map(&svc_id()));
    lab.rbd.world().crash = false;
    let (swept, waited, waiting) = std::thread::scope(|scope| {
        let sweep = scope.spawn(|| ws_sweep(&lab.host()));
        let waited = wait_for_a_waiter(&lab.state_dir().join("ws.lock"));
        let waiting = !sweep.is_finished();
        // The map's rbd ends.
        drop(
            fs::OpenOptions::new()
                .write(true)
                .open(&pipe)
                .expect("writer"),
        );
        (sweep.join().expect("sweep"), waited, waiting)
    });
    let child = lab.rbd.world().child.take();
    if let Some(mut child) = child {
        child.wait().expect("reaped");
    }
    let swept: Value = serde_json::from_str(&swept.expect("sweep")).expect("json");
    assert_eq!(swept["fenced"][0]["fence"]["kind"], "crash_orphan");
    assert_eq!(lab.rbd.removed(), []);
    assert!(waited && waiting, "the sweep waited for the map's rbd");
}

#[test]
fn a_release_cut_short_is_finished_or_fenced_hard_never_withdrawn_blind() {
    let svc = svc_id();
    // Cut short after the kernel removed (a death, or mappings that cannot be read): the next sweep, or the same
    // release again, fences it hard as removal_unconfirmed with the alert and a new token; no release repairs it.
    for case in [
        "dies, then a sweep",
        "dies, then the same release",
        "cannot read, then a sweep",
    ] {
        let lab = Lab::new();
        let old = orphan(&lab);
        if case.starts_with("cannot read") {
            lab.unreadable_after_remove();
        } else {
            lab.rbd.world().die_in_remove = Some(true);
        }
        let released = catch_unwind(AssertUnwindSafe(|| lab.release(&svc, 1, &old)));
        assert!(!matches!(released, Ok(Ok(_))), "{case}");
        lab.heal();
        assert_eq!(lab.rbd.removed(), [(0, 1)], "{case}");
        let why = if case.ends_with("the same release") {
            lab.release(&svc, 1, &old).expect_err(case)
        } else {
            lab.sweep().expect("sweep")["fenced"][0]["fence"]["alert"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        };
        assert!(why.contains(ALERT), "{case}: {why}");
        let fence = lab.fence(&svc);
        assert_eq!(
            (&fence["kind"], &fence["reason"]),
            (&json!("hard_anomaly"), &json!("removal_unconfirmed"))
        );
        let new = lab.fence_token(&svc);
        assert_ne!(new, old, "{case}: a new token");
        assert!(lab.release(&svc, 1, &old).is_err(), "{case}: the old token");
        assert!(
            lab.release(&svc, 1, &new).is_err(),
            "{case}: no release repairs it"
        );
        assert!(
            lab.sweep().expect("sweep")["fenced"][0]["fence"]["alert"]
                .as_str()
                .is_some_and(|alert| alert.contains(ALERT))
        );
        assert_eq!(lab.rbd.removed(), [(0, 1)], "{case}");
    }
    // Cut short before the kernel removed: the sweep keeps the orphan and its token and unmaps nothing; the release
    // finishes it.
    let lab = Lab::new();
    let token = orphan(&lab);
    lab.rbd.world().die_in_remove = Some(false);
    lab.dies(|| lab.release(&svc, 1, &token));
    assert_eq!(lab.sweep().expect("sweep")["swept"], json!([]));
    assert_eq!(lab.fence_token(&svc), token);
    assert_eq!(lab.rbd.removed(), []);
    assert_eq!(
        lab.release(&svc, 1, &token),
        Ok(json!({ "released": svc, "unmapped": "/dev/rbd0" }))
    );
    assert_eq!(lab.rbd.removed(), [(0, 1)]);
    assert_eq!(lab.claim(&svc), None);
}
