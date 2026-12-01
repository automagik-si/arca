//! `ws-sweep`, `ws-release` and reboots: every claim state settled by the transition table, a crash orphan released
//! only by its token, a removal that may not have been confirmed always a hard fence with its alert.

use std::fs;

use arca_fc_helper::ws_claim::ws_sweep;
use serde_json::{Value, json};

use crate::lab::{FakeRbd, Lab, UNRELATED, fifo, image, other_id, svc_id, wait_for_a_waiter};

/// A crash orphan the sweep fenced, of the map's own mapping at 0: its fence token.
fn orphan(lab: &Lab) -> String {
    lab.crashed_map(&svc_id());
    lab.sweep().expect("sweep");
    lab.fence_token(&svc_id())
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
