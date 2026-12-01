//! `ws-unmap`: a removal only of the claim's own mapping, confirmed by the kernel's own event; a held device is
//! `in_use`; a removal cut short is finished or fenced, never withdrawn blind.

use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};

use arca_fc_helper::ws_claim::Refusal;
use serde_json::{Value, json};

use crate::lab::{FakeRbd, Lab, MapEnd, UNRELATED, image, image_of, svc_id};

/// A claim whose removal was refused for a held device: `in_use`.
fn in_use(lab: &Lab) {
    lab.map(&svc_id()).expect("map");
    lab.rbd.world().refuse = Some(Refusal::Busy);
    assert!(lab.unmap(&svc_id()).is_err());
    assert_eq!(lab.fence(&svc_id())["kind"], "in_use");
}

/// A hard fence refuses a map and an unmap, with no map or removal.
fn both_refuse(lab: &Lab, case: &str) {
    let (calls, removed) = (lab.rbd.calls().len(), lab.rbd.removed());
    assert!(lab.map(&svc_id()).is_err(), "{case}: map");
    assert!(lab.unmap(&svc_id()).is_err(), "{case}: unmap");
    assert_eq!(lab.rbd.calls().len(), calls, "{case}: an rbd step");
    assert_eq!(lab.rbd.removed(), removed, "{case}");
}

#[test]
fn a_held_device_is_in_use_and_the_unmap_retries_with_the_number_alone() {
    let lab = Lab::new();
    let svc = svc_id();
    lab.map(&svc).expect("map");
    let diskseq = lab.rbd.diskseq(0).expect("mapped");
    lab.rbd.world().refuse = Some(Refusal::Busy);
    let refused = lab.unmap(&svc);
    assert!(
        refused
            .as_ref()
            .is_err_and(|why| why.contains("in use") && why.contains("pids [4242]")),
        "{refused:?}"
    );
    let claim = lab.claim(&svc).expect("kept");
    assert_eq!(
        (&claim["device"], &claim["removing"]),
        (&json!(0), &Value::Null)
    );
    assert_eq!(claim["fence"]["kind"], "in_use");
    assert_eq!(lab.rbd.image_at(0), Some(image(&svc)));
    // In use: a map is refused; the unmap retries, with a fresh fence token if refused again.
    assert!(lab.map(&svc).is_err());
    let first = lab.fence_token(&svc);
    lab.rbd.world().refuse = Some(Refusal::Busy);
    assert!(lab.unmap(&svc).is_err_and(|why| why.contains("in use")));
    assert_ne!(lab.fence_token(&svc), first);
    assert_eq!(lab.unmap(&svc), Ok(json!({ "unmapped": "/dev/rbd0" })));
    assert_eq!(lab.rbd.removed(), [(0, diskseq)]);
    let calls = lab.rbd.calls();
    assert_eq!(calls[calls.len() - 2..], ["pin 0", "remove 0"]);
    assert_eq!(lab.claim(&svc), None);
    // No claim and nothing mapped: nothing touched, nothing written.
    let calls = lab.rbd.calls().len();
    assert_eq!(lab.unmap(&svc), Ok(json!({ "unmapped": null })));
    assert_eq!(lab.rbd.calls().len(), calls);
    assert_eq!(fs::read_dir(lab.claims()).expect("claims").count(), 0);
    // A removal the kernel finds gone, or already under way, or that fails: a hard anomaly.
    for (refusal, reason) in [
        (Refusal::Gone, "removed_by_other"),
        (Refusal::InProgress, "remove_in_progress"),
        (
            Refusal::Failed("Input/output error".into()),
            "remove_failed",
        ),
    ] {
        let lab = Lab::new();
        lab.map(&svc).expect("map");
        lab.rbd.world().refuse = Some(refusal);
        assert!(lab.unmap(&svc).is_err());
        assert_eq!(lab.fence(&svc)["reason"], reason);
        both_refuse(&lab, reason);
    }
}

#[test]
fn a_removal_needs_its_own_event_and_no_trace_of_the_workspace() {
    type Setup = fn(&Lab);
    let cases: [(&str, Setup, Option<&str>); 7] = [
        ("the kernel's own event", |_| {}, None),
        (
            "the number reused by an unrelated image",
            |lab| {
                lab.rbd.world().after_remove = Some(Box::new(|rbd: &FakeRbd| {
                    rbd.add_at(0, UNRELATED, None, false);
                }));
            },
            None,
        ),
        (
            "another lifetime made and removed at the number",
            |lab| {
                lab.rbd.world().after_remove = Some(Box::new(|rbd: &FakeRbd| {
                    rbd.add_at(0, UNRELATED, None, false);
                    rbd.drop_mapping(0);
                }));
            },
            Some("remove_of_other_lifetime"),
        ),
        (
            "the event socket overflowed",
            |lab| lab.rbd.world().overflow = true,
            Some("removal_unconfirmed"),
        ),
        (
            "no event came",
            |lab| lab.rbd.world().lose_events = true,
            Some("removal_unconfirmed"),
        ),
        (
            "the token is still mapped",
            |lab| lab.rbd.world().stuck = true,
            Some("still_mapped"),
        ),
        (
            "another incarnation mapped after the removal",
            |lab| {
                lab.rbd.world().after_remove = Some(Box::new(|rbd: &FakeRbd| {
                    rbd.add(&image_of(&svc_id(), 2), None, true);
                }));
            },
            Some("foreign_mapping"),
        ),
    ];
    for (case, setup, fenced) in cases {
        let lab = Lab::new();
        let svc = svc_id();
        lab.map(&svc).expect("map");
        let diskseq = lab.rbd.diskseq(0).expect("mapped");
        setup(&lab);
        let unmapped = lab.unmap(&svc);
        assert_eq!(lab.rbd.removed(), [(0, diskseq)], "{case}");
        let Some(reason) = fenced else {
            assert_eq!(unmapped, Ok(json!({ "unmapped": "/dev/rbd0" })), "{case}");
            assert_eq!(lab.claim(&svc), None, "{case}");
            continue;
        };
        let refused = unmapped.expect_err(case);
        let claim = lab.claim(&svc).expect(case);
        assert_eq!(
            (&claim["fence"]["kind"], &claim["fence"]["reason"]),
            (&json!("hard_anomaly"), &json!(reason)),
            "{case}"
        );
        assert_eq!(
            (&claim["device"], &claim["removing"]),
            (&Value::Null, &Value::Null),
            "{case}: a fence holds no proven lifetime"
        );
        // A lost event is always the hard fence, with its alert in the refusal.
        if reason == "removal_unconfirmed" {
            assert!(
                refused.contains("possible wrong removal"),
                "{case}: {refused}"
            );
            assert_eq!(
                claim["fence"]["seen"],
                json!({ "device": 0, "diskseq": diskseq }),
                "{case}"
            );
        }
        both_refuse(&lab, case);
    }
}

#[test]
fn an_unmap_retried_after_in_use_leaves_a_readable_claim_wherever_it_stops() {
    type Stop = fn(&Lab);
    let stops: [(&str, Stop, bool); 4] = [
        (
            "dies holding the device, after the mark",
            |lab| {
                lab.rbd.world().during_pin = Some(Box::new(|_: &FakeRbd| {
                    panic!("the helper died holding the device");
                }));
            },
            false,
        ),
        (
            "dies before the kernel removes",
            |lab| lab.rbd.world().die_in_remove = Some(false),
            false,
        ),
        (
            "dies after the kernel removed",
            |lab| lab.rbd.world().die_in_remove = Some(true),
            true,
        ),
        (
            "cannot read the mappings after the kernel removed",
            Lab::unreadable_after_remove,
            true,
        ),
    ];
    for (case, stop, removed) in stops {
        let lab = Lab::new();
        let svc = svc_id();
        in_use(&lab);
        stop(&lab);
        let retried = catch_unwind(AssertUnwindSafe(|| lab.unmap(&svc)));
        assert!(!matches!(retried, Ok(Ok(_))), "{case}");
        lab.heal();
        // The in_use fence gave way before the mark: a readable claim marked removing, no fence.
        let claim = lab.claim(&svc).expect(case);
        assert_eq!(
            (&claim["removing"], &claim["fence"]),
            (&json!({ "device": 0, "diskseq": 1 }), &Value::Null),
            "{case}"
        );
        assert!(lab.map(&svc).is_err(), "{case}: a map waits for the unmap");
        // The next unmap finishes the removal, or, when the kernel already removed, fences it hard with its alert.
        let again = lab.unmap(&svc);
        assert_eq!(lab.rbd.removed(), [(0, 1)], "{case}: one removal only");
        if removed {
            assert!(
                again.is_err_and(|why| why.contains("possible wrong removal")),
                "{case}"
            );
            let fence = lab.fence(&svc);
            assert_eq!(
                (&fence["kind"], &fence["reason"]),
                (&json!("hard_anomaly"), &json!("removal_unconfirmed"))
            );
        } else {
            assert_eq!(again, Ok(json!({ "unmapped": "/dev/rbd0" })), "{case}");
            assert_eq!(lab.claim(&svc), None, "{case}");
        }
    }
}

#[test]
fn a_removal_cut_short_beside_a_foreign_mapping_removes_nothing() {
    let lab = Lab::new();
    let svc = svc_id();
    lab.map(&svc).expect("map");
    lab.rbd.world().die_in_remove = Some(false);
    lab.dies(|| lab.unmap(&svc));
    let (other, _) = lab.rbd.add(&image_of(&svc, 2), None, false);
    let refused = lab.unmap(&svc);
    assert!(refused.is_err_and(|why| why.contains("hard_anomaly")));
    let fence = lab.fence(&svc);
    assert_eq!(
        (&fence["reason"], &fence["seen"]["device"]),
        (&json!("foreign_mapping"), &json!(other))
    );
    assert_eq!(lab.rbd.removed(), []);
    assert!(lab.rbd.image_at(0).is_some() && lab.rbd.image_at(other).is_some());
}

#[test]
fn an_unmap_removes_nothing_that_is_not_its_own_and_never_a_claimless_mapping() {
    let svc = svc_id();
    // The mapping replaced by another image's at the same number while it is held: left alone.
    let lab = Lab::new();
    lab.map(&svc).expect("map");
    lab.rbd.world().during_pin = Some(Box::new(|rbd: &FakeRbd| {
        rbd.drop_mapping(0);
        rbd.add_at(0, UNRELATED, None, false);
    }));
    assert!(
        lab.unmap(&svc)
            .is_err_and(|why| why.contains("changed_under_pin"))
    );
    assert!(!lab.rbd.calls().contains(&"remove 0".to_string()));
    assert_eq!(lab.rbd.image_at(0).as_deref(), Some(UNRELATED));
    assert_eq!(lab.fence(&svc)["kind"], "hard_anomaly");
    // A second mapping of the workspace beside the bound one: refused before anything is written to the kernel.
    let lab = Lab::new();
    lab.map(&svc).expect("map");
    lab.rbd.add(&image(&svc), None, true);
    assert!(
        lab.unmap(&svc)
            .is_err_and(|why| why.contains("foreign_mapping"))
    );
    assert_eq!(lab.rbd.removed(), []);
    // No claim, a mapping of the workspace: recorded hard, never removed.
    let lab = Lab::new();
    let (id, _) = lab.rbd.add(&image(&svc), None, false);
    assert!(
        lab.unmap(&svc)
            .is_err_and(|why| why.contains("claimless_mapping"))
    );
    assert_eq!(lab.fence(&svc)["seen"]["device"], id);
    assert_eq!(lab.rbd.removed(), []);
    // A crash orphan is only for its release.
    let lab = Lab::new();
    lab.rbd.world().map_end = MapEnd::FailsAfter;
    assert!(lab.map(&svc).is_err());
    assert!(
        lab.unmap(&svc)
            .is_err_and(|why| why.contains("only ws-release"))
    );
    assert_eq!(lab.rbd.removed(), []);
}
