//! `ws-sweep`, `ws-release` and reboots: every claim state settled by the transition table, a crash orphan released
//! only by its token, a removal that may not have been confirmed always a hard fence with its alert.

use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};

use arca_fc_helper::ws_claim::{Refusal, ws_sweep};
use serde_json::{Value, json};

use crate::lab::{
    FakeRbd, Lab, MapEnd, UNRELATED, boot_n, fifo, image, image_of, no_token, other_id, svc_id,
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

#[test]
fn every_claim_state_is_settled_after_a_reboot_and_a_cut_short_removal_is_fenced_hard_with_its_alert()
 {
    type Make = fn(&Lab);
    let states: [(&str, Make); 8] = [
        ("pending", |lab| lab.map_dies_before_rbd(&svc_id())),
        ("bound", |lab| drop(lab.map(&svc_id()).expect("map"))),
        ("in use", |lab| {
            lab.map(&svc_id()).expect("map");
            lab.rbd.world().refuse = Some(Refusal::Busy);
            assert!(lab.unmap(&svc_id()).is_err());
        }),
        ("crash orphan", |lab| drop(orphan(lab))),
        ("removal unconfirmed", |lab| {
            lab.map(&svc_id()).expect("map");
            lab.rbd.world().lose_events = true;
            assert!(lab.unmap(&svc_id()).is_err());
            lab.rbd.world().lose_events = false;
        }),
        ("hard anomaly", |lab| {
            lab.rbd.world().map_end = MapEnd::Untagged;
            assert!(lab.map(&svc_id()).is_err());
            lab.rbd.world().map_end = MapEnd::Maps;
        }),
        ("an unmap cut short after the kernel removed", |lab| {
            lab.map(&svc_id()).expect("map");
            lab.rbd.world().die_in_remove = Some(true);
            lab.dies(|| lab.unmap(&svc_id()));
        }),
        ("a release cut short after the kernel removed", |lab| {
            let token = orphan(lab);
            lab.rbd.world().die_in_remove = Some(true);
            lab.dies(|| lab.release(&svc_id(), 1, &token));
        }),
    ];
    let svc = svc_id();
    for (state, make) in states {
        let cut_short = state.contains("cut short");
        let hard = state == "hard anomaly" || state == "removal unconfirmed";
        for after in ["a sweep", "the workspace mapped now", "an unmap first"] {
            let case = format!("{state}, then {after}");
            let lab = Lab::new();
            make(&lab);
            let removed = lab.rbd.removed();
            let reason = lab.fence(&svc)["reason"].clone();
            // A reboot ends every mapping.
            lab.reboot();
            lab.rbd.drop_all();
            if let Some(token) = lab.fence(&svc)["token"].as_str() {
                assert!(
                    lab.release(&svc, 1, token).is_err(),
                    "{case}: a release after a reboot"
                );
            }
            match after {
                "a sweep" => {
                    let swept = lab.sweep().expect("sweep");
                    if hard || cut_short {
                        assert_eq!(swept["swept"], json!([]), "{case}");
                        let fence = &swept["fenced"][0]["fence"];
                        assert_eq!(fence["kind"], "hard_anomaly", "{case}");
                        let alert = fence["alert"]
                            .as_str()
                            .is_some_and(|alert| alert.contains(ALERT));
                        assert_eq!(
                            alert,
                            cut_short || state == "removal unconfirmed",
                            "{case}: {swept}"
                        );
                    } else {
                        assert_eq!(
                            swept,
                            json!({ "swept": [{ "svc": svc, "unmapped": null }], "fenced": [] })
                        );
                        assert_eq!(lab.claim(&svc), None, "{case}");
                    }
                }
                "the workspace mapped now" => {
                    lab.rbd.add(&image_of(&svc, 3), None, false);
                    lab.sweep().expect("sweep");
                    let now = lab.fence(&svc);
                    assert_eq!(now["kind"], "hard_anomaly", "{case}");
                    let expected = match () {
                        () if hard => reason.clone(),
                        () if cut_short => json!("removal_unconfirmed"),
                        () => json!("other_boot_mapping"),
                    };
                    assert_eq!(now["reason"], expected, "{case}");
                }
                _ => {
                    let before = lab.claim(&svc);
                    let unmapped = lab.unmap(&svc);
                    if hard || cut_short {
                        assert!(unmapped.is_err(), "{case}");
                        assert!(lab.map(&svc).is_err(), "{case}");
                        if hard {
                            assert_eq!(lab.claim(&svc), before, "{case}");
                        } else {
                            assert_eq!(lab.fence(&svc)["reason"], "removal_unconfirmed", "{case}");
                        }
                    } else {
                        assert_eq!(unmapped, Ok(json!({ "unmapped": null })), "{case}");
                        assert_eq!(lab.claim(&svc), None, "{case}");
                    }
                }
            }
            assert_eq!(
                lab.rbd.removed(),
                removed,
                "{case}: nothing removed after the reboot"
            );
        }
    }
}

/// The inventory columns of the transition table ([module docs](arca_fc_helper::ws_claim)).
#[derive(Clone, Copy, Debug)]
enum Column {
    Nothing,
    AsClaimed,
    NotAsClaimed,
    Untagged,
    Unreadable,
}

/// The table's claim rows, each made by the commands themselves; the map's own mapping is at 0 where the row has one.
const ROWS: [&str; 8] = [
    "pending",
    "bound",
    "in_use",
    "removing",
    "crash_orphan",
    "crash_orphan, removing",
    "hard_anomaly",
    "unreadable",
];

fn make_row(lab: &Lab, row: &str) {
    let svc = svc_id();
    match row {
        "pending" => lab.map_dies_before_rbd(&svc),
        "bound" => drop(lab.map(&svc).expect("map")),
        "in_use" => {
            lab.map(&svc).expect("map");
            lab.rbd.world().refuse = Some(Refusal::Busy);
            assert!(lab.unmap(&svc).is_err());
        }
        "removing" => {
            lab.map(&svc).expect("map");
            lab.rbd.world().die_in_remove = Some(false);
            lab.dies(|| lab.unmap(&svc));
        }
        "crash_orphan" => drop(orphan(lab)),
        "crash_orphan, removing" => {
            let token = orphan(lab);
            lab.rbd.world().die_in_remove = Some(false);
            lab.dies(|| lab.release(&svc, 1, &token));
        }
        "hard_anomaly" => {
            lab.rbd.world().map_end = MapEnd::Untagged;
            assert!(lab.map(&svc).is_err());
            lab.rbd.world().map_end = MapEnd::Maps;
        }
        _ => {
            lab.map(&svc).expect("map");
            fs::write(lab.claim_path(&svc), "{").expect("spoilt");
        }
    }
}

/// The inventory of `column`, after a reboot (which ends every mapping) when `other_boot`. A row with no mapping of
/// the claim's token gets one made for the token columns.
fn make_column(lab: &Lab, column: Column, other_boot: bool) {
    let svc = svc_id();
    let token = fs::read_to_string(lab.claim_path(&svc))
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|claim| claim["mapToken"].as_str().map(str::to_string));
    if other_boot {
        lab.reboot();
        lab.rbd.drop_all();
    }
    let mapped = lab.rbd.image_at(0).is_some();
    match column {
        Column::Nothing => lab.rbd.drop_all(),
        Column::AsClaimed | Column::NotAsClaimed if mapped => {
            if matches!(column, Column::NotAsClaimed) {
                fs::write(lab.rbd.blocks.join("rbd0/ro"), "1\n").expect("ro");
            }
        }
        Column::AsClaimed | Column::NotAsClaimed => {
            if let Some(token) = token {
                let ro = matches!(column, Column::NotAsClaimed);
                lab.rbd.add(&image(&svc), Some(&token), ro);
            }
        }
        Column::Untagged => drop(lab.rbd.add(&image_of(&svc, 2), None, false)),
        Column::Unreadable => {
            let (id, _) = lab.rbd.add(UNRELATED, None, false);
            fs::remove_file(lab.rbd.devices.join(format!("{id}/config_info"))).expect("config");
        }
    }
}

/// What a sweep does with one cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cell {
    /// The claim withdrawn, nothing unmapped.
    Withdrawn,
    /// The unmap's removal finished: the claim withdrawn, the mapping at 0 removed.
    Resumed,
    /// The claim left as it is (listed when it has a fence).
    Kept,
    /// A fence recorded: its kind and reason.
    Fenced(&'static str, &'static str),
    /// The claim file listed as unreadable.
    Unreadable,
    /// The answer is an error; the claim left as it is.
    Error,
}

fn cell(row: &str, other_boot: bool, column: Column) -> Cell {
    let hard = |reason| Cell::Fenced("hard_anomaly", reason);
    let removing = row.ends_with("removing");
    match (row, other_boot, column) {
        ("hard_anomaly", _, _) => Cell::Kept,
        ("unreadable", _, _) => Cell::Unreadable,
        (_, _, Column::Unreadable) => Cell::Error,
        (_, true, _) if removing => hard("removal_unconfirmed"),
        (_, true, Column::Nothing) => Cell::Withdrawn,
        (_, true, _) => hard("other_boot_mapping"),
        (_, false, Column::Untagged) => hard("foreign_mapping"),
        (_, false, Column::NotAsClaimed) => hard("bad_attributes"),
        (_, false, Column::Nothing) if removing => hard("removal_unconfirmed"),
        ("pending", false, Column::Nothing) => Cell::Withdrawn,
        ("pending", false, Column::AsClaimed) => Cell::Fenced("crash_orphan", "map_interrupted"),
        ("bound" | "in_use", false, Column::Nothing) => hard("token_missing"),
        ("crash_orphan", false, Column::Nothing) => Cell::Kept,
        ("removing", false, Column::AsClaimed) => Cell::Resumed,
        _ => Cell::Kept,
    }
}

#[test]
fn every_cell_of_the_transition_table_is_what_a_sweep_does_and_a_failed_sync_is_an_error() {
    let svc = svc_id();
    let columns = [
        Column::Nothing,
        Column::AsClaimed,
        Column::NotAsClaimed,
        Column::Untagged,
        Column::Unreadable,
    ];
    for other_boot in [false, true] {
        for row in ROWS {
            for column in columns {
                let expected = cell(row, other_boot, column);
                for sync_fails in [false, true] {
                    let case = format!(
                        "{row}, {} boot, {column:?}{}",
                        if other_boot { "other" } else { "this" },
                        if sync_fails { ", the sync fails" } else { "" }
                    );
                    let lab = Lab::new();
                    make_row(&lab, row);
                    make_column(&lab, column, other_boot);
                    let (before, removed) =
                        (fs::read(lab.claim_path(&svc)).ok(), lab.rbd.removed());
                    if sync_fails {
                        // The lock's own syncs pass; the next sync of the claims' folder fails.
                        lab.rbd.world().claims_sync_fails_after = Some(1);
                    }
                    let swept = lab.sweep();
                    let after = fs::read(lab.claim_path(&svc)).ok();
                    let writes = !matches!(expected, Cell::Kept | Cell::Unreadable | Cell::Error);
                    if expected == Cell::Error || (sync_fails && writes) {
                        let why = swept.expect_err(&case);
                        assert!(
                            [
                                "nothing is proven",
                                "not synced",
                                "could not be recorded durably"
                            ]
                            .iter()
                            .any(|said| why.contains(said)),
                            "{case}: {why}"
                        );
                        assert_eq!(lab.rbd.removed(), removed, "{case}: nothing removed");
                        if expected == Cell::Error {
                            assert_eq!(after, before, "{case}: the claim left as it is");
                        }
                        continue;
                    }
                    let swept = swept.expect(&case);
                    let fenced = &swept["fenced"][0];
                    match expected {
                        Cell::Withdrawn | Cell::Resumed => {
                            let unmapped = if expected == Cell::Resumed {
                                json!("/dev/rbd0")
                            } else {
                                Value::Null
                            };
                            assert_eq!(
                                swept,
                                json!({ "swept": [{ "svc": svc, "unmapped": unmapped }], "fenced": [] }),
                                "{case}"
                            );
                            assert_eq!(after, None, "{case}: withdrawn");
                        }
                        Cell::Kept => {
                            assert_eq!(swept["swept"], json!([]), "{case}");
                            assert_eq!(after, before, "{case}: the claim left as it is");
                            let fence = lab.fence(&svc);
                            if fence.is_null() {
                                assert_eq!(swept["fenced"], json!([]), "{case}");
                            } else {
                                assert_eq!(
                                    (&fenced["fence"]["kind"], &fenced["fence"]["token"]),
                                    (&fence["kind"], &fence["token"]),
                                    "{case}: {swept}"
                                );
                            }
                        }
                        Cell::Fenced(kind, reason) => {
                            assert_eq!(swept["swept"], json!([]), "{case}");
                            let fence = lab.fence(&svc);
                            assert_eq!(
                                (&fence["kind"], &fence["reason"]),
                                (&json!(kind), &json!(reason)),
                                "{case}"
                            );
                            assert_eq!(fenced["fence"]["token"], fence["token"], "{case}: {swept}");
                            let alert = fenced["fence"]["alert"]
                                .as_str()
                                .is_some_and(|alert| alert.contains(ALERT));
                            assert_eq!(alert, reason == "removal_unconfirmed", "{case}: {swept}");
                            let claim = lab.claim(&svc).expect(&case);
                            assert_eq!(
                                (&claim["device"], &claim["removing"]),
                                (&Value::Null, &Value::Null),
                                "{case}"
                            );
                        }
                        Cell::Unreadable => {
                            assert_eq!(fenced["kind"], "unreadable", "{case}: {swept}");
                            assert_eq!(after, before, "{case}: the claim left as it is");
                        }
                        Cell::Error => unreachable!(),
                    }
                    let mut expected_removed = removed.clone();
                    if expected == Cell::Resumed {
                        expected_removed.push((0, 1));
                    }
                    assert_eq!(lab.rbd.removed(), expected_removed, "{case}: removed");
                }
            }
        }
    }
}
