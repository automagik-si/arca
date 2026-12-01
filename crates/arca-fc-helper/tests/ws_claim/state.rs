//! The state folder the claims live in, the host lock, the folder syncs, and the inventory of the host's mappings.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

use arca_fc_helper::ws_claim::inventory;

use crate::lab::{Lab, UNRELATED, image, svc_id};

/// Every way into the claims: refused, with no `rbd` step.
fn refused(lab: &Lab, case: &str) {
    let calls = lab.rbd.calls().len();
    let host = lab.host();
    assert!(host.hold().is_err(), "{case}: the claims were opened");
    assert_eq!(lab.rbd.calls().len(), calls, "{case}: an rbd step");
}

#[test]
fn the_state_folder_is_checked_before_anything_is_made_or_changed_in_it() {
    let lab = Lab::new();
    let lib = lab.top.0.join("lib");
    let real = lab.top.0.join("real");
    fs::create_dir(&real).expect("real");
    fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).expect("mode");
    // Above the state folder: a link, a folder others may write, a sticky one that is not root's.
    fs::remove_dir(&lib).expect("lib");
    symlink(&real, &lib).expect("link");
    refused(&lab, "a link above");
    assert_eq!(fs::read_dir(&real).expect("real").count(), 0);
    fs::remove_file(&lib).expect("link");
    fs::create_dir(&lib).expect("lib");
    for mode in [0o777, 0o775, 0o1777] {
        if mode == 0o1777 && rustix::process::geteuid().is_root() {
            continue;
        }
        fs::set_permissions(&lib, fs::Permissions::from_mode(mode)).expect("mode");
        refused(&lab, &format!("{mode:o} above"));
        assert_eq!(
            fs::metadata(&lib).expect("lib").mode() & 0o7777,
            mode,
            "never chmodded"
        );
        assert_eq!(fs::read_dir(&lib).expect("lib").count(), 0);
    }
    fs::set_permissions(&lib, fs::Permissions::from_mode(0o755)).expect("mode");
    // The state folder or the claims' folder: a link, or open to others.
    let state = lab.state_dir();
    for (case, at) in [("state", state.clone()), ("claims", lab.claims())] {
        symlink(&real, &at).expect("link");
        refused(&lab, &format!("the {case} folder a link"));
        fs::remove_file(&at).expect("link");
        fs::create_dir(&at).expect("folder");
        fs::set_permissions(&at, fs::Permissions::from_mode(0o750)).expect("mode");
        refused(&lab, &format!("the {case} folder open to others"));
        assert_eq!(fs::metadata(&at).expect("there").mode() & 0o777, 0o750);
        fs::set_permissions(&at, fs::Permissions::from_mode(0o700)).expect("mode");
    }
    // The lock: a link, or a second name.
    let lock = state.join("ws.lock");
    let elsewhere = lab.top.0.join("elsewhere");
    fs::write(&elsewhere, "").expect("file");
    fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o600)).expect("mode");
    symlink(&elsewhere, &lock).expect("link");
    refused(&lab, "the lock a link");
    fs::remove_file(&lock).expect("link");
    fs::hard_link(&elsewhere, &lock).expect("link");
    refused(&lab, "the lock with a second name");
    fs::remove_file(&lock).expect("link");
    let host = lab.host();
    assert!(host.hold().is_ok(), "a sound state folder");
    // A claims' folder a crash left unmade is made on the next call, closed to others.
    let lab = Lab::new();
    fs::create_dir(lab.state_dir()).expect("state");
    fs::set_permissions(lab.state_dir(), fs::Permissions::from_mode(0o700)).expect("mode");
    let host = lab.host();
    assert!(host.hold().is_ok());
    assert_eq!(
        fs::metadata(lab.claims()).expect("run").mode() & 0o777,
        0o700
    );
}

#[test]
fn a_folder_made_but_not_synced_is_synced_again_on_the_next_call() {
    let lab = Lab::new();
    lab.rbd.world().every_sync_fails = true;
    let host = lab.host();
    let failed = host.hold().err();
    assert!(lab.state_dir().is_dir(), "the state folder was made");
    assert!(failed.is_some_and(|why| why.contains("Input/output error")));
    lab.rbd.world().every_sync_fails = false;
    lab.rbd.world().syncs.clear();
    let held = host.hold();
    assert!(held.is_ok(), "{:?}", held.err());
    drop(held);
    // The state folder's own name, made at the failed call, is synced in its parent now; then the state folder and
    // the claims' folder, after the lock is taken, so a name another call left unsynced is durable before it is read.
    let syncs = lab.rbd.syncs();
    let last: Vec<_> = syncs.iter().rev().take(3).rev().cloned().collect();
    assert_eq!(
        last,
        [lab.top.0.join("lib"), lab.state_dir(), lab.claims()],
        "{syncs:?}"
    );
}

#[test]
fn the_inventory_reads_every_mapping_whole_and_reconciled() {
    let lab = Lab::new();
    let svc = svc_id();
    let token = format!("{:032x}", 0xabc_u128);
    let (mine, _) = lab.rbd.add(&image(&svc), Some(&token), false);
    let (other, _) = lab.rbd.add(UNRELATED, None, true);
    let host = lab.host();
    let found = inventory(&host).expect("inventory");
    assert_eq!(
        found.iter().map(|mapping| mapping.id).collect::<Vec<_>>(),
        [mine, other]
    );
    assert!(found[0].holds(&token) && !found[1].holds(&token));
    assert!(found[1].ro && !found[0].ro);
    assert!(
        !format!("{found:?}").contains(&token),
        "a map token is never printed"
    );
    // A mapping on the bus without its block disk, or a disk without its mapping: never whole.
    fs::rename(
        lab.rbd.blocks.join(format!("rbd{other}")),
        lab.top.0.join("aside"),
    )
    .expect("hide");
    assert!(inventory(&host).is_err_and(|why| why.contains("nothing is proven")));
    fs::rename(
        lab.top.0.join("aside"),
        lab.rbd.blocks.join(format!("rbd{other}")),
    )
    .expect("back");
    fs::rename(
        lab.rbd.devices.join(other.to_string()),
        lab.top.0.join("aside"),
    )
    .expect("hide");
    assert!(inventory(&host).is_err_and(|why| why.contains("nothing is proven")));
    fs::rename(
        lab.top.0.join("aside"),
        lab.rbd.devices.join(other.to_string()),
    )
    .expect("back");
    // An empty device list beside a listed disk.
    let empty = Lab::new();
    fs::create_dir(empty.rbd.blocks.join("rbd0")).expect("disk");
    assert!(inventory(&empty.host()).is_err());
    // A field that cannot be read, a field that is not what the kernel writes, a name that is no number.
    let config = lab.rbd.devices.join(format!("{other}/config_info"));
    fs::rename(&config, lab.top.0.join("config")).expect("hide");
    assert!(inventory(&host).is_err());
    fs::rename(lab.top.0.join("config"), &config).expect("back");
    let ro = lab.rbd.blocks.join(format!("rbd{other}/ro"));
    fs::write(&ro, "2\n").expect("ro");
    assert!(inventory(&host).is_err());
    fs::write(&ro, "1\n").expect("ro");
    fs::create_dir(lab.rbd.devices.join("x1")).expect("odd");
    assert!(inventory(&host).is_err());
    fs::remove_dir(lab.rbd.devices.join("x1")).expect("odd");
    assert_eq!(inventory(&host).expect("whole again").len(), 2);
}

#[test]
fn a_missing_device_list_is_no_mapping_only_when_krbd_is_shown_not_loaded() {
    // The device list, the krbd bus folder or every bus gone while an rbd disk is in the block view: no answer.
    for hidden in ["sys/bus/rbd/devices", "sys/bus/rbd", "sys/bus"] {
        let lab = Lab::new();
        lab.rbd.add(&image(&svc_id()), None, false);
        let (at, to) = (lab.top.0.join(hidden), lab.top.0.join("hidden"));
        fs::rename(&at, &to).expect("hide");
        assert!(inventory(&lab.host()).is_err(), "{hidden} missing");
    }
    // The device list gone, its bus folder still there: no answer either.
    let lab = Lab::new();
    fs::remove_dir(&lab.rbd.devices).expect("devices");
    assert!(inventory(&lab.host()).is_err(), "the krbd bus is there");
    // krbd not loaded: no krbd bus among the buses listed, no rbd disk in the block view.
    let lab = Lab::new();
    fs::create_dir(lab.top.0.join("sys/bus/pci")).expect("bus");
    fs::create_dir(lab.top.0.join("sys/block/sda")).expect("disk");
    fs::remove_dir_all(lab.top.0.join("sys/bus/rbd")).expect("krbd");
    assert_eq!(inventory(&lab.host()).expect("krbd not loaded").len(), 0);
    // ... but with no block view to show it, or no bus listed, it proves nothing.
    for hidden in ["sys/block", "sys/bus/pci"] {
        let (at, to) = (lab.top.0.join(hidden), lab.top.0.join("hidden"));
        fs::rename(&at, &to).expect("hide");
        assert!(inventory(&lab.host()).is_err(), "{hidden} missing");
        fs::rename(&to, &at).expect("back");
    }
}
