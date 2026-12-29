//! A cold move on this helper's durable records and files.
use super::super::super::cold;
use super::*;
use arca_fc_migrate::cold::{Arrival, GuestState, Mark, Status};

const PLAN: &str = "0505050505050505050505050505050505050505050505050505050505050505";

fn end(fixture: &Fixture, word: &str) -> Result<String, String> {
    cold::decide(&fixture.0, &fixture.0.store, ID, &peer(), word)
}

fn prepare_cold(fixture: &Fixture) -> Result<String, String> {
    cold::prepare(&fixture.0, &fixture.0.store, ID, &peer(), PLAN, 4)
}

/// The answer as the machine's Arca reads it. Its own tests run on a model that takes the same steps as these tests.
fn status(fixture: &Fixture) -> Status {
    let text = cold::status(&fixture.0, &fixture.0.store, ID).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn bootable(fixture: &Fixture) -> bool {
    require_bootable(&DiskOwnership::lock(&fixture.0, ID).unwrap()).is_ok()
}

/// The kernel removed the group of the guest's processes.
fn dead(fixture: &Fixture) {
    let _ = fs::remove_dir_all(fixture.group(""));
}

/// The jail of a guest whose disk is there already.
fn jail(fixture: &Fixture) -> PathBuf {
    new_jail(&fixture.0, MARK, &name(ID)).unwrap().0
}

/// The source is fenced and stopped, and the target holds the verified copy under its unfinished name.
fn trying(source: &Fixture, target: &Fixture) -> AttemptTuple {
    source.guest();
    source.group("populated 0\n");
    let tuple = source.activated(target);
    local::ensure_directory(&target.0).unwrap();
    fs::write(cold::stage_path(&target.0, ID), "copy").unwrap();
    let (_, mut ledger) = target.records();
    let admitted = LedgerEntry::Admitted(tuple);
    ledger
        .cas(
            &tuple.migration_id,
            Some(&admitted),
            LedgerEntry::Trying(tuple),
        )
        .unwrap();
    tuple
}

#[test]
fn cold_commands_round_trip() {
    let id = || ID.to_owned();
    let mut commands = vec![
        WorkspaceCommand::ColdPrepare {
            id: id(),
            peer: peer(),
            plan: PLAN.into(),
            bytes: 7,
        },
        WorkspaceCommand::ColdDiscard(id()),
        WorkspaceCommand::ColdBegin(id()),
        WorkspaceCommand::ColdDecide {
            id: id(),
            peer: peer(),
            word: "runs".into(),
        },
        WorkspaceCommand::ColdStatus(id()),
        WorkspaceCommand::GuestAnswers {
            id: id(),
            address: network().address,
        },
    ];
    for last in [true, false] {
        commands.push(WorkspaceCommand::ColdSend {
            id: id(),
            peer: peer(),
            plan: PLAN.into(),
            last,
        });
    }
    for command in commands {
        let words = Command::Workspace(command.clone()).args();
        assert_eq!(Command::parse(&words).unwrap(), Command::Workspace(command));
    }
}

#[test]
fn a_move_waits_for_the_short_step_of_a_machine_that_shares_its_lock() {
    let fixture = Fixture::new();
    assert_eq!(ID[4..6], NEIGHBOUR[4..6]);
    let other = DiskOwnership::lock(&fixture.0, NEIGHBOUR).unwrap();
    std::thread::scope(|scope| {
        let asked = scope.spawn(|| status(&fixture));
        std::thread::sleep(Duration::from_millis(200));
        assert!(!asked.is_finished());
        drop(other);
        assert_eq!(asked.join().unwrap().arrival, None);
    });
}

#[test]
fn only_a_guest_on_trial_gets_its_disk_and_may_boot() {
    let (source, target) = (Fixture::new(), Fixture::new());
    assert!(!status(&target).admitted);
    prepare_cold(&target).unwrap();
    assert!(status(&target).admitted);
    assert!(
        cold::begin(&target.0, ID)
            .unwrap_err()
            .contains("no machine is on trial")
    );
    let tuple = trying(&source, &target);
    assert_eq!(status(&source).mark, Some(Mark::Activated));
    assert_eq!(status(&target).arrival, Some(Arrival::Trying));
    assert!(status(&target).bytes.is_none() && status(&target).staged_bytes.is_some());
    assert!(!bootable(&source));
    // A crash may come between any two steps, so the step can run again.
    for _ in 0..2 {
        cold::begin(&target.0, ID).unwrap();
        assert_eq!(
            fs::read_to_string(disk_path(&target.0, ID)).unwrap(),
            "copy"
        );
    }
    assert!(!status(&target).admitted);
    assert!(bootable(&target) && prepare_cold(&target).is_err());
    assert!(
        source
            .settle(&target)
            .unwrap_err()
            .contains("still checking")
    );

    let server = api(&jail(&target), &[RUNNING]);
    end(&target, "runs").unwrap();
    server.join().unwrap();
    let (_, ledger) = target.records();
    assert_eq!(
        ledger.get(&tuple.migration_id),
        Ok(Some(LedgerEntry::Resumed(tuple)))
    );
    // The fence is gone with the outcome, also while the source does not know it yet.
    assert_eq!(status(&target).arrival, None);
    assert_eq!(status(&source).mark, Some(Mark::Activated));
    assert!(source.settle(&target).unwrap().moved);
    assert_eq!(status(&source).mark, Some(Mark::Retired));
    assert_eq!(status(&source).guest, GuestState::Stopped);
    assert_eq!(status(&target).arrival, None);
    assert!(bootable(&target) && !bootable(&source));
}

#[test]
fn a_guest_that_never_served_leaves_the_target_and_may_start_on_the_source() {
    let (source, target) = (Fixture::new(), Fixture::new());
    trying(&source, &target);
    cold::begin(&target.0, ID).unwrap();
    let server = api(&jail(&target), &[RUNNING]);
    assert!(
        end(&target, "never-served").is_err(),
        "the guest still runs"
    );
    server.join().unwrap();
    dead(&target);
    end(&target, "never-served").unwrap();
    let there = status(&target);
    assert_eq!((there.arrival, there.bytes), (None, None));
    assert!(!bootable(&source));
    let settled = source.settle(&target).unwrap();
    assert!(!settled.moved && settled.source_state == SourceState::Stopped);
    assert!(bootable(&source) && disk_path(&source.0, ID).is_file());
    assert_eq!(status(&source).mark, None);
}

#[test]
fn a_guest_that_may_have_worked_starts_nowhere_until_the_owner_chose() {
    for keep in ["keep-target", "keep-source"] {
        let (source, target) = (Fixture::new(), Fixture::new());
        trying(&source, &target);
        cold::begin(&target.0, ID).unwrap();
        jail(&target);
        dead(&target);
        end(&target, "undecided").unwrap();
        assert_eq!(status(&target).arrival, Some(Arrival::Held));
        for word in ["runs", "never-served", "undecided"] {
            assert!(end(&target, word).is_err());
        }
        // Nothing else may start either copy, take the ID or remove a disk.
        assert!(!bootable(&source) && !bootable(&target));
        assert!(prepare_cold(&target).is_err() && cold::discard(&target.0, ID).is_err());
        let owner = DiskOwnership::lock(&target.0, ID).unwrap();
        assert!(remove_local(&owner, || panic!("removed the disk")).is_err());
        drop(owner);
        assert!(
            source
                .settle(&target)
                .unwrap_err()
                .contains("chooses which disk")
        );
        assert!(disk_path(&source.0, ID).is_file() && disk_path(&target.0, ID).is_file());

        end(&target, keep).unwrap();
        let again = (keep == "keep-target").then_some(Arrival::Trying);
        assert_eq!(status(&target).arrival, again);
        // Without the fence there is no disk here either.
        assert_eq!(
            bootable(&target) && disk_path(&target.0, ID).is_file(),
            keep == "keep-target"
        );
        assert!(!bootable(&source));
        if keep == "keep-source" {
            assert!(!source.settle(&target).unwrap().moved && bootable(&source));
            assert!(absent(&disk_path(&target.0, ID)).unwrap());
        }
    }
}

#[test]
fn a_machine_may_come_back_to_the_host_that_gave_it_away() {
    let (away, home) = (Fixture::new(), Fixture::new());
    let old = away.activated(&home);
    local::ensure_directory(&home.0).unwrap();
    fs::write(disk_path(&home.0, ID), "old").unwrap();
    dead(&home);
    // A mark that is not settled still fences the old copy.
    home.mark()
        .cas(None, Some(SourceMark::Activated(old)))
        .unwrap();
    let (_, mut ledger) = home.records();
    ledger
        .clear_dest_fence(&workspace(), DestFence::from(&old))
        .unwrap();
    assert!(prepare_cold(&home).unwrap_err().contains("fenced"));
    home.mark()
        .cas(
            Some(&SourceMark::Activated(old)),
            Some(SourceMark::Retired(old)),
        )
        .unwrap();
    prepare_cold(&home).unwrap();
    assert!(prepare(&home.0, &home.0.store, ID, &peer(), &network(), None).is_err());

    // An attempt that ends before the hand over leaves the old copy as it was.
    let tuple = AttemptTuple {
        migration_id: MigrationId([8; 16]),
        ..old
    };
    let (keys, _) = home.records();
    fs::write(cold::stage_path(&home.0, ID), "part").unwrap();
    admit(&mut ledger, &keys, &SystemClock, tuple).unwrap();
    let here = status(&home);
    assert_eq!(
        (here.mark, here.arrival),
        (Some(Mark::Retired), Some(Arrival::Admitted))
    );
    prepare_cold(&home).unwrap();
    assert_eq!(status(&home).arrival, None);
    assert_eq!(fs::read_to_string(disk_path(&home.0, ID)).unwrap(), "old");

    let tuple = AttemptTuple {
        migration_id: MigrationId([9; 16]),
        ..old
    };
    admit(&mut ledger, &keys, &SystemClock, tuple).unwrap();
    let admitted = LedgerEntry::Admitted(tuple);
    ledger
        .cas(
            &tuple.migration_id,
            Some(&admitted),
            LedgerEntry::Trying(tuple),
        )
        .unwrap();
    // The old move's end must not delete the disk that is now the newest one.
    assert!(finish(&home.0, &home.0.store, ID, Path::new("/sys/block")).is_err());
    fs::write(cold::stage_path(&home.0, ID), "new").unwrap();
    cold::begin(&home.0, ID).unwrap();
    assert_eq!(fs::read_to_string(disk_path(&home.0, ID)).unwrap(), "new");
    assert_eq!(status(&home).mark, None);
    assert!(bootable(&home));
}

#[test]
fn a_move_never_touches_the_image_or_a_neighbour_that_was_made_from_it() {
    let (source, target) = (Fixture::new(), Fixture::new());
    let imports = source.0.store.join(".vm-imports");
    fs::create_dir(&imports).unwrap();
    fs::set_permissions(&imports, fs::Permissions::from_mode(0o700)).unwrap();
    let shared = imports.join("shared.ext4");
    image(&new_file(&shared).unwrap());
    for id in [ID, NEIGHBOUR] {
        local::adopt(&source.0, id, "shared.ext4", 4096).unwrap();
    }
    let kept = [shared, disk_path(&source.0, NEIGHBOUR)];
    let facts = || {
        kept.clone().map(|path| {
            let meta = fs::metadata(&path).unwrap();
            (meta.ino(), meta.mtime_nsec(), fs::read(path).unwrap())
        })
    };
    let before = facts();
    // The machine writes, and the change stays its own.
    let own = fs::OpenOptions::new()
        .write(true)
        .open(disk_path(&source.0, ID))
        .unwrap();
    own.write_all_at(b"own", 0).unwrap();

    let tuple = source.activated(&target);
    fs::write(cold::stage_path(&target.0, ID), "copy").unwrap();
    let (_, mut ledger) = target.records();
    let admitted = LedgerEntry::Admitted(tuple);
    let trying = LedgerEntry::Trying(tuple);
    ledger
        .cas(&tuple.migration_id, Some(&admitted), trying)
        .unwrap();
    cold::begin(&target.0, ID).unwrap();
    let server = api(&jail(&target), &[RUNNING]);
    end(&target, "runs").unwrap();
    server.join().unwrap();
    assert!(source.settle(&target).unwrap().moved);
    let devices = source.0.store.join("block-devices");
    fs::create_dir(&devices).unwrap();
    finish(&source.0, &source.0.store, ID, &devices).unwrap();
    assert!(absent(&disk_path(&source.0, ID)).unwrap());
    assert!(before == facts());
    let left = status(&source);
    assert_eq!((left.mark, left.arrival, left.bytes), (None, None, None));
    // A crash after the disk was deleted leaves the mark, and the next finish clears it.
    let retired = SourceMark::Retired(tuple);
    source.mark().cas(None, Some(retired)).unwrap();
    finish(&source.0, &source.0.store, ID, &devices).unwrap();
    assert_eq!(status(&source).mark, None);

    // It may come back, and an attempt that is dropped or given back leaves them alone as well.
    prepare_cold(&source).unwrap();
    fs::write(cold::stage_path(&source.0, ID), "part").unwrap();
    assert!(status(&source).admitted);
    cold::discard(&source.0, ID).unwrap();
    assert!(!status(&source).admitted);
    assert!(absent(&cold::stage_path(&source.0, ID)).unwrap());
    assert!(before == facts());
}

/// Whether a release from before the first move boots, changes or removes the disk of this machine. It knows no other
/// record of a move, and refuses every word in the marker that is not an owner's.
fn older_release_takes(host: &Fixture) -> bool {
    match fs::read(host.0.jails.join("arca-workspace-disks").join(ID)) {
        Ok(word) => [&b"rbd"[..], b"helper", b"backend"].contains(&&word[..]),
        Err(error) => error.kind() == io::ErrorKind::NotFound,
    }
}

#[test]
fn an_older_release_keeps_off_a_disk_for_as_long_as_the_mark_is_there() {
    for (word, moved) in [("runs", true), ("never-served", false)] {
        let (source, target) = (Fixture::new(), Fixture::new());
        assert!(older_release_takes(&source));
        trying(&source, &target);
        assert!(!older_release_takes(&source) && older_release_takes(&target));
        cold::begin(&target.0, ID).unwrap();
        if moved {
            let server = api(&jail(&target), &[RUNNING]);
            end(&target, word).unwrap();
            server.join().unwrap();
        } else {
            jail(&target);
            dead(&target);
            end(&target, word).unwrap();
        }
        assert!(!older_release_takes(&source));
        assert_eq!(source.settle(&target).unwrap().moved, moved);
        // This release knows both, so the word is no owner's to it.
        assert_eq!(bootable(&source), !moved);
        assert_eq!(older_release_takes(&source), !moved);
        let owner = DiskOwnership::lock(&source.0, ID).unwrap();
        assert!(owner.owner().unwrap().is_none());
        drop(owner);
        if moved {
            dead(&source);
            let devices = source.0.store.join("block-devices");
            fs::create_dir(&devices).unwrap();
            finish(&source.0, &source.0.store, ID, &devices).unwrap();
        }
        // It may come back here, and nothing is left that would stop an older release then.
        assert!(older_release_takes(&source) && status(&source).mark.is_none());
        assert!(older_release_takes(&target) && !moved | bootable(&target));
    }
}

#[test]
fn a_machine_on_trial_where_it_once_lived_is_no_older_releases_loss() {
    let (away, home) = (Fixture::new(), Fixture::new());
    let old = away.activated(&home);
    let (_, mut ledger) = home.records();
    let retired = SourceMark::Retired(old);
    home.mark().cas(None, Some(retired)).unwrap();
    assert!(!older_release_takes(&home));
    let admitted = LedgerEntry::Admitted(old);
    ledger
        .cas(&old.migration_id, Some(&admitted), LedgerEntry::Trying(old))
        .unwrap();
    fs::write(cold::stage_path(&home.0, ID), "new").unwrap();
    cold::begin(&home.0, ID).unwrap();
    // The other host is fenced, so this copy may boot here under any release.
    assert!(older_release_takes(&home) && bootable(&home));
}

#[test]
fn the_mark_is_never_there_without_the_word_for_older_releases() {
    let (source, target) = (Fixture::new(), Fixture::new());
    let tuple = source.activated(&target);
    let mark = SourceMark::Activated(tuple);
    let marker = source.marker();
    source.mark().cas(Some(&mark), None).unwrap();
    // A word that cannot be written stops the handover before the mark.
    fs::write(&marker, "backend").unwrap();
    assert!(source.mark().cas(None, Some(mark)).is_err());
    assert!(absent(&marker.with_extension("moved")).unwrap());
    assert_eq!(fs::read(&marker).unwrap(), b"backend");
    fs::remove_file(&marker).unwrap();

    // A helper that was cut between the two leaves the word alone, and the next step of this machine takes it away.
    fs::write(&marker, "moved").unwrap();
    assert_eq!(status(&source).mark, None);
    assert!(older_release_takes(&source));
    source.mark().cas(None, Some(mark)).unwrap();
    assert_eq!(status(&source).mark, Some(Mark::Activated));
    assert!(!older_release_takes(&source));
}
