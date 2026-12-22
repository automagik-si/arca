//! What a version of Arca OS 2 on trial leaves in the state directory. After a fallback the version before reads it, and one
//! file that it refuses stops `serve`, so the machine could neither be reached nor updated.
//! `tests/fixtures/state-0.151.0` holds the files as Arca 0.151.0 wrote them, with every form of a journal line.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use arca::desired_store::{DesiredStore, EntryChange};
use before::{reads_desired, reads_journal, reads_route_intents};
use serde_json::json;

use crate::common::*;

mod before;

const FILES: [(&str, &str); 3] = [
    (
        "desired.json",
        include_str!("../fixtures/state-0.151.0/desired.json"),
    ),
    (
        "journal.jsonl",
        include_str!("../fixtures/state-0.151.0/journal.jsonl"),
    ),
    (
        "route-intents.json",
        include_str!("../fixtures/state-0.151.0/route-intents.json"),
    ),
];
/// The secret half of the test node that signed `desired.json`.
const NODE_KEY: [u8; 32] = [7; 32];

fn put(scratch: &Scratch, name: &str, content: &[u8]) {
    fs::write(scratch.path(name), content).unwrap();
    fs::set_permissions(scratch.path(name), fs::Permissions::from_mode(0o600)).unwrap();
}

fn all_readable(scratch: &Scratch) {
    reads_desired(&fs::read(scratch.path("desired.json")).unwrap());
    reads_journal(&fs::read(scratch.path("journal.jsonl")).unwrap());
    reads_route_intents(&fs::read(scratch.path("route-intents.json")).unwrap());
}

#[test]
fn a_start_on_trial_leaves_the_files_readable_for_the_version_before() {
    let scratch = Scratch::new("before");
    put(&scratch, "node.key", &NODE_KEY);
    for (name, content) in FILES {
        put(&scratch, name, content.as_bytes());
    }
    all_readable(&scratch);

    // The entry of the document is not applied yet, so this start writes to the journal and changes the applied state.
    let fake = start_fake(&scratch);
    let owner = SkKey::from_seed(1);
    let start = || {
        kernel(
            &scratch,
            &fake,
            verifier_for(&scratch, &[&owner], "trial"),
            NOW,
        )
        .expect("this version starts with the files of the version before")
    };
    drop(start());
    all_readable(&scratch);
    let journal = fs::read_to_string(scratch.path("journal.jsonl")).unwrap();
    assert!(journal.starts_with(FILES[1].1) && journal.len() > FILES[1].1.len());
    assert_ne!(
        fs::read_to_string(scratch.path("desired.json")).unwrap(),
        FILES[0].1
    );

    // A start that changes nothing does not write the state file again, not even in the same form.
    let written = fs::metadata(scratch.path("desired.json")).unwrap().ino();
    drop(start());
    all_readable(&scratch);
    assert_eq!(
        fs::metadata(scratch.path("desired.json")).unwrap().ino(),
        written
    );

    // A config that a plugin does not know stops that entry alone, so the version before starts with one from a newer version.
    let newer = entry(
        "toy-newer",
        "toy.scratch",
        json!({ "tag": "t9", "later": 1 }),
    );
    DesiredStore::open(&scratch.dir, node_key_at(&scratch.dir))
        .unwrap()
        .propose(vec![EntryChange::Put(newer)], NOW)
        .unwrap();
    drop(start());
    all_readable(&scratch);
}
