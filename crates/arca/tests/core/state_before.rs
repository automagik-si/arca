//! What a version of Arca OS 2 on trial leaves in the state directory. After a fallback the version before reads it, and one
//! file that it refuses stops `serve`, so the machine could neither be reached nor updated.
//! `tests/fixtures/state-0.151.0` holds the files as Arca 0.151.0 wrote them, with every form of a journal line.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use arca::desired_store::{DesiredStore, EntryChange};
use arca_approval::{FileNonces, FileSignCounts, NonceStore as _};
use arca_kernel::journal::JournalRecord;
use before::{
    reads_counts, reads_desired, reads_helpers, reads_journal, reads_nonces, reads_oauth,
    reads_route_intents,
};
use serde_json::json;

use crate::common::*;

mod before;

const FILES: [(&str, &str); 7] = [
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
    (
        "approval-nonces.jsonl",
        include_str!("../fixtures/state-0.151.0/approval-nonces.jsonl"),
    ),
    (
        "passkey-counts.jsonl",
        include_str!("../fixtures/state-0.151.0/passkey-counts.jsonl"),
    ),
    (
        "runner-firecracker-helpers.json",
        include_str!("../fixtures/state-0.151.0/runner-firecracker-helpers.json"),
    ),
    (
        "mcp-oauth.json",
        include_str!("../fixtures/state-0.151.0/mcp-oauth.json"),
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
    reads_nonces(&fs::read(scratch.path("approval-nonces.jsonl")).unwrap());
    reads_counts(&fs::read(scratch.path("passkey-counts.jsonl")).unwrap());
    reads_helpers(&fs::read(scratch.path("runner-firecracker-helpers.json")).unwrap());
    reads_oauth(&fs::read(scratch.path("mcp-oauth.json")).unwrap());
}

/// Every form of a journal line, as this version writes it.
#[test]
fn this_version_writes_each_journal_line_in_the_form_of_the_version_before() {
    let written: String = FILES[1]
        .1
        .lines()
        .map(|line| {
            let record: JournalRecord = serde_json::from_str(line).unwrap();
            serde_json::to_string(&record).unwrap() + "\n"
        })
        .collect();
    reads_journal(written.as_bytes());
    assert_eq!(written, FILES[1].1);
}

/// An approval and a pool of job machines on trial write these three. The tests of `mcp-oauth.json` are in `mcp_oauth.rs`.
#[test]
fn an_approval_and_a_pool_on_trial_leave_their_files_readable() {
    let scratch = Scratch::new("before-approval");
    for (name, content) in FILES {
        put(&scratch, name, content.as_bytes());
    }
    let mut nonces = FileNonces::open(&scratch.path("approval-nonces.jsonl")).unwrap();
    nonces.spend(&"5a".repeat(16), NOW).unwrap();
    let mut counts = FileSignCounts::open(&scratch.path("passkey-counts.jsonl")).unwrap();
    counts.advance(&"ab".repeat(32), 9).unwrap();
    let cfg = serde_json::from_value(json!({
        "stateDir": scratch.dir,
        "listen": { "unix": scratch.path("arca.sock") },
        "tokens": { "hashDir": scratch.path("tokens") },
        "kernel": { "droiddProjects": ["droid"] },
        "runners": { "pools": [{
            "name": "example", "binding": "example", "launcher": "firecracker",
            "budget": { "cpu": 2, "memory": "2GiB" },
            "classes": [{ "labels": ["example"], "cpu": 2, "memory": "2GiB", "max": 1 }],
            "firecracker": {
                "kernel": "vmlinux", "rootfs": "root.ext4", "subnet": "192.0.2.0/24", "helper": ["true"],
            },
        }] },
    }))
    .unwrap();
    arca::runners::remove_gone_pools(&cfg).unwrap();
    all_readable(&scratch);
    for (name, content) in &FILES[3..6] {
        let now = fs::read_to_string(scratch.path(name)).unwrap();
        assert!(now.len() > content.len(), "{name} was written: {now}");
    }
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
