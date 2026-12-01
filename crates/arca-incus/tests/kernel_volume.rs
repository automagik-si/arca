#![cfg(feature = "write")]
//! The writer of kernel-marked block volumes, tested against the fake Incus under a fresh temporary directory. No test
//! connects to a real Incus socket. A refusal is checked twice: the writer returns `IncusError::Refused`, and the fake
//! records no write.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arca_incus::{
    FakeIncus, FakeState, IncusError, IncusRead, KernelVolumes, ProjectFamily, Target, UnixIncus,
    UnixIncusWriter,
};
use arca_kernel::canon::Digest;
use arca_kernel::desired::EntryId;
use arca_kernel::ownership::{IncusKind, ObjectRef, OwnerClass, classify};
use serde_json::{Value, json};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/state.json");
const MARK: &str = "user.arcakernel.entry";
const INCARNATION: &str = "user.arcakernel.incarnation";
const ENTRY: &str = "ws1";
const PROJECT: &str = "svc";
const POOL: &str = "incus";
const GIB: u64 = 1024 * 1024 * 1024;

/// A fresh temporary directory, removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .subsec_nanos();
        let dir =
            std::env::temp_dir().join(format!("arca-kvol-{}-{nanos}-{tag}", std::process::id()));
        fs::create_dir_all(&dir).expect("create the scratch directory");
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The fixture, with a Ceph RBD pool, a project that keeps its own volumes, and a stopped virtual machine whose disk
/// `data` is the custom volume `ws-mounted` of the pool.
fn start(tag: &str) -> (Scratch, FakeIncus) {
    start_with(tag, "ceph", true)
}

/// [`start`], with the pool's driver `driver`, and the project's `features.storage.volumes` set only when `volumes`.
fn start_with(tag: &str, driver: &str, volumes: bool) -> (Scratch, FakeIncus) {
    let dir = Scratch::new(tag);
    let mut state = FakeState::load(Path::new(FIXTURE)).expect("load the fixture");
    state.pools.push((
        POOL.to_string(),
        json!({"space": {"used": 0, "total": 1u64 << 40}, "inodes": {"used": 0, "total": 1u64 << 20}}),
    ));
    if volumes {
        let project = state
            .projects
            .iter_mut()
            .find(|project| project["name"] == PROJECT)
            .expect("the project");
        project["config"]["features.storage.volumes"] = json!("true");
    }
    state.instances.push(json!({
        "name": "vm1", "project": PROJECT, "type": "virtual-machine", "status": "Stopped", "config": {},
        "devices": {"data": {"type": "disk", "pool": POOL, "source": "ws-mounted"}}
    }));
    let fake = FakeIncus::start(&dir.0, state).expect("start the fake");
    fake.set_pool_driver(POOL, driver);
    (dir, fake)
}

fn writer(fake: &FakeIncus) -> UnixIncusWriter {
    UnixIncusWriter::new(
        fake.socket().to_path_buf(),
        EntryId(ENTRY.to_string()),
        BTreeMap::new(),
        ProjectFamily::new([PROJECT], ["droid"]).expect("the family"),
    )
}

fn volumes(fake: &FakeIncus) -> KernelVolumes {
    KernelVolumes::new(writer(fake))
}

fn target(name: &str) -> Target {
    ObjectRef {
        kind: IncusKind::Volume,
        project: PROJECT.to_string(),
        parent: Some(POOL.to_string()),
        name: name.to_string(),
        uuid: None,
    }
}

fn path(name: &str) -> String {
    format!("/1.0/storage-pools/{POOL}/volumes/custom/{name}?project={PROJECT}")
}

/// The volume as Incus serves it, read with the GET-only client.
fn incus_reads(fake: &FakeIncus, name: &str) -> Result<Value, IncusError> {
    UnixIncus::new(fake.socket().to_path_buf()).get(&path(name))
}

fn own_config(metadata: &Value) -> BTreeMap<String, String> {
    metadata["config"]
        .as_object()
        .expect("a config")
        .iter()
        .map(|(key, value)| (key.clone(), value.as_str().expect("text").to_string()))
        .collect()
}

/// A custom volume made by another hand, the way another manager's create would reach Incus.
fn made_by_hand(fake: &FakeIncus, name: &str, content_type: &str, config: Value) {
    let body = json!({"name": name, "content_type": content_type, "config": config}).to_string();
    let mut stream = UnixStream::connect(fake.socket()).expect("connect to the fake");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let request = format!(
        "POST /1.0/storage-pools/{POOL}/volumes/custom?project={PROJECT} HTTP/1.1\r\nHost: incus\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).expect("write");
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    assert!(
        incus_reads(fake, name).is_ok(),
        "the hand-made volume {name} is there"
    );
}

/// A PATCH of the volume by another hand, with no `If-Match`.
fn patch_by_hand(fake: &FakeIncus, name: &str, patch: Value) {
    let patch = patch.to_string();
    let mut stream = UnixStream::connect(fake.socket()).expect("connect to the fake");
    stream
        .write_all(
            format!(
                "PATCH {} HTTP/1.1\r\nHost: incus\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{patch}",
                path(name),
                patch.len()
            )
            .as_bytes(),
        )
        .expect("write");
    let _ = stream.read_to_end(&mut Vec::new());
}

fn refused<T: std::fmt::Debug>(result: Result<T, IncusError>) -> String {
    match result {
        Err(IncusError::Refused(reason)) => reason,
        other => panic!("expected a refusal: {other:?}"),
    }
}

fn removal() -> Digest {
    Digest::of(b"the removal of one workspace")
}

#[test]
fn a_kernel_volume_is_made_block_with_the_entrys_mark_and_classes_as_that_entrys() {
    let (_dir, fake) = start("make");
    let volumes = volumes(&fake);
    let made = volumes
        .create(PROJECT, POOL, "ws-aa", 20 * GIB)
        .expect("the volume is made");
    assert_eq!(made.target(), &target("ws-aa"));
    assert_eq!(made.entry(), &EntryId(ENTRY.to_string()));
    assert_eq!(made.size(), Some((20 * GIB).to_string().as_str()));
    assert!(made.used_by().is_empty(), "nothing mounts a new volume");

    let metadata = incus_reads(&fake, "ws-aa").expect("Incus has the volume");
    assert_eq!(metadata["content_type"], "block");
    assert_eq!(
        classify(&own_config(&metadata), &BTreeMap::new()),
        OwnerClass::Kernel {
            entry: EntryId(ENTRY.to_string())
        },
        "the volume's own config classes it as the entry's"
    );
    let writes = fake.writes();
    assert_eq!(writes.len(), 1, "one create: {writes:?}");
    assert_eq!(writes[0].method, "POST");
    assert!(
        writes[0].path.starts_with(&format!(
            "/1.0/storage-pools/{POOL}/volumes/custom?project={PROJECT}"
        )),
        "{writes:?}"
    );
    let mut keys = writes[0].config_keys.clone();
    keys.sort();
    assert_eq!(
        keys,
        ["size", MARK, INCARNATION],
        "the size, the mark and the incarnation, nothing else"
    );

    let read = volumes.read(PROJECT, POOL, "ws-aa").expect("read back");
    assert_eq!(read.size(), made.size());

    // A taken name, a size of nothing and a project outside the family send no write.
    refused(volumes.create(PROJECT, POOL, "ws-aa", 20 * GIB));
    refused(volumes.create(PROJECT, POOL, "ws-zero", 0));
    refused(volumes.create("droid", POOL, "ws-cc", GIB));
    assert_eq!(fake.writes().len(), 1, "a refused create sends nothing");
}

#[test]
fn a_volume_unmarked_another_entrys_or_another_systems_is_neither_read_nor_deleted() {
    let (_dir, fake) = start("foreign");
    made_by_hand(&fake, "ws-plain", "block", json!({}));
    made_by_hand(&fake, "ws-other", "block", json!({MARK: "other"}));
    made_by_hand(
        &fake,
        "ws-arca",
        "block",
        json!({"user.arca.template": "automagik"}),
    );
    made_by_hand(
        &fake,
        "ws-both",
        "block",
        json!({MARK: ENTRY, "user.arca.owner": "x"}),
    );
    let before = fake.writes().len();
    let volumes = volumes(&fake);
    for name in ["ws-plain", "ws-other", "ws-arca", "ws-both"] {
        refused(volumes.read(PROJECT, POOL, name));
    }

    // A volume read as the entry's that another owner's key reached since is not deleted.
    let made = volumes
        .create(PROJECT, POOL, "ws-taken", GIB)
        .expect("made");
    let made_writes = fake.writes().len();
    patch_by_hand(
        &fake,
        "ws-taken",
        json!({"config": {"user.arca.owner": "x"}}),
    );
    let after_patch = fake.writes().len();
    refused(volumes.delete(&made, &removal()));
    assert_eq!(
        fake.writes().len(),
        after_patch,
        "a refused delete sends nothing"
    );
    assert!(made_writes > before);
    for name in ["ws-plain", "ws-other", "ws-arca", "ws-both", "ws-taken"] {
        assert!(incus_reads(&fake, name).is_ok(), "{name} is still there");
    }
}

#[test]
fn a_deleted_kernel_volume_reads_back_absent_and_a_retry_after_a_crash_finishes() {
    let (_dir, fake) = start("delete");
    let volumes = volumes(&fake);
    let made = volumes.create(PROJECT, POOL, "ws-gone", GIB).expect("made");
    volumes.delete(&made, &removal()).expect("deleted");
    match incus_reads(&fake, "ws-gone") {
        Err(IncusError::Status { code: 404, .. }) => {}
        other => panic!("the volume should be gone: {other:?}"),
    }
    let methods: Vec<String> = fake.writes().iter().map(|w| w.method.clone()).collect();
    assert_eq!(
        methods,
        ["POST", "PATCH", "DELETE"],
        "create, retire, delete"
    );

    // A removal that stopped after its retiring mark finishes with the same digest, and no other digest takes it over.
    let made = volumes.create(PROJECT, POOL, "ws-half", GIB).expect("made");
    let journal = writer(&fake);
    let owned = journal.read_owned(&target("ws-half")).expect("owned");
    journal.tombstone(&owned, &removal()).expect("retired");
    let writes = fake.writes().len();
    refused(volumes.delete(&made, &Digest::of(b"another removal")));
    assert_eq!(fake.writes().len(), writes, "another digest sends nothing");
    let again = volumes
        .read(PROJECT, POOL, "ws-half")
        .expect("still the entry's");
    volumes
        .delete(&again, &removal())
        .expect("the retry finishes");
    assert!(matches!(
        incus_reads(&fake, "ws-half"),
        Err(IncusError::Status { code: 404, .. })
    ));
}

#[test]
fn a_filesystem_volume_with_the_entrys_mark_is_not_a_kernel_volume() {
    let (_dir, fake) = start("filesystem");
    let journal = writer(&fake);
    journal
        .create(
            &target("ws-fs"),
            &json!({"content_type": "filesystem", "config": {MARK: ENTRY}}),
        )
        .expect("a filesystem volume of the entry's");
    let writes = fake.writes().len();
    let volumes = volumes(&fake);
    refused(volumes.read(PROJECT, POOL, "ws-fs"));
    assert_eq!(fake.writes().len(), writes, "a read sends nothing");
    assert!(incus_reads(&fake, "ws-fs").is_ok());
}

#[test]
fn a_volume_an_instance_mounts_names_it_in_used_by_and_is_not_deleted() {
    let (_dir, fake) = start("used");
    let volumes = volumes(&fake);
    let made = volumes
        .create(PROJECT, POOL, "ws-mounted", GIB)
        .expect("made");
    assert_eq!(
        made.used_by(),
        [format!("/1.0/instances/vm1?project={PROJECT}")],
        "the machine whose disk it is"
    );
    let writes = fake.writes().len();
    refused(volumes.delete(&made, &removal()));
    assert_eq!(
        fake.writes().len(),
        writes,
        "a volume in use is not retired"
    );
    let metadata = incus_reads(&fake, "ws-mounted").expect("still there");
    assert!(
        metadata["config"].get("user.arcakernel.retiring").is_none(),
        "{metadata}"
    );
}

#[test]
fn a_pool_that_is_not_ceph_rbd_neither_takes_nor_gives_a_kernel_volume() {
    for driver in ["zfs", "dir"] {
        let (_dir, fake) = start_with(driver, driver, true);
        made_by_hand(&fake, "ws-there", "block", json!({MARK: ENTRY}));
        let writes = fake.writes().len();
        let volumes = volumes(&fake);
        refused(volumes.create(PROJECT, POOL, "ws-new", GIB));
        refused(volumes.read(PROJECT, POOL, "ws-there"));
        assert_eq!(fake.writes().len(), writes, "{driver}: nothing is sent");
        assert!(
            matches!(
                incus_reads(&fake, "ws-new"),
                Err(IncusError::Status { code: 404, .. })
            ),
            "{driver}: no volume is made"
        );
    }
}

#[test]
fn a_project_that_does_not_keep_its_own_volumes_gets_no_call_on_its_volumes() {
    // A handle read where the project keeps its own volumes.
    let (_on, enabled) = start("volumes-on");
    let kept = volumes(&enabled);
    let handle = kept
        .create(PROJECT, POOL, "ws-proj", GIB)
        .expect("made where the project keeps its own volumes");

    // The same project without `features.storage.volumes`: Incus would answer from the default project's store.
    let (_off, fake) = start_with("volumes-off", "ceph", false);
    made_by_hand(&fake, "ws-proj", "block", json!({MARK: ENTRY}));
    let seen = fake.requests().len();
    let writes = fake.writes().len();
    let volumes = volumes(&fake);
    refused(volumes.create(PROJECT, POOL, "ws-new", GIB));
    refused(volumes.read(PROJECT, POOL, "ws-proj"));
    refused(volumes.delete(&handle, &removal()));
    let custom: Vec<String> = fake.requests()[seen..]
        .iter()
        .map(|request| format!("{} {}", request.method, request.path))
        .filter(|line| line.contains("/volumes/custom"))
        .collect();
    assert!(custom.is_empty(), "no call on the volumes: {custom:?}");
    assert_eq!(fake.writes().len(), writes, "nothing is sent");
    assert!(incus_reads(&fake, "ws-proj").is_ok());

    // Where the project keeps its own volumes, the same handle reads and is removed.
    kept.read(PROJECT, POOL, "ws-proj").expect("read");
    kept.delete(&handle, &removal()).expect("removed");
}

#[test]
fn a_removal_replayed_after_its_volume_is_gone_is_done_and_sends_nothing() {
    let (_dir, fake) = start("replay");
    let volumes = volumes(&fake);
    let made = volumes
        .create(PROJECT, POOL, "ws-replay", GIB)
        .expect("made");
    volumes.delete(&made, &removal()).expect("deleted");
    let writes = fake.writes().len();
    volumes
        .delete(&made, &removal())
        .expect("the replay finds the volume gone, which is what the removal is for");
    assert_eq!(fake.writes().len(), writes, "a replay sends nothing");
}

#[test]
fn an_old_removal_never_deletes_a_volume_made_again_or_changed_since_its_read() {
    let (_dir, fake) = start("again");
    let volumes = volumes(&fake);
    let old = volumes
        .create(PROJECT, POOL, "ws-again", GIB)
        .expect("made");
    volumes.delete(&old, &removal()).expect("deleted");
    // Made again at the same address, by the same entry, with the same size.
    let again = volumes
        .create(PROJECT, POOL, "ws-again", GIB)
        .expect("made again");
    let writes = fake.writes().len();
    refused(volumes.delete(&old, &removal()));
    assert_eq!(fake.writes().len(), writes, "the old removal sends nothing");
    assert_eq!(
        volumes
            .read(PROJECT, POOL, "ws-again")
            .expect("still there"),
        again,
        "the volume made again is untouched"
    );

    // A volume changed since the handle's read is not removed with that handle.
    let read = volumes
        .create(PROJECT, POOL, "ws-grown", GIB)
        .expect("made");
    patch_by_hand(
        &fake,
        "ws-grown",
        json!({"config": {"size": (2 * GIB).to_string()}}),
    );
    let writes = fake.writes().len();
    refused(volumes.delete(&read, &removal()));
    assert_eq!(fake.writes().len(), writes, "a stale handle sends nothing");
    assert!(incus_reads(&fake, "ws-grown").is_ok());

    // A removal that stopped after its retiring mark still finishes from the handle read before the mark.
    let before = volumes
        .create(PROJECT, POOL, "ws-marked", GIB)
        .expect("made");
    let journal = writer(&fake);
    let owned = journal.read_owned(&target("ws-marked")).expect("owned");
    journal.tombstone(&owned, &removal()).expect("retired");
    volumes
        .delete(&before, &removal())
        .expect("the removal finishes");
    assert!(matches!(
        incus_reads(&fake, "ws-marked"),
        Err(IncusError::Status { code: 404, .. })
    ));
}

#[test]
fn the_ownership_document_names_the_kernel_volume_writer_and_every_test_of_it() {
    let doc = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/OWNERSHIP.md"
    ))
    .expect("docs/OWNERSHIP.md exists");
    let section = doc
        .split("\n## ")
        .find(|section| section.starts_with("A kernel-marked block volume\n"))
        .expect("the document has a section for the kernel volume writer");
    assert_eq!(section.matches("**Rule ").count(), 1, "one rule");
    let source = section
        .split("\nSource: ")
        .nth(1)
        .expect("the rule names its source");
    assert!(source.contains("`crates/arca-incus/src/kernel_volume.rs`"));
    let tests = include_str!("kernel_volume.rs");
    for name in tests
        .split("#[test]\nfn ")
        .skip(1)
        .filter_map(|rest| rest.split('(').next())
    {
        assert!(
            source.contains(&format!("`{name}`")),
            "the source names {name}"
        );
    }
}
