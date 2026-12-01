#![cfg(feature = "write")]
//! The writer of kernel-marked block volumes, against the fake Incus under a fresh temporary directory. No test connects
//! to a real Incus socket. A refusal is checked twice: the writer returns `IncusError::Refused`, and the fake records no
//! write.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arca_incus::{
    FakeIncus, FakeState, IncusError, IncusRead, KernelVolumes, ProjectFamily, UnixIncus,
    UnixIncusWriter,
};
use arca_kernel::canon::Digest;
use arca_kernel::desired::EntryId;
use arca_kernel::ownership::{OwnerClass, classify};
use serde_json::{Value, json};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/state.json");
const MARK: &str = "user.arcakernel.entry";
const RETIRING: &str = "user.arcakernel.retiring";
const INCARNATION: &str = "user.arcakernel.incarnation";
const ENTRY: &str = "ws1";
const PROJECT: &str = "svc";
const POOL: &str = "incus";
const GIB: u64 = 1 << 30;

/// A fresh temporary directory, removed when the test ends.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The fixture with a Ceph RBD pool, its project keeping its own volumes, and a stopped virtual machine whose disk is
/// the custom volume `ws-mounted`.
fn start(tag: &str) -> (Scratch, FakeIncus) {
    start_with(tag, true)
}

/// [`start`], the project's `features.storage.volumes` set only when `volumes`.
fn start_with(tag: &str, volumes: bool) -> (Scratch, FakeIncus) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .subsec_nanos();
    let dir = std::env::temp_dir().join(format!("arca-kvol-{}-{nanos}-{tag}", std::process::id()));
    fs::create_dir_all(&dir).expect("the scratch directory");
    let mut state = FakeState::load(Path::new(FIXTURE)).expect("the fixture");
    state.pools.push((POOL.to_string(), json!({})));
    if volumes {
        let project = state
            .projects
            .iter_mut()
            .find(|project| project["name"] == PROJECT);
        project.expect("the project")["config"]["features.storage.volumes"] = json!("true");
    }
    state.instances.push(json!({
        "name": "vm1", "project": PROJECT, "type": "virtual-machine", "status": "Stopped", "config": {},
        "devices": {"data": {"type": "disk", "pool": POOL, "source": "ws-mounted"}}
    }));
    let fake = FakeIncus::start(&dir, state).expect("the fake");
    fake.set_pool_driver(POOL, "ceph");
    (Scratch(dir), fake)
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

fn path(name: &str) -> String {
    format!("/1.0/storage-pools/{POOL}/volumes/custom/{name}?project={PROJECT}")
}

/// The volume as Incus serves it, read with the GET-only client.
fn incus_reads(fake: &FakeIncus, name: &str) -> Result<Value, IncusError> {
    UnixIncus::new(fake.socket().to_path_buf()).get(&path(name))
}

fn config_of(fake: &FakeIncus, name: &str) -> BTreeMap<String, String> {
    let metadata = incus_reads(fake, name).expect("the volume is there");
    serde_json::from_value(metadata["config"].clone()).expect("a text config")
}

/// A request to Incus by another hand, with no `If-Match`.
fn by_hand(fake: &FakeIncus, method: &str, target: &str, body: Value) {
    let body = body.to_string();
    let mut stream = UnixStream::connect(fake.socket()).expect("connect to the fake");
    let request = format!(
        "{method} {target} HTTP/1.1\r\nHost: incus\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).expect("write");
    let _ = stream.read_to_end(&mut Vec::new());
}

/// A custom volume made by another hand.
fn made_by_hand(fake: &FakeIncus, name: &str, content_type: &str, config: Value) {
    let collection = format!("/1.0/storage-pools/{POOL}/volumes/custom?project={PROJECT}");
    let body = json!({"name": name, "content_type": content_type, "config": config});
    by_hand(fake, "POST", &collection, body);
    assert!(incus_reads(fake, name).is_ok(), "{name} is there");
}

fn refused<T: std::fmt::Debug>(result: Result<T, IncusError>) -> String {
    match result {
        Err(IncusError::Refused(reason)) => reason,
        other => panic!("expected a refusal: {other:?}"),
    }
}

/// The writes the fake took, as method and path.
fn writes(fake: &FakeIncus) -> Vec<(String, String)> {
    let writes = fake.writes().into_iter();
    writes.map(|write| (write.method, write.path)).collect()
}

fn removal() -> Digest {
    Digest::of(b"the removal of one workspace")
}

/// The writer of `entry`'s volumes over the socket at `socket`, in the same family as [`writer`].
fn volumes_at(socket: &Path, entry: &str) -> KernelVolumes {
    let family = ProjectFamily::new([PROJECT], ["droid"]).expect("the family");
    let writer = UnixIncusWriter::new(
        socket.to_path_buf(),
        EntryId(entry.to_string()),
        BTreeMap::new(),
        family,
    );
    KernelVolumes::new(writer)
}

/// A request the front keeps until the test lets it go on: it tells `arrived` when it comes and waits on `go`.
struct Hold {
    method: String,
    path: String,
    arrived: mpsc::Sender<()>,
    go: mpsc::Receiver<()>,
}

/// A socket in front of the fake that hands every request on as Incus takes it. Incus 7.6 decodes a custom volume's POST and
/// PATCH into structs whose description is a plain string, so one that names no description stores an empty one; the front
/// adds that empty description before the fake sees the request. It can also keep one request until the test lets it go on.
struct Front {
    socket: PathBuf,
    hold: Arc<Mutex<Option<Hold>>>,
}

impl Front {
    fn start(dir: &Path, fake: &FakeIncus) -> Front {
        let socket = dir.join("front.sock");
        let listener = UnixListener::bind(&socket).expect("the front's socket");
        let behind = fake.socket().to_path_buf();
        let hold: Arc<Mutex<Option<Hold>>> = Arc::default();
        let kept = Arc::clone(&hold);
        thread::spawn(move || {
            for client in listener.incoming().map_while(Result::ok) {
                let (behind, kept) = (behind.clone(), Arc::clone(&kept));
                thread::spawn(move || pass_on(client, &behind, &kept));
            }
        });
        Front { socket, hold }
    }

    /// Keeps the next `method` request on `path`. The first channel hears it arrive; a send on the second lets it go on.
    fn hold(&self, method: &str, path: &str) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (arrived, heard) = mpsc::channel();
        let (go, wait) = mpsc::channel();
        let hold = Hold {
            method: method.to_string(),
            path: path.to_string(),
            arrived,
            go: wait,
        };
        *self.hold.lock().expect("the hold") = Some(hold);
        (heard, go)
    }
}

/// Reads one request from `client`, hands it to the fake at `behind` as Incus would take it, and sends the answer back.
fn pass_on(mut client: UnixStream, behind: &Path, hold: &Mutex<Option<Hold>>) {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if client.read(&mut byte).unwrap_or(0) == 0 {
            return;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).expect("a text head");
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .map_or(0, |length| length.trim().parse().expect("a length"));
    let mut body = vec![0u8; length];
    client.read_exact(&mut body).expect("the body");
    let mut words = head.split(' ');
    let (method, target) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
    let volume_write = (method == "PATCH" && target.contains("/volumes/custom/"))
        || (method == "POST" && target.contains("/volumes/custom?"));
    if volume_write {
        let mut sent: Value = serde_json::from_slice(&body).expect("a JSON body");
        let fields = sent.as_object_mut().expect("a JSON object");
        fields.entry("description").or_insert(json!(""));
        body = sent.to_string().into_bytes();
    }
    let held = {
        let mut slot = hold.lock().expect("the hold");
        let matches = slot
            .as_ref()
            .is_some_and(|held| held.method == method && held.path == target);
        if matches { slot.take() } else { None }
    };
    if let Some(held) = held {
        held.arrived
            .send(())
            .expect("the test hears the request arrive");
        held.go.recv().expect("the test lets the request go on");
    }
    let mut lines: Vec<String> = head
        .trim_end()
        .split("\r\n")
        .filter(|line| !line.starts_with("Content-Length:"))
        .map(str::to_string)
        .collect();
    if !body.is_empty() {
        lines.push(format!("Content-Length: {}", body.len()));
    }
    let mut request = format!("{}\r\n\r\n", lines.join("\r\n")).into_bytes();
    request.extend_from_slice(&body);
    let mut fake = UnixStream::connect(behind).expect("connect to the fake");
    fake.write_all(&request).expect("hand the request on");
    let mut answer = Vec::new();
    fake.read_to_end(&mut answer).expect("the fake's answer");
    let _ = client.write_all(&answer);
}

#[test]
fn a_kernel_volume_is_made_block_with_the_entrys_mark_and_reads_back_as_that_entrys() {
    let (_dir, fake) = start("make");
    let volumes = volumes(&fake);
    let made = volumes
        .create(PROJECT, POOL, "ws-aa", 20 * GIB)
        .expect("made");
    assert_eq!(made.entry(), &EntryId(ENTRY.to_string()));
    assert_eq!(made.size(), Some(format!("{}B", 20 * GIB).as_str()));
    assert!(made.used_by().is_empty(), "nothing mounts a new volume");
    assert_eq!(volumes.read(PROJECT, POOL, "ws-aa").expect("read"), made);

    let metadata = incus_reads(&fake, "ws-aa").expect("Incus has the volume");
    assert_eq!(metadata["content_type"], "block");
    let config = config_of(&fake, "ws-aa");
    let entry = EntryId(ENTRY.to_string());
    assert_eq!(
        classify(&config, &BTreeMap::new()),
        OwnerClass::Kernel { entry }
    );
    let keys: Vec<&str> = config.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        ["size", MARK, INCARNATION],
        "the mark, an incarnation and the size only"
    );
    assert_eq!(config[INCARNATION].len(), 32, "16 random bytes as hex");
    let collection = format!("/1.0/storage-pools/{POOL}/volumes/custom?project={PROJECT}");
    assert_eq!(writes(&fake), [("POST".to_string(), collection)]);
}

#[test]
fn a_volume_unmarked_another_entrys_another_systems_or_not_block_is_not_read() {
    let (_dir, fake) = start("owners");
    let unread = [
        ("ws-unmarked", "block", json!({INCARNATION: "a"})),
        ("ws-other", "block", json!({MARK: "ws2", INCARNATION: "a"})),
        (
            "ws-arca",
            "block",
            json!({"user.arca.service": "x", INCARNATION: "a"}),
        ),
        (
            "ws-both",
            "block",
            json!({MARK: ENTRY, "user.arca.service": "x", INCARNATION: "a"}),
        ),
        (
            "ws-fs",
            "filesystem",
            json!({MARK: ENTRY, INCARNATION: "a"}),
        ),
        ("ws-noinc", "block", json!({MARK: ENTRY})),
    ];
    for (name, content_type, config) in &unread {
        made_by_hand(&fake, name, content_type, config.clone());
    }
    let before = writes(&fake);
    for (name, _, _) in &unread {
        refused(volumes(&fake).read(PROJECT, POOL, name));
    }
    assert_eq!(writes(&fake), before, "a read sends no write");
}

#[test]
fn a_project_outside_the_family_gets_no_request_at_all() {
    let (_dir, fake) = start("family");
    let volumes = volumes(&fake);
    for project in ["droid", "default", "bench"] {
        refused(volumes.read(project, POOL, "ws-aa"));
        refused(volumes.create(project, POOL, "ws-aa", GIB));
    }
    assert!(fake.requests().is_empty(), "{:?}", fake.requests());
}

#[test]
fn a_volume_an_instance_mounts_is_read_with_its_used_by_and_not_deleted() {
    let (_dir, fake) = start("mounted");
    let volumes = volumes(&fake);
    let made = volumes
        .create(PROJECT, POOL, "ws-mounted", GIB)
        .expect("made");
    assert_eq!(
        made.used_by(),
        [format!("/1.0/instances/vm1?project={PROJECT}")]
    );
    let before = writes(&fake);
    refused(volumes.delete(&made, &removal()));
    assert_eq!(
        writes(&fake),
        before,
        "neither a retiring mark nor a DELETE"
    );
    assert!(incus_reads(&fake, "ws-mounted").is_ok());
}

#[test]
fn a_removal_deletes_the_volume_and_one_stopped_after_its_retiring_mark_finishes_with_its_digest_only()
 {
    let (_dir, fake) = start("remove");
    let volumes = volumes(&fake);
    let made = volumes.create(PROJECT, POOL, "ws-aa", GIB).expect("made");
    fake.set_reject_delete("ws-aa");
    assert!(
        volumes.delete(&made, &removal()).is_err(),
        "the DELETE was refused"
    );
    assert_eq!(config_of(&fake, "ws-aa")[RETIRING], removal().to_hex());

    let before = writes(&fake);
    refused(volumes.delete(&made, &Digest::of(b"another removal")));
    assert_eq!(writes(&fake), before, "another digest takes nothing over");
    fake.clear_reject_delete();
    volumes
        .delete(&made, &removal())
        .expect("the same removal finishes");
    assert!(matches!(
        incus_reads(&fake, "ws-aa"),
        Err(IncusError::Status { code: 404, .. })
    ));
    let methods: Vec<String> = writes(&fake)
        .into_iter()
        .map(|(method, _)| method)
        .collect();
    assert_eq!(methods, ["POST", "PATCH", "DELETE", "DELETE"]);
}

#[test]
fn a_change_between_a_removals_read_and_its_retiring_mark_is_412_and_deletes_nothing() {
    let (_dir, fake) = start("race");
    let volumes = volumes(&fake);
    let made = volumes.create(PROJECT, POOL, "ws-aa", GIB).expect("made");
    let object = format!("/1.0/storage-pools/{POOL}/volumes/custom/ws-aa");
    fake.race_patch_config(&object, "user.note", "late");
    let result = volumes.delete(&made, &removal());
    assert!(
        matches!(result, Err(IncusError::Status { code: 412, .. })),
        "{result:?}"
    );
    assert!(!config_of(&fake, "ws-aa").contains_key(RETIRING));
    let methods: Vec<String> = writes(&fake)
        .into_iter()
        .map(|(method, _)| method)
        .collect();
    assert_eq!(methods, ["POST", "PATCH"], "no DELETE");
}

/// How many requests named a custom volume.
fn volume_requests(fake: &FakeIncus) -> usize {
    let requests = fake.requests().into_iter();
    requests
        .filter(|request| request.path.contains("/volumes/"))
        .count()
}

#[test]
fn a_project_that_does_not_keep_its_own_volumes_gets_no_request_on_them() {
    let (_dir, fake) = start_with("own", false);
    let first = volumes(&fake);
    refused(first.create(PROJECT, POOL, "ws-aa", GIB));
    refused(first.read(PROJECT, POOL, "ws-aa"));
    assert_eq!(volume_requests(&fake), 0, "{:?}", fake.requests());
    assert!(fake.writes().is_empty());

    // Incus refuses to turn the feature off while the project holds the volume, so the project's answer says it here.
    let (_dir, fake) = start("own-handle");
    let second = volumes(&fake);
    let made = second.create(PROJECT, POOL, "ws-aa", GIB).expect("made");
    let before = (volume_requests(&fake), writes(&fake));
    let project = json!({"name": PROJECT, "config": {}});
    fake.answer_reads(&format!("/1.0/projects/{PROJECT}"), 1, project);
    assert!(second.delete(&made, &removal()).is_err());
    assert_eq!((volume_requests(&fake), writes(&fake)), before);
}

#[test]
fn a_pool_that_is_not_ceph_rbd_neither_takes_nor_gives_a_kernel_volume() {
    let (_dir, fake) = start("pool");
    let kept = volumes(&fake);
    let made = kept
        .create(PROJECT, POOL, "ws-aa", GIB)
        .expect("made on Ceph");
    for driver in ["zfs", "dir", "lvm"] {
        fake.set_pool_driver(POOL, driver);
        let before = (volume_requests(&fake), writes(&fake));
        refused(kept.create(PROJECT, POOL, "ws-bb", GIB));
        refused(kept.read(PROJECT, POOL, "ws-aa"));
        refused(kept.delete(&made, &removal()));
        assert_eq!((volume_requests(&fake), writes(&fake)), before, "{driver}");
    }
}

#[test]
fn the_pool_lookup_ends_within_the_writers_budget_and_asks_nothing_of_the_volume() {
    let (_dir, fake) = start("budget");
    let kept = KernelVolumes::new(writer(&fake).with_total_budget(Duration::from_secs(1)));
    fake.unanswered_reads(&format!("/1.0/storage-pools/{POOL}"), 1);
    let started = Instant::now();
    assert!(kept.read(PROJECT, POOL, "ws-aa").is_err());
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(volume_requests(&fake), 0, "{:?}", fake.requests());
}

#[test]
fn a_removal_replayed_after_its_volume_is_gone_is_done_and_sends_nothing() {
    let (_dir, fake) = start("replay");
    let kept = volumes(&fake);
    let made = kept.create(PROJECT, POOL, "ws-aa", GIB).expect("made");
    kept.delete(&made, &removal()).expect("removed");
    let before = writes(&fake);
    kept.delete(&made, &removal()).expect("the replay is done");
    assert_eq!(writes(&fake), before, "the replay sends no write");
}

#[test]
fn an_old_removal_never_deletes_a_volume_made_again_at_its_address() {
    let (_dir, fake) = start("again");
    let kept = volumes(&fake);
    let old = kept.create(PROJECT, POOL, "ws-aa", GIB).expect("made");
    kept.delete(&old, &removal()).expect("removed");
    kept.create(PROJECT, POOL, "ws-aa", GIB)
        .expect("made again, same size and mark");
    let before = writes(&fake);
    refused(kept.delete(&old, &removal()));
    assert_eq!(writes(&fake), before);
}

#[test]
fn a_removal_never_deletes_a_volume_changed_since_its_read_nor_after_its_own_mark() {
    let mut deleted = Vec::new();
    for (tag, marked, change) in [
        ("description", false, json!({"description": "kept"})),
        ("config", false, json!({"config": {"user.note": "kept"}})),
        ("marked-description", true, json!({"description": "kept"})),
        (
            "marked-config",
            true,
            json!({"config": {"user.note": "kept"}}),
        ),
    ] {
        let (_dir, fake) = start(tag);
        let kept = volumes(&fake);
        let made = kept.create(PROJECT, POOL, "ws-aa", GIB).expect("made");
        if marked {
            fake.set_reject_delete("ws-aa");
            assert!(kept.delete(&made, &removal()).is_err());
            fake.clear_reject_delete();
        }
        by_hand(&fake, "PATCH", &path("ws-aa"), change);
        let before = writes(&fake);
        let result = kept.delete(&made, &removal());
        if !matches!(result, Err(IncusError::Refused(_))) || writes(&fake) != before {
            deleted.push(format!("{tag}: {result:?}"));
        }
    }
    assert!(
        deleted.is_empty(),
        "a changed volume was not kept: {deleted:?}"
    );
}

#[test]
fn the_ownership_document_states_the_kernel_volume_rule_and_names_each_test_of_it() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/OWNERSHIP.md");
    let doc = fs::read_to_string(path).expect("the document");
    let rule = doc.split("**Rule 83.**").nth(1).expect("Rule 83");
    let rule = rule.split("\n## ").next().expect("its section");
    assert!(rule.contains("`KernelVolumes`"), "Rule 83 names the writer");
    assert!(rule.contains("`crates/arca-incus/src/kernel_volume.rs`"));
    let tests = include_str!("kernel_volume.rs")
        .split("#[test]\nfn ")
        .skip(1);
    for name in tests.map(|rest| &rest[..rest.find('(').expect("a name")]) {
        assert!(rule.contains(&format!("`{name}`")), "Rule 83 names {name}");
    }
}

#[test]
fn a_removal_keeps_the_volumes_description_through_its_retiring_mark_and_finishes_with_its_handle()
{
    let (dir, fake) = start("described");
    let front = Front::start(&dir.0, &fake);
    let kept = volumes_at(&front.socket, ENTRY);
    kept.create(PROJECT, POOL, "ws-aa", GIB).expect("made");
    by_hand(
        &fake,
        "PATCH",
        &path("ws-aa"),
        json!({"description": "kept"}),
    );
    let handle = kept.read(PROJECT, POOL, "ws-aa").expect("read");
    fake.set_reject_delete("ws-aa");
    assert!(
        kept.delete(&handle, &removal()).is_err(),
        "the DELETE was refused"
    );
    let marked = incus_reads(&fake, "ws-aa").expect("the volume is there");
    assert_eq!(marked["config"][RETIRING], removal().to_hex());
    assert_eq!(
        marked["description"], "kept",
        "the retiring mark keeps the description"
    );
    fake.clear_reject_delete();
    kept.delete(&handle, &removal())
        .expect("the same removal finishes with the handle it read");
    assert!(matches!(
        incus_reads(&fake, "ws-aa"),
        Err(IncusError::Status { code: 404, .. })
    ));
}

#[test]
fn a_handle_read_for_another_entry_is_refused_by_delete_before_any_request() {
    let (_dir, fake) = start("entry");
    let own = volumes(&fake);
    let made = own.create(PROJECT, POOL, "ws-aa", GIB).expect("made");
    let other = volumes_at(fake.socket(), "ws2");
    for state in ["live", "gone"] {
        if state == "gone" {
            own.delete(&made, &removal()).expect("removed");
        }
        let before = fake.requests().len();
        refused(other.delete(&made, &removal()));
        assert_eq!(fake.requests().len(), before, "{state}: no request");
    }
}

#[test]
fn a_late_delete_never_removes_a_volume_made_again_while_it_was_on_its_way() {
    let (dir, fake) = start("late");
    let front = Front::start(&dir.0, &fake);
    let kept = volumes_at(&front.socket, ENTRY);
    let old = kept.create(PROJECT, POOL, "ws-aa", GIB).expect("made");
    let (arrived, go) = front.hold("DELETE", &path("ws-aa"));
    let first = {
        let (kept, old) = (kept.clone(), old.clone());
        thread::spawn(move || kept.delete(&old, &removal()))
    };
    arrived
        .recv()
        .expect("the first removal's DELETE is on its way");
    // While that DELETE is held: a second removal of the same volume and a create at its address, by the same writer.
    let second = kept.delete(&old, &removal());
    let again = kept.create(PROJECT, POOL, "ws-aa", GIB);
    go.send(()).expect("the DELETE goes on");
    let first = first.join().expect("the first removal ends");
    first.expect("the first removal is done");
    let replacement = match again {
        Ok(made) => made,
        Err(_) => kept
            .create(PROJECT, POOL, "ws-aa", GIB)
            .expect("made again after the removal"),
    };
    let found = kept.read(PROJECT, POOL, "ws-aa");
    assert_eq!(
        found.expect("the replacement survives"),
        replacement,
        "the second removal: {second:?}"
    );
}
