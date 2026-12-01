#![cfg(feature = "write")]
//! The writer of kernel-marked block volumes, against the fake Incus under a fresh temporary directory. No test connects
//! to a real Incus socket. A refusal is checked twice: the writer returns `IncusError::Refused`, and the fake records no
//! write, or no request at all where the refusal comes before any.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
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

/// [`start`], the project's `features.storage.volumes` set only when `own`.
fn start_with(tag: &str, own: bool) -> (Scratch, FakeIncus) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .subsec_nanos();
    let dir = std::env::temp_dir().join(format!("arca-kvol-{}-{nanos}-{tag}", std::process::id()));
    fs::create_dir_all(&dir).expect("the scratch directory");
    let mut state = FakeState::load(Path::new(FIXTURE)).expect("the fixture");
    state.pools.push((POOL.to_string(), json!({})));
    if own {
        let project = state.projects.iter_mut().find(|p| p["name"] == PROJECT);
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

/// The writer of `entry`'s volumes over the socket at `socket`, its family the project alone.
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

fn volumes(fake: &FakeIncus) -> KernelVolumes {
    volumes_at(fake.socket(), ENTRY)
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

#[test]
fn a_kernel_volume_is_made_block_with_the_entrys_mark_and_reads_back_as_that_entrys() {
    let (_dir, fake) = start("make");
    let volumes = volumes(&fake);
    let made = volumes.create(PROJECT, POOL, "ws-aa", 20 * GIB);
    let made = made.expect("the volume is made");
    assert_eq!(made.entry(), &EntryId(ENTRY.to_string()));
    assert_eq!(made.size(), Some(format!("{}B", 20 * GIB).as_str()));
    assert!(made.used_by().is_empty(), "nothing mounts a new volume");
    assert_eq!(volumes.read(PROJECT, POOL, "ws-aa").expect("read"), made);

    let metadata = incus_reads(&fake, "ws-aa").expect("Incus has the volume");
    assert_eq!(metadata["content_type"], "block");
    let config = config_of(&fake, "ws-aa");
    let entry = EntryId(ENTRY.to_string());
    let class = classify(&config, &BTreeMap::new());
    assert_eq!(class, OwnerClass::Kernel { entry });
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
        let reason = refused(volumes(&fake).read(PROJECT, POOL, name));
        assert!(!reason.is_empty(), "{name}");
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

fn removal() -> Digest {
    Digest::of(b"the removal of one workspace")
}

fn methods(fake: &FakeIncus) -> Vec<String> {
    writes(fake).into_iter().map(|(method, _)| method).collect()
}

#[test]
fn a_volume_an_instance_mounts_is_read_with_its_used_by_and_not_deleted() {
    let (_dir, fake) = start("mounted");
    let volumes = volumes(&fake);
    let made = volumes
        .create(PROJECT, POOL, "ws-mounted", GIB)
        .expect("made");
    let mounted = [format!("/1.0/instances/vm1?project={PROJECT}")];
    assert_eq!(made.used_by(), mounted);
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
    let stopped = volumes.delete(&made, &removal());
    assert!(
        matches!(stopped, Err(IncusError::Status { code: 400, .. })),
        "{stopped:?}"
    );
    let mark = config_of(&fake, "ws-aa").get(RETIRING).cloned();
    assert_eq!(mark, Some(removal().to_hex()), "the retiring mark stays");

    let before = writes(&fake);
    refused(volumes.delete(&made, &Digest::of(b"another removal")));
    assert_eq!(writes(&fake), before, "another digest takes nothing over");
    fake.clear_reject_delete();
    volumes
        .delete(&made, &removal())
        .expect("the same removal finishes");
    let gone = incus_reads(&fake, "ws-aa");
    assert!(
        matches!(gone, Err(IncusError::Status { code: 404, .. })),
        "{gone:?}"
    );
    assert_eq!(methods(&fake), ["POST", "PATCH", "DELETE", "DELETE"]);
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
    assert_eq!(methods(&fake), ["POST", "PATCH"], "no DELETE");
}

#[test]
fn a_handle_read_for_another_entry_or_outside_the_family_is_refused_by_delete_before_any_request() {
    let (_dir, fake) = start("entry");
    let own = volumes(&fake);
    let made = own.create(PROJECT, POOL, "ws-aa", GIB).expect("made");
    let family = ProjectFamily::new(["k2"], ["droid"]).expect("the family");
    let entry = EntryId(ENTRY.to_string());
    let elsewhere = UnixIncusWriter::new(fake.socket().into(), entry, BTreeMap::new(), family);
    let others = [
        volumes_at(fake.socket(), "ws2"),
        KernelVolumes::new(elsewhere),
    ];
    for state in ["live", "gone"] {
        if state == "gone" {
            own.delete(&made, &removal()).expect("removed");
        }
        for (n, other) in others.iter().enumerate() {
            let before = fake.requests().len();
            refused(other.delete(&made, &removal()));
            assert_eq!(fake.requests().len(), before, "{state} {n}: no request");
        }
    }
}

/// How many requests named a custom volume.
fn volume_requests(fake: &FakeIncus) -> usize {
    let requests = fake.requests().into_iter();
    requests
        .filter(|request| request.path.contains("/volumes/"))
        .count()
}

#[test]
fn a_project_that_does_not_keep_its_own_volumes_gets_no_request_on_its_volumes() {
    let (_dir, kept) = start("own");
    let made = volumes(&kept)
        .create(PROJECT, POOL, "ws-aa", GIB)
        .expect("made");
    // Incus refuses to turn the feature off while the project holds a volume, so the same volume is met in a project
    // that never kept its own.
    let (_dir, fake) = start_with("not-own", false);
    let config = json!({MARK: ENTRY, INCARNATION: config_of(&kept, "ws-aa")[INCARNATION], "size": format!("{GIB}B")});
    made_by_hand(&fake, "ws-aa", "block", config);
    let volumes = volumes(&fake);
    let before = (volume_requests(&fake), writes(&fake));
    refused(volumes.create(PROJECT, POOL, "ws-bb", GIB));
    refused(volumes.read(PROJECT, POOL, "ws-aa"));
    refused(volumes.delete(&made, &removal()));
    assert_eq!((volume_requests(&fake), writes(&fake)), before);
}

#[test]
fn a_pool_that_is_not_ceph_rbd_neither_takes_nor_gives_a_kernel_volume() {
    let (_dir, fake) = start("pool");
    let kept = volumes(&fake);
    let made = kept
        .create(PROJECT, POOL, "ws-aa", GIB)
        .expect("made on Ceph");
    for driver in ["zfs", "dir", "lvm", "cephfs", "cephobject"] {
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
    let family = ProjectFamily::new([PROJECT], ["droid"]).expect("the family");
    let entry = EntryId(ENTRY.to_string());
    let writer = UnixIncusWriter::new(fake.socket().into(), entry, BTreeMap::new(), family);
    let kept = KernelVolumes::new(writer.with_total_budget(Duration::from_secs(1)));
    fake.unanswered_reads(&format!("/1.0/storage-pools/{POOL}"), 1);
    let started = Instant::now();
    let result = kept.read(PROJECT, POOL, "ws-aa");
    assert!(matches!(result, Err(IncusError::Timeout)), "{result:?}");
    let took = started.elapsed();
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert_eq!(volume_requests(&fake), 0, "{:?}", fake.requests());
}

#[test]
fn a_removal_replayed_after_its_volume_is_gone_is_done_and_sends_no_write() {
    let (_dir, fake) = start("replay");
    let kept = volumes(&fake);
    let made = kept.create(PROJECT, POOL, "ws-aa", GIB).expect("made");
    kept.delete(&made, &removal()).expect("removed");
    let before = writes(&fake);
    let replay = kept.delete(&made, &removal());
    assert!(replay.is_ok(), "the replay is done: {replay:?}");
    assert_eq!(writes(&fake), before, "the replay sends no write");
}

#[test]
fn an_old_removal_never_deletes_a_volume_made_again_at_its_address() {
    let (_dir, fake) = start("again");
    let kept = volumes(&fake);
    let old = kept.create(PROJECT, POOL, "ws-aa", GIB).expect("made");
    kept.delete(&old, &removal()).expect("removed");
    let again = kept.create(PROJECT, POOL, "ws-aa", GIB);
    again.expect("made again, same size and mark");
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

/// A socket in front of the fake that hands every request on as Incus 7.6 takes it: Incus decodes a custom volume's POST
/// and PATCH into structs whose description is a plain string, so one that names no description stores an empty one. The
/// front adds that empty description before the fake sees the request.
struct Front {
    socket: PathBuf,
}

/// The first DELETE the front takes is held: the front says so on `arrived`, cuts the writer off without an answer when
/// `lose_answer`, and waits for `release`, or 30 seconds at most, before it hands the DELETE to the fake. It says on
/// `landed` once the fake answered.
struct Hold {
    lose_answer: bool,
    arrived: Sender<()>,
    release: Receiver<()>,
    landed: Sender<()>,
}

/// The test's side of a [`Hold`].
struct Held {
    arrived: Receiver<()>,
    release: Sender<()>,
    landed: Receiver<()>,
}

/// The longest a test waits on the front.
const WAIT: Duration = Duration::from_secs(10);

impl Front {
    fn start(dir: &Path, fake: &FakeIncus) -> Front {
        Front::with(dir, fake, None)
    }

    /// A front that holds the first DELETE it takes.
    fn holding(dir: &Path, fake: &FakeIncus, lose_answer: bool) -> (Front, Held) {
        let (arrived, arrived_at) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let (landed, landed_at) = mpsc::channel();
        let hold = Hold {
            lose_answer,
            arrived,
            release: released,
            landed,
        };
        let held = Held {
            arrived: arrived_at,
            release,
            landed: landed_at,
        };
        (Front::with(dir, fake, Some(hold)), held)
    }

    fn with(dir: &Path, fake: &FakeIncus, hold: Option<Hold>) -> Front {
        let socket = dir.join("front.sock");
        let listener = UnixListener::bind(&socket).expect("the front's socket");
        let behind = fake.socket().to_path_buf();
        let hold = Arc::new(Mutex::new(hold));
        thread::spawn(move || {
            for client in listener.incoming().map_while(Result::ok) {
                let behind = behind.clone();
                let hold = Arc::clone(&hold);
                thread::spawn(move || pass_on(client, &behind, &hold));
            }
        });
        Front { socket }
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
    let mut lines: Vec<&str> = head.trim_end().split("\r\n").collect();
    lines.retain(|line| !line.starts_with("Content-Length:"));
    let length = format!("Content-Length: {}", body.len());
    if !body.is_empty() {
        lines.push(&length);
    }
    let mut request = format!("{}\r\n\r\n", lines.join("\r\n")).into_bytes();
    request.extend_from_slice(&body);
    let held = if method == "DELETE" {
        hold.lock().expect("the hold").take()
    } else {
        None
    };
    if let Some(held) = &held {
        if held.lose_answer {
            let _ = client.shutdown(Shutdown::Both);
        }
        let _ = held.arrived.send(());
        let _ = held.release.recv_timeout(Duration::from_secs(30));
    }
    let mut fake = UnixStream::connect(behind).expect("connect to the fake");
    fake.write_all(&request).expect("hand the request on");
    let mut answer = Vec::new();
    fake.read_to_end(&mut answer).expect("the fake's answer");
    let _ = client.write_all(&answer);
    if let Some(held) = held {
        let _ = held.landed.send(());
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
    let finished = kept.delete(&handle, &removal());
    finished.expect("the same removal finishes with the handle it read");
    let gone = incus_reads(&fake, "ws-aa");
    assert!(
        matches!(gone, Err(IncusError::Status { code: 404, .. })),
        "{gone:?}"
    );
}

#[test]
fn a_volume_name_create_refuses_is_refused_by_every_call_before_any_request_and_one_it_takes_is_removed()
 {
    let (_dir, fake) = start("names");
    let kept = volumes(&fake);
    for name in ["ws:one".to_string(), "w".repeat(129), "..".to_string()] {
        refused(kept.create(PROJECT, POOL, &name, GIB));
        refused(kept.read(PROJECT, POOL, &name));
    }
    assert!(fake.requests().is_empty(), "{:?}", fake.requests());
    let longest = "w".repeat(128);
    let made = kept.create(PROJECT, POOL, &longest, GIB).expect("made");
    kept.delete(&made, &removal())
        .expect("the name create took is removed");
    let gone = incus_reads(&fake, &longest);
    assert!(
        matches!(gone, Err(IncusError::Status { code: 404, .. })),
        "{gone:?}"
    );
}

#[test]
fn a_writer_built_apart_gets_no_request_through_while_a_removal_holds_the_address() {
    let (dir, fake) = start("turn");
    let (front, held) = Front::holding(&dir.0, &fake, false);
    let first = volumes_at(&front.socket, ENTRY);
    let made = first.create(PROJECT, POOL, "ws-aa", GIB).expect("made");
    let handle = made.clone();
    let removing = thread::spawn(move || first.delete(&handle, &removal()));
    held.arrived
        .recv_timeout(WAIT)
        .expect("the DELETE is on its way");
    let other = volumes_at(&front.socket, ENTRY);
    let before = fake.requests();
    let create = other.create(PROJECT, POOL, "ws-aa", GIB);
    let delete = other.delete(&made, &removal());
    let after = fake.requests();
    held.release.send(()).expect("the front holds the DELETE");
    held.landed.recv_timeout(WAIT).expect("the DELETE landed");
    let removed = removing.join().expect("the first removal ends");
    refused(create);
    refused(delete);
    assert_eq!(after.len(), before.len(), "{:?}", &after[before.len()..]);
    removed.expect("the first removal finishes");
}

#[test]
fn a_removal_whose_delete_went_unanswered_finishes_and_no_create_at_its_address_meets_the_late_delete()
 {
    let (dir, fake) = start("lost");
    let (front, held) = Front::holding(&dir.0, &fake, true);
    let kept = volumes_at(&front.socket, ENTRY);
    let made = kept.create(PROJECT, POOL, "ws-aa", GIB).expect("made");
    let lost = kept.delete(&made, &removal());
    held.arrived
        .recv_timeout(WAIT)
        .expect("the DELETE was sent");
    let answered = matches!(
        lost,
        Ok(()) | Err(IncusError::Refused(_) | IncusError::Status { .. })
    );
    assert!(!answered, "the DELETE's answer was lost: {lost:?}");
    let mark = config_of(&fake, "ws-aa").get(RETIRING).cloned();
    assert_eq!(mark, Some(removal().to_hex()), "the retiring mark stays");
    refused(kept.delete(&made, &Digest::of(b"another removal")));
    kept.delete(&made, &removal())
        .expect("the same removal finishes");
    let before = fake.requests().len();
    let again = kept.create(PROJECT, POOL, "ws-aa", GIB);
    let apart = volumes_at(&front.socket, ENTRY).create(PROJECT, POOL, "ws-aa", GIB);
    let after = fake.requests().len();
    held.release.send(()).expect("the front holds the DELETE");
    held.landed
        .recv_timeout(WAIT)
        .expect("the late DELETE landed");
    refused(again);
    refused(apart);
    assert_eq!(after, before, "a refused create sends no request");
    kept.create(PROJECT, POOL, "ws-bb", GIB)
        .expect("another address takes a create");
}

#[test]
fn the_ownership_document_states_the_kernel_volume_rule_and_names_every_test_of_it() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/OWNERSHIP.md");
    let doc = fs::read_to_string(path).expect("the document");
    let rule = doc.split("**Rule 83.**").nth(1).expect("Rule 83 is stated");
    let rule = rule.split("\n## ").next().expect("its section");
    let source = rule.split("\nSource: ").nth(1).expect("its Source line");
    assert!(source.contains("`KernelVolumes`"), "{source}");
    assert!(source.contains("`crates/arca-incus/src/kernel_volume.rs`"));
    let tests = include_str!("kernel_volume.rs")
        .split("#[test]\nfn ")
        .skip(1);
    for name in tests.map(|rest| &rest[..rest.find('(').expect("a test name")]) {
        assert!(
            source.contains(&format!("`{name}`")),
            "Rule 83 names {name}"
        );
    }
}
