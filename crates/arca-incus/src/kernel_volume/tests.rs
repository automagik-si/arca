//! The kernel volume writer against the fake Incus, through a front that keeps a connection open as Incus does, logs
//! which connection each request came on, and can drop or replace an answer.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arca_kernel::desired::EntryId;
use arca_kernel::ownership::{KERNEL_ENTRY_KEY, OwnerClass, classify_object};
use serde_json::{Value, json};

use super::*;
use crate::fake::{FakeIncus, FakeState};
use crate::write::{Owned, ProjectFamily, UnixIncusWriter};

thread_local! {
    /// The socket a test's writer is built on, standing for the local daemon's own socket in that test.
    pub(super) static LOCAL: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

const SVC: &str = "0123456789abcdef0123456789abcdef";
/// A tenant project that keeps its own volumes.
const TENANT: &str = "arcak-t-aaaaaaaa";
/// A tenant project in the family that does not keep its own volumes.
const BARE: &str = "arcak-t-bbbbbbbb";
/// A project that keeps its own volumes, outside the family.
const OUTSIDE: &str = "arcak-t-cccccccc";
const POOL: &str = "incus";
const ENTRY: &str = "ws-entry";
const GIB: u64 = 1 << 30;
const PID: u64 = 4242;
/// The warning every made volume carries for an operator who finds it in Incus.
const WARNING: &str = "Arca workspace data. Arca maps it to one microVM: do not attach, copy, change or delete it by hand.";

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

fn server(pid: u64, clustered: bool, name: &str) -> Value {
    json!({"api_version": "1.0", "auth": "trusted", "environment": {
        "server": name, "server_clustered": clustered, "server_pid": pid, "server_name": "node1"}})
}

fn state() -> FakeState {
    let project = |name: &str, own: bool| {
        let config = if own {
            json!({"features.storage.volumes": "true"})
        } else {
            json!({})
        };
        json!({"name": name, "description": "", "config": config})
    };
    FakeState {
        server: server(PID, false, "incus"),
        projects: vec![
            project("default", false),
            project(TENANT, true),
            project(BARE, false),
            project(OUTSIDE, true),
        ],
        instances: Vec::new(),
        pools: vec![
            (POOL.to_string(), json!({})),
            ("local".to_string(), json!({})),
        ],
        networks: Vec::new(),
    }
}

fn family() -> ProjectFamily {
    ProjectFamily::new([], [])
        .and_then(|family| family.with_tenants([TENANT, BARE]))
        .expect("the family")
}

/// What the front does to the next request that matches a rule.
#[derive(Clone)]
enum Act {
    /// Answers with this status and body and never asks the fake.
    Answer(u16, Vec<u8>),
    /// Asks the fake when `forward`, then closes the connection with no answer.
    Drop { forward: bool },
    /// Asks the fake, passes the answer with its JSON changed.
    Rewrite(fn(&mut Value)),
    /// Asks the fake, passes the answer, then closes the connection.
    Last,
    /// Asks the fake, then answers with this status and body in place of its answer.
    Replace(u16, Vec<u8>),
    /// Passes the request and its answer as they are: it only takes its turn among the rules.
    Pass,
}

struct Rule {
    method: &'static str,
    prefix: String,
    exact: bool,
    act: Act,
}

/// One request the front received, with the connection it came on.
#[derive(Debug, Clone)]
struct Seen {
    conn: usize,
    method: String,
    target: String,
    body: Vec<u8>,
}

struct Front {
    socket: PathBuf,
    seen: Arc<Mutex<Vec<Seen>>>,
    rules: Arc<Mutex<Vec<Rule>>>,
    stop: Arc<AtomicBool>,
}

impl Front {
    fn start(dir: &Path, upstream: &Path) -> Front {
        let socket = dir.join("front.sock");
        let listener = UnixListener::bind(&socket).expect("bind the front");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let rules = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (log, table, halt, upstream) = (
            Arc::clone(&seen),
            Arc::clone(&rules),
            Arc::clone(&stop),
            upstream.to_path_buf(),
        );
        thread::spawn(move || {
            let next = AtomicUsize::new(0);
            for client in listener.incoming() {
                if halt.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(client) = client else { continue };
                let conn = next.fetch_add(1, Ordering::SeqCst);
                let (log, table, upstream) =
                    (Arc::clone(&log), Arc::clone(&table), upstream.clone());
                thread::spawn(move || serve(client, conn, &upstream, &log, &table));
            }
        });
        Front {
            socket,
            seen,
            rules,
            stop,
        }
    }

    /// Acts on the next request whose target starts with `prefix`.
    fn on(&self, method: &'static str, prefix: &str, act: Act) {
        self.rule(method, prefix, false, act);
    }

    /// Acts on the next request whose target is `target`.
    fn only(&self, method: &'static str, target: &str, act: Act) {
        self.rule(method, target, true, act);
    }

    fn rule(&self, method: &'static str, prefix: &str, exact: bool, act: Act) {
        lock(&self.rules).push(Rule {
            method,
            prefix: prefix.to_string(),
            exact,
            act,
        });
    }

    fn seen(&self) -> Vec<Seen> {
        lock(&self.seen).clone()
    }
}

impl Drop for Front {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.socket);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One request off a connection: the request line, the headers and the body.
type Request = (String, Vec<(String, String)>, Vec<u8>);

fn read_request(reader: &mut impl BufRead) -> Option<Request> {
    let mut line = String::new();
    if reader.read_line(&mut line).ok()? == 0 {
        return None;
    }
    let mut headers = Vec::new();
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).ok()?;
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        let (name, value) = header.split_once(':')?;
        headers.push((name.to_ascii_lowercase(), value.trim().to_string()));
    }
    let length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .map_or(0, |(_, value)| value.parse().unwrap_or(0));
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).ok()?;
    Some((line.trim_end().to_string(), headers, body))
}

/// Asks the fake one request on a connection of its own, and reads its answer: the status, the headers and the body.
fn ask(upstream: &Path, request: &Request) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let (line, headers, body) = request;
    let mut stream = UnixStream::connect(upstream).expect("reach the fake");
    let mut bytes = format!("{line}\r\n").into_bytes();
    for (name, value) in headers.iter().filter(|(name, _)| name != "connection") {
        bytes.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    bytes.extend_from_slice(b"connection: close\r\n\r\n");
    bytes.extend_from_slice(body);
    stream.write_all(&bytes).expect("ask the fake");
    let _ = stream.shutdown(Shutdown::Write);
    let mut reader = BufReader::new(stream);
    let mut status = String::new();
    reader.read_line(&mut status).expect("the fake's status");
    let code = status
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("a status code");
    let mut kept = Vec::new();
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).expect("a header");
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        let (name, value) = header.split_once(':').expect("a header");
        let name = name.to_ascii_lowercase();
        if name != "connection" && name != "content-length" {
            kept.push((name, value.trim().to_string()));
        }
    }
    let mut answer = Vec::new();
    reader.read_to_end(&mut answer).expect("the fake's body");
    (code, kept, answer)
}

fn answer(status: u16, headers: &[(String, String)], body: &[u8], close: bool) -> Vec<u8> {
    let mut bytes = format!("HTTP/1.1 {status} X\r\n").into_bytes();
    for (name, value) in headers {
        bytes.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    if close {
        bytes.extend_from_slice(b"connection: close\r\n");
    }
    bytes.extend_from_slice(format!("content-length: {}\r\n\r\n", body.len()).as_bytes());
    bytes.extend_from_slice(body);
    bytes
}

fn serve(
    mut client: UnixStream,
    conn: usize,
    upstream: &Path,
    seen: &Mutex<Vec<Seen>>,
    rules: &Mutex<Vec<Rule>>,
) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
    let Ok(read_half) = client.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_half);
    while let Some(request) = read_request(&mut reader) {
        let (line, headers, body) = &request;
        let mut parts = line.split(' ');
        let method = parts.next().unwrap_or_default().to_string();
        let target = parts.next().unwrap_or_default().to_string();
        let close = headers
            .iter()
            .any(|(name, value)| name == "connection" && value.eq_ignore_ascii_case("close"));
        lock(seen).push(Seen {
            conn,
            method: method.clone(),
            target: target.clone(),
            body: body.clone(),
        });
        let act = {
            let mut table = lock(rules);
            table
                .iter()
                .position(|rule| {
                    rule.method == method
                        && (target == rule.prefix
                            || !rule.exact && target.starts_with(&rule.prefix))
                })
                .map(|at| table.remove(at).act)
        };
        let (bytes, last) = match act {
            Some(Act::Answer(status, body)) => (answer(status, &[], &body, close), close),
            Some(Act::Drop { forward }) => {
                if forward {
                    ask(upstream, &request);
                }
                return;
            }
            Some(Act::Rewrite(change)) => {
                let (status, headers, body) = ask(upstream, &request);
                let mut envelope: Value = serde_json::from_slice(&body).expect("a JSON answer");
                change(&mut envelope);
                let body = serde_json::to_vec(&envelope).expect("the changed answer");
                (answer(status, &headers, &body, close), close)
            }
            Some(Act::Replace(status, body)) => {
                ask(upstream, &request);
                (answer(status, &[], &body, close), close)
            }
            Some(Act::Last) => {
                let (status, headers, body) = ask(upstream, &request);
                (answer(status, &headers, &body, true), true)
            }
            Some(Act::Pass) | None => {
                let (status, headers, body) = ask(upstream, &request);
                (answer(status, &headers, &body, close), close)
            }
        };
        if client.write_all(&bytes).is_err() || last {
            return;
        }
    }
}

/// A fake Incus with the tenant's project and a Ceph pool the host maps from, behind a front, whose socket stands for
/// the local daemon's.
struct Lab {
    fake: FakeIncus,
    front: Front,
    _dir: Scratch,
}

impl Lab {
    fn new(tag: &str) -> Lab {
        let dir = Scratch::new(tag);
        let fake = FakeIncus::start(&dir.0, state()).expect("start the fake");
        fake.answer_volume_creates_sync();
        fake.set_pool_driver(POOL, "ceph");
        fake.set_pool_config(POOL, "ceph.osd.pool_name", "incus");
        fake.set_pool_config(POOL, "ceph.cluster_name", "ceph");
        let front = Front::start(&dir.0, fake.socket());
        LOCAL.with(|local| *local.borrow_mut() = Some(front.socket.clone()));
        Lab {
            fake,
            front,
            _dir: dir,
        }
    }

    fn writer_at(&self, socket: &Path, entry: &str) -> UnixIncusWriter {
        UnixIncusWriter::new(
            socket.to_path_buf(),
            EntryId(entry.to_string()),
            BTreeMap::new(),
            family(),
        )
    }

    fn volumes(&self, entry: &str) -> KernelVolumes {
        KernelVolumes::new(self.writer_at(&self.front.socket, entry), None)
            .expect("the local endpoint")
    }

    /// The document at `url` as the fake keeps it.
    fn stored_at(&self, url: &str) -> Value {
        let framed = self
            .writer_at(self.fake.socket(), ENTRY)
            .send_checked("GET", url, None, None, TIMEOUT)
            .expect("the fake answers");
        crate::read::checked_envelope(&framed.into_raw()).expect("the fake's envelope")["metadata"]
            .clone()
    }

    /// The volume's document as the fake keeps it.
    fn stored(&self, name: &VolumeName) -> Value {
        let framed = self
            .writer_at(self.fake.socket(), ENTRY)
            .send_checked("GET", &volume_url(&spec(), name), None, None, TIMEOUT)
            .expect("the fake answers");
        crate::read::checked_envelope(&framed.into_raw()).expect("the volume")["metadata"].clone()
    }

    /// The body of the one POST the front saw.
    fn posted(&self) -> Value {
        let posts: Vec<Seen> = self
            .front
            .seen()
            .into_iter()
            .filter(|seen| seen.method == "POST")
            .collect();
        assert_eq!(posts.len(), 1, "one POST: {posts:?}");
        serde_json::from_slice(&posts[0].body).expect("a JSON body")
    }

    /// How many requests reached the fake that name a volume.
    fn volume_requests(&self) -> usize {
        self.fake
            .requests()
            .iter()
            .filter(|request| request.path.contains("/volumes"))
            .count()
    }

    /// How many requests of `method` reached the fake.
    fn reached(&self, method: &str) -> usize {
        self.fake
            .requests()
            .iter()
            .filter(|request| request.method == method)
            .count()
    }

    /// Sends one request straight to the fake, as a writer outside this module would, and returns its status.
    fn raw(&self, method: &str, url: &str, body: Option<&Value>) -> u16 {
        self.writer_at(self.fake.socket(), ENTRY)
            .send_checked(method, url, None, body, TIMEOUT)
            .expect("the fake answers")
            .status
    }
}

fn spec() -> Spec {
    Spec {
        project: TENANT.to_string(),
        pool: POOL.to_string(),
        size: GIB,
    }
}

/// Begins a create of a fresh name and posts it, recording the plan first, as a caller does.
fn post(volumes: &KernelVolumes, spec: &Spec) -> (VolumeName, Create) {
    let name = VolumeName::fresh(SVC).expect("a name");
    let begun = volumes.begin(spec, &name).expect("begin");
    let recorded = begun.state().clone();
    (name, begun.post(&recorded).expect("post"))
}

/// The path every create of the tenant's volumes posts to.
fn collection() -> String {
    format!("/1.0/storage-pools/{POOL}/volumes/custom?project={TENANT}")
}

/// The body of an error Incus renders itself: its envelope, with the status as its code.
fn incus_error(status: u16) -> Vec<u8> {
    serde_json::to_vec(
        &json!({"type": "error", "status": "", "status_code": 0, "operation": "",
        "error_code": status, "error": "refused by the test", "metadata": null}),
    )
    .expect("an envelope")
}

/// A state as the caller's record keeps it.
fn kept(state: &Create) -> Value {
    serde_json::to_value(state).expect("a recordable state")
}

/// Begins a create of a fresh name, then posts it with the front set to `act` on the POST.
fn post_meeting(lab: &Lab, volumes: &KernelVolumes, act: Act) -> (VolumeName, Option<Create>) {
    let name = VolumeName::fresh(SVC).expect("a name");
    let begun = volumes.begin(&spec(), &name).expect("begin");
    let recorded = begun.state().clone();
    lab.front.on("POST", &collection(), act);
    (name, begun.post(&recorded).ok())
}

/// Makes a live volume of a fresh name for `ENTRY`.
fn live(volumes: &KernelVolumes) -> (VolumeName, Create) {
    let (name, made) = post(volumes, &spec());
    let state = volumes
        .advance(&spec(), &made, Duration::ZERO)
        .expect("the read-back")
        .state;
    assert_eq!(state, Create::Live { name: name.clone() });
    (name, state)
}

const DAY: Duration = Duration::from_secs(24 * 60 * 60);

fn config_of(document: &Value) -> BTreeMap<String, String> {
    document["config"]
        .as_object()
        .expect("a config object")
        .iter()
        .map(|(key, value)| (key.clone(), value.as_str().expect("text").to_string()))
        .collect()
}

#[test]
fn a_name_is_ws_svc_and_a_canonical_incarnation_within_64_bytes() {
    let name = VolumeName::fresh(SVC).expect("a name");
    let text = name.as_str();
    assert_eq!(text.len(), 62, "{text}");
    assert!(text.starts_with(&format!("ws-{SVC}-")), "{text}");
    assert!(
        matches!(
            text.as_bytes()[61],
            b'a' | b'e' | b'i' | b'm' | b'q' | b'u' | b'y' | b'4'
        ),
        "{text}"
    );
    assert_eq!(VolumeName::parse(text), Some(name.clone()));
    assert_ne!(VolumeName::fresh(SVC).expect("a second name"), name);
    let incarnation = &text[36..];
    for wrong in [
        format!("ws-{SVC}-{}", "0".repeat(32)),
        format!("ws-{SVC}-{}", incarnation.to_uppercase()),
        format!("ws-{SVC}-{incarnation}======"),
        format!("ws-{SVC}-{}b", &incarnation[..25]),
        format!("{text}abc"),
        format!("ws-{}-{incarnation}", SVC.to_uppercase()),
        format!("ws-{}-{incarnation}", &SVC[..31]),
        format!("ws-{SVC}{incarnation}"),
    ] {
        assert_eq!(VolumeName::parse(&wrong), None, "{wrong}");
    }
    assert!(VolumeName::fresh("0123456789ABCDEF0123456789ABCDEF").is_err());
    assert!(VolumeName::fresh(&SVC[1..]).is_err());
}

#[test]
fn the_fake_refuses_a_name_incus_refuses() {
    let lab = Lab::new("names");
    let url = format!("/1.0/storage-pools/{POOL}/volumes/custom?project={TENANT}");
    let body = |name: &str| json!({"name": name, "type": "custom", "content_type": BLOCK, "config": {"size": "1B"}});
    let name = VolumeName::fresh(SVC).expect("a name");
    assert_eq!(lab.raw("POST", &url, Some(&body(name.as_str()))), 200);
    for (wrong, why) in [
        (format!("{}abc", name.as_str()), "over 64 bytes"),
        (
            format!("{}-", &name.as_str()[..40]),
            "a last character that is not alphanumeric",
        ),
        (
            "-ws".to_string(),
            "a first character that is not alphanumeric",
        ),
        ("ws one".to_string(), "white space"),
        ("ws$one".to_string(), "a reserved character"),
    ] {
        assert_eq!(lab.raw("POST", &url, Some(&body(&wrong))), 400, "{why}");
    }
}

#[test]
fn a_made_volume_classes_as_the_entrys_kernel_volume() {
    let lab = Lab::new("made");
    let volumes = lab.volumes(ENTRY);
    let (name, made) = post(&volumes, &spec());
    let body = lab.posted();
    assert_eq!(
        classify_object(&volume(&spec(), &name), &config_of(&body), &BTreeMap::new()),
        OwnerClass::Kernel {
            entry: EntryId(ENTRY.to_string())
        },
        "the POST body classes as the entry's own"
    );
    assert_eq!(
        body,
        json!({"name": name.as_str(), "type": "custom", "content_type": "block", "description": WARNING,
            "config": {"size": "1073741824B", KERNEL_ENTRY_KEY: ENTRY,
                "user.arcakernel.incarnation": name.incarnation()}})
    );
    assert_eq!(made, Create::Made { name: name.clone() });
    let live = volumes
        .advance(&spec(), &made, Duration::ZERO)
        .expect("the read-back")
        .state;
    assert_eq!(live, Create::Live { name: name.clone() });
    let read = volumes.read(&spec(), &live).expect("the live volume");
    assert_eq!(read.entry, EntryId(ENTRY.to_string()));
    assert_eq!(read.size.as_deref(), Some("1073741824B"));
    assert!(read.used_by.is_empty());
}

#[test]
fn the_size_is_sent_in_bytes_with_its_suffix() {
    let lab = Lab::new("size");
    let (name, _) = post(&lab.volumes(ENTRY), &spec());
    assert_eq!(lab.posted()["config"]["size"], "1073741824B");
    assert_eq!(lab.stored(&name)["config"]["size"], "1073741824B");
}

#[test]
fn a_create_sets_the_operator_warning_description() {
    let lab = Lab::new("warning");
    let volumes = lab.volumes(ENTRY);
    let (name, made) = post(&volumes, &spec());
    assert_eq!(lab.stored(&name)["description"], WARNING);
    lab.front.on(
        "GET",
        &volume_url(&spec(), &name),
        Act::Rewrite(|envelope| envelope["metadata"]["description"] = json!("")),
    );
    let read_back = volumes.advance(&spec(), &made, Duration::ZERO);
    assert!(
        !matches!(
            read_back,
            Ok(Settle {
                state: Create::Live { .. },
                ..
            })
        ),
        "a read-back without the warning is not live: {read_back:?}"
    );
}

#[test]
fn a_create_posts_on_the_connection_that_read_the_daemon_pid() {
    let lab = Lab::new("connection");
    let (name, made) = post(&lab.volumes(ENTRY), &spec());
    assert_eq!(made, Create::Made { name });
    let seen = lab.front.seen();
    let post = seen
        .iter()
        .find(|seen| seen.method == "POST")
        .expect("the POST");
    let on_its_connection: Vec<(&str, &str)> = seen
        .iter()
        .filter(|seen| seen.conn == post.conn)
        .map(|seen| (seen.method.as_str(), seen.target.as_str()))
        .collect();
    assert_eq!(
        on_its_connection,
        [("GET", "/1.0"), ("POST", post.target.as_str())],
        "the POST went on the connection that read the pid, and nothing else did"
    );
}

#[test]
fn a_connection_closed_before_the_post_sends_nothing() {
    let lab = Lab::new("closed");
    let volumes = lab.volumes(ENTRY);
    lab.front.only("GET", "/1.0", Act::Last);
    let name = VolumeName::fresh(SVC).expect("a name");
    let begun = volumes.begin(&spec(), &name).expect("begin");
    let recorded = begun.state().clone();
    let state = begun.post(&recorded).expect("post");
    assert_eq!(lab.reached("POST"), 0, "nothing reached Incus");
    let kept = serde_json::to_value(&state).expect("a recordable state");
    assert_eq!(kept, json!({"state": "not_sent", "name": name.as_str()}));
}

#[test]
fn a_post_goes_only_with_its_own_plan_recorded() {
    let lab = Lab::new("plan");
    let volumes = lab.volumes(ENTRY);
    let name = VolumeName::fresh(SVC).expect("a name");
    let begun = volumes.begin(&spec(), &name).expect("begin");
    let other = Create::Planned {
        name: VolumeName::fresh(SVC).expect("another name"),
        pid: PID,
    };
    let refused = begun.post(&other);
    assert!(
        matches!(refused, Err(IncusError::Refused(_))),
        "{refused:?}"
    );
    assert_eq!(lab.reached("POST"), 0);
    let (name, made) = post(&volumes, &spec());
    assert_eq!(made, Create::Made { name });
}

#[test]
fn a_lost_create_reply_is_unsettled_though_the_row_reads_back() {
    let lab = Lab::new("lost");
    let volumes = lab.volumes(ENTRY);
    let (name, state) = post_meeting(&lab, &volumes, Act::Drop { forward: true });
    assert_eq!(
        state.as_ref().map(kept),
        Some(json!({"state": "unsettled", "name": name.as_str(), "pid": PID})),
        "a lost reply is unsettled"
    );
    assert_eq!(
        lab.stored(&name)["name"],
        name.as_str(),
        "the row reads back"
    );
    let state = state.expect("a state");
    let next = volumes
        .advance(&spec(), &state, Duration::ZERO)
        .expect("advance");
    assert_eq!(
        next.state, state,
        "a row that reads back never makes it live"
    );
}

/// An error envelope from Incus to the POST ends the create: with no row it is gone, and a 409 is an anomaly.
fn a_reply_ends_the_create(status: u16) {
    let lab = Lab::new(&format!("ended-{status}"));
    let volumes = lab.volumes(ENTRY);
    let (name, state) = post_meeting(&lab, &volumes, Act::Answer(status, incus_error(status)));
    let state = state.expect("a state");
    if status == 409 {
        let anomaly = json!({"state": "anomaly", "name": name.as_str(), "why": "name_taken"});
        assert_eq!(
            kept(&state),
            anomaly,
            "a 409 at a fresh name is its own anomaly"
        );
        let read: Create = serde_json::from_value(anomaly).expect("the record reads back");
        assert_eq!(read, state);
        let before = lab.fake.requests().len();
        let ended = Create::EndedErr {
            name: name.clone(),
            code: 409,
        };
        for recorded in [&state, &ended] {
            let next = volumes.advance(&spec(), recorded, DAY).expect("advance");
            assert_eq!(kept(&next.state), kept(&state));
        }
        assert_eq!(
            lab.fake.requests().len(),
            before,
            "an anomaly sends nothing"
        );
        return;
    }
    assert_eq!(
        kept(&state),
        json!({"state": "ended_err", "name": name.as_str(), "code": status})
    );
    let next = volumes
        .advance(&spec(), &state, Duration::ZERO)
        .expect("advance");
    assert_eq!(
        kept(&next.state),
        json!({"state": "gone", "name": name.as_str()}),
        "an ended create with no row is gone"
    );
}

#[test]
fn a_400_reply_ends_the_create() {
    a_reply_ends_the_create(400);
}

#[test]
fn a_409_reply_ends_the_create() {
    a_reply_ends_the_create(409);
}

#[test]
fn a_500_reply_ends_the_create() {
    a_reply_ends_the_create(500);
}

#[test]
fn a_503_reply_ends_the_create() {
    a_reply_ends_the_create(503);
}

#[test]
fn an_ended_create_whose_row_reads_back_goes_to_retirement() {
    let lab = Lab::new("ended-row");
    let volumes = lab.volumes(ENTRY);
    let (name, state) = post_meeting(&lab, &volumes, Act::Replace(500, incus_error(500)));
    let state = state.expect("a state");
    let next = volumes
        .advance(&spec(), &state, Duration::ZERO)
        .expect("advance");
    assert_eq!(
        kept(&next.state),
        json!({"state": "retiring", "name": name.as_str()}),
        "a row left by an ended create is retired, never made live"
    );
}

#[test]
fn an_unanswered_create_stays_unsettled_while_the_pid_holds() {
    let lab = Lab::new("holds");
    let volumes = lab.volumes(ENTRY);
    let (name, state) = post_meeting(&lab, &volumes, Act::Drop { forward: false });
    let next = state
        .as_ref()
        .map(|state| volumes.advance(&spec(), state, DAY).expect("advance"));
    assert_eq!(
        next.as_ref().map(|next| (kept(&next.state), next.alert)),
        Some((
            json!({"state": "unsettled", "name": name.as_str(), "pid": PID}),
            true
        )),
        "a day later, with the same daemon, it stays unsettled and only alerts"
    );
    let early = volumes
        .advance(
            &spec(),
            state.as_ref().expect("a state"),
            Duration::from_secs(60),
        )
        .expect("advance");
    assert!(!early.alert);
    assert_eq!(lab.reached("POST"), 0, "no request names the volume again");
}

#[test]
fn an_unanswered_create_settles_once_the_pid_changes() {
    let lab = Lab::new("pid");
    let volumes = lab.volumes(ENTRY);
    let (landed, landed_state) = post_meeting(&lab, &volumes, Act::Drop { forward: true });
    let (lost, lost_state) = post_meeting(&lab, &volumes, Act::Drop { forward: false });
    lab.fake.set_server(server(PID + 1, false, "incus"));
    let settle = |state: Option<Create>| {
        state.map(|state| {
            kept(
                &volumes
                    .advance(&spec(), &state, Duration::ZERO)
                    .expect("advance")
                    .state,
            )
        })
    };
    assert_eq!(
        settle(landed_state),
        Some(json!({"state": "retiring", "name": landed.as_str()})),
        "with the daemon gone, a row is retired, never made live"
    );
    assert_eq!(
        settle(lost_state),
        Some(json!({"state": "gone", "name": lost.as_str()})),
        "with the daemon gone and no row, the create is gone"
    );
}

#[test]
fn a_recovered_plan_is_never_posted() {
    let lab = Lab::new("recovered");
    let volumes = lab.volumes(ENTRY);
    let name = VolumeName::fresh(SVC).expect("a name");
    let record = json!({"state": "planned", "name": name.as_str(), "pid": PID});
    let recovered: Create = serde_json::from_value(record).expect("the record reads back");
    let before = lab.fake.requests().len();
    let next = volumes
        .advance(&spec(), &recovered, Duration::ZERO)
        .expect("advance");
    assert_eq!(
        kept(&next.state),
        json!({"state": "unsettled", "name": name.as_str(), "pid": PID}),
        "a plan read back from a record may have been posted, so it is unsettled"
    );
    assert_eq!(
        lab.fake.requests().len(),
        before,
        "and nothing is sent for it"
    );
}

#[test]
fn a_read_back_in_another_store_is_refused() {
    let lab = Lab::new("store");
    let volumes = lab.volumes(ENTRY);
    let (_, state) = live(&volumes);
    assert!(volumes.read(&spec(), &state).is_ok());
    let (name, made) = post(&volumes, &spec());
    lab.front.on(
        "GET",
        &volume_url(&spec(), &name),
        Act::Rewrite(|envelope| envelope["metadata"]["project"] = json!("default")),
    );
    let next = volumes
        .advance(&spec(), &made, Duration::ZERO)
        .expect("advance");
    assert_eq!(
        kept(&next.state),
        json!({"state": "anomaly", "name": name.as_str(), "why": "read_back"}),
        "a read-back from the default project's store is not this create's"
    );
    lab.front.on(
        "GET",
        &volume_url(&spec(), &name),
        Act::Rewrite(|envelope| envelope["metadata"]["project"] = json!("default")),
    );
    let read = volumes.read(&spec(), &Create::Live { name });
    assert!(matches!(read, Err(IncusError::Refused(_))), "{read:?}");
}

#[test]
fn a_read_refuses_a_volume_carrying_a_retiring_mark() {
    let lab = Lab::new("retiring");
    let volumes = lab.volumes(ENTRY);
    let (name, state) = live(&volumes);
    assert!(volumes.read(&spec(), &state).is_ok());
    let mark = json!({"config": {"user.arcakernel.retiring": "0".repeat(64)}});
    assert_eq!(
        lab.raw("PATCH", &volume_url(&spec(), &name), Some(&mark)),
        200
    );
    let read = volumes.read(&spec(), &state);
    assert!(
        matches!(read, Err(IncusError::Refused(_))),
        "a volume on its way out is not read for use: {read:?}"
    );
}

#[test]
fn a_volume_not_the_entrys_own_block_volume_is_not_read() {
    let lab = Lab::new("owner");
    let volumes = lab.volumes(ENTRY);
    let (name, state) = live(&volumes);
    let read = volumes.read(&spec(), &state).expect("the entry's own");
    assert_eq!(read.entry, EntryId(ENTRY.to_string()));
    let refused = |volumes: &KernelVolumes, why: &str| {
        let read = volumes.read(&spec(), &state);
        assert!(
            matches!(read, Err(IncusError::Refused(_))),
            "{why}: {read:?}"
        );
    };
    refused(&lab.volumes("another-entry"), "another entry's");
    let retained = KernelVolumes::new(
        UnixIncusWriter::new(
            lab.front.socket.clone(),
            EntryId("another-entry".to_string()),
            BTreeMap::from([(
                EntryId(ENTRY.to_string()),
                (
                    arca_kernel::desired::PluginId("toy".to_string()),
                    arca_kernel::canon::Digest::of(b"declined"),
                ),
            )]),
            family(),
        ),
        None,
    )
    .expect("the local endpoint");
    refused(&retained, "a retained entry's");
    let url = volume_url(&spec(), &name);
    for (change, why) in [
        (json!({"user.arca.template": "x"}), "another system's key"),
        (
            json!({"user.arcakernel.incarnation": "aaaa"}),
            "another incarnation",
        ),
        (json!({KERNEL_ENTRY_KEY: ""}), "no mark"),
    ] {
        assert_eq!(
            lab.raw("PATCH", &url, Some(&json!({"config": change}))),
            200
        );
        refused(&volumes, why);
    }
    let filesystem = VolumeName::fresh(SVC).expect("a name");
    let body = json!({"name": filesystem.as_str(), "type": "custom", "content_type": "filesystem",
        "config": {KERNEL_ENTRY_KEY: ENTRY, "user.arcakernel.incarnation": filesystem.incarnation()}});
    assert_eq!(lab.raw("POST", &collection(), Some(&body)), 200);
    let read = volumes.read(&spec(), &Create::Live { name: filesystem });
    assert!(
        matches!(read, Err(IncusError::Refused(_))),
        "not a block volume: {read:?}"
    );
    for state in [
        Create::Made { name: name.clone() },
        Create::Retiring { name: name.clone() },
    ] {
        let read = volumes.read(&spec(), &state);
        assert!(matches!(read, Err(IncusError::Refused(_))), "{read:?}");
    }
}

fn spec_in(project: &str, pool: &str) -> Spec {
    Spec {
        project: project.to_string(),
        pool: pool.to_string(),
        size: GIB,
    }
}

/// Every call for `spec` is refused, and none of them sends a request that names a volume.
fn refused_on_every_call(lab: &Lab, volumes: &KernelVolumes, spec: &Spec, why: &str) {
    let name = VolumeName::fresh(SVC).expect("a name");
    let (before, posts) = (lab.volume_requests(), lab.reached("POST"));
    let begun = volumes.begin(spec, &name);
    assert!(
        matches!(begun, Err(IncusError::Refused(_))),
        "begin, {why}: {:?}",
        begun.err()
    );
    for state in [
        Create::Made { name: name.clone() },
        Create::EndedErr {
            name: name.clone(),
            code: 500,
        },
    ] {
        let next = volumes.advance(spec, &state, Duration::ZERO);
        assert!(
            matches!(next, Err(IncusError::Refused(_))),
            "advance, {why}: {next:?}"
        );
    }
    let read = volumes.read(spec, &Create::Live { name });
    assert!(
        matches!(read, Err(IncusError::Refused(_))),
        "read, {why}: {read:?}"
    );
    assert_eq!(
        lab.volume_requests(),
        before,
        "{why}: no request names a volume"
    );
    assert_eq!(lab.reached("POST"), posts, "{why}");
}

#[test]
fn a_project_outside_the_family_gets_no_request_at_all() {
    let lab = Lab::new("outside");
    let volumes = lab.volumes(ENTRY);
    let before = lab.fake.requests().len();
    refused_on_every_call(
        &lab,
        &volumes,
        &spec_in(OUTSIDE, POOL),
        "outside the family",
    );
    assert_eq!(
        lab.fake.requests().len(),
        before,
        "the family is checked before any request"
    );
    live(&volumes);
}

#[test]
fn a_project_that_does_not_keep_its_own_volumes_gets_no_request_on_them() {
    let lab = Lab::new("bare");
    let volumes = lab.volumes(ENTRY);
    refused_on_every_call(&lab, &volumes, &spec_in(BARE, POOL), "no own volumes");
    live(&volumes);
}

#[test]
fn a_pool_that_is_not_ceph_rbd_neither_takes_nor_gives_a_kernel_volume() {
    let lab = Lab::new("driver");
    let volumes = lab.volumes(ENTRY);
    live(&volumes);
    refused_on_every_call(&lab, &volumes, &spec_in(TENANT, "local"), "a dir pool");
    lab.fake.set_pool_driver(POOL, "cephfs");
    refused_on_every_call(&lab, &volumes, &spec(), "a CephFS pool");
}

#[test]
fn the_pool_must_be_the_ceph_pool_the_hosts_map_from() {
    let lab = Lab::new("osd");
    let volumes = lab.volumes(ENTRY);
    live(&volumes);
    lab.fake
        .set_pool_config(POOL, "ceph.osd.pool_name", "other");
    refused_on_every_call(&lab, &volumes, &spec(), "another OSD pool");
    lab.fake
        .set_pool_config(POOL, "ceph.osd.pool_name", "incus");
    lab.fake.set_pool_config(POOL, "ceph.cluster_name", "other");
    refused_on_every_call(&lab, &volumes, &spec(), "another Ceph cluster");
}

#[test]
fn the_pool_maps_through_the_kernels_rbd_client() {
    let lab = Lab::new("backend");
    let volumes = lab.volumes(ENTRY);
    live(&volumes);
    lab.fake.set_pool_config(POOL, "ceph.rbd.backend", "krbd");
    live(&volumes);
    for backend in ["librbd", "rbd", "nbd", ""] {
        lab.fake.set_pool_config(POOL, "ceph.rbd.backend", backend);
        refused_on_every_call(&lab, &volumes, &spec(), backend);
    }
}

#[test]
fn the_pool_lookup_ends_within_the_writers_budget_and_asks_nothing_of_the_volume() {
    let lab = Lab::new("budget");
    LOCAL.with(|local| *local.borrow_mut() = Some(lab.fake.socket().to_path_buf()));
    let writer = lab
        .writer_at(lab.fake.socket(), ENTRY)
        .with_total_budget(Duration::from_millis(300));
    let volumes = KernelVolumes::new(writer, None).expect("the local endpoint");
    lab.fake
        .unanswered_reads(&format!("/1.0/storage-pools/{POOL}"), 1);
    let started = std::time::Instant::now();
    let begun = volumes.begin(&spec(), &VolumeName::fresh(SVC).expect("a name"));
    assert!(
        matches!(begun, Err(IncusError::Timeout)),
        "the pool lookup outlived the budget: {:?}",
        begun.err()
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(lab.volume_requests(), 0);
}

#[test]
fn an_absent_volume_is_gone_only_under_a_passing_boundary() {
    let lab = Lab::new("absent");
    let volumes = lab.volumes(ENTRY);
    let (name, state) = post_meeting(&lab, &volumes, Act::Answer(500, incus_error(500)));
    let state = state.expect("a state");
    let project = format!("/1.0/projects/{TENANT}");
    lab.front.only("GET", &project, Act::Pass);
    lab.front
        .only("GET", &project, Act::Answer(404, incus_error(404)));
    let next = volumes.advance(&spec(), &state, Duration::ZERO);
    assert!(
        next.is_err(),
        "a 404 met by a project that answers 404 settles nothing: {next:?}"
    );
    lab.front.only("GET", &project, Act::Pass);
    lab.front.only(
        "GET",
        &project,
        Act::Rewrite(|envelope| {
            envelope["metadata"]["config"]["features.storage.volumes"] = json!("false")
        }),
    );
    let next = volumes.advance(&spec(), &state, Duration::ZERO);
    assert!(
        matches!(next, Err(IncusError::Refused(_))),
        "a 404 met by a project that stopped keeping its own volumes settles nothing: {next:?}"
    );
    let next = volumes
        .advance(&spec(), &state, Duration::ZERO)
        .expect("advance");
    assert_eq!(next.state, Create::Gone { name });
}

#[test]
fn a_reply_that_is_not_the_daemons_envelope_leaves_the_create_unsettled() {
    let lab = Lab::new("foreign");
    let volumes = lab.volumes(ENTRY);
    let mismatched = serde_json::to_vec(&json!({"type": "error", "error_code": 500, "error": "x"}))
        .expect("a body");
    for (status, body, why) in [
        (503, b"upstream timed out".to_vec(), "a gateway's 503"),
        (409, b"<html>conflict</html>".to_vec(), "a 409 page"),
        (409, mismatched, "an envelope whose code is not the status"),
        (200, b"{}".to_vec(), "a 200 that is no sync envelope"),
        (
            202,
            serde_json::to_vec(
                &json!({"type": "async", "status_code": 100, "operation": "/1.0/operations/x"}),
            )
            .expect("a body"),
            "an operation",
        ),
    ] {
        let (name, state) = post_meeting(&lab, &volumes, Act::Answer(status, body));
        assert_eq!(
            state.as_ref().map(kept),
            Some(json!({"state": "unsettled", "name": name.as_str(), "pid": PID})),
            "{why} is not the daemon's answer"
        );
    }
}

#[test]
fn a_404_that_is_not_the_daemons_envelope_settles_nothing() {
    let lab = Lab::new("plain-404");
    let volumes = lab.volumes(ENTRY);
    let (name, state) = post_meeting(&lab, &volumes, Act::Answer(500, incus_error(500)));
    let state = state.expect("a state");
    lab.front.on(
        "GET",
        &volume_url(&spec(), &name),
        Act::Answer(404, b"404 page not found".to_vec()),
    );
    let next = volumes.advance(&spec(), &state, Duration::ZERO);
    assert!(
        matches!(next, Err(IncusError::Decode(_))),
        "a 404 without the daemon's envelope is a failed read: {next:?}"
    );
    let next = volumes
        .advance(&spec(), &state, Duration::ZERO)
        .expect("advance");
    assert_eq!(next.state, Create::Gone { name });
}

#[test]
fn a_boundary_answer_that_is_not_the_daemons_envelope_is_not_believed() {
    let lab = Lab::new("plain-200");
    let volumes = lab.volumes(ENTRY);
    let bare =
        serde_json::to_vec(&json!({"metadata": {"config": {"features.storage.volumes": "true"}}}))
            .expect("a body");
    lab.front.only(
        "GET",
        &format!("/1.0/projects/{TENANT}"),
        Act::Answer(200, bare),
    );
    let begun = volumes.begin(&spec(), &VolumeName::fresh(SVC).expect("a name"));
    assert!(
        matches!(begun, Err(IncusError::Decode(_))),
        "a 200 without the sync envelope is not the daemon's: {:?}",
        begun.err()
    );
    assert_eq!(lab.volume_requests(), 0);
    live(&volumes);
}

/// Builds the module on a writer at `socket` with `local` as configured, and counts the requests that reached the fake.
fn endpoint(
    lab: &Lab,
    socket: &Path,
    local: Option<bool>,
) -> (Result<KernelVolumes, IncusError>, usize) {
    let before = lab.fake.requests().len();
    let built = KernelVolumes::new(lab.writer_at(socket, ENTRY), local);
    (built, lab.fake.requests().len() - before)
}

#[test]
fn only_the_local_daemons_own_socket_is_an_endpoint() {
    let lab = Lab::new("socket");
    let (built, _) = endpoint(&lab, &lab.front.socket, Some(true));
    assert!(
        built.is_ok(),
        "the local daemon's own socket: {:?}",
        built.err()
    );
    let user = lab.front.socket.with_extension("sock.user");
    UnixListener::bind(&user).expect("a second socket");
    for (socket, local, why) in [
        (
            lab.fake.socket().to_path_buf(),
            Some(true),
            "another socket, said local",
        ),
        (user, None, "the daemon's other socket"),
        (
            lab.front.socket.clone(),
            Some(false),
            "a socket configured as not local",
        ),
    ] {
        let (built, reached) = endpoint(&lab, &socket, local);
        assert!(
            matches!(built, Err(IncusError::Refused(_))),
            "{why}: {:?}",
            built.as_ref().err()
        );
        assert_eq!(reached, 0, "{why}: refused before any request");
    }
}

#[test]
fn a_link_or_a_file_at_the_daemons_socket_path_is_not_its_socket() {
    let lab = Lab::new("link");
    let dir = &lab._dir.0;
    let link = dir.join("link.sock");
    std::os::unix::fs::symlink(&lab.front.socket, &link).expect("a link");
    let file = dir.join("file.sock");
    fs::write(&file, b"").expect("a file");
    for (socket, why) in [(link, "a link to the socket"), (file, "a plain file")] {
        LOCAL.with(|local| *local.borrow_mut() = Some(socket.clone()));
        let (built, reached) = endpoint(&lab, &socket, None);
        assert!(
            matches!(built, Err(IncusError::Refused(_))),
            "{why}: {:?}",
            built.as_ref().err()
        );
        assert_eq!(reached, 0, "{why}: refused before any request");
    }
    LOCAL.with(|local| *local.borrow_mut() = Some(lab.front.socket.clone()));
    assert!(endpoint(&lab, &lab.front.socket, None).0.is_ok());
}

#[test]
fn the_daemon_must_be_a_lone_incus_naming_its_pid() {
    let lab = Lab::new("daemon");
    let mut no_pid = server(PID, false, "incus");
    no_pid["environment"]
        .as_object_mut()
        .expect("an environment")
        .remove("server_pid");
    let mut no_cluster_flag = server(PID, false, "incus");
    no_cluster_flag["environment"]
        .as_object_mut()
        .expect("an environment")
        .remove("server_clustered");
    for (answer, why) in [
        (server(PID, true, "incus"), "a cluster member"),
        (server(PID, false, "lxd"), "another daemon"),
        (no_pid, "a daemon naming no pid"),
        (no_cluster_flag, "a daemon that does not say it is alone"),
    ] {
        lab.fake.set_server(answer);
        let before = lab.volume_requests();
        let (built, _) = endpoint(&lab, &lab.front.socket, None);
        assert!(
            matches!(built, Err(IncusError::Refused(_))),
            "{why}: {:?}",
            built.as_ref().err()
        );
        assert_eq!(lab.volume_requests(), before);
    }
    lab.fake.set_server(server(PID, false, "incus"));
    let volumes = endpoint(&lab, &lab.front.socket, None)
        .0
        .expect("a lone local incus");
    live(&volumes);
}

/// A volume target in the tenant's store on the pool.
fn volume_target(name: &str) -> Target {
    ObjectRef {
        kind: IncusKind::Volume,
        project: TENANT.to_string(),
        parent: Some(POOL.to_string()),
        name: name.to_string(),
        uuid: None,
    }
}

/// How many writes reached the fake.
fn writes(lab: &Lab) -> usize {
    ["POST", "PUT", "PATCH", "DELETE"]
        .iter()
        .map(|method| lab.reached(method))
        .sum()
}

fn plan() -> arca_kernel::canon::Digest {
    arca_kernel::canon::Digest::of(b"a retirement plan")
}

#[test]
fn the_generic_writer_neither_changes_nor_retires_a_kernel_volume() {
    let lab = Lab::new("generic");
    let volumes = lab.volumes(ENTRY);
    let generic = lab.writer_at(&lab.front.socket, ENTRY);
    let ordinary = volume_target("data");
    let body = json!({"name": "data", "type": "custom", "content_type": "block",
        "config": {"size": "1GiB", KERNEL_ENTRY_KEY: ENTRY}});
    let owned = generic
        .create(&ordinary, &body)
        .expect("an ordinary volume");
    let owned = generic
        .patch(
            &owned,
            &BTreeMap::from([("user.note".to_string(), Some("x".to_string()))]),
        )
        .expect("an ordinary volume takes a change");
    let owned = generic.tombstone(&owned, &plan()).expect("and a tombstone");
    generic.delete(&owned).expect("and goes");

    let (name, _) = live(&volumes);
    let marked = "data-marked";
    let body = json!({"name": marked, "type": "custom", "content_type": "block",
        "config": {"size": "1GiB", KERNEL_ENTRY_KEY: ENTRY, INCARNATION_KEY: name.incarnation()}});
    assert_eq!(lab.raw("POST", &collection(), Some(&body)), 200);
    for target in [volume_target(name.as_str()), volume_target(marked)] {
        let owned = generic.read_owned(&target).expect("the generic read");
        let before = writes(&lab);
        let refused = |result: Result<Owned, IncusError>, why: &str| {
            assert!(
                matches!(result, Err(IncusError::Refused(_))),
                "{why} of {}: {:?}",
                target.name,
                result.err()
            );
        };
        let drop_key = BTreeMap::from([(INCARNATION_KEY.to_string(), None)]);
        refused(
            generic.patch(&owned, &drop_key),
            "a PATCH dropping the incarnation",
        );
        let drop_mark = BTreeMap::from([(KERNEL_ENTRY_KEY.to_string(), None)]);
        refused(
            generic.patch(&owned, &drop_mark),
            "a PATCH dropping the mark",
        );
        let note = BTreeMap::from([("user.note".to_string(), Some("x".to_string()))]);
        refused(generic.patch(&owned, &note), "any PATCH");
        refused(generic.tombstone(&owned, &plan()), "a tombstone");
        assert_eq!(writes(&lab), before, "nothing written to {}", target.name);
        let url = format!(
            "/1.0/storage-pools/{POOL}/volumes/custom/{}?project={TENANT}",
            target.name
        );
        let mark = json!({"config": {KERNEL_RETIRING_KEY: plan().to_hex()}});
        assert_eq!(lab.raw("PATCH", &url, Some(&mark)), 200);
        let before_delete = writes(&lab);
        let owned = generic.read_owned(&target).expect("the generic read");
        let deleted = generic.delete(&owned);
        assert!(
            matches!(deleted, Err(IncusError::Refused(_))),
            "a DELETE of {}: {deleted:?}",
            target.name
        );
        assert_eq!(
            writes(&lab),
            before_delete,
            "nothing deleted {}",
            target.name
        );
        assert_eq!(lab.stored_at(&url)["name"], target.name.as_str());
    }
}

#[test]
fn the_generic_writer_does_not_delete_a_volume_that_became_a_kernel_volume() {
    let lab = Lab::new("generic-late");
    let generic = lab.writer_at(&lab.front.socket, ENTRY);
    let target = volume_target("data");
    let body = json!({"name": "data", "type": "custom", "content_type": "block",
        "config": {"size": "1GiB", KERNEL_ENTRY_KEY: ENTRY}});
    let owned = generic.create(&target, &body).expect("an ordinary volume");
    let owned = generic.tombstone(&owned, &plan()).expect("a tombstone");
    let url = format!("/1.0/storage-pools/{POOL}/volumes/custom/data?project={TENANT}");
    let incarnation = json!({"config": {INCARNATION_KEY: "aaaaaaaaaaaaaaaaaaaaaaaaaa"}});
    assert_eq!(lab.raw("PATCH", &url, Some(&incarnation)), 200);
    let deleted = generic.delete(&owned);
    assert!(
        matches!(deleted, Err(IncusError::Refused(_))),
        "the fresh read shows a kernel volume: {deleted:?}"
    );
    assert_eq!(lab.reached("DELETE"), 0);
}

#[test]
fn the_generic_writer_does_not_create_a_kernel_volume() {
    let lab = Lab::new("generic-create");
    let generic = lab.writer_at(&lab.front.socket, ENTRY);
    let name = VolumeName::fresh(SVC).expect("a name");
    let before = lab.reached("POST");
    for (target, config, why) in [
        (
            volume_target(name.as_str()),
            json!({"size": "1GiB", KERNEL_ENTRY_KEY: ENTRY}),
            "a kernel volume's name",
        ),
        (
            volume_target("data"),
            json!({"size": "1GiB", KERNEL_ENTRY_KEY: ENTRY, INCARNATION_KEY: name.incarnation()}),
            "an incarnation key",
        ),
    ] {
        let body = json!({"name": target.name, "type": "custom", "content_type": "block", "config": config});
        let created = generic.create(&target, &body);
        assert!(
            matches!(created, Err(IncusError::Refused(_))),
            "{why}: {:?}",
            created.err()
        );
    }
    assert_eq!(lab.reached("POST"), before, "nothing is created");
    let body = json!({"name": "data", "type": "custom", "content_type": "block",
        "config": {"size": "1GiB", KERNEL_ENTRY_KEY: ENTRY}});
    generic
        .create(&volume_target("data"), &body)
        .expect("an ordinary volume is created");
}

#[test]
fn the_ownership_document_states_the_kernel_volume_rule_and_names_each_test() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/OWNERSHIP.md");
    let text = fs::read_to_string(path).expect("docs/OWNERSHIP.md exists");
    let rule = text
        .split("**Rule ")
        .find(|rule| rule.starts_with("83.**"))
        .expect("the kernel volume rule");
    for named in [
        INCUS_SOCKET,
        "features.storage.volumes",
        "ceph.rbd.backend",
        "krbd",
        INCARNATION_KEY,
        "Unsettled",
    ] {
        assert!(rule.contains(named), "the rule names {named}");
    }
    let source = rule
        .split_once("\nSource:")
        .and_then(|(_, source)| source.split("\n\n").next())
        .expect("its Source line");
    let tests: Vec<&str> = include_str!("tests.rs")
        .split("#[test]\nfn ")
        .skip(1)
        .filter_map(|rest| rest.split('(').next())
        .collect();
    assert!(tests.len() > 30, "{}", tests.len());
    for test in tests {
        assert!(source.contains(test), "the Source line names {test}");
    }
}
