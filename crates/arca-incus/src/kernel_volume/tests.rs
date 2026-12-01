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
use crate::write::{ProjectFamily, UnixIncusWriter};

thread_local! {
    /// The socket a test's writer is built on, standing for the local daemon's own socket in that test.
    static LOCAL: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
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
const WARNING: &str =
    "Arca workspace data. Arca maps it to one microVM: do not attach, copy, change or delete it by hand.";

/// A fresh temporary directory, removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .subsec_nanos();
        let dir = std::env::temp_dir().join(format!(
            "arca-kvol-{}-{nanos}-{tag}",
            std::process::id()
        ));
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
                        && (target == rule.prefix || !rule.exact && target.starts_with(&rule.prefix))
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
            Some(Act::Last) => {
                let (status, headers, body) = ask(upstream, &request);
                (answer(status, &headers, &body, true), true)
            }
            None => {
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
        matches!(text.as_bytes()[61], b'a' | b'e' | b'i' | b'm' | b'q' | b'u' | b'y' | b'4'),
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
        (format!("{}-", &name.as_str()[..40]), "a last character that is not alphanumeric"),
        ("-ws".to_string(), "a first character that is not alphanumeric"),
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
        !matches!(read_back, Ok(Settle { state: Create::Live { .. }, .. })),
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
    assert!(matches!(refused, Err(IncusError::Refused(_))), "{refused:?}");
    assert_eq!(lab.reached("POST"), 0);
    let (name, made) = post(&volumes, &spec());
    assert_eq!(made, Create::Made { name });
}
