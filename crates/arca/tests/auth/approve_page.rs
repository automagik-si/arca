//! The approval page: open GETs, exact-Origin POSTs, the same kernel approval path, setup-code enrolment, and registration.
//! The software P-256 passkey is the shared test authenticator; no hardware key is used.

use crate::common;
use crate::webauthn;

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arca::approval_requests::{self, ApprovalRequests};
use arca::desired_store::EntryChange;
use arca::handlers::{ActionExecutor, Clock, plan_handlers};
use arca::kernel::Kernel;
use arca::page_gate::{self, SetupCodeDisplay};
use arca_api::Scope;
use arca_approval::{
    ArcaAction, PASSKEY_COUNTS_FILE, STATE_PASSKEYS_FILE, load_state_passkeys, parse_passkeys,
    parse_statement,
};
use arca_kernel::canon::canonical_json;
use arca_kernel::desired::EntryId;
use arca_mcp::{CallError, Caller, Server, TokenStore, ToolHandler, serve_unix};
use common::*;
use serde_json::{Value, json};
use tokio::runtime::Runtime;
use webauthn::{Assert, ORIGIN, SoftPasskey, passkey_approval};

/// The owner's other page every node here lists (`approval.pages`).
const PAGE: &str = "https://void.localhost:7743";

/// The desktop display seam replaced in tests: it captures the code, or fails when asked.
#[derive(Default)]
struct FakeDisplay {
    codes: Mutex<Vec<String>>,
    fail: AtomicBool,
}

impl SetupCodeDisplay for FakeDisplay {
    fn show(&self, code: &str) -> Result<(), String> {
        if self.fail.load(Ordering::SeqCst) {
            return Err("No screen to show the code on".to_string());
        }
        self.codes
            .lock()
            .expect("display lock")
            .push(code.to_string());
        Ok(())
    }
}

/// A node with a fake provider and the merged router served on a unix socket. The passkey may start enrolled or absent.
struct Rig {
    _scratch: Scratch,
    fake: arca_incus::FakeIncus,
    kernel: Arc<Mutex<Kernel>>,
    socket: PathBuf,
    proxy_socket: PathBuf,
    logs: Arc<Mutex<Vec<String>>>,
    state_dir: PathBuf,
    clock: Arc<AtomicU64>,
    display: Arc<FakeDisplay>,
    action_runs: Arc<AtomicU64>,
    requests: Arc<ApprovalRequests>,
    /// Why the page is closed, while a test says it is: what `serve` reads from the loopback door of a localhost page.
    closed: Arc<Mutex<Option<String>>>,
    reach_state: Arc<Mutex<String>>,
    /// The same page with one other page of the owner's (`approval.pages`).
    paged_socket: PathBuf,
    _runtime: Runtime,
}

/// The action executor's stand-in for `service_create`: it counts the runs, so the page test can prove exactly one.
struct CountingAction {
    runs: Arc<AtomicU64>,
}

impl ToolHandler for CountingAction {
    fn call(&self, args: Value, _caller: &Caller) -> Result<Value, CallError> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        // Three names stand for a create that fails after the approval: one refused in words, one refused for want
        // of room, and one that breaks inside.
        match args["name"].as_str() {
            Some("stuck") => Err(CallError::Refused {
                code: "refused".to_string(),
                message: STUCK.to_string(),
            }),
            Some("full") => Err(CallError::capacity(
                FULL,
                arca_api::refusals::Room::of(
                    arca_api::refusals::Whose::Node,
                    arca_api::refusals::Limit::VirtualMachines,
                    4,
                    1,
                    4,
                ),
            )),
            Some("broken") => Err(CallError::Internal("a detail nobody is shown".to_string())),
            _ => Ok(json!({ "created": true })),
        }
    }
}

/// What the stand-in create answers for the service `stuck`: the words a real create whose start failed uses.
const STUCK: &str = "start service stuck: the instance was created, and Incus did not start it: Incus said \"Failed starting instance\". Its instance exists and is stopped: instance_start starts it once the cause is fixed, and service_remove removes it";

/// What the stand-in create answers for the service `full`: the words of a create over the node's cap.
const FULL: &str = "creating full would exceed this node's cap on virtual machines (kernel.vmLimits.virtualMachines): 4 in use, 1 asked, 4 allowed";

impl Rig {
    fn new(tag: &str, with_page: bool) -> (Rig, SoftPasskey) {
        Self::build(tag, with_page, true)
    }

    fn new_empty(tag: &str) -> (Rig, SoftPasskey) {
        Self::build(tag, true, false)
    }

    fn build(tag: &str, with_page: bool, enrolled: bool) -> (Rig, SoftPasskey) {
        Self::build_full(tag, with_page, enrolled, false)
    }

    fn build_with_refusal(
        tag: &str,
        with_page: bool,
        enrolled: bool,
        refusing: bool,
    ) -> (Rig, SoftPasskey) {
        Self::build_full(tag, with_page, enrolled, refusing)
    }

    /// The page of a node on its own machine, with no passkey yet: the origin is [`LOCAL_ORIGIN`] and the key that comes
    /// back is a browser's at that origin, for the rp `localhost`.
    fn new_local(tag: &str) -> (Rig, SoftPasskey) {
        Self::build_at(LOCAL_ORIGIN, tag, true, false, false)
    }

    fn build_full(
        tag: &str,
        with_page: bool,
        enrolled: bool,
        refusing: bool,
    ) -> (Rig, SoftPasskey) {
        Self::build_at(ORIGIN, tag, with_page, enrolled, refusing)
    }

    fn build_at(
        origin: &str,
        tag: &str,
        with_page: bool,
        enrolled: bool,
        refusing: bool,
    ) -> (Rig, SoftPasskey) {
        let scratch = Scratch::new(tag);
        let fake = start_fake(&scratch);
        let mut key = SoftPasskey::from_seed(1);
        if origin == LOCAL_ORIGIN {
            key.rp_id = "localhost".to_string();
            key.origin = origin.to_string();
        }
        let lines = if enrolled {
            format!("{}\n", key.line(NAMESPACE))
        } else {
            String::new()
        };
        let verifier = if refusing {
            arca_approval::ApprovalVerifier::new(
                HOST.to_string(),
                arca_approval::OwnerKeys::new(
                    arca_approval::SshSigVerifier::new(Vec::new()),
                    arca_approval::PasskeyVerifier::refusing(
                        arca_approval::ApprovalRefusal::NoVerifier,
                    ),
                ),
                arca_approval::FileNonces::open(&scratch.path("refusing-nonces.jsonl"))
                    .expect("nonces"),
            )
        } else {
            arca_approval::ApprovalVerifier::new(
                HOST.to_string(),
                arca_approval::OwnerKeys::new(
                    arca_approval::SshSigVerifier::new(Vec::new()),
                    arca_approval::PasskeyVerifier::new(
                        parse_passkeys(lines.as_bytes()).expect("the lines"),
                        arca_approval::FileSignCounts::open(&scratch.path("page-counts.jsonl"))
                            .expect("counts"),
                    )
                    .with_pages(vec![PAGE.to_string()]),
                ),
                arca_approval::FileNonces::open(&scratch.path("page-nonces.jsonl"))
                    .expect("nonces"),
            )
        };
        let kernel = Arc::new(Mutex::new(
            kernel(&scratch, &fake, verifier, NOW).expect("the kernel opens"),
        ));
        let tokens_dir = scratch.path("tokens");
        fs::create_dir(&tokens_dir).expect("the token directory");
        fs::set_permissions(&tokens_dir, fs::Permissions::from_mode(0o700)).expect("mode 0700");
        let tokens = TokenStore::load(&tokens_dir).expect("an empty token store loads");
        let base = Server::new(arca_api::verbs(), tokens).router();
        let state_dir = scratch.path("state");
        fs::create_dir(&state_dir).expect("the state directory");
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).expect("mode 0700");
        let clock = Arc::new(AtomicU64::new(NOW));
        let requests = Arc::new(
            ApprovalRequests::open(&state_dir, Some(origin.to_string()), NOW)
                .expect("the approval requests open"),
        );
        let display = Arc::new(FakeDisplay::default());
        let action_runs = Arc::new(AtomicU64::new(0));
        let actions = ActionExecutor::new([(
            "service_create",
            Arc::new(CountingAction {
                runs: Arc::clone(&action_runs),
            }) as Arc<dyn ToolHandler>,
        )]);
        let page_clock = Arc::clone(&clock);
        let clock_fn: Clock = Arc::new(move || page_clock.load(Ordering::SeqCst));
        let logs = Arc::new(Mutex::new(Vec::new()));
        let captured_logs = Arc::clone(&logs);
        let reach_state = Arc::new(Mutex::new("waiting-sign-in".to_string()));
        let rows_state = reach_state.clone();
        let sign_state = reach_state.clone();
        let page = page_gate::Page::new(
            origin.to_string(),
            Arc::clone(&kernel),
            clock_fn.clone(),
            state_dir.clone(),
            Arc::clone(&display) as Arc<dyn SetupCodeDisplay>,
        )
        .with_github(arca::github_signer::Signer::open(
            &state_dir,
            arca::github_api::Endpoints::github(),
            clock_fn,
        ).expect("the GitHub signer opens"))
        .with_actions(actions)
        .with_reach(page_gate::ReachReads {
            rows: Arc::new(move || Ok(vec![json!({"name":"node-ts","kind":"tailscale","edge":"edge","state":*rows_state.lock().unwrap()})])),
            sign_in: Arc::new(move |name| Ok((name == "node-ts" && *sign_state.lock().unwrap() == "waiting-sign-in").then(|| "https://login.tailscale.com/a/synthetic123".to_string()))),
        })
        .with_approval_requests(Arc::clone(&requests))
        .with_log(Arc::new(move |line| {
            captured_logs
                .lock()
                .expect("log lock")
                .push(line.to_string())
        }));
        let closed: Arc<Mutex<Option<String>>> = Arc::default();
        let gate = Arc::clone(&closed);
        let page = page
            .with_gate(Arc::new(move || gate.lock().expect("gate lock").clone()))
            .with_setup_command("arca setup-code --config /the/node.json".to_string());
        let plain = base.clone();
        let proxy_router = if with_page {
            base.clone().merge(page.router(true))
        } else {
            base.clone()
        };
        // The unix socket's router as `serve` builds it: the page, and the one route no other listener carries.
        let router = if with_page {
            base.merge(page.router(false)).merge(page.local_router())
        } else {
            base
        };
        let paged_router = plain.merge(page.with_pages(vec![PAGE.to_string()]).router(true));
        let socket = scratch.path("serve.sock");
        let runtime = Runtime::new().expect("a runtime");
        let served_socket = socket.clone();
        runtime.spawn(async move {
            let _ = serve_unix(router, &served_socket).await;
        });
        let proxy_socket = scratch.path("proxy.sock");
        let served_proxy_socket = proxy_socket.clone();
        runtime.spawn(async move {
            let _ = serve_unix(proxy_router, &served_proxy_socket).await;
        });
        let paged_socket = scratch.path("paged.sock");
        let served_paged_socket = paged_socket.clone();
        runtime.spawn(async move {
            let _ = serve_unix(paged_router, &served_paged_socket).await;
        });
        let until = Instant::now() + Duration::from_secs(5);
        while !socket.exists() || !proxy_socket.exists() || !paged_socket.exists() {
            assert!(Instant::now() < until, "the test server started");
            std::thread::sleep(Duration::from_millis(10));
        }
        let rig = Rig {
            _scratch: scratch,
            fake,
            kernel,
            socket,
            proxy_socket,
            logs,
            state_dir,
            clock,
            display,
            action_runs,
            requests,
            closed,
            reach_state,
            paged_socket,
            _runtime: runtime,
        };
        (rig, key)
    }

    fn last_code(&self) -> String {
        self.display
            .codes
            .lock()
            .expect("display lock")
            .last()
            .cloned()
            .expect("a captured setup code")
    }

    fn advance(&self, millis: u64) {
        self.clock.fetch_add(millis, Ordering::SeqCst);
    }

    fn waiting_plan(&self) -> (String, String) {
        let mut kernel = self.kernel.lock().expect("the kernel lock");
        kernel
            .propose(vec![EntryChange::Put(toy_entry("t1"))], NOW)
            .expect("applied");
        kernel
            .propose(
                vec![EntryChange::Remove(EntryId("toy-scratch".to_string()))],
                NOW + 1_000,
            )
            .expect("removed");
        drop(kernel);
        let (status, body) = self.get("/approve/plans", None);
        assert_eq!(status, 200);
        let body: Value = serde_json::from_slice(&body).expect("plans JSON");
        let plan = &body["plans"][0];
        (
            plan["plan"].as_str().expect("a digest").to_string(),
            plan["statement"].as_str().expect("a statement").to_string(),
        )
    }

    fn waiting_action(&self) -> Value {
        self.waiting_action_named("nats")
    }

    fn waiting_action_named(&self, name: &str) -> Value {
        let now = self.clock.load(Ordering::SeqCst);
        let mut kernel = self.kernel.lock().expect("the kernel lock");
        let proposal = kernel
            .propose_action(
                arca::action_proposal::ActionKind::ServiceCreate,
                // Bound, as the node binds a create when it is proposed: an unbound one is never approved.
                json!({ "name": name, "template": "nats", "templateDigest": "ab".repeat(32) }),
                now,
                None,
            )
            .expect("an action proposal");
        serde_json::to_value(proposal).expect("the proposal serializes")
    }

    fn action_from_page(&self) -> Value {
        let (status, body) = self.get("/approve/plans", None);
        assert_eq!(status, 200);
        let body: Value = serde_json::from_slice(&body).expect("plans JSON");
        body["plans"]
            .as_array()
            .expect("plans")
            .iter()
            .find(|plan| plan["kind"] == json!("action"))
            .cloned()
            .expect("the action proposal")
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        origin: Option<&str>,
        body: &[u8],
    ) -> (u16, Vec<u8>) {
        self.request_on(false, None, method, path, origin, body)
    }

    fn request_on(
        &self,
        proxy: bool,
        forwarded: Option<&str>,
        method: &str,
        path: &str,
        origin: Option<&str>,
        body: &[u8],
    ) -> (u16, Vec<u8>) {
        let (status, _, body) =
            self.request_full_on(proxy, forwarded, method, path, origin, body, None, &[]);
        (status, body)
    }

    #[allow(clippy::too_many_arguments)]
    fn raw_request(
        &self,
        method: &str,
        path: &str,
        forwarded: Option<&str>,
        origin: Option<&str>,
        body: &[u8],
        cookie: Option<&str>,
        extra: &[(&str, &str)],
    ) -> Vec<u8> {
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: box1.example.com\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        if let Some(forwarded) = forwarded {
            head.push_str(&format!("X-Forwarded-For: {forwarded}\r\n"));
        }
        if let Some(origin) = origin {
            head.push_str(&format!("Origin: {origin}\r\n"));
        }
        if let Some(cookie) = cookie {
            head.push_str(&format!("Cookie: {cookie}\r\n"));
        }
        for (name, value) in extra {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        let has_content_type = extra
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-type"));
        if !body.is_empty() && !has_content_type {
            head.push_str("Content-Type: application/json\r\n");
        }
        head.push_str("\r\n");
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }

    #[allow(clippy::too_many_arguments)]
    fn request_full_on(
        &self,
        proxy: bool,
        forwarded: Option<&str>,
        method: &str,
        path: &str,
        origin: Option<&str>,
        body: &[u8],
        cookie: Option<&str>,
        extra: &[(&str, &str)],
    ) -> (u16, String, Vec<u8>) {
        let socket = if proxy {
            &self.proxy_socket
        } else {
            &self.socket
        };
        let mut stream = UnixStream::connect(socket).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        let bytes = self.raw_request(method, path, forwarded, origin, body, cookie, extra);
        stream.write_all(&bytes).expect("write");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).expect("read");
        let split = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("a response head");
        let head = String::from_utf8_lossy(&raw[..split]).to_string();
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|status| status.parse().ok())
            .expect("a status");
        (status, head, raw[split + 4..].to_vec())
    }

    fn get_full(&self, path: &str, origin: Option<&str>) -> (u16, String, Vec<u8>) {
        self.request_full_on(false, None, "GET", path, origin, &[], None, &[])
    }

    fn get_with_cookie(&self, path: &str, cookie: &str) -> (u16, String, Vec<u8>) {
        self.request_full_on(false, None, "GET", path, None, &[], Some(cookie), &[])
    }

    fn post_with_cookie(
        &self,
        path: &str,
        origin: Option<&str>,
        body: Value,
        cookie: &str,
    ) -> (u16, String, Vec<u8>) {
        self.request_full_on(
            false,
            None,
            "POST",
            path,
            origin,
            &serde_json::to_vec(&body).expect("the body"),
            Some(cookie),
            &[],
        )
    }

    fn post_full(&self, path: &str, origin: Option<&str>, body: Value) -> (u16, String, Vec<u8>) {
        self.request_full_on(
            false,
            None,
            "POST",
            path,
            origin,
            &serde_json::to_vec(&body).expect("the body"),
            None,
            &[],
        )
    }

    fn get(&self, path: &str, origin: Option<&str>) -> (u16, Vec<u8>) {
        self.request("GET", path, origin, &[])
    }

    fn post(&self, path: &str, origin: Option<&str>, body: Value) -> (u16, Vec<u8>) {
        self.request(
            "POST",
            path,
            origin,
            serde_json::to_vec(&body).expect("the body").as_slice(),
        )
    }

    fn post_empty(&self, path: &str, origin: Option<&str>) -> (u16, Vec<u8>) {
        self.request("POST", path, origin, &[])
    }

    fn proxy_post(&self, caller: Option<&str>, path: &str, body: Value) -> (u16, Vec<u8>) {
        self.request_on(
            true,
            caller,
            "POST",
            path,
            Some(ORIGIN),
            &serde_json::to_vec(&body).expect("body"),
        )
    }

    fn state_path(&self) -> PathBuf {
        self.state_dir.join(STATE_PASSKEYS_FILE)
    }

    /// The file a terminal's request makes in the state directory before it asks: its proof that it can write there.
    fn proof_file(&self, proof: &str) -> PathBuf {
        self.state_dir
            .join(format!("{}{proof}", page_gate::LOCAL_PROOF_PREFIX))
    }

    /// `arca setup-code`'s request on the unix socket (or the other socket, which stands for every other listener): the
    /// proof file is made first when `write` says so.
    fn terminal_code(&self, other_listener: bool, proof: &str, write: bool) -> (u16, Value) {
        if write {
            fs::write(self.proof_file(proof), b"").expect("the proof file");
        }
        let (status, body) = self.request_on(
            other_listener,
            None,
            "POST",
            page_gate::LOCAL_SETUP_CODE_PATH,
            None,
            &serde_json::to_vec(&json!({ "proof": proof })).expect("body"),
        );
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }
}

/// The page origin of a node on its own machine's loopback listener.
const LOCAL_ORIGIN: &str = "http://localhost:7471";
/// Three proofs of the right form: 32 lowercase hexadecimal digits.
const PROOF_A: &str = "0123456789abcdef0123456789abcdef";
const PROOF_B: &str = "1123456789abcdef0123456789abcdef";
const PROOF_C: &str = "2123456789abcdef0123456789abcdef";

fn sign_in_statement(origin: &str, challenge: &str, now: u64) -> String {
    canonical_json(&json!({
        "kind": "arca.github.link.v1",
        "origin": origin,
        "challenge": challenge,
        "issuedMs": now,
        "expiresMs": now + (2 * 60 * 1000),
    }))
    .expect("a canonical sign-in statement")
}

fn header_value(head: &str, name: &str) -> Option<String> {
    head.lines()
        .find_map(|line| {
            line.split_once(':')
                .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        })
        .map(|(_, value)| value.trim().to_string())
}

fn set_cookie(head: &str) -> String {
    header_value(head, "set-cookie")
        .expect("a Set-Cookie")
        .split(';')
        .next()
        .expect("a cookie pair")
        .to_string()
}

fn github_cookie(rig: &Rig, key: &SoftPasskey) -> String {
    let (status, _, body) = rig.post_full(GITHUB, Some(ORIGIN), json!({}));
    assert_eq!(status, 200);
    let issued: Value = serde_json::from_slice(&body).expect("challenge JSON");
    let statement = issued["statement"].as_str().expect("a statement");
    let proof = key.proof_value(&Assert::over(NAMESPACE, statement.as_bytes()));
    let (status, head, _) = rig.post_full(
        GITHUB,
        Some(ORIGIN),
        json!({ "statement": statement, "proof": proof }),
    );
    assert_eq!(status, 200);
    set_cookie(&head)
}
const GITHUB: &str = arca::github_page::PAGE_PATH;

fn approval(key: &SoftPasskey, statement: &str) -> String {
    let assert = Assert::over(NAMESPACE, statement.as_bytes());
    passkey_approval(statement, &key.assert(&assert))
}

fn refusal(status: u16) -> bool {
    (400..=499).contains(&status)
}

fn register_body(key: &SoftPasskey, setup_code: Option<&str>) -> Value {
    let mut body = json!({
        "credentialId": key.cred_text(),
        "publicKey": key.key_text(),
        "publicKeyAlgorithm": -7,
    });
    if let Some(code) = setup_code {
        body["setupCode"] = json!(code);
    }
    body
}

#[test]
fn without_an_origin_the_page_routes_are_absent_and_mcp_refuses_an_origin() {
    let (rig, _) = Rig::new("page-absent", false);
    assert_eq!(rig.get("/auth/passkeys", None).0, 404);
    assert_eq!(rig.get("/approve/plans", None).0, 404);
    assert_eq!(
        rig.request("POST", "/mcp", Some(ORIGIN), b"{}").0,
        403,
        "/mcp refuses every Origin"
    );
}

/// Every route of the approval page, as its router names them.
const PAGE_ROUTES: [(&str, &str); 18] = [
    ("GET", "/auth/passkeys"),
    ("GET", "/ap"),
    ("GET", GITHUB),
    ("POST", GITHUB),
    ("GET", arca::github_page::INSTALLED_PATH),
    ("GET", "/approve/plans"),
    ("POST", "/approve/approve"),
    ("POST", "/approve/decline"),
    ("POST", "/approve/requests/begin"),
    ("POST", "/approve/requests/approve"),
    ("POST", "/approve/requests/deny"),
    ("POST", "/approve/peer-keys"),
    ("POST", "/approve/peer-keys/sync"),
    ("POST", "/approve/setup-code"),
    ("POST", "/approve/setup-code/verify"),
    ("POST", "/approve/register"),
    ("GET", "/approve/passkeys"),
    ("POST", "/approve/passkeys/change"),
];

#[test]
fn every_page_route_answers_the_same_with_and_without_a_trailing_slash_on_every_listener() {
    // A fresh node for each spelling and each listener, asked the same things in the same order, so a route that
    // changes state (a setup code, a sign-in challenge) is in the same state for both spellings.
    let ask = |proxy: bool, slash: bool| -> (Vec<u16>, Rig) {
        let tag = format!("slash-{}{}", u8::from(proxy), u8::from(slash));
        let (rig, _key) = Rig::new_empty(&tag);
        let answers = PAGE_ROUTES
            .iter()
            .map(|(method, path)| {
                let path = if slash {
                    format!("{path}/")
                } else {
                    path.to_string()
                };
                let body: &[u8] = if *method == "POST" { b"{}" } else { b"" };
                rig.request_on(proxy, None, method, &path, Some(ORIGIN), body)
                    .0
            })
            .collect();
        (answers, rig)
    };
    for proxy in [false, true] {
        let (plain, _rig) = ask(proxy, false);
        let (slashed, rig) = ask(proxy, true);
        for (((method, path), plain), slashed) in PAGE_ROUTES.iter().zip(&plain).zip(&slashed) {
            assert_eq!(
                slashed, plain,
                "{method} {path}/ answers as {method} {path} does (proxy listener: {proxy})"
            );
            // Not the catch-all's 404 and not a wrong method: the request reached the route's own handler. The two
            // peer-key routes answer 404 themselves on a node that keeps no peer in sync, as this one.
            if !path.starts_with("/approve/peer-keys") {
                assert!(
                    *slashed != 404 && *slashed != 405,
                    "{method} {path}/ did not reach its handler: {slashed}"
                );
            }
        }
        // The pages themselves are served, not redirected.
        for page in [
            "/auth/passkeys/",
            "/approve/plans/",
            "/approve/passkeys/",
            "/approve/github/",
        ] {
            assert_eq!(rig.get(page, None).0, 200, "{page}");
        }
        // A POST with the slash is still a POST that did its work: the setup code it asked for was issued.
        assert_eq!(rig.last_code().len(), 8);
        // A query string stays with the request.
        assert_eq!(rig.get("/approve/plans/?after=1", None).0, 200);
        assert_eq!(rig.get("/approve/plans?after=1", None).0, 200);
        // The Origin rule is the route's, whichever way it is spelled: a POST with no Origin, or a foreign one, is
        // refused before its body is read.
        for path in [
            "/approve/register/",
            "/approve/github/",
            "/approve/decline/",
        ] {
            assert_eq!(
                rig.request_on(proxy, None, "POST", path, None, b"{}").0,
                403,
                "{path}"
            );
            assert_eq!(
                rig.request_on(
                    proxy,
                    None,
                    "POST",
                    path,
                    Some("https://elsewhere.example"),
                    b"{}"
                )
                .0,
                403,
                "{path}"
            );
        }
        // What is not a route is not one with a slash either, and a route does not take another method.
        for path in [
            "/approve/nothing",
            "/approve/nothing/",
            "/approve//",
            "/approve/plans//",
        ] {
            assert_eq!(rig.get(path, None).0, 404, "{path}");
        }
        assert_eq!(rig.get("/approve/register/", None).0, 405);
        assert_eq!(rig.get("/approve/register", None).0, 405);
    }
}

#[test]
fn the_page_and_plan_list_are_open_and_mcp_still_refuses_every_origin() {
    let (rig, _) = Rig::new("page-open", true);
    assert_eq!(rig.get("/auth/passkeys", None).0, 200);
    assert_eq!(rig.get("/auth/passkeys", Some(ORIGIN)).0, 200);
    assert_eq!(
        rig.get("/auth/passkeys", Some("https://elsewhere.example"))
            .0,
        403
    );
    assert_eq!(rig.get("/approve/plans", None).0, 200);
    assert_eq!(
        rig.request("POST", "/mcp", Some(ORIGIN), b"{}").0,
        403,
        "/mcp refuses the configured Origin too"
    );
    assert_eq!(
        rig.request("POST", "/mcp", None, b"{}").0,
        401,
        "/mcp still needs its bearer without an Origin"
    );
}

#[test]
fn a_browser_reads_the_owners_other_pages_and_only_when_there_are_any() {
    let (mut rig, _) = Rig::new("page-related", true);
    assert_eq!(rig.get("/.well-known/webauthn", None).0, 404);
    assert_eq!(rig.get("/.well-known/webauthn/", None).0, 404);
    rig.socket = rig.paged_socket.clone();
    let (status, body) = rig.get("/.well-known/webauthn", None);
    assert_eq!(status, 200);
    let body: Value = serde_json::from_slice(&body).expect("JSON");
    assert_eq!(body, json!({ "origins": ["https://void.localhost:7743"] }));
    assert_eq!(
        rig.request(
            "POST",
            "/approve/approve",
            Some("https://void.localhost:7743"),
            b"{}"
        )
        .0,
        403,
        "the owner's other page answers through its own server, never by calling this page"
    );
}

#[test]
fn a_valid_approval_runs_the_plan_once_and_every_bad_post_deletes_nothing() {
    let (rig, key) = Rig::new("page-approve", true);
    let (plan, statement) = rig.waiting_plan();
    let good = approval(&key, &statement);
    let body = json!({ "plan": plan, "approval": good });

    assert!(
        refusal(
            rig.post(
                "/approve/approve",
                Some("https://elsewhere.example"),
                body.clone()
            )
            .0
        ),
        "a wrong Origin is refused"
    );
    assert!(
        refusal(rig.post("/approve/approve", None, body.clone()).0),
        "a missing Origin is refused"
    );

    let tampered = json!({
        "plan": plan,
        "approval": approval(&key, &format!("{statement} ")),
    });
    assert!(
        refusal(rig.post("/approve/approve", Some(ORIGIN), tampered).0),
        "a tampered statement is refused"
    );

    let mut wrong_key = Assert::over(NAMESPACE, statement.as_bytes());
    wrong_key.credential_id = Some(vec![0x99; 20]);
    let unknown = passkey_approval(&statement, &key.assert(&wrong_key));
    assert!(
        refusal(
            rig.post(
                "/approve/approve",
                Some(ORIGIN),
                json!({ "plan": plan, "approval": unknown })
            )
            .0
        ),
        "an unknown credential is refused"
    );
    assert_eq!(
        deletes_for(&rig.fake, "toy-box-t1"),
        0,
        "nothing deleted yet"
    );

    let (status, answer) = rig.post("/approve/approve", Some(ORIGIN), body.clone());
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&answer));
    assert_eq!(
        deletes_for(&rig.fake, "toy-box-t1"),
        1,
        "one DELETE was sent"
    );

    assert!(
        refusal(rig.post("/approve/approve", Some(ORIGIN), body).0),
        "the replay is refused"
    );
    assert_eq!(deletes_for(&rig.fake, "toy-box-t1"), 1, "still one DELETE");
}

#[test]
fn action_proposals_are_listed_next_to_delete_plans_and_decline_removes_one() {
    let (rig, _key) = Rig::new("page-action-list", true);
    rig.waiting_plan();
    rig.waiting_action();
    let action = rig.action_from_page();
    assert_eq!(action["kind"], json!("action"));
    assert_eq!(action["action"], json!("service_create"));
    assert_eq!(
        action["summary"],
        json!("Create the service nats from template nats")
    );
    // Issue 117: how the owner undoes it, in words, beside what it does.
    assert_eq!(
        action["undo"],
        json!("Ask your assistant to remove it. Removing it deletes the service with its data.")
    );
    assert_eq!(
        action["args"],
        json!({ "name": "nats", "template": "nats", "templateDigest": "ab".repeat(32) })
    );
    assert_eq!(
        action["details"],
        json!([
            { "label": "Name", "value": "nats" },
            { "label": "Template", "value": "nats" },
            {
                "label": "Template content",
                "value": format!(
                    "{}. Arca creates this only if the template on the node is still exactly this one.",
                    "ab".repeat(32)
                )
            }
        ])
    );
    let id = action["id"].as_str().expect("an id");
    assert!(id.starts_with("act-"));
    assert_eq!(id.len(), 16);
    let digest = action["argsDigest"].as_str().expect("a digest");
    assert_eq!(digest.len(), 64);
    let statement = action["statement"].as_str().expect("a statement");
    let parsed = parse_statement(statement.as_bytes()).expect("the kernel parser reads it");
    assert_eq!(parsed.action, ArcaAction::ServiceCreate);
    assert_eq!(parsed.target, id);
    assert_eq!(parsed.params_digest, digest);
    assert_eq!(
        action["expiresAt"].as_u64(),
        action["createdAt"].as_u64().map(|at| at + 15 * 60 * 1000)
    );

    let (status, body) = rig.get("/approve/plans", None);
    assert_eq!(status, 200);
    let listed: Value = serde_json::from_slice(&body).expect("plans JSON");
    assert_eq!(listed["plans"].as_array().map(Vec::len), Some(2));
    let delete_id = listed["plans"]
        .as_array()
        .expect("plans")
        .iter()
        .find_map(|plan| plan["plan"].as_str())
        .expect("the delete plan is still listed");
    let (status, body) = rig.post(
        "/approve/decline",
        Some(ORIGIN),
        json!({ "plan": delete_id }),
    );
    assert!(
        refusal(status),
        "the open page cannot decline a delete plan"
    );
    assert!(
        String::from_utf8_lossy(&body).contains("DoctorRequired"),
        "the refusal names the doctor door"
    );
    let (status, body) = rig.get("/approve/plans", None);
    assert_eq!(status, 200);
    let listed: Value = serde_json::from_slice(&body).expect("plans JSON");
    assert_eq!(
        listed["plans"].as_array().map(Vec::len),
        Some(2),
        "the refused decline left the delete plan waiting"
    );

    let (status, body) = rig.post("/approve/decline", Some(ORIGIN), json!({ "plan": id }));
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let declined: Value = serde_json::from_slice(&body).expect("decline JSON");
    assert_eq!(declined["plan"], json!(id));
    assert_eq!(declined["retained"], json!([]));
    let (status, body) = rig.get("/approve/plans", None);
    assert_eq!(status, 200);
    let listed: Value = serde_json::from_slice(&body).expect("plans JSON");
    assert_eq!(
        listed["plans"].as_array().map(Vec::len),
        Some(1),
        "only the delete plan remains"
    );
    assert!(
        listed["plans"]
            .as_array()
            .expect("plans")
            .iter()
            .all(|plan| plan["kind"] != json!("action"))
    );
    assert!(
        refusal(
            rig.post("/approve/decline", Some(ORIGIN), json!({ "plan": id }))
                .0
        ),
        "a second decline finds nothing"
    );
}

#[test]
fn a_passkey_approval_runs_an_action_proposal_exactly_once() {
    let (rig, key) = Rig::new("page-action-approve", true);
    rig.waiting_action();
    let action = rig.action_from_page();
    let id = action["id"].as_str().expect("an id").to_string();
    let statement = action["statement"].as_str().expect("a statement");
    let body = json!({ "plan": id, "approval": approval(&key, statement) });

    let (status, answer) = rig.post("/approve/approve", Some(ORIGIN), body.clone());
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&answer));
    let answer: Value = serde_json::from_slice(&answer).expect("approval JSON");
    assert_eq!(answer["plan"], json!(id));
    assert_eq!(answer["action"], json!("service_create"));
    assert_eq!(answer["result"], json!({ "created": true }));
    assert_eq!(rig.action_runs.load(Ordering::SeqCst), 1);
    let (status, listed_body) = rig.get("/approve/plans", None);
    assert_eq!(status, 200);
    let listed: Value = serde_json::from_slice(&listed_body).expect("plans JSON");
    assert_eq!(listed["plans"], json!([]), "the action proposal is retired");

    assert!(
        refusal(rig.post("/approve/approve", Some(ORIGIN), body).0),
        "the replay is refused"
    );
    assert_eq!(
        rig.action_runs.load(Ordering::SeqCst),
        1,
        "the action did not run again"
    );
}

/// F4: an approval that Arca accepted, for an action that then failed, answers with the action's own message, keeps it
/// in the proposals journal and retires the card, so the page has words to show in place of its spinner. A failure for
/// want of room keeps its code and its fields beside the message, and says the action must be proposed again.
#[test]
fn a_waiting_action_is_approved_with_an_answer_from_the_owners_other_page() {
    let (rig, key) = Rig::new("page-other", true);
    rig.waiting_action();
    let row = rig.action_from_page();
    let statement = row["statement"].as_str().expect("a statement");
    let mut from_page = Assert::over(NAMESPACE, statement.as_bytes());
    from_page.origin = Some(PAGE.to_string());
    let (status, body) = rig.post(
        "/approve/approve",
        Some(ORIGIN),
        json!({ "plan": row["id"], "approval": passkey_approval(statement, &key.assert(&from_page)) }),
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(rig.action_runs.load(Ordering::SeqCst), 1);
}

#[test]
fn an_approved_action_that_fails_answers_its_message_and_journals_it() {
    let (rig, key) = Rig::new("page-action-failed", true);
    for (name, code, message, fields) in [
        (
            "stuck",
            "refused",
            format!("The approval was accepted, but service_create did not complete: {STUCK}"),
            json!({}),
        ),
        (
            "full",
            "capacity",
            format!("The approval was accepted, but service_create did not complete: {FULL}"),
            // The approval is spent: the page is told the action must be proposed again.
            json!({ "scope": "node", "limit": "virtualMachines", "have": 4, "want": 1, "max": 4,
                "proposeAgain": true }),
        ),
        (
            "broken",
            "Internal",
            "The approval was accepted, but service_create did not complete: Arca hit an internal error while running it".to_string(),
            json!({}),
        ),
    ] {
        rig.waiting_action_named(name);
        let action = rig.action_from_page();
        let id = action["id"].as_str().expect("an id").to_string();
        let statement = action["statement"].as_str().expect("a statement");
        let body = json!({ "plan": id, "approval": approval(&key, statement) });
        let (status, answer) = rig.post("/approve/approve", Some(ORIGIN), body);
        assert_eq!(status, 403, "{name}");
        let answer: Value = serde_json::from_slice(&answer).expect("a JSON answer, never an empty one");
        let mut expected = fields;
        expected["refusal"] = json!(code);
        expected["message"] = json!(message);
        assert_eq!(answer, expected, "{name}");
        assert!(message.starts_with(arca::handlers::APPROVED_BUT_FAILED));

        // The kernel's own state directory is the scratch root, one level above the page's.
        let journal = fs::read_to_string(
            rig.state_dir
                .parent()
                .expect("the scratch root")
                .join("action-proposals.jsonl"),
        )
        .expect("the proposals journal");
        let result: Value = journal
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .rfind(|event| event["event"] == "result" && event["id"] == json!(id))
            .expect("a result event");
        assert_eq!(
            result,
            json!({ "event": "result", "proposal": null, "id": id, "ok": false, "code": code, "message": message }),
            "{name}"
        );
        let (_, listed) = rig.get("/approve/plans", None);
        let listed: Value = serde_json::from_slice(&listed).expect("plans JSON");
        assert_eq!(listed["plans"], json!([]), "the spent proposal is gone: {name}");
    }
    assert_eq!(rig.action_runs.load(Ordering::SeqCst), 3);
}

#[test]
fn an_expired_action_or_a_statement_for_another_id_is_refused() {
    let (rig, key) = Rig::new("page-action-refusals", true);
    rig.waiting_action();
    let action = rig.action_from_page();
    let id = action["id"].as_str().expect("an id").to_string();
    let statement = action["statement"].as_str().expect("a statement");
    let expired = approval(&key, statement);
    rig.advance(15 * 60 * 1000 + 1);
    assert!(
        refusal(
            rig.post(
                "/approve/approve",
                Some(ORIGIN),
                json!({ "plan": id, "approval": expired })
            )
            .0
        ),
        "the proposal lapsed"
    );
    assert_eq!(rig.action_runs.load(Ordering::SeqCst), 0);

    rig.waiting_action();
    let action = rig.action_from_page();
    let id = action["id"].as_str().expect("an id").to_string();
    let digest = action["argsDigest"].as_str().expect("a digest");
    let wrong_target = arca::handlers::action_statement(
        HOST,
        "act-000000000000",
        "service_create",
        digest,
        NOW + 15 * 60 * 1000 + 1,
        &"9".repeat(32),
    )
    .expect("a statement");
    let (status, body) = rig.post(
        "/approve/approve",
        Some(ORIGIN),
        json!({ "plan": id, "approval": approval(&key, &wrong_target) }),
    );
    assert!(refusal(status));
    assert!(
        String::from_utf8_lossy(&body).contains("WrongTarget"),
        "the target differs"
    );
    assert_eq!(rig.action_runs.load(Ordering::SeqCst), 0);
}

#[test]
fn registration_round_trips_through_parse_passkeys_and_refuses_bad_keys() {
    let (rig, key) = Rig::new_empty("page-register");
    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 200);
    let code = rig.last_code();
    let (status, body) = rig.post(
        "/approve/register",
        Some(ORIGIN),
        register_body(&key, Some(&code)),
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let body: Value = serde_json::from_slice(&body).expect("registration JSON");
    assert_eq!(body["trusted"], true);
    assert!(body.get("line").is_none());
    let line = fs::read_to_string(rig.state_path()).expect("the state passkeys file");
    let parsed = parse_passkeys(line.as_bytes()).expect("the line parses");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].credential_id, key.credential_id);
    assert_eq!(parsed[0].fingerprint, key.fingerprint());

    let bad_alg = json!({
        "credentialId": key.cred_text(),
        "publicKey": key.key_text(),
        "publicKeyAlgorithm": -8,
    });
    assert!(refusal(
        rig.post("/approve/register", Some(ORIGIN), bad_alg).0
    ));

    let bad_key = json!({
        "credentialId": key.cred_text(),
        "publicKey": "AAAA",
        "publicKeyAlgorithm": -7,
    });
    assert!(refusal(
        rig.post("/approve/register", Some(ORIGIN), bad_key).0
    ));

    assert!(refusal(
        rig.post("/approve/register", None, register_body(&key, None))
            .0
    ));
}

/// A real authenticator's RS256 public key (RSA-2048) as the SPKI DER a browser's `getPublicKey()` returns: the key of
/// py_webauthn's RS256 authentication test (BSD-3-Clause), never an owner's.
const RS256_SPKI: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA31dtHqc70D/h7XHQ6V/nBs3Tscu91kBL7FOw56/VFiaKYRH6Z4KLr4J0S12hFJ/3fBxpKfxyMfK66ZMeAVbOl/wemY4S5Xs4yHSWy21Xm/dgWhLJjZ9R1tjfV49kDPHB/ssdvP7wo3/NmoUPYMgK+edgZ/ehttp/I6hUUCnVaTvn/m76b2j9yEPReSwl+wlGsabYG6INUhTuhSOqG+UpVVQdNJVV7GmIPHCA2cQpJBDZBohT4MBGme/feUgm4sgqVCWzKk6CzIKIz5AIVnspLbu05SulAVnSTB3NxTwCLNJR/9v9oSkvphiNbmQBVQH1tV/psyi9HM1Jtj9VJVKMewIDAQAB";
const RS256_CRED: &str = "ZoIKP1JQvKdrYj1bTUPJ2eTUsbLeFkv-X5xJQNr4k6s";

#[test]
fn an_rs256_passkey_enrols_and_its_line_names_rs256() {
    let (rig, key) = Rig::new_empty("page-register-rs256");
    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 200);
    let code = rig.last_code();
    let mismatched = [
        (RS256_CRED.to_string(), RS256_SPKI.to_string(), -7),
        (key.cred_text(), key.key_text(), -257),
    ];
    for (cred, public_key, alg) in mismatched {
        let body = json!({
            "credentialId": cred,
            "publicKey": public_key,
            "publicKeyAlgorithm": alg,
            "setupCode": code,
        });
        assert!(refusal(rig.post("/approve/register", Some(ORIGIN), body).0));
    }
    assert!(!rig.state_path().exists());

    let body = json!({
        "credentialId": RS256_CRED,
        "publicKey": RS256_SPKI,
        "publicKeyAlgorithm": -257,
        "setupCode": code,
    });
    let (status, answer) = rig.post("/approve/register", Some(ORIGIN), body);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&answer));
    let line = fs::read_to_string(rig.state_path()).expect("the state passkeys file");
    assert!(line.contains(" alg=\"RS256\" "), "the line names RS256");
    let parsed = parse_passkeys(line.as_bytes()).expect("the line parses");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].alg(), arca_approval::PasskeyAlg::Rs256);
    assert_eq!(rig.kernel.lock().expect("kernel").owner_passkey_count(), 1);
}

#[test]
fn registration_without_a_setup_code_is_refused_without_a_developer_line() {
    let (rig, key) = Rig::new_empty("page-no-code");
    let (status, body) = rig.post("/approve/register", Some(ORIGIN), register_body(&key, None));
    assert_eq!(status, 400);
    let body: Value = serde_json::from_slice(&body).expect("refusal JSON");
    assert_eq!(body["message"], "Enter the setup code first");
    assert!(body.get("line").is_none());
    assert!(!rig.state_path().exists());
    assert_eq!(rig.kernel.lock().expect("kernel").owner_passkey_count(), 0);
}

#[test]
fn setup_code_verification_does_not_trust_or_consume_the_code() {
    let (rig, key) = Rig::new_empty("page-verify");
    let (status, body) = rig.post("/approve/setup-code/verify", Some(ORIGIN), json!({}));
    assert_eq!(status, 400);
    assert!(String::from_utf8_lossy(&body).contains("Enter the setup code first"));
    assert!(!rig.state_path().exists());
    let (status, body) = rig.post(
        "/approve/setup-code/verify",
        Some(ORIGIN),
        json!({ "setupCode": "12345678" }),
    );
    assert_eq!(status, 403, "{}", String::from_utf8_lossy(&body));
    assert!(String::from_utf8_lossy(&body).contains("expired"));
    assert!(!rig.state_path().exists());
    assert_eq!(rig.kernel.lock().expect("kernel").owner_passkey_count(), 0);

    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 200);
    let code = rig.last_code();
    let (status, body) = rig.post(
        "/approve/setup-code/verify",
        Some(ORIGIN),
        json!({ "setupCode": code }),
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let body: Value = serde_json::from_slice(&body).expect("verification JSON");
    assert_eq!(body["verified"], true);
    assert_eq!(rig.kernel.lock().expect("kernel").owner_passkey_count(), 0);
    assert!(!rig.state_path().exists());

    let (status, body) = rig.post(
        "/approve/register",
        Some(ORIGIN),
        register_body(&key, Some(&code)),
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(rig.kernel.lock().expect("kernel").owner_passkey_count(), 1);
}

#[test]
fn wrong_setup_codes_use_the_registration_try_budget_before_any_create() {
    let (rig, _key) = Rig::new_empty("page-verify-budget");
    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 200);
    for _ in 0..5 {
        let (status, _) = rig.post(
            "/approve/setup-code/verify",
            Some(ORIGIN),
            json!({ "setupCode": "wrong" }),
        );
        assert!(refusal(status), "a wrong code is refused");
    }
    let (status, body) = rig.post(
        "/approve/setup-code/verify",
        Some(ORIGIN),
        json!({ "setupCode": "wrong" }),
    );
    assert_eq!(status, 429);
    assert!(String::from_utf8_lossy(&body).contains("locked"));
    assert!(!rig.state_path().exists());
    assert_eq!(rig.kernel.lock().expect("kernel").owner_passkey_count(), 0);
}

#[test]
fn setup_code_enrols_the_first_passkey_and_approval_works_without_restart() {
    let (rig, key) = Rig::new_empty("page-enrol");
    assert!(refusal(
        rig.post_empty("/approve/setup-code", Some("https://elsewhere.example"))
            .0
    ));
    let (status, answer) = rig.post_empty("/approve/setup-code", Some(ORIGIN));
    assert_eq!(status, 200);
    let code = rig.last_code();
    assert_eq!(code.len(), 8);
    assert!(
        !String::from_utf8_lossy(&answer).contains(&code),
        "the setup code is not in the HTTP answer"
    );

    let (status, answer) = rig.post(
        "/approve/register",
        Some(ORIGIN),
        register_body(&key, Some(&code)),
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&answer));
    let body: Value = serde_json::from_slice(&answer).expect("registration JSON");
    assert_eq!(body["trusted"], json!(true));
    assert!(
        !String::from_utf8_lossy(&answer).contains(&code),
        "the setup code is not in the registration answer"
    );
    let state = fs::metadata(rig.state_path()).expect("the state passkeys file");
    assert_eq!(state.permissions().mode() & 0o777, 0o600);
    let lines = load_state_passkeys(&rig.state_path()).expect("the state line loads");
    assert_eq!(lines.len(), 1);
    assert!(
        !fs::read_to_string(rig.state_path())
            .expect("the state file reads")
            .contains(&code)
    );

    let (plan, statement) = rig.waiting_plan();
    let (status, answer) = rig.post(
        "/approve/approve",
        Some(ORIGIN),
        json!({ "plan": plan, "approval": approval(&key, &statement) }),
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&answer));
    assert_eq!(deletes_for(&rig.fake, "toy-box-t1"), 1);
}

#[test]
fn the_page_at_http_localhost_enrols_a_passkey_for_the_rp_localhost_and_approves_from_that_origin_alone()
 {
    let (rig, key) = Rig::new_local("page-local-origin");
    // The page's POSTs take its exact origin: the IP address is another origin, and so is https.
    for other in [
        "http://127.0.0.1:7471",
        "http://localhost:7472",
        "https://localhost:7471",
        ORIGIN,
    ] {
        assert_eq!(
            rig.post_empty("/approve/setup-code", Some(other)).0,
            403,
            "{other}"
        );
    }
    assert_eq!(
        rig.post_empty("/approve/setup-code", Some(LOCAL_ORIGIN)).0,
        200
    );
    let code = rig.last_code();
    let (status, answer) = rig.post(
        "/approve/register",
        Some(LOCAL_ORIGIN),
        register_body(&key, Some(&code)),
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&answer));
    let lines = load_state_passkeys(&rig.state_path()).expect("the state line loads");
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].rp_id, "localhost");
    assert_eq!(lines[0].origin, LOCAL_ORIGIN);

    // An assertion a browser made at the IP address names that origin, and is no approval here.
    let (plan, statement) = rig.waiting_plan();
    let mut elsewhere = Assert::over(NAMESPACE, statement.as_bytes());
    elsewhere.origin = Some("http://127.0.0.1:7471".to_string());
    let (status, _) = rig.post(
        "/approve/approve",
        Some(LOCAL_ORIGIN),
        json!({ "plan": plan, "approval": passkey_approval(&statement, &key.assert(&elsewhere)) }),
    );
    assert!(refusal(status), "{status}");
    assert_eq!(deletes_for(&rig.fake, "toy-box-t1"), 0);
    // The same passkey at the page's own origin approves.
    let (status, answer) = rig.post(
        "/approve/approve",
        Some(LOCAL_ORIGIN),
        json!({ "plan": plan, "approval": approval(&key, &statement) }),
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&answer));
    assert_eq!(deletes_for(&rig.fake, "toy-box-t1"), 1);
}

#[test]
fn the_terminal_setup_code_answers_only_a_caller_that_wrote_the_state_directory() {
    let (rig, key) = Rig::new_empty("page-terminal-code");

    // No file in the state directory under the request's name: no code. This is a peer that reached the socket without
    // being the node's user on this machine, such as one behind a forward.
    let (status, body) = rig.terminal_code(false, PROOF_A, false);
    assert_eq!(status, 403, "{body}");
    assert!(body.get("code").is_none());
    // A name that is not 32 lowercase hexadecimal digits is not looked for at all: nothing outside the state
    // directory is ever named.
    for bad in [
        "",
        "0123456789abcdef",
        "0123456789ABCDEF0123456789ABCDEF",
        "../../../../../../etc/passwd-0000",
        "0123456789abcdef0123456789abcde/",
    ] {
        assert_eq!(rig.terminal_code(false, bad, false).0, 400, "{bad:?}");
    }
    // A link or a directory under the name is no proof, and is left where it is.
    symlink(rig.state_path(), rig.proof_file(PROOF_A)).expect("a link");
    assert_eq!(rig.terminal_code(false, PROOF_A, false).0, 403);
    assert!(
        rig.proof_file(PROOF_A).is_symlink(),
        "the link is not removed"
    );
    fs::remove_file(rig.proof_file(PROOF_A)).expect("remove the link");
    fs::create_dir(rig.proof_file(PROOF_A)).expect("a directory");
    assert_eq!(rig.terminal_code(false, PROOF_A, false).0, 403);
    fs::remove_dir(rig.proof_file(PROOF_A)).expect("remove the directory");
    // A request that carries an Origin is a browser's, and no browser is a terminal.
    fs::write(rig.proof_file(PROOF_A), b"").expect("the proof file");
    let (status, _) = rig.request(
        "POST",
        page_gate::LOCAL_SETUP_CODE_PATH,
        Some(ORIGIN),
        &serde_json::to_vec(&json!({ "proof": PROOF_A })).expect("body"),
    );
    assert_eq!(status, 403);
    assert!(rig.proof_file(PROOF_A).exists(), "the file was not taken");
    // No other listener carries the route, whatever the caller shows.
    assert_eq!(rig.terminal_code(true, PROOF_A, false).0, 404);
    assert!(rig.proof_file(PROOF_A).exists());

    // The node's user: the file is there, the code comes back, and the file is gone, so the same request again is
    // refused.
    let (status, body) = rig.terminal_code(false, PROOF_A, false);
    assert_eq!(status, 200, "{body}");
    let code = body["code"].as_str().expect("a code").to_string();
    assert!(code.len() == 8 && code.bytes().all(|b| b.is_ascii_digit()));
    assert_eq!(body["expiresInSeconds"], json!(600));
    assert!(!rig.proof_file(PROOF_A).exists(), "the proof is used once");
    assert_eq!(rig.terminal_code(false, PROOF_A, false).0, 403);
    assert!(
        rig.display.codes.lock().expect("display lock").is_empty(),
        "nothing was sent to a screen"
    );
    assert!(
        !rig.logs
            .lock()
            .expect("log lock")
            .iter()
            .any(|line| line.contains(&code)),
        "the code is in no log line"
    );

    // While that code is live, a second terminal request reads the same one, and the page's own request is told a
    // code is live, as before.
    rig.advance(60_000);
    let (status, body) = rig.terminal_code(false, PROOF_B, true);
    assert_eq!(status, 200);
    assert_eq!(body["code"], json!(code));
    assert_eq!(body["expiresInSeconds"], json!(540));
    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 429);

    // It is the page's code: it enrols the first passkey there. After that there is no setup code for anyone.
    let (status, answer) = rig.post(
        "/approve/register",
        Some(ORIGIN),
        register_body(&key, Some(&code)),
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&answer));
    let (status, body) = rig.terminal_code(false, PROOF_C, true);
    assert_eq!(status, 409, "{body}");
    assert!(body.get("code").is_none());
    assert!(
        !rig.proof_file(PROOF_C).exists(),
        "a refused request leaves no file either"
    );
}

#[test]
fn a_closed_page_serves_nothing_takes_nothing_and_gives_no_setup_code() {
    // The page of this machine alone is closed while the node does not hold both loopback addresses of its port:
    // some other program may then be answering at the page's own origin. Whatever a person typed or signed there
    // must be worth nothing here.
    let (rig, key) = Rig::new_local("page-closed");
    let why = "The approval page is closed: this node does not hold [::1]:7471 (address in use: another program holds this port).";
    *rig.closed.lock().expect("gate lock") = Some(why.to_string());
    let closed = |status: u16, body: &[u8]| {
        assert_eq!(status, 503);
        let body: Value = serde_json::from_slice(body).expect("a refusal in JSON");
        assert_eq!(body["refusal"], json!("page_closed"));
        assert_eq!(body["message"], json!(why));
    };
    // Every route of the page, the page itself and its open list of cards among them.
    for path in [
        "/auth/passkeys",
        "/approve/plans",
        "/approve/passkeys",
        "/ap",
        GITHUB,
    ] {
        let (status, body) = rig.get(path, None);
        closed(status, &body);
    }
    for path in [
        "/approve/setup-code",
        "/approve/setup-code/verify",
        "/approve/register",
        "/approve/approve",
        "/approve/decline",
        "/approve/requests/begin",
        "/approve/passkeys/change",
    ] {
        let (status, body) = rig.post(path, Some(LOCAL_ORIGIN), json!({}));
        closed(status, &body);
    }
    assert!(
        rig.display.codes.lock().expect("display lock").is_empty(),
        "no setup code was sent to a screen"
    );
    // The terminal gets no code either, though it shows that it is the node's user: the code would be typed into
    // whatever answers at the page's address.
    let (status, body) = rig.terminal_code(false, PROOF_A, true);
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["message"], json!(why));
    assert!(body.get("code").is_none());
    // The Origin rule still comes first: a foreign origin learns nothing, not even that the page is closed.
    assert_eq!(
        rig.post_empty("/approve/setup-code", Some("http://127.0.0.1:7471"))
            .0,
        403
    );

    // The node holds both addresses again: the page is the page.
    *rig.closed.lock().expect("gate lock") = None;
    assert_eq!(rig.get("/auth/passkeys", None).0, 200);
    let (status, body) = rig.terminal_code(false, PROOF_B, true);
    assert_eq!(status, 200, "{body}");
    let code = body["code"].as_str().expect("a code").to_string();
    let (status, answer) = rig.post(
        "/approve/register",
        Some(LOCAL_ORIGIN),
        register_body(&key, Some(&code)),
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&answer));
}

#[test]
fn the_terminals_proof_must_be_fresh_and_the_state_directory_still_private() {
    let (rig, _key) = Rig::new_empty("page-proof-fresh");
    // A file that was made two minutes ago is not a request that was made just now.
    let stale = rig.proof_file(PROOF_A);
    fs::write(&stale, b"").expect("the proof file");
    fs::File::options()
        .write(true)
        .open(&stale)
        .expect("open the proof file")
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(120))
        .expect("set its time");
    assert_eq!(rig.terminal_code(false, PROOF_A, false).0, 403);
    assert!(stale.exists(), "a stale file is not taken");
    fs::remove_file(&stale).expect("remove it");

    // The state directory was opened to others after the node started: a file in it no longer shows who made it.
    fs::set_permissions(&rig.state_dir, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
    assert_eq!(rig.terminal_code(false, PROOF_B, true).0, 403);
    assert!(rig.proof_file(PROOF_B).exists(), "nothing is taken from it");
    fs::set_permissions(&rig.state_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    assert_eq!(rig.terminal_code(false, PROOF_B, false).0, 200);
}

#[test]
fn the_terminal_setup_code_works_where_no_screen_does_and_shares_the_hourly_bound() {
    let (rig, _key) = Rig::new_empty("page-terminal-no-screen");
    // The machine has no screen: the page's request fails, and says so.
    rig.display.fail.store(true, Ordering::SeqCst);
    let (status, body) = rig.post_empty("/approve/setup-code", Some(ORIGIN));
    assert_eq!(status, 503);
    // The answer does not leave the person there: it names the exact line that needs no screen, with this node's own
    // config, and the page shows the same line before anything was pressed.
    assert_eq!(
        serde_json::from_slice::<Value>(&body).expect("a refusal in JSON"),
        json!({
            "message": "No screen to show the code on",
            "command": "arca setup-code --config /the/node.json"
        })
    );
    let (status, page) = rig.get("/auth/passkeys", None);
    assert_eq!(status, 200);
    let page = String::from_utf8(page).expect("the page is text");
    assert!(
        page.contains("data-setup-command=\"arca setup-code --config /the/node.json\""),
        "the page carries the line"
    );
    assert!(!page.contains("__ARCA_SETUP_COMMAND__"));
    assert!(page.contains("In a terminal on that computer, run: \" + SETUP_COMMAND"));
    // Eight more page requests, each refused and each counted: nine of the hour's ten are spent.
    for _ in 0..8 {
        assert!(refusal(
            rig.post_empty("/approve/setup-code", Some(ORIGIN)).0
        ));
    }
    // The terminal's request right after them is not asked to wait: the 60-second spacing is the screen's. It is
    // the tenth request of the hour.
    let (status, body) = rig.terminal_code(false, PROOF_A, true);
    assert_eq!(status, 200, "{body}");
    // While that code lives it is read again, and reading it spends nothing.
    assert_eq!(
        rig.terminal_code(false, PROOF_B, true).1["code"],
        body["code"]
    );
    // Once it has expired, a new code would be the eleventh request: setup locks, for the terminal as for the page.
    rig.advance(10 * 60_000 + 1_000);
    let (status, body) = rig.terminal_code(false, PROOF_C, true);
    assert_eq!(status, 429, "{body}");
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .starts_with("Setup is locked"),
        "{body}"
    );
    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 429);
}

#[test]
fn a_second_setup_code_is_refused_while_one_is_live_and_the_live_code_still_works() {
    let (rig, key) = Rig::new_empty("page-live-code");
    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 200);
    let code = rig.last_code();
    let (status, body) = rig.post_empty("/approve/setup-code", Some(ORIGIN));
    assert_eq!(status, 429, "a live code is never replaced");
    // The answer says it was asked too soon, in words and as the `rate` code, with the wait: the code's ten minutes.
    assert_eq!(
        rate_answer(&body),
        ("A code is already on your screen".to_string(), Some(600))
    );
    let (status, _) = rig.post(
        "/approve/register",
        Some(ORIGIN),
        register_body(&key, Some(&code)),
    );
    assert_eq!(status, 200, "the first code still works");
}

#[test]
fn setup_code_spacing_survives_a_failed_display_and_the_hourly_budget_locks() {
    let (rig, _) = Rig::new_empty("page-limits");
    rig.display.fail.store(true, Ordering::SeqCst);
    assert_eq!(
        rig.post_empty("/approve/setup-code", Some(ORIGIN)).0,
        503,
        "no screen means no code"
    );
    let (status, body) = rig.post_empty("/approve/setup-code", Some(ORIGIN));
    assert_eq!(status, 429, "the next request is spaced");
    assert_eq!(
        rate_answer(&body),
        ("Wait 60 more second(s)".to_string(), Some(60))
    );
    rig.display.fail.store(false, Ordering::SeqCst);
    rig.advance(61_000);
    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 200);
    // The live code refuses replacement but every request counts toward ten; the eleventh locks.
    for _ in 0..9 {
        let status = rig.post_empty("/approve/setup-code", Some(ORIGIN)).0;
        assert!(status == 429 || status == 200);
    }
    let (status, body) = rig.post_empty("/approve/setup-code", Some(ORIGIN));
    assert_eq!(status, 429);
    assert_eq!(
        rate_answer(&body),
        (
            "Setup is locked for 60 more minute(s)".to_string(),
            Some(3600)
        )
    );
}

/// A 429 answer of the page: its sentence, and the wait in seconds when it tells one. The body carries the `rate`
/// refusal code beside the sentence.
fn rate_answer(body: &[u8]) -> (String, Option<u64>) {
    let body: Value = serde_json::from_slice(body).expect("a JSON body");
    assert_eq!(body["refusal"], "rate", "{body}");
    (
        body["message"].as_str().expect("a message").to_string(),
        body["retryAfterSeconds"].as_u64(),
    )
}

#[test]
fn five_wrong_setup_codes_lock_for_an_hour_and_then_unlock() {
    let (rig, key) = Rig::new_empty("page-wrong");
    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 200);
    let code = rig.last_code();
    let wrong = if code == "99999999" {
        "11111111"
    } else {
        "99999999"
    };
    for _ in 0..5 {
        let (status, _) = rig.post(
            "/approve/register",
            Some(ORIGIN),
            register_body(&key, Some(wrong)),
        );
        assert!(refusal(status), "a wrong code is refused");
    }
    let (status, body) = rig.post_empty("/approve/setup-code", Some(ORIGIN));
    assert_eq!(status, 429);
    assert!(String::from_utf8_lossy(&body).contains("locked"));
    rig.advance(10 * 60 * 1000);
    assert_eq!(
        rig.post(
            "/approve/register",
            Some(ORIGIN),
            register_body(&key, Some(wrong))
        )
        .0,
        429,
        "a lock refuses wrong attempts even after the live code expires"
    );
    rig.advance(50 * 60 * 1000);
    assert_eq!(
        rig.post_empty("/approve/setup-code", Some(ORIGIN)).0,
        200,
        "the lock is timed, not until restart"
    );
}

#[test]
fn an_expired_setup_code_is_refused_and_no_passkey_is_trusted() {
    let (rig, key) = Rig::new_empty("page-expired");
    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 200);
    let code = rig.last_code();
    rig.advance(10 * 60 * 1000 + 1);
    let (status, _) = rig.post(
        "/approve/register",
        Some(ORIGIN),
        register_body(&key, Some(&code)),
    );
    assert_eq!(status, 403);
    assert!(!rig.state_path().exists());
    assert_eq!(
        rig.kernel
            .lock()
            .expect("kernel lock")
            .owner_passkey_count(),
        0
    );
}

#[test]
fn a_setup_code_is_refused_once_a_passkey_is_trusted() {
    let (rig, key) = Rig::new_empty("page-trusted");
    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 200);
    let code = rig.last_code();
    assert_eq!(
        rig.post(
            "/approve/register",
            Some(ORIGIN),
            register_body(&key, Some(&code))
        )
        .0,
        200
    );
    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 409);
    assert_eq!(
        rig.post(
            "/approve/register",
            Some(ORIGIN),
            register_body(&key, Some(&code))
        )
        .0,
        409
    );
}

#[test]
fn the_state_passkeys_loader_refuses_a_0644_file_and_a_link() {
    let scratch = Scratch::new("page-state-rule");
    let state = scratch.path("state");
    fs::create_dir(&state).expect("state dir");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).expect("state mode");
    let key = SoftPasskey::from_seed(1);
    let path = state.join(STATE_PASSKEYS_FILE);
    fs::write(&path, format!("{}\n", key.line(NAMESPACE))).expect("state file");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("0644");
    assert!(
        load_state_passkeys(&path).is_err(),
        "a 0644 file is refused"
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("0600");
    assert_eq!(
        load_state_passkeys(&path).expect("a 0600 file loads").len(),
        1
    );
    let link = state.join("link-passkeys");
    symlink(&path, &link).expect("symlink");
    assert!(load_state_passkeys(&link).is_err(), "a link is refused");
}

fn wrong_code(code: &str) -> &str {
    if code == "99999999" {
        "11111111"
    } else {
        "99999999"
    }
}

#[test]
fn owner_page_hides_the_developer_line_and_requires_a_checked_code() {
    let (rig, _) = Rig::new_empty("page-owner-source");
    let (status, body) = rig.get("/auth/passkeys", None);
    assert_eq!(status, 200);
    let source = String::from_utf8(body).expect("page text");
    // Static source check: no DOM runner is available. The browser ceremony proves the guards at runtime.
    assert!(!source.contains("For developers"));
    assert!(!source.contains("id=\"line\""));
    assert!(!source.contains("body.line"));
    assert!(!source.contains("Passkey registered"));
    assert!(source.contains("Enter the 8-digit setup code first."));
    assert!(source.contains("/approve/setup-code/verify"));
    assert!(source.contains("showTrusted(passkeysTrusted)"));
    assert!(source.contains("await loadPasskeys();"));
}

#[test]
fn enrolment_logs_only_the_trusted_count() {
    let (rig, key) = Rig::new_empty("page-log");
    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 200);
    let code = rig.last_code();
    assert_eq!(
        rig.post(
            "/approve/register",
            Some(ORIGIN),
            register_body(&key, Some(&code))
        )
        .0,
        200
    );
    let logs = rig.logs.lock().expect("logs");
    assert_eq!(
        logs.as_slice(),
        ["arca: passkey trusted, 1 passkey(s) kept"]
    );
    assert!(!logs[0].contains(&code));
    assert!(!logs[0].contains(&key.cred_text()));
    assert!(
        !logs[0]
            .as_bytes()
            .windows(8)
            .any(|digits| digits.iter().all(u8::is_ascii_digit))
    );
}

#[test]
fn failed_display_leaves_no_valid_code_and_later_issuance_works() {
    let (rig, key) = Rig::new_empty("page-no-display");
    rig.display.fail.store(true, Ordering::SeqCst);
    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 503);
    let (status, body) = rig.post(
        "/approve/register",
        Some(ORIGIN),
        register_body(&key, Some("11111111")),
    );
    assert_eq!(status, 403);
    assert!(String::from_utf8_lossy(&body).contains("The setup code expired"));
    assert!(!rig.state_path().exists());
    assert_eq!(rig.kernel.lock().expect("kernel").owner_passkey_count(), 0);
    rig.display.fail.store(false, Ordering::SeqCst);
    rig.advance(60_000);
    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 200);
    assert_eq!(
        rig.post(
            "/approve/register",
            Some(ORIGIN),
            register_body(&key, Some(&rig.last_code()))
        )
        .0,
        200
    );
}

#[test]
fn locked_caller_is_refused_but_another_caller_enrols_with_the_same_live_code() {
    let (rig, key) = Rig::new_empty("page-callers");
    assert_eq!(
        rig.proxy_post(Some("caller-a"), "/approve/setup-code", json!({}))
            .0,
        200
    );
    let code = rig.last_code();
    let wrong = register_body(&key, Some(wrong_code(&code)));
    // The rightmost non-empty token wins; spoofing earlier tokens cannot change A's budget.
    for attempt in 0..6 {
        let (status, _) = rig.proxy_post(
            Some("caller-b, caller-a,  "),
            "/approve/register",
            wrong.clone(),
        );
        assert_eq!(status, if attempt < 4 { 403 } else { 429 });
    }
    assert_eq!(
        rig.proxy_post(Some("caller-a"), "/approve/setup-code", json!({}))
            .0,
        429
    );
    let (status, body) = rig.proxy_post(Some("caller-b"), "/approve/register", wrong.clone());
    assert_eq!(status, 403);
    assert!(String::from_utf8_lossy(&body).contains("wrong"));
    let (status, body) = rig.proxy_post(Some("caller-b"), "/approve/setup-code", json!({}));
    assert_eq!(status, 429);
    let (message, wait) = rate_answer(&body);
    assert_eq!(message, "A code is already on your screen");
    assert!(wait.is_some_and(|seconds| (1..=600).contains(&seconds)));
    let (status, body) = rig.proxy_post(
        Some("caller-a"),
        "/approve/register",
        register_body(&key, Some(&code)),
    );
    assert_eq!(
        status, 429,
        "the correct code cannot bypass the caller lock"
    );
    assert_eq!(
        rate_answer(&body),
        (
            "Setup is locked for 60 more minute(s)".to_string(),
            Some(3600)
        )
    );
    assert!(!rig.state_path().exists());
    assert_eq!(rig.kernel.lock().expect("kernel").owner_passkey_count(), 0);
    assert_eq!(
        rig.proxy_post(
            Some("caller-b"),
            "/approve/register",
            register_body(&key, Some(&code))
        )
        .0,
        200,
        "the caller lock does not invalidate the live code for another caller"
    );
}

#[test]
fn another_caller_can_issue_after_a_callers_live_code_expires() {
    let (rig, key) = Rig::new_empty("page-other-issue");
    assert_eq!(
        rig.proxy_post(Some("caller-a"), "/approve/setup-code", json!({}))
            .0,
        200
    );
    let code = rig.last_code();
    for _ in 0..6 {
        rig.proxy_post(
            Some("caller-a"),
            "/approve/register",
            register_body(&key, Some(wrong_code(&code))),
        );
    }
    rig.advance(10 * 60 * 1000);
    assert_eq!(
        rig.proxy_post(Some("caller-b"), "/approve/setup-code", json!({}))
            .0,
        200
    );
    assert_eq!(
        rig.proxy_post(
            Some("caller-b"),
            "/approve/register",
            register_body(&key, Some(&rig.last_code()))
        )
        .0,
        200
    );
}

#[test]
fn fifty_wrong_tries_lock_global_issuance_and_refuse_the_correct_code() {
    let (rig, key) = Rig::new_empty("page-global-lock");
    // Issue on the direct router and attack on the proxy router: the global lock covers both.
    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 200);
    let code = rig.last_code();
    for caller in 0..10 {
        for attempt in 0..5 {
            let status = rig
                .proxy_post(
                    Some(&format!("caller-{caller}")),
                    "/approve/register",
                    register_body(&key, Some(wrong_code(&code))),
                )
                .0;
            assert_eq!(status, if attempt < 4 { 403 } else { 429 });
        }
    }
    for proxy in [false, true] {
        let (status, body) = rig.request_on(
            proxy,
            Some("fresh-caller"),
            "POST",
            "/approve/setup-code",
            Some(ORIGIN),
            b"{}",
        );
        assert_eq!(status, 429);
        assert!(String::from_utf8_lossy(&body).contains("Setup is locked for 60 more minute(s)"));
    }
    assert_eq!(
        rig.proxy_post(
            Some("fresh-caller"),
            "/approve/register",
            register_body(&key, Some(wrong_code(&code)))
        )
        .0,
        429
    );
    let body = serde_json::to_vec(&register_body(&key, Some(&code))).expect("body");
    for proxy in [false, true] {
        let (status, body) = rig.request_on(
            proxy,
            Some("fresh-caller"),
            "POST",
            "/approve/register",
            Some(ORIGIN),
            &body,
        );
        assert_eq!(
            status, 429,
            "the correct code cannot bypass the global lock"
        );
        assert!(String::from_utf8_lossy(&body).contains("Setup is locked for 60 more minute(s)"));
    }
    assert!(!rig.state_path().exists());
    assert_eq!(rig.kernel.lock().expect("kernel").owner_passkey_count(), 0);
}

#[test]
fn direct_router_ignores_forwarded_addresses_and_proxy_unknown_is_separate() {
    let (rig, key) = Rig::new_empty("page-direct-caller");
    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 200);
    let code = rig.last_code();
    let body = serde_json::to_vec(&register_body(&key, Some(wrong_code(&code)))).expect("body");
    for attempt in 0..6 {
        let status = rig
            .request_on(
                false,
                Some(&format!("spoof-{attempt}")),
                "POST",
                "/approve/register",
                Some(ORIGIN),
                &body,
            )
            .0;
        assert_eq!(status, if attempt < 4 { 403 } else { 429 });
    }
    for caller in [None, Some(" , , ")] {
        assert_eq!(
            rig.proxy_post(
                caller,
                "/approve/register",
                register_body(&key, Some(wrong_code(&code)))
            )
            .0,
            403
        );
    }
    assert_eq!(
        rig.proxy_post(None, "/approve/register", register_body(&key, Some(&code)))
            .0,
        200
    );
}

#[test]
fn setup_code_waits_for_the_kernel_then_checks_the_trusted_count() {
    let (rig, key) = Rig::new_empty("page-kernel-lock");
    let mut kernel = rig.kernel.lock().expect("kernel");
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let rig = &rig;
        scope.spawn(move || {
            started_tx.send(()).expect("started");
            done_tx
                .send(rig.post_empty("/approve/setup-code", Some(ORIGIN)))
                .expect("done");
        });
        started_rx.recv().expect("request thread started");
        assert!(matches!(
            done_rx.recv_timeout(Duration::from_millis(100)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        kernel.replace_owner_passkeys(
            parse_passkeys(key.line(NAMESPACE).as_bytes()).expect("key line"),
        );
        drop(kernel);
        let (status, body) = done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("response");
        assert_eq!(status, 409);
        assert!(String::from_utf8_lossy(&body).contains("A passkey is already trusted"));
    });
    assert!(rig.display.codes.lock().expect("display").is_empty());
}

#[test]
fn repeated_registration_with_fresh_codes_keeps_one_parseable_line() {
    let (rig, key) = Rig::new_empty("page-repeat-register");
    for _ in 0..2 {
        assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 200);
        assert_eq!(
            rig.post(
                "/approve/register",
                Some(ORIGIN),
                register_body(&key, Some(&rig.last_code()))
            )
            .0,
            200
        );
        let bytes = fs::read(rig.state_path()).expect("file");
        assert_eq!(parse_passkeys(&bytes).expect("parseable file").len(), 1);
        assert_eq!(
            bytes
                .split(|byte| *byte == b'\n')
                .filter(|line| !line.is_empty())
                .count(),
            1
        );
        // Model a subsequent zero-owner verifier state while retaining the state file for a retry.
        rig.kernel
            .lock()
            .expect("kernel")
            .replace_owner_passkeys(Vec::new());
        rig.advance(60_000);
    }
}

#[test]
fn refusing_verifier_rolls_back_existing_bytes_and_removes_a_new_file() {
    let (rig, key) = Rig::build_with_refusal("page-refusing", true, false, true);
    let original = format!(
        "# existing bytes without a trailing newline\n{}",
        key.line(NAMESPACE)
    );
    for existing in [false, true] {
        if existing {
            fs::write(rig.state_path(), &original).expect("existing file");
            fs::set_permissions(rig.state_path(), fs::Permissions::from_mode(0o600)).expect("mode");
        }
        for _ in 0..2 {
            assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 200);
            let code = rig.last_code();
            let (status, body) = rig.post(
                "/approve/register",
                Some(ORIGIN),
                register_body(&key, Some(&code)),
            );
            assert_eq!(status, 500);
            assert!(String::from_utf8_lossy(&body).contains("The passkey could not be trusted"));
            assert_eq!(rig.kernel.lock().expect("kernel").owner_passkey_count(), 0);
            if existing {
                let bytes = fs::read(rig.state_path()).expect("existing bytes");
                assert!(bytes == original.as_bytes());
                assert_eq!(parse_passkeys(&bytes).expect("parseable file").len(), 1);
            } else {
                assert!(!rig.state_path().exists());
            }
            rig.advance(10 * 60 * 1000);
        }
    }
    assert!(rig.logs.lock().expect("logs").is_empty());
}

#[test]
fn github_sign_in_spends_the_challenge_and_sets_the_host_cookie() {
    let (rig, key) = Rig::new("github-sign-in", true);
    let (status, _, body) = rig.post_full(GITHUB, Some(ORIGIN), json!({}));
    assert_eq!(status, 200);
    let issued: Value = serde_json::from_slice(&body).expect("challenge JSON");
    let statement = issued["statement"]
        .as_str()
        .expect("a statement")
        .to_string();
    let assertion = Assert::over(NAMESPACE, statement.as_bytes());
    let request = json!({
        "statement": statement,
        "proof": key.proof_value(&assertion),
    });
    let (status, head, body) = rig.post_full(GITHUB, Some(ORIGIN), request.clone());
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let cookie = set_cookie(&head);
    assert!(cookie.starts_with("__Host-arca-github="));
    let set = header_value(&head, "set-cookie").expect("a Set-Cookie");
    for attribute in [
        "Path=/",
        "Secure",
        "HttpOnly",
        "SameSite=Strict",
        "Max-Age=43200",
    ] {
        assert!(set.contains(attribute), "the cookie carries {attribute}");
    }
    assert!(!set.contains("Domain="));

    let (status, head, body) = rig.get_with_cookie(GITHUB, &cookie);
    assert_eq!(status, 200);
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("GitHub runners"));
    assert!(!text.contains("Sign in with passkey"));
    assert_eq!(
        header_value(&head, "content-type").as_deref(),
        Some("text/html; charset=utf-8")
    );

    assert_eq!(
        header_value(&head, "cache-control").as_deref(),
        Some("no-store")
    );
    assert!(header_value(&head, "set-cookie").is_none());
    assert!(header_value(&head, "location").is_none());

    // The challenge is single use, so the same signed request is refused.
    let (status, _, _) = rig.post_full(GITHUB, Some(ORIGIN), request);
    assert_eq!(status, 403, "a spent challenge is refused");
}

#[test]
fn github_rejects_a_request_without_a_live_challenge_before_verifying() {
    let (rig, key) = Rig::new("github-no-live", true);
    let statement = sign_in_statement(ORIGIN, &"ab".repeat(32), NOW);
    let mut assertion = Assert::over(NAMESPACE, statement.as_bytes());
    assertion.sign_count = 1;
    let proof = key.proof_value(&assertion);
    let counts = rig.state_dir.join(PASSKEY_COUNTS_FILE);
    let before = fs::read(&counts).unwrap_or_default();
    let (status, _, _) = rig.post_full(
        GITHUB,
        Some(ORIGIN),
        json!({ "statement": statement, "proof": proof }),
    );
    assert_eq!(status, 403);
    let after = fs::read(&counts).unwrap_or_default();
    assert_eq!(
        before, after,
        "no signature verification ran without a challenge"
    );
    assert!(before.is_empty());
}

#[test]
fn github_spends_the_challenge_before_verifying() {
    let (rig, key) = Rig::new("github-spend-first", true);
    let (status, _, body) = rig.post_full(GITHUB, Some(ORIGIN), json!({}));
    assert_eq!(status, 200);
    let issued: Value = serde_json::from_slice(&body).expect("challenge JSON");
    let statement = issued["statement"]
        .as_str()
        .expect("a statement")
        .to_string();
    let mut wrong = Assert::over(NAMESPACE, statement.as_bytes());
    wrong.origin = Some("https://elsewhere.example".to_string());
    let (status, _, _) = rig.post_full(
        GITHUB,
        Some(ORIGIN),
        json!({ "statement": statement, "proof": key.proof_value(&wrong) }),
    );
    assert_eq!(status, 403, "the wrong-origin assertion is refused");
    let good = Assert::over(NAMESPACE, statement.as_bytes());
    let (status, _, _) = rig.post_full(
        GITHUB,
        Some(ORIGIN),
        json!({ "statement": statement, "proof": key.proof_value(&good) }),
    );
    assert_eq!(
        status, 403,
        "the challenge was spent before the failed verification"
    );
}

#[test]
fn github_expired_and_plan_statements_are_refused() {
    let (rig, key) = Rig::new("github-expired", true);
    let (status, _, body) = rig.post_full(GITHUB, Some(ORIGIN), json!({}));
    assert_eq!(status, 200);
    let issued: Value = serde_json::from_slice(&body).expect("challenge JSON");
    let statement = issued["statement"]
        .as_str()
        .expect("a statement")
        .to_string();
    rig.advance((2 * 60 * 1000) + 1);
    let assertion = Assert::over(NAMESPACE, statement.as_bytes());
    let (status, _, _) = rig.post_full(
        GITHUB,
        Some(ORIGIN),
        json!({ "statement": statement, "proof": key.proof_value(&assertion) }),
    );
    assert_eq!(status, 403, "an expired statement is refused");

    let (_plan, plan_statement) = rig.waiting_plan();
    let assertion = Assert::over(NAMESPACE, plan_statement.as_bytes());
    let (status, _, _) = rig.post_full(
        GITHUB,
        Some(ORIGIN),
        json!({ "statement": plan_statement, "proof": key.proof_value(&assertion) }),
    );
    assert_eq!(status, 403, "an approval statement is not a sign-in");
    assert!(
        arca_approval::parse_statement(sign_in_statement(ORIGIN, &"cd".repeat(32), NOW).as_bytes())
            .is_err(),
        "the approval parser refuses a sign-in statement"
    );
}

#[test]
fn github_forged_and_expired_sessions_fail_closed() {
    let (rig, key) = Rig::new("github-session", true);
    let cookie = github_cookie(&rig, &key);
    let (_, _, signed_in) = rig.get_with_cookie(GITHUB, &cookie);
    assert!(!String::from_utf8_lossy(&signed_in).contains("Sign in with passkey"));
    rig.advance(12 * 60 * 60 * 1000 + 1);
    for bad in [cookie, format!("__Host-arca-github={}", "00".repeat(32))] {
        let (status, _, body) = rig.get_with_cookie(GITHUB, &bad);
        assert_eq!(status, 200);
        assert!(String::from_utf8_lossy(&body).contains("Sign in with passkey"));
        assert_eq!(
            rig.post_with_cookie(arca::github_page::PUSH_PATH, Some(ORIGIN), json!({}), &bad)
                .0,
            403
        );
    }
}

#[test]
fn browser_headers_and_csp_cover_approval_and_github_urls() {
    let (rig, _) = Rig::new("github-headers", true);
    for path in ["/auth/passkeys", "/ap", "/approve/plans", GITHUB] {
        let (status, head, _) = rig.get_full(path, None);
        assert_eq!(status, 200, "{path} rendered");
        let csp = header_value(&head, "content-security-policy").expect("a CSP");
        assert!(csp.contains("default-src 'none'"), "{path}");
        assert!(csp.contains("script-src 'self'"), "{path}");
        assert!(csp.contains("sha256-"), "{path}");
        assert!(csp.contains("style-src 'self'"), "{path}");
        assert!(csp.contains("connect-src 'self'"), "{path}");
        assert!(!csp.contains("unsafe-inline"), "{path}");
        assert!(csp.contains("frame-ancestors 'none'"), "{path}");
        assert_eq!(
            header_value(&head, "x-content-type-options").as_deref(),
            Some("nosniff")
        );
        assert_eq!(
            header_value(&head, "referrer-policy").as_deref(),
            Some("no-referrer")
        );
        assert_eq!(
            header_value(&head, "permissions-policy").as_deref(),
            Some("publickey-credentials-get=(self)"),
            "{path}: WebAuthn get() is allowed for this origin"
        );
    }
    let (status, head, _) = rig.get_full(GITHUB, Some("https://elsewhere.example"));
    assert_eq!(status, 403, "a foreign Origin is refused");
    assert!(
        header_value(&head, "content-security-policy").is_some(),
        "the refusal carries the same headers"
    );
}

#[test]
fn self_hosted_approval_pages_use_the_shared_design_system_under_strict_csp() {
    let (rig, _) = Rig::new("approval-design", true);
    let _ = rig.waiting_action();
    let plan = rig.action_from_page();
    let focused = format!("/ap/{}", plan["id"].as_str().expect("approval id"));
    let inline_attribute = regex::Regex::new(r"(?i)\s(?:style|on[a-z]+)\s*=").unwrap();
    for path in ["/ap", focused.as_str(), "/auth/passkeys"] {
        let (status, head, body) = rig.get_full(path, None);
        assert_eq!(status, 200, "{path}");
        let csp = header_value(&head, "content-security-policy").expect("a CSP");
        assert!(!csp.contains("unsafe-inline"), "{path}");
        let html = String::from_utf8(body).expect("page text");
        for required in [
            r#"<meta name="referrer" content="no-referrer">"#,
            r#"<link rel="icon" href="/shared/arca-ark/favicon.svg" type="image/svg+xml">"#,
            r#"<link rel="apple-touch-icon" href="/shared/arca-ark/apple-touch-icon-180.png">"#,
            r#"<link rel="stylesheet" href="/shared/tokens.css">"#,
            r#"<link rel="stylesheet" href="/shared/arca-ds.css">"#,
            r#"<link rel="stylesheet" href="/ap/page.css">"#,
            r#"<article class="arca-card approval-card"#,
            r#"<span class="ark-logo" role="img" aria-label="Arca"></span>"#,
            r#"class="arca-button arca-button-primary""#,
        ] {
            assert!(html.contains(required), "{path} is missing {required}");
        }
        assert!(!inline_attribute.is_match(&html), "{path}");
        assert!(!html.contains("innerHTML"), "{path}");
    }
    let (status, head, _) = rig.get_full("/ap/page.css", None);
    assert_eq!(status, 200);
    assert_eq!(
        header_value(&head, "content-type").as_deref(),
        Some("text/css; charset=utf-8")
    );
}

#[test]
fn the_approval_entry_lists_pending_approvals_from_the_plans_route() {
    let (rig, _) = Rig::new("approval-queue", true);
    let _ = rig.waiting_action();
    // The fields the queue script reads from a card of /approve/plans.
    let plan = rig.action_from_page();
    let id = plan["id"].as_str().expect("an id");
    let created = plan["createdAt"]
        .as_u64()
        .expect("createdAt in milliseconds");
    assert!(
        plan["summary"].is_string() && plan["action"].is_string(),
        "{plan}"
    );
    assert!(plan["expiresAt"].is_u64(), "{plan}");
    // The link the script builds opens the card it was built from, as page_gate::approval_link does.
    let (status, _) = rig.get(&format!("/ap/{id}?createdAt={created}"), None);
    assert_eq!(status, 200);
    let (status, _) = rig.get(&format!("/ap/{id}?createdAt={}", created + 1), None);
    assert_eq!(status, 404, "createdAt names one proposal");

    let (status, body) = rig.get("/ap", None);
    assert_eq!(status, 200);
    let html = String::from_utf8(body).expect("page text");
    assert_eq!(html.matches("<script").count(), 1, "one inline script");
    assert_eq!(html.matches("<style").count(), 0);
    for marker in [
        r#"fetch("/approve/plans", { headers: { Accept: "application/json" }"#,
        r#"Array.isArray(body.plans)"#,
        r#"Array.isArray(body.approvalRequests)"#,
        r#"request.state !== "pending""#,
        r#"text(plan.linkedHost)"#,
        // A delete plan's card names its entry, and a local one carries this node's badge.
        r#"const entry = text(plan.entry);"#,
        r#""Delete " + entry"#,
        r#": deleteSummary(plan),"#,
        r#"|| (action ? "" : "This node"),"#,
        r#"query.set("createdAt", String(row.createdAt))"#,
        r#"query.set("host", row.linkedHost)"#,
        r#""/ap/" + encodeURIComponent(row.id)"#,
        r#"<ul id="queue" class="approval-queue" aria-label="Pending approvals" hidden></ul>"#,
        "Open the approval link from your MCP client.",
        r#"href="/auth/passkeys">Manage passkeys</a>"#,
        r#"id="theme-toggle""#,
        r#"const THEME_KEY = "arca-theme";"#,
        r#"system.addEventListener("change", apply);"#,
    ] {
        assert!(html.contains(marker), "/ap is missing {marker}");
    }

    // A delete plan's card carries the entry and objects the queue names it by.
    let (rig, _) = Rig::new("approval-queue-delete", true);
    let (digest, _) = rig.waiting_plan();
    let (status, body) = rig.get("/approve/plans", None);
    assert_eq!(status, 200);
    let body: Value = serde_json::from_slice(&body).expect("plans JSON");
    let card = body["plans"]
        .as_array()
        .expect("plans")
        .iter()
        .find(|card| card["plan"] == digest.as_str())
        .expect("the delete plan");
    assert_eq!(card["entry"], "toy-scratch", "{card}");
    assert!(card["objects"].is_array(), "{card}");
}

#[test]
fn the_focused_approval_shows_progress_a_receipt_and_the_shared_theme() {
    let (rig, _) = Rig::new("approval-progress", true);
    let _ = rig.waiting_action();
    let plan = rig.action_from_page();
    let (status, body) = rig.get(
        &format!("/ap/{}", plan["id"].as_str().expect("an id")),
        None,
    );
    assert_eq!(status, 200);
    let html = String::from_utf8(body).expect("page text");
    for marker in [
        r#"working(button, "Waiting for passkey…");"#,
        r#"working(button, "Applying…");"#,
        r#"working(decline, "Declining…");"#,
        r#"control.setAttribute("aria-busy", "true");"#,
        r#"finish("approved", "Approved. Return to your MCP client.");"#,
        r#"finish("declined", "Declined.");"#,
        "actions.hidden = true;",
        "article.dataset.done = outcome;",
        r#"<div id="approval-actions" class="approval-actions">"#,
        r#"id="theme-toggle""#,
        r#"aria-pressed="false""#,
        r#"const THEME_KEY = "arca-theme";"#,
        r#"matchMedia("(prefers-color-scheme: dark)")"#,
        r#"system.addEventListener("change", apply);"#,
        r#"toggle.setAttribute("aria-pressed", String(theme === "dark"));"#,
    ] {
        assert!(
            html.contains(marker),
            "the focused page is missing {marker}"
        );
    }
    // Safari carries the tap into the passkey prompt only when nothing is awaited before credentials.get.
    let start = html
        .find(r#"working(button, "Waiting for passkey…");"#)
        .expect("the passkey wait");
    let proof = start
        + html[start..]
            .find("await trustedProof(card.statement, challenge)")
            .expect("the precomputed challenge");
    assert!(
        !html[start..proof].contains("await"),
        "nothing is awaited between the tap and the passkey"
    );
    let get = html
        .find("await navigator.credentials.get(")
        .expect("credentials.get");
    let body = html
        .find("async function trustedProof(")
        .expect("trustedProof");
    assert!(
        !html[body..get].contains("await"),
        "trustedProof awaits nothing before credentials.get"
    );

    let (status, css) = rig.get("/ap/page.css", None);
    assert_eq!(status, 200);
    let css = String::from_utf8(css).expect("stylesheet text");
    for marker in [
        ".approval-card[data-done] #status",
        "var(--st-ok)",
        "var(--st-raised)",
        "var(--st-line)",
        ".approval-queue",
        ".approval-head",
    ] {
        assert!(css.contains(marker), "the stylesheet is missing {marker}");
    }
}

#[test]
fn github_challenge_cap_is_global_and_resets_after_a_minute() {
    let (rig, _) = Rig::new("github-cap", true);
    for index in 0..60 {
        let (status, _, _) = rig.post_full(GITHUB, Some(ORIGIN), json!({}));
        assert_eq!(status, 200, "challenge {index}");
    }
    let (status, _, body) = rig.post_full(GITHUB, Some(ORIGIN), json!({}));
    assert_eq!(
        status, 429,
        "the sixty-first challenge in a minute is capped"
    );
    // The body names the `rate` code beside the sentence, and tells no wait.
    assert_eq!(
        rate_answer(&body),
        ("Too many sign-in challenges".to_string(), None)
    );
    rig.advance(60_000);
    let (status, _, _) = rig.post_full(GITHUB, Some(ORIGIN), json!({}));
    assert_eq!(status, 200, "the cap clears after the minute");
}

#[test]
fn github_failure_logs_name_only_the_class_and_do_not_lock_the_next_sign_in() {
    let (rig, key) = Rig::new("github-log", true);
    let (status, _, body) = rig.post_full(GITHUB, Some(ORIGIN), json!({}));
    assert_eq!(status, 200);
    let issued: Value = serde_json::from_slice(&body).expect("challenge JSON");
    let statement = issued["statement"]
        .as_str()
        .expect("a statement")
        .to_string();
    let mut wrong = Assert::over(NAMESPACE, statement.as_bytes());
    wrong.origin = Some("https://elsewhere.example".to_string());
    let proof = key.proof_value(&wrong);
    let (status, _, _) = rig.post_full(
        GITHUB,
        Some(ORIGIN),
        json!({ "statement": &statement, "proof": &proof }),
    );
    assert_eq!(status, 403);
    let logs = rig.logs.lock().expect("logs").clone();
    assert_eq!(
        logs.last().map(String::as_str),
        Some("arca: GitHub sign-in failed: WrongOrigin (credential known)")
    );
    let lines = logs.join("\n");
    assert!(!lines.contains(&statement));
    assert!(!lines.contains(&serde_json::to_string(&proof).expect("proof JSON")));
    assert!(!lines.contains(&key.cred_text()));
    assert!(!lines.contains(&key.key_text()));

    let (status, _, body) = rig.post_full(GITHUB, Some(ORIGIN), json!({}));
    assert_eq!(status, 200);
    let issued: Value = serde_json::from_slice(&body).expect("challenge JSON");
    let statement = issued["statement"]
        .as_str()
        .expect("a statement")
        .to_string();
    let mut unknown = Assert::over(NAMESPACE, statement.as_bytes());
    unknown.credential_id = Some(vec![0x99; 20]);
    let proof = key.proof_value(&unknown);
    let (status, _, _) = rig.post_full(
        GITHUB,
        Some(ORIGIN),
        json!({ "statement": &statement, "proof": &proof }),
    );
    assert_eq!(status, 403);
    let logs = rig.logs.lock().expect("logs").clone();
    assert_eq!(
        logs.last().map(String::as_str),
        Some("arca: GitHub sign-in failed: BadSignature (credential unknown)")
    );
    let lines = logs.join("\n");
    assert!(!lines.contains(&statement));
    assert!(!lines.contains(&serde_json::to_string(&proof).expect("proof JSON")));
    assert!(!lines.contains(&key.cred_text()));
    assert!(!lines.contains(&key.key_text()));

    let (status, _, body) = rig.post_full(GITHUB, Some(ORIGIN), json!({}));
    assert_eq!(status, 200, "no failure lock");
    let issued: Value = serde_json::from_slice(&body).expect("challenge JSON");
    let statement = issued["statement"]
        .as_str()
        .expect("a statement")
        .to_string();
    let good = Assert::over(NAMESPACE, statement.as_bytes());
    let (status, _, _) = rig.post_full(
        GITHUB,
        Some(ORIGIN),
        json!({ "statement": statement, "proof": key.proof_value(&good) }),
    );
    assert_eq!(status, 200, "a fresh challenge still signs in");
}

#[test]
fn github_cookie_cannot_approve_or_reach_mcp() {
    let (rig, key) = Rig::new("github-cookie-scope", true);
    let pair = github_cookie(&rig, &key);
    let (plan, _) = rig.waiting_plan();
    let (status, _, body) = rig.post_with_cookie(
        "/approve/approve",
        Some(ORIGIN),
        json!({ "plan": plan }),
        &pair,
    );
    assert_eq!(status, 400, "a GitHub cookie cannot approve");
    assert!(!String::from_utf8_lossy(&body).contains("approved"));
    assert_eq!(deletes_for(&rig.fake, "toy-box-t1"), 0);
    let clock: Clock = Arc::new(|| NOW);
    let handlers = plan_handlers(Arc::clone(&rig.kernel), clock, None, None);
    let submit = handlers
        .iter()
        .find(|(name, _)| *name == "approval_submit")
        .map(|(_, handler)| Arc::clone(handler))
        .expect("the approval handler");
    let caller = Caller {
        token_id: "test".to_string(),
        scope: Scope::Viewer,
        tools: None,
        limits: Default::default(),
    };
    let typed = submit
        .call(json!({ "plan": plan }), &caller)
        .expect_err("a missing approval is refused");
    match typed {
        CallError::Invalid(message) => assert_eq!(message, "approval is required"),
        other => panic!("unexpected refusal: {other:?}"),
    }
    let signin = sign_in_statement(ORIGIN, &"cd".repeat(32), NOW);
    let signed = approval(&key, &signin);
    let (status, _, body) = rig.post_with_cookie(
        "/approve/approve",
        Some(ORIGIN),
        json!({ "plan": plan, "approval": signed }),
        &pair,
    );
    assert_eq!(
        status, 403,
        "the approval parser refuses a sign-in statement"
    );
    let refusal: Value = serde_json::from_slice(&body).expect("a typed refusal");
    assert_eq!(refusal["refusal"], "Malformed");
    assert!(
        refusal["message"]
            .as_str()
            .is_some_and(|message| message.contains("key Arca does not read")),
        "{refusal}"
    );
    assert_eq!(deletes_for(&rig.fake, "toy-box-t1"), 0);
    let (status, _, _) = rig.post_with_cookie("/mcp", None, json!({}), &pair);
    assert_eq!(status, 401, "a GitHub cookie is not an MCP bearer");
}

#[test]
fn github_failure_classes_name_statement_and_challenge_without_payloads() {
    let (rig, key) = Rig::new("github-classes", true);
    let bad = json!({ "statement": "{}", "proof": {} });
    let (status, _, _) = rig.post_full(GITHUB, Some(ORIGIN), bad);
    assert_eq!(status, 403);
    let logs = rig.logs.lock().expect("logs").clone();
    assert_eq!(
        logs.last().map(String::as_str),
        Some("arca: GitHub sign-in failed: statement")
    );

    let statement = sign_in_statement(ORIGIN, &"ab".repeat(32), NOW);
    let assertion = Assert::over(NAMESPACE, statement.as_bytes());
    let proof = key.proof_value(&assertion);
    let (status, _, _) = rig.post_full(
        GITHUB,
        Some(ORIGIN),
        json!({ "statement": &statement, "proof": &proof }),
    );
    assert_eq!(status, 403);
    let logs = rig.logs.lock().expect("logs").clone();
    assert_eq!(
        logs.last().map(String::as_str),
        Some("arca: GitHub sign-in failed: challenge")
    );
    let lines = logs.join("\n");
    assert!(!lines.contains(&statement));
    assert!(!lines.contains(&serde_json::to_string(&proof).expect("proof JSON")));
    assert!(!lines.contains(&key.cred_text()));
    assert!(!lines.contains(&key.key_text()));
}

#[test]
fn pages_serve_trusted_credentials_and_check_trust_before_create_source_order() {
    // Source-order only. The runtime proof that no create happens is the browser ceremony step 5.
    let (rig, key) = Rig::new("github-credentials", true);
    let (status, body) = rig.get("/auth/passkeys", None);
    assert_eq!(status, 200);
    let source = String::from_utf8(body).expect("page text");
    assert!(source.contains("data-credential-ids=\""));
    assert!(source.contains(&key.cred_text()));
    assert!(!source.contains("__ARCA_CREDENTIAL_IDS__"));
    let register = source
        .split("async function register()")
        .nth(1)
        .expect("the register function");
    let check = register
        .find("passkeysTrusted")
        .expect("the pre-create trust check");
    let empty = register
        .find("if (!setupCode)")
        .expect("the empty-code guard");
    let verify = register
        .find("/approve/setup-code/verify")
        .expect("the setup-code check");
    let create = register
        .find("navigator.credentials.create")
        .expect("the create call");
    assert!(
        check < empty,
        "trust is checked before the empty-code guard"
    );
    assert!(
        empty < verify,
        "the empty-code guard runs before verification"
    );
    assert!(verify < create, "the setup code is checked before create");
    assert!(source.contains("allowCredentials,"));
    assert!(source.contains("No Arca passkey was used. If you closed the prompt, try again. If this keeps happening, this device has no passkey Arca knows."));

    let (status, body) = rig.get(GITHUB, None);
    assert_eq!(status, 200);
    let signin = String::from_utf8(body).expect("sign-in text");
    assert!(signin.contains("data-credential-ids=\""));
    assert!(signin.contains(&key.cred_text()));
    assert!(!signin.contains("__ARCA_CREDENTIAL_IDS__"));
    assert!(signin.contains("allowCredentials"));
    assert!(signin.contains("No Arca passkey was used. If you closed the prompt, try again. If this keeps happening, this device has no passkey Arca knows."));
}

#[test]
fn zero_keys_pages_serve_empty_ids_and_skip_webauthn() {
    let (rig, _) = Rig::new_empty("github-zero-keys");
    for path in ["/auth/passkeys", GITHUB] {
        let (status, body) = rig.get(path, None);
        assert_eq!(status, 200);
        let source = String::from_utf8(body).expect("page text");
        assert!(source.contains("data-credential-ids=\"[]\""), "{path}");
        assert!(!source.contains("__ARCA_CREDENTIAL_IDS__"), "{path}");
        assert!(source.contains("if (!allowCredentials.length)"), "{path}");
    }
}

#[test]
fn the_page_is_served_an_enroll_request_with_its_code_and_service_and_approves_it() {
    let (rig, key) = Rig::new("page-enroll", true);
    let read = Arc::clone(&rig.clock);
    let clock: Clock = Arc::new(move || read.load(Ordering::SeqCst));
    let verbs: std::collections::HashMap<_, _> =
        approval_requests::handlers(Arc::clone(&rig.kernel), clock, Arc::clone(&rig.requests))
            .into_iter()
            .collect();
    let doctor = Caller {
        token_id: "doctor".to_string(),
        scope: Scope::Doctor,
        tools: None,
        limits: Default::default(),
    };
    let created = verbs["owner_approval_request"]
        .call(
            json!({ "kind": "arca", "action": "enroll", "target": "K7QX2M", "args": { "service": "cloud" } }),
            &doctor,
        )
        .expect("the request is made");
    let id = created["id"].as_str().expect("an id").to_string();

    let (status, body) = rig.get(&format!("/ap/{id}"), None);
    assert_eq!(status, 200);
    let html = String::from_utf8(body).expect("the focused approval page");
    assert!(html.contains("Make the person showing this code an owner of cloud"));
    assert!(html.contains("&quot;enrollCode&quot;:&quot;K7QX2M&quot;"));
    assert!(html.contains("id=\"enroll-code\""));

    // What the page's request card is drawn from: the action that picks the enroll card, the code it shows large, and
    // the service its sentence names.
    let (status, body) = rig.get("/approve/plans", None);
    assert_eq!(status, 200);
    let listed: Value = serde_json::from_slice(&body).expect("plans JSON");
    let request = &listed["approvalRequests"][0];
    assert_eq!(request["id"], json!(id));
    assert_eq!(request["state"], "pending");
    assert_eq!(request["fields"]["action"], "enroll");
    assert_eq!(request["fields"]["target"], "K7QX2M");
    assert_eq!(request["args"], json!({ "service": "cloud" }));
    assert_eq!(request["requester"]["name"], "doctor");
    assert!(request.get("approval").is_none());

    // One tap on that card: the statement the passkey signs names enroll and the code, and the request is approved.
    let (status, begun) = rig.post("/approve/requests/begin", Some(ORIGIN), json!({ "id": id }));
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&begun));
    let begun: Value = serde_json::from_slice(&begun).expect("begin JSON");
    let statement = begun["statement"].as_str().expect("a statement");
    let signed: Value = serde_json::from_str(statement).expect("the statement");
    assert_eq!(signed["action"], "enroll");
    assert_eq!(signed["target"], "K7QX2M");
    let proof = key.proof_value(&Assert::over(NAMESPACE, statement.as_bytes()));
    let (status, answer) = rig.post(
        "/approve/requests/approve",
        Some(ORIGIN),
        json!({ "id": id, "statement": statement, "proof": proof }),
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&answer));
    let approval = verbs["owner_approval_status"]
        .call(json!({ "id": id }), &doctor)
        .expect("the status")["approval"]
        .as_str()
        .expect("the approval")
        .to_string();
    assert_eq!(
        verbs["enroll_confirm"]
            .call(
                json!({ "target": "K7QX2M", "args": { "service": "cloud" }, "approval": approval }),
                &doctor
            )
            .expect("confirmed"),
        json!({ "confirmed": true })
    );
}

#[test]
fn credential_placeholder_is_only_in_the_body_attribute() {
    for (label, html) in [
        ("passkey setup", include_str!("../../src/passkeys.html")),
        ("approval", include_str!("../../src/focused_approval.html")),
        ("sign-in", include_str!("../../src/github_signin.html")),
    ] {
        let marker = "__ARCA_CREDENTIAL_IDS__";
        assert_eq!(html.matches(marker).count(), 1, "{label}");
        let at = html.find(marker).expect("the placeholder");
        let body = html
            .find("<body data-credential-ids=\"")
            .expect("the body attribute");
        assert!(at > body, "{label}: inside the body attribute");
        for (open, close) in [("<script>", "</script>"), ("<style>", "</style>")] {
            if let Some(start) = html.find(open) {
                let end = html[start..]
                    .find(close)
                    .map(|offset| start + offset)
                    .expect("a closed block");
                assert!(!(at >= start && at < end), "{label}: placeholder in {open}");
            }
        }
    }
}

fn pending_passkey(rig: &Rig, key: &SoftPasskey) -> Value {
    let mut request = register_body(key, None);
    request["label"] = json!("Second phone");
    let (status, body) = rig.post("/approve/register", Some(ORIGIN), request);
    assert_eq!(status, 200);
    let pending: Value = serde_json::from_slice(&body).expect("pending change");
    assert!(pending["statement"].is_string());
    assert!(
        pending.get("trusted").is_none(),
        "registration alone does not trust the new key"
    );
    pending
}

fn signed_change(mut pending: Value, key: &SoftPasskey) -> Value {
    let statement = pending["statement"].as_str().expect("statement");
    pending["proof"] = key.proof_value(&Assert::over(NAMESPACE, statement.as_bytes()));
    pending
}

fn removal(rig: &Rig, label: &str) -> Value {
    let (status, body) = rig.get("/approve/passkeys", None);
    assert_eq!(status, 200);
    let list: Value = serde_json::from_slice(&body).expect("keys");
    let key = list["passkeys"]
        .as_array()
        .expect("list")
        .iter()
        .find(|key| key["label"] == label)
        .expect("label");
    let (status, body) = rig.post(
        "/approve/passkeys/change",
        Some(ORIGIN),
        json!({ "target": key["target"] }),
    );
    assert_eq!(status, 200);
    let mut pending: Value = serde_json::from_slice(&body).expect("removal statement");
    pending["target"] = key["target"].clone();
    pending
}

#[test]
fn passkey_change_trusted_tap_adds_once_and_removes_without_restart() {
    let (rig, trusted) = Rig::new("passkey-change", true);
    let new = SoftPasskey::from_seed(2);
    let pending = pending_passkey(&rig, &new);
    assert_eq!(rig.kernel.lock().expect("kernel").owner_passkey_count(), 1);
    assert!(!rig.state_path().exists());
    let statement = pending["statement"].as_str().expect("statement");
    let parsed = arca_approval::parse_statement(statement.as_bytes()).expect("accepted action");
    assert_eq!(parsed.action, arca_approval::ArcaAction::PasskeyAdd);
    let line = pending["line"].as_str().expect("line");
    assert_eq!(
        parsed.target,
        format!(
            "passkey-{}",
            arca_kernel::canon::Digest::of(line.as_bytes()).to_hex()
        )
    );
    assert_eq!(
        parsed.params_digest,
        arca_kernel::canon::params_digest(&json!({ "line": line })).expect("digest")
    );
    let request = signed_change(pending, &trusted);
    assert_eq!(
        rig.post("/approve/passkeys/change", Some(ORIGIN), request.clone())
            .0,
        200
    );
    let bytes = fs::read(rig.state_path()).expect("state file");
    let (status, body) = rig.post("/approve/passkeys/change", Some(ORIGIN), request);
    assert_eq!(status, 403);
    assert!(String::from_utf8_lossy(&body).contains("Replayed"));
    assert_eq!(fs::read(rig.state_path()).expect("unchanged"), bytes);
    assert_eq!(rig.kernel.lock().expect("kernel").owner_passkey_count(), 2);
    // The new key can approve immediately, with the same verifier and nonce/count stores.
    let (plan, statement) = rig.waiting_plan();
    assert_eq!(
        rig.post(
            "/approve/approve",
            Some(ORIGIN),
            json!({ "plan": plan, "approval": approval(&new, &statement) })
        )
        .0,
        200
    );
    let request = signed_change(removal(&rig, "Second phone"), &trusted);
    assert_eq!(
        rig.post("/approve/passkeys/change", Some(ORIGIN), request.clone())
            .0,
        200
    );
    assert!(refusal(
        rig.post("/approve/passkeys/change", Some(ORIGIN), request)
            .0
    ));
    assert!(
        load_state_passkeys(&rig.state_path())
            .expect("empty state")
            .is_empty()
    );
    assert_eq!(rig.kernel.lock().expect("kernel").owner_passkey_count(), 1);
    let pending = pending_passkey(&rig, &SoftPasskey::from_seed(3));
    assert_eq!(
        rig.post(
            "/approve/passkeys/change",
            Some(ORIGIN),
            signed_change(pending, &new)
        )
        .0,
        403,
        "removed key loses authority immediately"
    );
}

#[test]
fn passkey_change_refuses_a_fresh_duplicate_add_as_malformed() {
    let (rig, trusted) = Rig::new("passkey-duplicate-add", true);
    let new = SoftPasskey::from_seed(2);
    let pending = pending_passkey(&rig, &new);
    let line = pending["line"].clone();
    let first_statement = pending["statement"].clone();
    assert_eq!(
        rig.post(
            "/approve/passkeys/change",
            Some(ORIGIN),
            signed_change(pending, &trusted)
        )
        .0,
        200
    );
    let before = fs::read(rig.state_path()).expect("state file");
    let count = rig.kernel.lock().expect("kernel").owner_passkey_count();
    assert_eq!(count, 2);
    let pending = pending_passkey(&rig, &new);
    assert_eq!(pending["line"], line);
    assert_ne!(pending["statement"], first_statement, "a fresh nonce");
    let (status, body) = rig.post(
        "/approve/passkeys/change",
        Some(ORIGIN),
        signed_change(pending, &trusted),
    );
    assert_eq!(status, 403);
    let body: Value = serde_json::from_slice(&body).expect("refusal JSON");
    assert_eq!(body["refusal"], "Malformed");
    assert_eq!(fs::read(rig.state_path()).expect("unchanged"), before);
    assert_eq!(
        fs::read_to_string(rig.state_path())
            .expect("state file")
            .lines()
            .collect::<Vec<_>>(),
        vec![line.as_str().expect("line")]
    );
    assert_eq!(
        rig.kernel.lock().expect("kernel").owner_passkey_count(),
        count
    );
}

#[test]
fn register_with_trusted_keys_only_prepares_a_change_and_refuses_setup_code() {
    let (rig, trusted) = Rig::new_empty("passkey-register-existing");
    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 200);
    let code = rig.last_code();
    assert_eq!(
        rig.post(
            "/approve/register",
            Some(ORIGIN),
            register_body(&trusted, Some(&code))
        )
        .0,
        200
    );
    let before = fs::read(rig.state_path()).expect("state file");
    let count = rig.kernel.lock().expect("kernel").owner_passkey_count();
    assert_eq!(count, 1);

    let (status, body) = rig.post(
        "/approve/register",
        Some(ORIGIN),
        register_body(&SoftPasskey::from_seed(3), Some(&code)),
    );
    assert_eq!(status, 409);
    let body: Value = serde_json::from_slice(&body).expect("already trusted JSON");
    assert_eq!(body, json!({ "message": "A passkey is already trusted" }));
    assert_eq!(fs::read(rig.state_path()).expect("unchanged"), before);
    assert_eq!(
        rig.kernel.lock().expect("kernel").owner_passkey_count(),
        count
    );

    let new = SoftPasskey::from_seed(2);
    let (status, body) = rig.post("/approve/register", Some(ORIGIN), register_body(&new, None));
    assert_eq!(status, 200);
    let pending: Value = serde_json::from_slice(&body).expect("pending change");
    let fields = pending.as_object().expect("registration object");
    assert_eq!(
        fields.len(),
        2,
        "registration returns only line and statement"
    );
    assert!(pending["line"].is_string());
    assert!(pending["statement"].is_string());
    assert!(pending.get("trusted").is_none());
    assert_eq!(fs::read(rig.state_path()).expect("unchanged"), before);
    assert_eq!(
        rig.kernel.lock().expect("kernel").owner_passkey_count(),
        count
    );

    let (status, body) = rig.post(
        "/approve/passkeys/change",
        Some(ORIGIN),
        signed_change(pending.clone(), &new),
    );
    assert_eq!(status, 403, "the new key cannot approve its own addition");
    assert!(String::from_utf8_lossy(&body).contains("BadSignature"));
    assert_eq!(fs::read(rig.state_path()).expect("unchanged"), before);
    assert_eq!(
        rig.kernel.lock().expect("kernel").owner_passkey_count(),
        count
    );
    assert_eq!(
        rig.post(
            "/approve/passkeys/change",
            Some(ORIGIN),
            signed_change(pending, &trusted)
        )
        .0,
        200
    );
    assert_eq!(
        rig.kernel.lock().expect("kernel").owner_passkey_count(),
        count + 1
    );
    assert_eq!(
        load_state_passkeys(&rig.state_path())
            .expect("state keys")
            .len(),
        2
    );
}

#[test]
fn passkey_change_refuses_new_key_tampered_line_digest_origin_and_non_passkey() {
    let (rig, trusted) = Rig::new("passkey-change-refuse", true);
    let new = SoftPasskey::from_seed(2);
    let pending = pending_passkey(&rig, &new);
    let (status, body) = rig.post(
        "/approve/passkeys/change",
        Some(ORIGIN),
        signed_change(pending.clone(), &new),
    );
    assert_eq!(status, 403);
    assert!(String::from_utf8_lossy(&body).contains("BadSignature"));
    let mut tampered = pending.clone();
    tampered["line"] = json!(format!(
        "{} changed",
        pending["line"].as_str().expect("line")
    ));
    let (status, body) = rig.post(
        "/approve/passkeys/change",
        Some(ORIGIN),
        signed_change(tampered.clone(), &trusted),
    );
    assert_eq!(status, 403);
    assert!(String::from_utf8_lossy(&body).contains("WrongTarget"));
    let mut statement: Value =
        serde_json::from_str(pending["statement"].as_str().expect("statement")).expect("JSON");
    statement["target"] = json!(format!(
        "passkey-{}",
        arca_kernel::canon::Digest::of(tampered["line"].as_str().expect("line").as_bytes())
            .to_hex()
    ));
    tampered["statement"] = json!(canonical_json(&statement).expect("canonical"));
    let (status, body) = rig.post(
        "/approve/passkeys/change",
        Some(ORIGIN),
        signed_change(tampered, &trusted),
    );
    assert_eq!(status, 403);
    assert!(String::from_utf8_lossy(&body).contains("WrongParams"));
    for origin in [None, Some("https://other.example.com")] {
        assert_eq!(
            rig.post(
                "/approve/passkeys/change",
                origin,
                signed_change(pending.clone(), &trusted)
            )
            .0,
            403
        );
        assert_eq!(
            rig.get("/approve/passkeys", origin).0,
            if origin.is_none() { 200 } else { 403 }
        );
    }
    let mut invalid = pending.clone();
    invalid["proof"] = json!("not a WebAuthn proof");
    assert_eq!(
        rig.post("/approve/passkeys/change", Some(ORIGIN), invalid)
            .0,
        403
    );
    assert!(!rig.state_path().exists());
    assert_eq!(rig.kernel.lock().expect("kernel").owner_passkey_count(), 1);
    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 409);
    assert_eq!(
        rig.post(
            "/approve/register",
            Some(ORIGIN),
            register_body(&new, Some("00000000"))
        )
        .0,
        409
    );
    // Refused binding checks have not spent the nonce, so the original statement still works.
    assert_eq!(
        rig.post(
            "/approve/passkeys/change",
            Some(ORIGIN),
            signed_change(pending, &trusted)
        )
        .0,
        200
    );
}

#[test]
fn passkey_change_refuses_last_key_and_root_file_removal() {
    let (rig, key) = Rig::new_empty("passkey-last-remove");
    assert_eq!(rig.post_empty("/approve/setup-code", Some(ORIGIN)).0, 200);
    assert_eq!(
        rig.post(
            "/approve/register",
            Some(ORIGIN),
            register_body(&key, Some(&rig.last_code()))
        )
        .0,
        200
    );
    let before = fs::read(rig.state_path()).expect("state");
    let request = signed_change(removal(&rig, "My passkey"), &key);
    let (status, body) = rig.post("/approve/passkeys/change", Some(ORIGIN), request);
    assert_eq!(status, 403);
    assert!(String::from_utf8_lossy(&body).contains("last trusted passkey"));
    assert_eq!(fs::read(rig.state_path()).expect("unchanged"), before);

    let (rig, root) = Rig::new("passkey-root-remove", true);
    let new = SoftPasskey::from_seed(2);
    let pending = pending_passkey(&rig, &new);
    assert_eq!(
        rig.post(
            "/approve/passkeys/change",
            Some(ORIGIN),
            signed_change(pending, &root)
        )
        .0,
        200
    );
    let before = fs::read(rig.state_path()).expect("state");
    // Exercise the kernel boundary directly too, even when a caller supplies a root line rather than a list target.
    let line = root.line(NAMESPACE);
    let statement = canonical_json(&json!({
        "action": "passkey_remove", "host": HOST,
        "target": format!("passkey-{}", arca_kernel::canon::Digest::of(line.as_bytes()).to_hex()),
        "paramsDigest": arca_kernel::canon::params_digest(&json!({ "line": line })).expect("digest"),
        "issuedAt": arca::handlers::iso_utc(NOW), "expiresAt": arca::handlers::iso_utc(NOW + 600_000),
        "nonce": "12121212121212121212121212121212",
    })).expect("statement");
    let result = rig.kernel.lock().expect("kernel").approve_passkey_change(
        &rig.state_dir,
        &line,
        &statement,
        &root.assert(&Assert::over(NAMESPACE, statement.as_bytes())),
        NOW,
    );
    assert!(matches!(
        result,
        Err(arca_approval::ApprovalRefusal::Untrusted(_))
    ));
    assert_eq!(fs::read(rig.state_path()).expect("unchanged"), before);
    assert_eq!(rig.kernel.lock().expect("kernel").owner_passkey_count(), 2);
}

#[test]
fn passkey_list_exposes_only_labels_dates_and_opaque_targets_and_persists_metadata() {
    let (rig, root) = Rig::new("passkey-list", true);
    let new = SoftPasskey::from_seed(2);
    let pending = pending_passkey(&rig, &new);
    assert_eq!(
        rig.post(
            "/approve/passkeys/change",
            Some(ORIGIN),
            signed_change(pending, &root)
        )
        .0,
        200
    );
    let (status, bytes) = rig.get("/approve/passkeys", None);
    assert_eq!(status, 200);
    let text = String::from_utf8(bytes).expect("UTF-8");
    for key in [&root, &new] {
        assert!(!text.contains(&key.key_text()));
        assert!(!text.contains(&key.cred_text()));
    }
    let list: Value = serde_json::from_str(&text).expect("list");
    for key in list["passkeys"].as_array().expect("keys") {
        let fields = key.as_object().expect("entry");
        assert_eq!(fields.len(), 3);
        assert!(
            fields.contains_key("label")
                && fields.contains_key("addedAt")
                && fields.contains_key("target")
        );
    }
    assert!(text.contains("Second phone"));
    assert!(text.contains(&arca::handlers::iso_utc(NOW)));
    assert!(
        fs::read_to_string(rig.state_path())
            .expect("metadata persisted")
            .contains("label=Second phone")
    );
}

#[test]
fn passkey_change_preserves_the_trusted_keys_sign_count_across_reload() {
    let (rig, trusted) = Rig::new("passkey-change-count", true);
    let first = SoftPasskey::from_seed(2);
    let mut pending = pending_passkey(&rig, &first);
    let mut assertion = Assert::over(
        NAMESPACE,
        pending["statement"].as_str().expect("statement").as_bytes(),
    );
    assertion.sign_count = 5;
    pending["proof"] = trusted.proof_value(&assertion);
    assert_eq!(
        rig.post("/approve/passkeys/change", Some(ORIGIN), pending)
            .0,
        200
    );
    let second = SoftPasskey::from_seed(3);
    let mut pending = pending_passkey(&rig, &second);
    let mut assertion = Assert::over(
        NAMESPACE,
        pending["statement"].as_str().expect("statement").as_bytes(),
    );
    assertion.sign_count = 4;
    pending["proof"] = trusted.proof_value(&assertion);
    let (status, body) = rig.post("/approve/passkeys/change", Some(ORIGIN), pending.clone());
    assert_eq!(status, 403);
    assert!(String::from_utf8_lossy(&body).contains("SignCountRegressed"));
    assertion.sign_count = 6;
    pending["proof"] = trusted.proof_value(&assertion);
    assert_eq!(
        rig.post("/approve/passkeys/change", Some(ORIGIN), pending)
            .0,
        200
    );
    assert_eq!(rig.kernel.lock().expect("kernel").owner_passkey_count(), 3);
}

#[test]
fn g7_a_kind_arca_request_is_approved_by_one_tap_on_the_page_and_kind_upgrade_is_refused() {
    let (rig, key) = Rig::new("page-g7-tap", true);
    let read = Arc::clone(&rig.clock);
    let clock: Clock = Arc::new(move || read.load(Ordering::SeqCst));
    let verbs: std::collections::HashMap<_, _> =
        approval_requests::handlers(Arc::clone(&rig.kernel), clock, Arc::clone(&rig.requests))
            .into_iter()
            .collect();
    let doctor = Caller {
        token_id: "doctor".to_string(),
        scope: Scope::Doctor,
        tools: None,
        limits: Default::default(),
    };
    match verbs["owner_approval_request"].call(
        json!({ "kind": "upgrade", "droid": "phone1", "step": "eyes" }),
        &doctor,
    ) {
        Err(CallError::Refused { code, message }) => {
            assert_eq!(code, "upgrade_not_here");
            assert!(message.contains("droidd's MCP"), "{message}");
        }
        other => panic!("kind upgrade is refused, got {other:?}"),
    }
    let args = json!({ "name": "nats" });
    let ask = |target: &str, args: &Value| {
        let created = verbs["owner_approval_request"]
            .call(
                json!({ "kind": "arca", "action": "delete", "target": target, "args": args }),
                &doctor,
            )
            .expect("the request is made");
        created["id"].as_str().expect("an id").to_string()
    };
    let id = ask("nats", &args);

    let (status, body) = rig.get("/approve/plans", None);
    assert_eq!(status, 200);
    let listed: Value = serde_json::from_slice(&body).expect("plans JSON");
    assert_eq!(listed["approvalRequests"][0]["id"], json!(id));
    assert_eq!(listed["approvalRequests"][0]["state"], "pending");
    assert_eq!(listed["approvalRequests"][0]["args"], args);
    assert!(listed["approvalRequests"][0].get("approval").is_none());
    assert_eq!(listed["approvalPasskeys"]["forThisAddress"], 1);

    for origin in [None, Some("https://box1.example.com:9443")] {
        assert!(
            refusal(
                rig.post("/approve/requests/begin", origin, json!({ "id": id }))
                    .0
            ),
            "begin needs the page's exact origin: {origin:?}"
        );
    }

    // A request is answered on the node's own page: a passkey's answer from the owner's other page is refused, also for a
    // request that names itself as a waiting card.
    for target in ["nats", "act-0123456789ab"] {
        let id = if target == "nats" {
            id.clone()
        } else {
            ask(target, &args)
        };
        let (_, begun) = rig.post("/approve/requests/begin", Some(ORIGIN), json!({ "id": id }));
        let begun: Value = serde_json::from_slice(&begun).expect("begin JSON");
        let statement = begun["statement"].as_str().expect("a statement");
        let mut from_page = Assert::over(NAMESPACE, statement.as_bytes());
        from_page.origin = Some(PAGE.to_string());
        let (status, _) = rig.post(
            "/approve/requests/approve",
            Some(ORIGIN),
            json!({ "id": id, "statement": statement, "proof": key.proof_value(&from_page) }),
        );
        assert_eq!(status, 403, "{target}");
        let read = verbs["owner_approval_status"]
            .call(json!({ "id": id }), &doctor)
            .expect("its status");
        assert_eq!(read["state"], "pending", "{target}");
    }

    // One tap: begin mints the statement, the software authenticator signs it, approve takes id, statement and proof.
    let (status, begun) = rig.post("/approve/requests/begin", Some(ORIGIN), json!({ "id": id }));
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&begun));
    let begun: Value = serde_json::from_slice(&begun).expect("begin JSON");
    let statement = begun["statement"].as_str().expect("a statement");
    let proof = key.proof_value(&Assert::over(NAMESPACE, statement.as_bytes()));
    let wrong = key.proof_value(&Assert::over(NAMESPACE, b"another statement"));
    let (status, _) = rig.post(
        "/approve/requests/approve",
        Some(ORIGIN),
        json!({ "id": id, "statement": statement, "proof": wrong }),
    );
    assert_eq!(status, 403, "a proof over another statement is refused");
    let body = json!({ "id": id, "statement": statement, "proof": proof });
    for origin in [None, Some("https://box1.example.com:9443")] {
        assert!(
            refusal(
                rig.post("/approve/requests/approve", origin, body.clone())
                    .0
            ),
            "approve needs the page's exact origin: {origin:?}"
        );
    }
    let (status, answer) = rig.post("/approve/requests/approve", Some(ORIGIN), body.clone());
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&answer));
    let answer: Value = serde_json::from_slice(&answer).expect("approve JSON");
    assert_eq!(answer["state"], "approved");
    assert!(
        answer.get("approval").is_none(),
        "the page gets the state only"
    );
    let (status, _) = rig.post("/approve/requests/approve", Some(ORIGIN), body);
    assert_eq!(
        status, 409,
        "a second tap on an approved request is refused"
    );

    let status = verbs["owner_approval_status"]
        .call(json!({ "id": id }), &doctor)
        .expect("the requester reads its status");
    assert_eq!(status["state"], "approved");
    let approval = status["approval"].as_str().expect("the approval string");
    let spend = |approval: &str| {
        rig.kernel.lock().expect("kernel").check_approval(
            ArcaAction::Delete,
            "nats",
            &args,
            approval,
            NOW,
        )
    };
    spend(approval).expect("the kernel spends the tapped approval");
    assert_eq!(
        spend(approval),
        Err(arca_approval::ApprovalRefusal::Replayed),
        "once"
    );

    let other = ask("svc2", &json!({ "name": "svc2" }));
    for path in [
        "/approve/requests/begin",
        "/approve/requests/approve",
        "/approve/requests/deny",
    ] {
        let body = json!({ "id": other }).to_string();
        let (status, _, _) = rig.request_full_on(
            false,
            None,
            "POST",
            path,
            Some(ORIGIN),
            body.as_bytes(),
            None,
            &[("Content-Type", "text/plain")],
        );
        assert_eq!(status, 415, "{path} takes application/json only");
    }
    let (status, denied) = rig.post(
        "/approve/requests/deny",
        Some(ORIGIN),
        json!({ "id": other }),
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&denied));
    assert_eq!(
        serde_json::from_slice::<Value>(&denied).expect("deny JSON"),
        json!({ "state": "denied" })
    );

    let (status, body) = rig.get(&format!("/ap/{id}"), None);
    assert_eq!(status, 404, "a settled request has no approval page");
    assert!(body.is_empty());
}

#[test]
fn g7_the_approve_route_takes_what_a_delivery_would_and_refuses_another_target_another_host_and_an_ssh_signature()
 {
    // A request takes a proof over its begun statement. It cannot accept a completed approval string.
    let (rig, key) = Rig::new("page-g7-deliver", true);
    let read = Arc::clone(&rig.clock);
    let clock: Clock = Arc::new(move || read.load(Ordering::SeqCst));
    let verbs: std::collections::HashMap<_, _> =
        approval_requests::handlers(Arc::clone(&rig.kernel), clock, Arc::clone(&rig.requests))
            .into_iter()
            .collect();
    let caller = |token: &str| Caller {
        token_id: token.to_string(),
        scope: Scope::Doctor,
        tools: None,
        limits: Default::default(),
    };
    let created = verbs["owner_approval_request"]
        .call(
            json!({ "kind": "arca", "action": "delete", "target": "nats", "args": { "name": "nats" } }),
            &caller("doctor"),
        )
        .expect("the request is made");
    let id = created["id"].as_str().expect("an id").to_string();
    let (status, begun) = rig.post("/approve/requests/begin", Some(ORIGIN), json!({ "id": id }));
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&begun));
    let begun: Value = serde_json::from_slice(&begun).expect("begin JSON");
    let statement = begun["statement"]
        .as_str()
        .expect("a statement")
        .to_string();
    let passkey = |statement: &str| key.proof_value(&Assert::over(NAMESPACE, statement.as_bytes()));
    let crafted = |field: &str, value: &str| {
        let mut fields: Value = serde_json::from_str(&statement).expect("JSON");
        fields[field] = json!(value);
        canonical_json(&fields).expect("canonical")
    };
    let approve = |statement: &str, proof: Value| {
        let (status, body) = rig.post(
            "/approve/requests/approve",
            Some(ORIGIN),
            json!({ "id": id, "statement": statement, "proof": proof }),
        );
        let body: Value = serde_json::from_slice(&body).expect("the route's JSON");
        (status, body)
    };

    let other_target = crafted("target", "svc2");
    let other_host = crafted("host", "node2");
    let ssh = SkKey::from_seed(3);
    let signature = ssh.sign(NAMESPACE, statement.as_bytes());
    for (name, sent, proof, want_status, want_code, want) in [
        (
            "the passkey over another target",
            other_target.as_str(),
            passkey(&other_target),
            403,
            "owner_approval",
            "it approves another target than the request's",
        ),
        (
            "the passkey over another host",
            other_host.as_str(),
            passkey(&other_host),
            403,
            "owner_approval",
            "it is for host node2, and this is node1",
        ),
        (
            "an ssh signature",
            statement.as_str(),
            json!(signature),
            400,
            "invalid",
            "the proof is the passkey's answer",
        ),
        (
            "an ssh approval string",
            statement.as_str(),
            json!(approve_statement(&ssh, &statement)),
            400,
            "invalid",
            "the proof is the passkey's answer",
        ),
    ] {
        let (status, body) = approve(sent, proof);
        assert_eq!(status, want_status, "{name}: {body}");
        assert_eq!(body["refusal"], want_code, "{name}");
        let message = body["message"].as_str().expect("words");
        assert!(message.contains(want), "{name}: {message}");
        assert!(
            !message.contains(sent) && !message.contains(&signature[..40]),
            "{name}: nothing sent is echoed"
        );
    }
    let pending = verbs["owner_approval_status"]
        .call(json!({ "id": id }), &caller("doctor"))
        .expect("the requester reads its status");
    assert_eq!(
        pending["state"], "pending",
        "every refusal leaves it pending"
    );
    assert!(pending.get("approval").is_none());

    // The matching passkey answer approves it, for its asker only.
    let (status, body) = approve(&statement, passkey(&statement));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["state"], "approved");
    assert!(
        body.get("approval").is_none(),
        "the page gets the state only"
    );
    let mine = verbs["owner_approval_status"]
        .call(json!({ "id": id }), &caller("doctor"))
        .expect("the requester reads its status");
    assert_eq!(mine["state"], "approved");
    let approval = mine["approval"].as_str().expect("the asker's approval");
    let theirs = verbs["owner_approval_status"]
        .call(json!({ "id": id }), &caller("other"))
        .expect("another token reads the state");
    assert_eq!(theirs["state"], "approved");
    assert!(theirs.get("approval").is_none(), "never another token's");
    rig.kernel
        .lock()
        .expect("kernel")
        .check_approval(
            ArcaAction::Delete,
            "nats",
            &json!({ "name": "nats" }),
            approval,
            NOW,
        )
        .expect("the kernel spends the asker's approval");
}

#[test]
fn reach_sign_in_spends_a_separate_passkey_proof_once_and_keeps_cards_unchanged() {
    let (rig, key) = Rig::new("reach-page", true);
    let login = "https://login.tailscale.com/a/synthetic123";
    let cards = rig.get("/approve/plans", None);
    let (code, rows) = rig.get("/approve/reach", None);
    assert_eq!(code, 200);
    let rows: Value = serde_json::from_slice(&rows).unwrap();
    assert_eq!(rows["connectors"][0]["state"], "waiting-sign-in");
    assert!(!rows.to_string().contains(login));
    let begin = |name: &str| {
        let (code, bytes) = rig.post("/approve/reach/sign-in", Some(ORIGIN), json!({"name":name}));
        assert_eq!(code, 200);
        assert!(!String::from_utf8_lossy(&bytes).contains(login));
        let mut value: Value = serde_json::from_slice(&bytes).unwrap();
        let statement = value["statement"].as_str().unwrap();
        let parsed = parse_statement(statement.as_bytes()).unwrap();
        assert_eq!(parsed.action, ArcaAction::ReachSignIn);
        assert_eq!(parsed.target, name);
        assert_eq!(parsed.nonce, value["nonce"]);
        assert_eq!(
            parsed.params_digest,
            arca_kernel::canon::params_digest(&json!({})).unwrap()
        );
        value["proof"] = key.proof_value(&Assert::over(NAMESPACE, statement.as_bytes()));
        value["name"] = json!(name);
        value
    };
    let pending = begin("node-ts");
    let mut missing = pending.clone();
    missing.as_object_mut().unwrap().remove("proof");
    let (code, bytes) = rig.post("/approve/reach/sign-in", Some(ORIGIN), missing);
    assert_eq!(code, 403);
    assert!(!String::from_utf8_lossy(&bytes).contains(login));
    let mut bad = pending.clone();
    bad["proof"] = SoftPasskey::from_seed(9).proof_value(&Assert::over(
        NAMESPACE,
        bad["statement"].as_str().unwrap().as_bytes(),
    ));
    let (code, bytes) = rig.post("/approve/reach/sign-in", Some(ORIGIN), bad);
    assert_eq!(code, 403);
    assert!(!String::from_utf8_lossy(&bytes).contains(login));
    let mut wrong = pending.clone();
    wrong["name"] = json!("other");
    let (code, bytes) = rig.post("/approve/reach/sign-in", Some(ORIGIN), wrong);
    assert_eq!(code, 403);
    assert!(!String::from_utf8_lossy(&bytes).contains(login));
    let (code, headers, bytes) =
        rig.post_full("/approve/reach/sign-in", Some(ORIGIN), pending.clone());
    assert_eq!(code, 200);
    assert!(
        headers
            .to_ascii_lowercase()
            .contains("cache-control: no-store")
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        json!({"signInUrl":login})
    );
    let (code, bytes) = rig.post("/approve/reach/sign-in", Some(ORIGIN), pending);
    assert_eq!(code, 403);
    assert!(!String::from_utf8_lossy(&bytes).contains(login));
    for (name, state) in [
        ("node-ts", "running"),
        ("node-ts", "stopped"),
        ("missing", "waiting-sign-in"),
    ] {
        *rig.reach_state.lock().unwrap() = state.to_string();
        let (code, bytes) = rig.post("/approve/reach/sign-in", Some(ORIGIN), begin(name));
        assert_ne!(code, 200);
        assert!(!String::from_utf8_lossy(&bytes).contains(login));
    }
    assert_eq!(rig.get("/approve/plans", None), cards);
    assert!(
        rig.logs
            .lock()
            .unwrap()
            .iter()
            .all(|line| !line.contains(login))
    );
}

#[test]
fn reach_ui_is_separate_from_the_waiting_card_list() {
    let (rig, _) = Rig::new("reach-ui", true);
    let (_, bytes) = rig.get("/approve/plans", None);
    let plans: Value = serde_json::from_slice(&bytes).expect("plans JSON");
    assert!(plans.get("connectors").is_none());
    assert_eq!(
        rig.post("/approve/reach/sign-in", None, json!({"name":"node-ts"}))
            .0,
        403
    );
    assert_eq!(
        rig.post(
            "/approve/reach/sign-in",
            Some("https://other.example"),
            json!({"name":"node-ts"})
        )
        .0,
        403
    );
    assert_eq!(
        rig.get("/approve/reach", Some("https://other.example")).0,
        403
    );
    assert!(arca::action_proposal::ActionKind::from_name("reach_sign_in").is_none());
}

#[test]
fn retired_browser_routes_never_return_a_page_or_relay_data() {
    let (rig, key) = Rig::new("retired-browser", true);
    let cookie = github_cookie(&rig, &key);
    let legacy = "/approve";
    let canvas = format!("{legacy}/canvas");
    let routes = [
        legacy.to_string(),
        format!("{legacy}/"),
        canvas.clone(),
        format!("{canvas}/"),
        format!("{canvas}//"),
        format!("{canvas}%2F"),
        format!("{legacy}%2Fcanvas"),
        format!("{canvas}/page.css"),
        format!("{canvas}/page.js"),
        format!("{canvas}/snapshot"),
        format!("{canvas}/chat"),
        format!("{canvas}/chat/history"),
        format!("{canvas}/%2E%2E/plans"),
        format!("{canvas}/page.css/.."),
        format!("{canvas}/../plans"),
        format!("{canvas}/page%2Ecss"),
        format!("{canvas}/page.css%2F.."),
        format!("{canvas}%2E%2E/plans"),
    ];
    for proxy in [false, true] {
        for path in &routes {
            for cookie in [None, Some(cookie.as_str())] {
                for method in ["GET", "HEAD", "POST"] {
                    let (status, head, body) = rig.request_full_on(
                        proxy,
                        None,
                        method,
                        path,
                        (method == "POST" && path.starts_with("/approve/") && path != "/approve/")
                            .then_some(ORIGIN),
                        b"",
                        cookie,
                        &[],
                    );
                    assert_eq!(status, 404, "{method} {path}");
                    assert!(body.is_empty(), "{method} {path}");
                    assert!(header_value(&head, "set-cookie").is_none());
                    assert!(header_value(&head, "location").is_none());
                }
            }
        }
    }
}

#[test]
fn the_focused_approval_link_binds_the_proposal_and_its_creation_time() {
    let (rig, key) = Rig::new("focused-approval", true);
    let _ = rig.waiting_action();
    let plan = rig.action_from_page();
    let id = plan["id"].as_str().expect("id");
    let created = plan["createdAt"].as_u64().expect("creation time");
    let path = format!("/ap/{id}?createdAt={created}");
    let (status, _, body) = rig.get_full(&path, None);
    assert_eq!(status, 200);
    let html = String::from_utf8(body).expect("approval page");
    assert!(html.contains(id));
    assert!(html.contains(&key.cred_text()));
    assert!(html.contains("textContent"));
    for sink in ["innerHTML", "outerHTML", "insertAdjacentHTML"] {
        assert!(!html.contains(sink), "{sink}");
    }
    assert_eq!(
        rig.get(&format!("/ap/{id}?createdAt={}", created + 1), None)
            .0,
        404
    );
    assert_eq!(rig.get(&path, Some("https://elsewhere.example")).0, 403);
    assert_eq!(rig.action_runs.load(Ordering::SeqCst), 0);
    let statement = plan["statement"].as_str().expect("statement");
    let signed = approval(&key, statement);
    assert_eq!(
        rig.post(
            "/approve/approve",
            Some(ORIGIN),
            json!({"id": id, "approval": signed})
        )
        .0,
        200
    );
    assert_eq!(rig.action_runs.load(Ordering::SeqCst), 1);
    assert_eq!(rig.get(&path, None).0, 404);
}
