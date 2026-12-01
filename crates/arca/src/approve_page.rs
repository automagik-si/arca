//! The owner approval page: an open view of the waiting plans, one passkey approval POST, one registration POST, and the
//! setup-code path that trusts the first passkey from the page and the machine's own screen.
//!
//! The page routes are mounted only when `approvalOrigin` is configured. They sit outside the MCP bearer check and outside
//! the MCP `Origin` refusal: GETs admit no `Origin` or the exact configured one, and POSTs admit only the exact configured
//! one, before any body is read. The canvas chat POST is the one exception: with no `Origin`, it accepts a browser's
//! `Sec-Fetch-Site: same-origin`. `/mcp` and every other MCP route keep refusing every `Origin`; `crates/arca-mcp/src/http.rs`
//! is unchanged, and this router is merged into its result in `cmd_serve`.
//!
//! `approvalOrigin` is the page origin and the WebAuthn rp id. It is not the host an approval statement names: the statement
//! host stays `approval_host(&cfg)`. The origin is `https://` and a host name, or `http://localhost:<port>`, the page of a
//! node on its own machine's loopback listener, whose rp id is `localhost`.
//!
//! The setup code reaches the owner on the machine's own screen, or on a terminal of the node's own user: the unix
//! socket, and no other listener, carries `POST /local/setup-code` (see [`Page::local_router`]), which `arca setup-code`
//! calls. It answers only a caller who has just made a file in the node's state directory, which nobody but the node's
//! user can, and a peer on a forwarded socket cannot.
//!
//! With an owner approval request store (`Page::with_approval_requests`), the page lists the requests agents made with
//! `owner_approval_request` in their own section, as data, and approves one with one tap: `POST /approve/requests/begin`
//! mints the statement, the passkey signs it, and `POST /approve/requests/approve` takes the request id, that statement and
//! the proof (see `crate::approval_requests`). `POST /approve/requests/deny` declines one without a passkey.
//!
//! With `approval.linkedHosts`, the page also lists waiting proposals, delete plans and owner requests of other kernels on this
//! machine and relays the owner's signed approval (or an action's decline) for one of them to that kernel over its own
//! socket (see `crate::linked`). The page never checks or spends another kernel's approval, and never asks its own kernel
//! about another kernel's id.
//!
//! Every approval and decline from the page writes one log line on this host with its outcome code alone (`approved`,
//! `refused <code>`, `unreachable`, `declined`), never the statement or the proof.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use arca_approval::passkey::{STATE_PASSKEYS_FILE, format_passkey_line};
use arca_approval::{
    ARCA_NAMESPACE, ArcaAction, PasskeyAlg, PasskeyLine, load_state_passkeys, parse_passkeys,
};
use arca_kernel::canon::canonical_json;
use arca_mcp::CallError;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, any, get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::ReceiverStream;

use crate::approval_requests::{
    ApprovalRequests, PageRefusal, linked_card_statement, passkey_summary,
};
use crate::canvas::{self, Canvas};
use crate::config::LinkedHost;
use crate::handlers::{
    ActionExecutor, Clock, action_statement, approve_plan, decline_plan, fresh_nonce, iso_utc,
    list_plans, plan_statement, run_approved_action,
};
use crate::kernel::Kernel;
use crate::linked::{self, RelayError};
use crate::passkey_change::{self, write_state_bytes};
use crate::peer_sync::PeerSyncer;

/// The page's own body cap. `arca-mcp`'s 64 KiB layer is private and does not reach merged routes.
const PAGE_BODY_BYTES: usize = 64 * 1024;
/// The open connector route reuses its last read for fifteen seconds.
const REACH_READ_WINDOW_MS: u64 = 15 * 1000;
/// The refusal a linked-host name the page does not list gets, in the owner's words.
const NOT_LINKED: &str = "this machine is not linked for approvals yet";
/// A setup code lives for ten minutes.
const CODE_TTL_MS: u64 = 10 * 60 * 1000;
/// A setup-code request is spaced by sixty seconds.
const CODE_SPACING_MS: u64 = 60 * 1000;
/// The setup-code budget window.
const CODE_HOUR_MS: u64 = 60 * 60 * 1000;
/// The most setup-code requests and the most wrong setup codes in the window.
const MAX_CODE_REQUESTS: usize = 10;
const MAX_WRONG_CODES: usize = 5;
const MAX_GLOBAL_WRONG_CODES: usize = 50;
/// The digits of a setup code.
const CODE_DIGITS: u32 = 8;
const CODE_MODULUS: u32 = 100_000_000;

/// A display the setup code can be shown on. The only production implementation is the desktop notification; the Arca OS
/// console follow-up supplies another, and tests supply a fake that captures the code.
pub trait SetupCodeDisplay: Send + Sync {
    /// Shows `code` transiently. An error means no code should stay valid.
    fn show(&self, code: &str) -> Result<(), String>;
}

/// The desktop display: `notify-send -e "Arca setup code" "<code>"`, with no shell and a five-second timeout.
pub struct DesktopDisplay;

impl SetupCodeDisplay for DesktopDisplay {
    fn show(&self, code: &str) -> Result<(), String> {
        let mut child = std::process::Command::new("notify-send")
            .arg("-e")
            .arg("Arca setup code")
            .arg(code)
            .spawn()
            .map_err(|_| "No screen to show the code on".to_string())?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => return Ok(()),
                Ok(Some(_)) => return Err("No screen to show the code on".to_string()),
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("No screen to show the code on".to_string());
                }
                Err(_) => return Err("No screen to show the code on".to_string()),
            }
        }
    }
}

/// The one page state: the configured origin and its rp id, the kernel plans are read from and approved in, the clock, the
/// state-directory passkeys file, the setup-code budget and the display.
#[derive(Clone)]
struct PageState {
    origin: String,
    rp_id: String,
    kernel: Arc<Mutex<Kernel>>,
    clock: Clock,
    state_dir: PathBuf,
    base_passkeys: Vec<PasskeyLine>,
    setup: Arc<Mutex<SetupState>>,
    display: Arc<dyn SetupCodeDisplay>,
    log: Arc<dyn Fn(&str) + Send + Sync>,
    trust_forwarded_for: bool,
    canvas: Arc<Canvas>,
    chat_slots: Arc<Semaphore>,
    actions: ActionExecutor,
    linked: Arc<Vec<LinkedHost>>,
    /// How long the relay waits for each linked action card's approval, by `host\nid`, as the last listing read its action
    /// and arguments. A card not listed since this page started waits [`linked::APPROVAL_TIMEOUT`].
    linked_waits: Arc<Mutex<HashMap<String, Duration>>>,
    peer_sync: Option<PeerSyncer>,
    requests: Option<Arc<ApprovalRequests>>,
    gate: Option<PageGate>,
    /// The line that prints the setup code on a terminal of this machine, for a machine with no screen.
    setup_command: String,
    /// The GitHub signer, when the page serves `/approve/github` (see `crate::github_page`).
    github: Option<crate::github_signer::Signer>,
    /// The linked nodes the GitHub page connects (`approval.linkedHosts`), and the flows it began on them.
    github_links: Arc<crate::github_page::Links>,
    reach: Option<ReachReads>,
    reach_cache: Arc<Mutex<Option<ReachSnapshot>>>,
}

/// An in-memory row read, including a failed read so failures cannot bypass the window.
struct ReachSnapshot {
    at: u64,
    rows: Result<Vec<Value>, CallError>,
}

/// What the page shows for the terminal's command when `serve` gave it none: the command, with the config to fill in.
const SETUP_COMMAND: &str =
    "arca setup-code --config CONFIG_FILE (this node's config file in place of CONFIG_FILE)";

/// Why the page is closed right now, in words for the owner, or `None` while it is open. `serve` gives the page of this
/// machine alone a gate that is closed while the node does not hold both loopback addresses of the page's port.
pub type PageGate = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// The refusal code of a page that is closed by its gate.
pub const PAGE_CLOSED: &str = "page_closed";

/// The path the unix socket alone carries for a setup code on the terminal.
pub const LOCAL_SETUP_CODE_PATH: &str = "/local/setup-code";
/// The prefix of the file a terminal's request makes in the state directory to show it can write there. The rest of the
/// name is the request's own random hexadecimal.
pub const LOCAL_PROOF_PREFIX: &str = "setup-code-request-";
/// The length of that random part: 16 bytes in lowercase hexadecimal.
pub const LOCAL_PROOF_LEN: usize = 32;

/// The transient setup-code state. No code is ever persisted or logged. One is returned in a response only by the unix
/// socket's [`LOCAL_SETUP_CODE_PATH`], to a caller who can write the node's state directory.
#[derive(Default)]
struct SetupState {
    live: Option<LiveCode>,
    requests: Vec<u64>,
    wrong: Vec<u64>,
    callers: HashMap<String, Vec<u64>>,
    locked_until: Option<u64>,
    last_request: Option<u64>,
}

struct LiveCode {
    code: String,
    expires: u64,
}

impl SetupState {
    fn prune(&mut self, now: u64) {
        self.requests
            .retain(|at| now.saturating_sub(*at) < CODE_HOUR_MS);
        self.wrong
            .retain(|at| now.saturating_sub(*at) < CODE_HOUR_MS);
        self.callers.retain(|_, attempts| {
            attempts.retain(|at| now.saturating_sub(*at) < CODE_HOUR_MS);
            !attempts.is_empty()
        });
        if let Some(until) = self.locked_until
            && now >= until
        {
            self.locked_until = None;
        }
    }

    fn locked_minutes(&self, now: u64) -> Option<u64> {
        self.locked_until
            .filter(|until| now < *until)
            .map(|until| until.saturating_sub(now).div_ceil(60_000))
    }

    fn lock(&mut self, now: u64) {
        self.locked_until = Some(now.saturating_add(CODE_HOUR_MS));
    }

    fn caller_locked_minutes(&self, caller: &str, now: u64) -> Option<u64> {
        self.callers
            .get(caller)
            .filter(|attempts| attempts.len() >= MAX_WRONG_CODES)
            .and_then(|attempts| attempts.first())
            .map(|first| {
                first
                    .saturating_add(CODE_HOUR_MS)
                    .saturating_sub(now)
                    .div_ceil(60_000)
            })
    }

    fn wrong_code(&mut self, caller: String, now: u64) {
        self.callers.entry(caller).or_default().push(now);
        self.wrong.push(now);
        if self.wrong.len() >= MAX_GLOBAL_WRONG_CODES {
            self.locked_until = self
                .wrong
                .first()
                .map(|first| first.saturating_add(CODE_HOUR_MS));
        }
    }

    fn live_if_fresh(&mut self, now: u64) -> Option<&LiveCode> {
        if self.live.as_ref().is_some_and(|live| live.expires <= now) {
            self.live = None;
        }
        self.live.as_ref()
    }
}

/// Builds the page router for `origin` with the desktop display. The caller has already validated `origin`.
///
/// # Panics
///
/// Panics when `origin` is not a validated approval origin. `cmd_serve` only calls this after the config check.
pub fn router(
    origin: String,
    kernel: Arc<Mutex<Kernel>>,
    clock: Clock,
    state_dir: PathBuf,
) -> Router {
    router_with(origin, kernel, clock, state_dir, Arc::new(DesktopDisplay))
}

/// Builds a direct page router with a display seam. Use [`Page`] to share state across listener variants.
///
/// # Panics
///
/// Panics when `origin` is not a validated approval origin.
pub fn router_with(
    origin: String,
    kernel: Arc<Mutex<Kernel>>,
    clock: Clock,
    state_dir: PathBuf,
    display: Arc<dyn SetupCodeDisplay>,
) -> Router {
    Page::new(origin, kernel, clock, state_dir, display).router(false)
}

/// The WebAuthn relying party of the page at `origin`: `localhost` for `http://localhost:<port>`, else the host.
///
/// # Panics
///
/// Panics when `origin` is not a validated approval origin.
pub fn rp_id_of(origin: &str) -> String {
    if arca_approval::localhost_origin_port(origin).is_some() {
        arca_approval::LOCALHOST_RP.to_string()
    } else {
        origin
            .strip_prefix("https://")
            .and_then(|authority| authority.split(':').next())
            .filter(|host| !host.is_empty())
            .expect("approvalOrigin is validated before the page router is built")
            .to_string()
    }
}

/// The protected connector link read supplied by the service handlers.
pub type ReachSignInRead = Arc<dyn Fn(&str) -> Result<Option<String>, CallError> + Send + Sync>;

/// Connector reads supplied by the node's service handlers. Neither handle stores its answer.
#[derive(Clone)]
pub struct ReachReads {
    pub rows: Arc<dyn Fn() -> Result<Vec<Value>, CallError> + Send + Sync>,
    pub sign_in: ReachSignInRead,
}

/// One approval-page binding, shared by the direct and trusted-proxy routers.
pub struct Page {
    state: PageState,
}

impl Page {
    /// Binds the validated origin, kernel, clock, state directory and display once.
    ///
    /// # Panics
    ///
    /// Panics when `origin` is not a validated approval origin.
    pub fn new(
        origin: String,
        kernel: Arc<Mutex<Kernel>>,
        clock: Clock,
        state_dir: PathBuf,
        display: Arc<dyn SetupCodeDisplay>,
    ) -> Self {
        let rp_id = rp_id_of(&origin);
        let base_passkeys = kernel
            .lock()
            .map(|kernel| kernel.owner_passkey_lines())
            .unwrap_or_default();
        let origin_for_canvas = origin.clone();
        Self {
            state: PageState {
                origin,
                rp_id,
                kernel,
                clock,
                state_dir,
                base_passkeys,
                setup: Arc::new(Mutex::new(SetupState::default())),
                display,
                log: Arc::new(|line| eprintln!("{line}")),
                trust_forwarded_for: false,
                canvas: Arc::new(
                    Canvas::new(
                        origin_for_canvas.clone(),
                        &crate::config::default_canvas_origin(),
                    )
                    .expect("the default canvas origin is loopback"),
                ),
                chat_slots: Arc::new(Semaphore::new(canvas::CHAT_CONCURRENCY)),
                actions: ActionExecutor::default(),
                linked: Arc::new(Vec::new()),
                linked_waits: Arc::new(Mutex::new(HashMap::new())),
                peer_sync: None,
                requests: None,
                gate: None,
                setup_command: SETUP_COMMAND.to_string(),
                github: None,
                github_links: Arc::new(crate::github_page::Links::none()),
                reach: None,
                reach_cache: Arc::new(Mutex::new(None)),
            },
        }
    }

    /// Supplies the handlers an approved action runs through. `cmd_serve` passes the same handler set the MCP door holds;
    /// tests may pass a fake. Without them an action proposal can still be listed and declined, but not approved.
    /// Closes the page while `gate` says why: every page route, and the terminal's setup code, answer 503 with the
    /// gate's words and do nothing else. Without a gate the page is always open.
    pub fn with_gate(mut self, gate: PageGate) -> Self {
        self.state.gate = Some(gate);
        self
    }

    /// Names the exact line that prints the setup code on a terminal of this machine. The page shows it where it says
    /// the machine has no screen, and the answer of a setup-code request that found no screen carries it.
    pub fn with_setup_command(mut self, command: String) -> Self {
        self.state.setup_command = command;
        self
    }

    /// Serves the owner's GitHub page (`/approve/github`) for `signer`, behind the canvas passkey session.
    pub fn with_github(mut self, signer: crate::github_signer::Signer) -> Self {
        self.state.github = Some(signer);
        self
    }

    /// Supplies the connector reads, sharing the service handlers' audited exec handle.
    pub fn with_reach(mut self, reach: ReachReads) -> Self {
        self.state.reach = Some(reach);
        self
    }

    pub fn with_actions(mut self, actions: ActionExecutor) -> Self {
        self.state.actions = actions;
        self
    }

    /// The linked kernels whose waiting cards the page lists and to which it relays passkey answers and declines.
    pub fn with_linked_hosts(mut self, hosts: Vec<LinkedHost>) -> Self {
        self.state.github_links = Arc::new(
            crate::github_page::Links::over(hosts.clone())
                .kept_in(self.state.state_dir.join(GITHUB_LINKED_INDEX)),
        );
        self.state.linked = Arc::new(hosts);
        self
    }

    /// Keeps this host's passkey list in sync on the linked hosts that ask for it, and shows a list that changed as a card
    /// the owner approves (see `crate::peer_sync`).
    pub fn with_peer_sync(mut self, syncer: PeerSyncer) -> Self {
        self.state.peer_sync = Some(syncer);
        self
    }

    /// Lists the owner approval requests agents make with `owner_approval_request`, and approves or declines one. The same
    /// store serves the three verbs.
    pub fn with_approval_requests(mut self, requests: Arc<ApprovalRequests>) -> Self {
        self.state.requests = Some(requests);
        self
    }

    /// Replaces the enrolment log sink; tests capture only the public log message.
    pub fn with_log(mut self, log: Arc<dyn Fn(&str) + Send + Sync>) -> Self {
        self.state.log = log;
        self
    }

    /// Replaces the loopback DSH origin. `cmd_serve` passes the validated `canvasOrigin`; tests pass a fresh loopback fake.
    pub fn with_canvas_origin(mut self, origin: &str) -> Self {
        self.state.canvas = Arc::new(
            Canvas::new(self.state.origin.clone(), origin).expect("canvasOrigin is validated"),
        );
        self
    }

    /// Replaces the chat stream idle and total caps. Tests use short values; `serve` keeps the sixty-second and ten-minute
    /// caps. Call it after [`Page::with_canvas_origin`], which builds a fresh canvas state.
    pub fn with_chat_timeouts(mut self, idle: Duration, total: Duration) -> Self {
        self.state.canvas = Arc::new(
            self.state
                .canvas
                .as_ref()
                .clone()
                .with_chat_timeouts(idle, total),
        );
        self
    }

    /// The canvas state, for a sign-in test to issue a session directly.
    pub fn canvas(&self) -> &Canvas {
        &self.state.canvas
    }

    /// The router of the unix socket alone: `POST /local/setup-code`, the setup code for a terminal of the node's own
    /// user. It shares this binding's setup state, so the code it answers with is the one the page then takes. No TCP
    /// listener and no services socket may carry it: it has no bearer check and no `Origin` rule of the page's, only
    /// its own proof (see [`local_setup_code`]).
    pub fn local_router(&self) -> Router {
        Router::new()
            .route(LOCAL_SETUP_CODE_PATH, post(local_setup_code))
            .layer(DefaultBodyLimit::max(1024))
            .with_state(Arc::new(self.state.clone()))
    }

    /// Builds a router sharing this binding's setup state. Only the proxy listener trusts forwarded caller addresses.
    pub fn router(&self, trust_forwarded_for: bool) -> Router {
        let state = Arc::new(PageState {
            trust_forwarded_for,
            ..self.state.clone()
        });
        // Every page route answers with and without a trailing slash: the same handler, behind the same Origin rule.
        // A browser, a bookmark or a proxy that adds the slash reaches the page it asked for, and a POST stays a POST.
        let both =
            |router: Router<Arc<PageState>>, path: &str, route: MethodRouter<Arc<PageState>>| {
                router
                    .route(path, route.clone())
                    .route(&format!("{path}/"), route)
            };
        let mut router = Router::new();
        for (path, route) in [
            ("/approve", get(page)),
            ("/approve/plans", get(plans)),
            ("/approve/reach", get(reach)),
            ("/approve/reach/sign-in", post(reach_sign_in)),
            ("/approve/approve", post(approve)),
            ("/approve/decline", post(decline)),
            ("/approve/requests/begin", post(request_begin)),
            ("/approve/requests/approve", post(request_approve)),
            ("/approve/requests/deny", post(request_deny)),
            ("/approve/peer-keys", post(peer_keys_trust)),
            ("/approve/peer-keys/sync", post(peer_keys_sync)),
            ("/approve/setup-code", post(setup_code)),
            ("/approve/setup-code/verify", post(verify_setup_code)),
            ("/approve/register", post(register)),
            ("/approve/passkeys", get(passkeys)),
            ("/approve/passkeys/change", post(passkey_change)),
            (canvas::PAGE_PATH, get(canvas_page).post(canvas_sign_in)),
            (canvas::CSS_PATH, get(canvas_css)),
            (canvas::JS_PATH, get(canvas_js)),
            (canvas::SNAPSHOT_PATH, get(canvas_snapshot)),
            (canvas::CHAT_PATH, post(canvas_chat)),
            (canvas::CHAT_HISTORY_PATH, get(canvas_history)),
        ] {
            router = both(router, path, route);
        }
        if state.github.is_some() {
            use crate::github_page as gh;
            for (path, route) in [
                (gh::PAGE_PATH, get(github_view).post(canvas_sign_in)),
                (gh::DEVICE_PATH, post(github_device)),
                (gh::APP_PATH, post(github_app)),
                (gh::PUSH_PATH, post(github_push)),
                (gh::DISCONNECT_PATH, post(github_disconnect)),
                (gh::PREPARE_PATH, post(github_prepare)),
                (gh::CONNECTIONS_PATH, post(github_connections)),
                (gh::CREATED_PATH, get(github_created)),
                (
                    gh::INSTALLED_PATH,
                    get(github_installed).post(canvas_sign_in),
                ),
            ] {
                router = both(router, path, route);
            }
        }
        router
            .route("/approve/{*rest}", any(not_found))
            .layer(DefaultBodyLimit::max(PAGE_BODY_BYTES))
            .layer(middleware::from_fn_with_state(
                Arc::clone(&state),
                gate_rule,
            ))
            .layer(middleware::from_fn_with_state(
                Arc::clone(&state),
                origin_rule,
            ))
            .layer(middleware::from_fn(security_headers))
            .with_state(state)
    }
}

impl PageState {
    fn caller(&self, headers: &HeaderMap) -> String {
        if !self.trust_forwarded_for {
            return "direct".to_string();
        }
        headers
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| {
                value
                    .split(',')
                    .map(str::trim)
                    .rfind(|token| !token.is_empty())
            })
            .unwrap_or("proxy-unknown")
            .to_string()
    }
}

/// The page's gate, after the Origin rule and before any handler or body: while the gate gives a reason, every page route
/// answers 503 with it, the page itself included. A closed page serves no card, takes no approval and gives no setup
/// code: the node takes nothing from the owner while it is closed, and no setup code exists to be typed elsewhere.
/// It does not undo a signature: a passkey approval the owner gave at another program's copy of the page is still a
/// valid approval of the card that program chose, until its statement expires. That program can spend it once the
/// page is open again, or through the MCP approval verbs, which this gate does not cover.
async fn gate_rule(State(state): State<Arc<PageState>>, request: Request, next: Next) -> Response {
    if let Some(why) = state.gate.as_ref().and_then(|gate| gate()) {
        return page_closed(why);
    }
    next.run(request).await
}

fn page_closed(why: String) -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({ "refusal": PAGE_CLOSED, "message": why })),
    )
        .into_response()
}

/// The GitHub page's forms that a browser posts itself, as a navigation, rather than the page's script by `fetch`.
const NAVIGATION_FORMS: [&str; 5] = [
    crate::github_page::APP_PATH,
    crate::github_page::PUSH_PATH,
    crate::github_page::DEVICE_PATH,
    crate::github_page::DISCONNECT_PATH,
    crate::github_page::CONNECTIONS_PATH,
];

/// The page's Origin rule, before any body is read: a POST needs the exact configured Origin; a GET needs none or the exact
/// one. The canvas chat POST also accepts a browser's `Sec-Fetch-Site: same-origin` when no Origin is sent. A present but
/// non-text Origin is never treated as missing, and a foreign Origin is always 403.
///
/// One more POST passes, on the GitHub page's own forms ([`NAVIGATION_FORMS`]) only: `Origin: null` together with
/// `Sec-Fetch-Site: same-origin`, `Sec-Fetch-Mode: navigate` and `Sec-Fetch-Dest: document` (issue 325). Every page here
/// sends `Referrer-Policy: no-referrer`, and under it a browser sends `Origin: null` on a form post even to its own origin,
/// so the page's own forms were refused. The browser sets the Fetch Metadata headers and no page script can: a page of
/// another origin, of the same site on another port, a sandboxed frame and a `data:` or `file:` page (an opaque origin)
/// are `same-site` or `cross-site`, and a redirect through another origin makes the post `cross-site`. A form in a frame
/// that posts into its own frame is an `iframe`, not a `document`; one that posts to the top window is a `document`, but
/// its frame is `same-site` or `cross-site` all the same, and no page here can frame or be framed. A browser that sends no
/// Fetch Metadata is still refused, and told that it is too old for the page. The session cookie stays `SameSite=Strict`,
/// and a linked node's form still carries the owner's passkey approval, which that node checks.
///
/// The exception trusts every document of this origin: a form injected into one of its pages would pass, as it would
/// under `Referrer-Policy: same-origin`. No page here writes HTML it did not make (no HTML sink, and every value the
/// GitHub page shows is escaped), and the CSP lets no frame in.
async fn origin_rule(
    State(state): State<Arc<PageState>>,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let origin = headers.get(header::ORIGIN).map(|value| value.to_str().ok());
    let origin_present = origin.is_some();
    let origin_valid = origin.is_some_and(|value| value.is_some_and(|value| value == state.origin));
    let fetch = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    let same_origin_fetch = fetch("sec-fetch-site") == Some("same-origin");
    let path = request.uri().path();
    let path = path.strip_suffix('/').unwrap_or(path);
    let chat = path == canvas::CHAT_PATH;
    let page_form = state.github.is_some()
        && NAVIGATION_FORMS.contains(&path)
        && origin == Some(Some("null"))
        && same_origin_fetch
        && fetch("sec-fetch-mode") == Some("navigate")
        && fetch("sec-fetch-dest") == Some("document");
    let allowed = if request.method() == Method::POST {
        origin_valid || (chat && !origin_present && same_origin_fetch) || page_form
    } else {
        origin_valid || !origin_present
    };
    if !allowed {
        let fetch_metadata = ["sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest"]
            .iter()
            .any(|name| headers.contains_key(*name));
        return not_from_this_page(fetch_metadata);
    }
    next.run(request).await
}

/// The Origin rule's refusal: what the person does next, and nothing of the rule. A request that carries no Fetch Metadata
/// header (`fetch_metadata` false) comes from a browser too old for the page's forms, or from no browser: pressing the
/// button again would end here again, so the page says to use a current browser.
fn not_from_this_page(fetch_metadata: bool) -> Response {
    let words = if fetch_metadata {
        "This request did not come from this page. Open the page again and press the button there."
    } else {
        "This browser is too old for this page. Open the page again in a current browser and press the button there."
    };
    let mut response = (
        StatusCode::FORBIDDEN,
        format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Arca</title></head>\
             <body><p>{words}</p></body></html>"
        ),
    )
        .into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
}

/// Headers on every `/approve` response, including the existing approval page, refusals and the proxied canvas. No response,
/// including a 403 or 404, is cacheable.
async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    // A response that set its own policy keeps it: the GitHub page's one form that goes to GitHub does.
    if !headers.contains_key("content-security-policy") {
        headers.insert(
            HeaderName::from_static("content-security-policy"),
            HeaderValue::from_static(canvas::csp()),
        );
    }
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("publickey-credentials-get=(self)"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn page(State(state): State<Arc<PageState>>) -> Response {
    let ids = trusted_credential_ids(&state);
    let body = render_credentials(include_str!("approve_page.html"), &ids).replace(
        "__ARCA_SETUP_COMMAND__",
        &escape_attribute(&state.setup_command),
    );
    let mut response = body.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
}

async fn not_found() -> StatusCode {
    StatusCode::NOT_FOUND
}

/// Who acts on the GitHub page, for the signer's audit log: the passkey the session was signed in with.
fn github_caller(credential: &str) -> String {
    format!("page:{}", credential.chars().take(24).collect::<String>())
}

/// The file in the state directory where the GitHub page keeps which linked node holds which App and installation. No
/// secret is in it.
const GITHUB_LINKED_INDEX: &str = "github-linked-apps.json";

fn github_ctx<'a>(
    state: &'a PageState,
    signer: &'a crate::github_signer::Signer,
    caller: &'a str,
    here: &'a str,
    credentials: &'a [String],
) -> crate::github_page::Ctx<'a> {
    crate::github_page::Ctx {
        signer,
        origin: &state.origin,
        caller,
        here,
        links: &state.github_links,
        credentials,
    }
}

/// This node's own name on the GitHub page: the host its approval statements name.
fn github_here(state: &PageState) -> String {
    state
        .kernel
        .lock()
        .map(|kernel| kernel.host().to_string())
        .unwrap_or_default()
}

async fn github_view(
    State(state): State<Arc<PageState>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
) -> Response {
    let Some(signer) = &state.github else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let now = (state.clock)();
    let Some(credential) = state.canvas.session(&headers, now) else {
        return github_sign_in(&state);
    };
    let caller = github_caller(&credential);
    let query = crate::github_page::parse_form(uri.query().unwrap_or(""));
    let here = github_here(&state);
    let ids = trusted_credential_ids(&state);
    crate::github_page::view(&github_ctx(&state, signer, &caller, &here, &ids), &query).await
}

/// The GitHub page's passkey sign-in. Its script signs in at the address it is on and loads it again, so a return from
/// GitHub that needs the session goes on after it.
fn github_sign_in(state: &PageState) -> Response {
    let ids = trusted_credential_ids(state);
    canvas_html(
        render_credentials(canvas::SIGN_IN_PAGE, &ids)
            .replace("<title>Automagik Arca canvas</title>", "<title>Arca: GitHub runners</title>")
            .replace("<h1>Arca canvas</h1>", "<h1>GitHub runners</h1>")
            .replace(
                "<p>Sign in with the passkey you use for Arca. It views the canvas; it approves nothing.</p>",
                "<p>Sign in with the passkey you use for Arca to connect GitHub runners and see their connections.</p>",
            ),
    )
}

/// The signed-in caller and the form of a GitHub page POST; `None` when no passkey session came with it.
fn github_form(
    state: &PageState,
    headers: &HeaderMap,
    body: &Bytes,
) -> Option<(String, HashMap<String, String>)> {
    let credential = state.canvas.session(headers, (state.clock)())?;
    let text = String::from_utf8_lossy(body);
    Some((
        github_caller(&credential),
        crate::github_page::parse_form(&text),
    ))
}

/// The answer to a GitHub page POST that came without a passkey session.
fn github_signed_out() -> Response {
    (
        StatusCode::FORBIDDEN,
        "Sign in on the GitHub page with your passkey first.",
    )
        .into_response()
}

async fn github_device(
    State(state): State<Arc<PageState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(signer) = &state.github else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match github_form(&state, &headers, &body) {
        Some((caller, form)) => {
            let here = github_here(&state);
            let ids = trusted_credential_ids(&state);
            crate::github_page::device(&github_ctx(&state, signer, &caller, &here, &ids), &form)
                .await
        }
        None => github_signed_out(),
    }
}

async fn github_app(
    State(state): State<Arc<PageState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(signer) = &state.github else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match github_form(&state, &headers, &body) {
        Some((caller, form)) => {
            let here = github_here(&state);
            let ids = trusted_credential_ids(&state);
            crate::github_page::app_start(&github_ctx(&state, signer, &caller, &here, &ids), &form)
                .await
        }
        None => github_signed_out(),
    }
}

async fn github_push(
    State(state): State<Arc<PageState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(signer) = &state.github else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match github_form(&state, &headers, &body) {
        Some((caller, form)) => {
            let here = github_here(&state);
            let ids = trusted_credential_ids(&state);
            crate::github_page::push(&github_ctx(&state, signer, &caller, &here, &ids), &form)
        }
        None => github_signed_out(),
    }
}

async fn github_disconnect(
    State(state): State<Arc<PageState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(signer) = &state.github else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match github_form(&state, &headers, &body) {
        Some((caller, form)) => {
            let here = github_here(&state);
            let ids = trusted_credential_ids(&state);
            crate::github_page::disconnect(&github_ctx(&state, signer, &caller, &here, &ids), &form)
                .await
        }
        None => github_signed_out(),
    }
}

async fn github_prepare(
    State(state): State<Arc<PageState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(signer) = &state.github else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match github_form(&state, &headers, &body) {
        Some((caller, form)) => {
            let here = github_here(&state);
            let ids = trusted_credential_ids(&state);
            crate::github_page::prepare(&github_ctx(&state, signer, &caller, &here, &ids), &form)
                .await
        }
        None => github_signed_out(),
    }
}

async fn github_connections(
    State(state): State<Arc<PageState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(signer) = &state.github else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match github_form(&state, &headers, &body) {
        Some((caller, form)) => {
            let here = github_here(&state);
            let ids = trusted_credential_ids(&state);
            crate::github_page::connections(
                &github_ctx(&state, signer, &caller, &here, &ids),
                &form,
            )
            .await
        }
        None => github_signed_out(),
    }
}

async fn github_created(State(state): State<Arc<PageState>>, uri: axum::http::Uri) -> Response {
    let Some(signer) = &state.github else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let query = crate::github_page::parse_form(uri.query().unwrap_or(""));
    let here = github_here(&state);
    let ids = trusted_credential_ids(&state);
    crate::github_page::created(&github_ctx(&state, signer, "github", &here, &ids), &query).await
}

/// GitHub's return after Install. A return of a live flow this page began acts on its own; any other (a change of
/// repositories, an install finished after the hour, or anyone at all) acts only for the owner's signed-in session, and
/// without one the GitHub page's sign-in comes first and the return goes on after it.
async fn github_installed(
    State(state): State<Arc<PageState>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
) -> Response {
    let Some(signer) = &state.github else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let query = crate::github_page::parse_form(uri.query().unwrap_or(""));
    let here = github_here(&state);
    let ids = trusted_credential_ids(&state);
    let credential = state.canvas.session(&headers, (state.clock)());
    let caller = credential
        .as_deref()
        .map_or_else(|| "github".to_string(), github_caller);
    let ctx = github_ctx(&state, signer, &caller, &here, &ids);
    if credential.is_none() && !crate::github_page::live_return(&ctx, &query) {
        return github_sign_in(&state);
    }
    crate::github_page::installed(&ctx, &query, credential.is_some()).await
}

async fn canvas_page(State(state): State<Arc<PageState>>, headers: HeaderMap) -> Response {
    let now = (state.clock)();
    if state.canvas.session(&headers, now).is_some() {
        return canvas_html(canvas::CANVAS_PAGE);
    }
    let ids = trusted_credential_ids(&state);
    canvas_html(render_credentials(canvas::SIGN_IN_PAGE, &ids))
}

async fn canvas_sign_in(State(state): State<Arc<PageState>>, body: Bytes) -> Response {
    let now = (state.clock)();
    let value: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(value) => value,
            Err(_) => return canvas_failure(&state, StatusCode::BAD_REQUEST, "request"),
        }
    };
    let Some(object) = value.as_object() else {
        return canvas_failure(&state, StatusCode::BAD_REQUEST, "request");
    };
    if object.is_empty() {
        let Some(statement) = state.canvas.issue_challenge(now) else {
            return canvas_json(
                StatusCode::TOO_MANY_REQUESTS,
                rate_body("Too many sign-in challenges", None),
            );
        };
        return canvas_json(StatusCode::OK, json!({ "statement": statement }));
    }
    let Some(statement) = object.get("statement").and_then(Value::as_str) else {
        return canvas_failure(&state, StatusCode::BAD_REQUEST, "request");
    };
    let Some(proof) = object.get("proof") else {
        return canvas_failure(&state, StatusCode::BAD_REQUEST, "request");
    };
    let Some(parsed) = state.canvas.parse_statement(statement, now) else {
        return canvas_failure(&state, StatusCode::FORBIDDEN, "statement");
    };
    // Required order: spend the exact live challenge before any signature work. A missing challenge costs this map lookup and
    // no verify at all.
    if !state.canvas.spend_challenge(&parsed, statement, now) {
        return canvas_failure(&state, StatusCode::FORBIDDEN, "challenge");
    }
    let Some(proof_bytes) = canonical_json(proof).ok() else {
        return canvas_failure(&state, StatusCode::FORBIDDEN, "proof");
    };
    let (verified, known) = match state.kernel.lock() {
        Ok(kernel) => (
            kernel.verify_passkey(ARCA_NAMESPACE, statement.as_bytes(), proof_bytes.as_bytes()),
            credential_known(&kernel, proof),
        ),
        Err(_) => return canvas_failure(&state, StatusCode::INTERNAL_SERVER_ERROR, "verify"),
    };
    let credential = match verified {
        Ok(credential) => credential,
        Err(refusal) => {
            let class = format!(
                "{} (credential {})",
                crate::handlers::refusal_code(&refusal),
                if known { "known" } else { "unknown" }
            );
            return canvas_failure(&state, StatusCode::FORBIDDEN, &class);
        }
    };
    let Some(cookie) = state.canvas.issue_session(&credential, now) else {
        return canvas_failure(&state, StatusCode::INTERNAL_SERVER_ERROR, "session");
    };
    let mut response = canvas_json(StatusCode::OK, json!({ "signedIn": true }));
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).expect("the canvas cookie is a header value"),
    );
    response
}

async fn canvas_css(State(state): State<Arc<PageState>>, headers: HeaderMap) -> Response {
    canvas_asset(
        &state,
        &headers,
        canvas::DSH_CSS_PATH,
        "text/css; charset=utf-8",
    )
    .await
}

async fn canvas_js(State(state): State<Arc<PageState>>, headers: HeaderMap) -> Response {
    canvas_asset(
        &state,
        &headers,
        canvas::DSH_JS_PATH,
        "text/javascript; charset=utf-8",
    )
    .await
}

async fn canvas_snapshot(State(state): State<Arc<PageState>>, headers: HeaderMap) -> Response {
    canvas_asset(
        &state,
        &headers,
        canvas::DSH_SNAPSHOT_PATH,
        "application/json; charset=utf-8",
    )
    .await
}

async fn canvas_history(State(state): State<Arc<PageState>>, headers: HeaderMap) -> Response {
    canvas_asset(
        &state,
        &headers,
        canvas::DSH_CHAT_HISTORY_PATH,
        "application/json; charset=utf-8",
    )
    .await
}

/// One chat turn. The session is checked before the body is read, and the Origin, media type, size, JSON and concurrency
/// checks all run before the upstream connect, so a refused turn is never billed to the canvas model. The answer is relayed
/// as a stream; the kernel keeps no write.
async fn canvas_chat(
    State(state): State<Arc<PageState>>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    let now = (state.clock)();
    if state.canvas.session(&headers, now).is_none() {
        return chat_refusal(StatusCode::UNAUTHORIZED);
    }
    if !is_json_content_type(&headers) {
        return chat_refusal(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let body = match to_bytes(request.into_body(), canvas::CHAT_BODY_MAX).await {
        Ok(body) => body,
        Err(_) => return chat_refusal(StatusCode::PAYLOAD_TOO_LARGE),
    };
    if serde_json::from_slice::<Value>(&body).is_err() {
        return chat_refusal(StatusCode::BAD_REQUEST);
    }
    let Ok(slot) = state.chat_slots.clone().try_acquire_owned() else {
        return chat_refusal(StatusCode::TOO_MANY_REQUESTS);
    };
    let Some(chat) = state.canvas.chat(&body).await else {
        return chat_refusal(StatusCode::BAD_GATEWAY);
    };
    let content_type = HeaderValue::from_str(&chat.content_type)
        .unwrap_or_else(|_| HeaderValue::from_static("text/event-stream"));
    // The permit lives inside the body stream, so a stalled stream keeps its chat slot until the client is gone.
    let body = ReceiverStream::new(chat.body).map(move |chunk| {
        let _held = &slot;
        chunk
    });
    let mut response = Response::new(Body::from_stream(body));
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, content_type);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    // Ask a buffering reverse proxy to pass each event through instead of holding the stream.
    response.headers_mut().insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    response
}

/// A JSON media type with optional parameters, and nothing else. The body is parsed separately, so `text/plain` JSON is
/// refused rather than forwarded.
fn is_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
}

/// A chat refusal carries no upstream bytes and is never cached.
fn chat_refusal(status: StatusCode) -> Response {
    let mut response = status.into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn canvas_asset(
    state: &PageState,
    headers: &HeaderMap,
    path: &str,
    content_type: &'static str,
) -> Response {
    let now = (state.clock)();
    if state.canvas.session(headers, now).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match state.canvas.proxy(path).await {
        Some(body) => {
            let mut response = (StatusCode::OK, body).into_response();
            response
                .headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        None => canvas_error(),
    }
}

fn canvas_html(body: impl Into<String>) -> Response {
    let mut response = body.into().into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn canvas_json(status: StatusCode, body: Value) -> Response {
    let mut response = (status, Json(body)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn canvas_failure(state: &PageState, status: StatusCode, class: &str) -> Response {
    // Only the class: never the statement, proof, challenge, credential id, key material or verifier's message.
    (state.log)(&format!("arca: canvas sign-in failed: {class}"));
    canvas_json(status, json!({ "message": "Sign-in failed" }))
}

fn trusted_credential_ids(state: &PageState) -> Vec<String> {
    let Ok(kernel) = state.kernel.lock() else {
        return Vec::new();
    };
    kernel
        .owner_passkey_lines()
        .iter()
        .map(|line| URL_SAFE_NO_PAD.encode(&line.credential_id))
        .collect()
}

/// `text` as the value of a double-quoted HTML attribute.
fn escape_attribute(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn render_credentials(html: &str, ids: &[String]) -> String {
    let json = serde_json::to_string(ids).expect("credential ids serialize");
    let escaped = json
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    html.replace("__ARCA_CREDENTIAL_IDS__", &escaped)
}

fn credential_known(kernel: &Kernel, proof: &Value) -> bool {
    let Some(encoded) = proof.get("credentialId").and_then(Value::as_str) else {
        return false;
    };
    let Ok(credential) = URL_SAFE_NO_PAD.decode(encoded) else {
        return false;
    };
    kernel
        .owner_passkey_lines()
        .iter()
        .any(|line| line.credential_id == credential)
}

fn canvas_error() -> Response {
    let mut response = (StatusCode::BAD_GATEWAY, canvas::ERROR_PAGE).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn plans(State(state): State<Arc<PageState>>) -> Response {
    let now = (state.clock)();
    let mut body = {
        let kernel = match state.kernel.lock() {
            Ok(kernel) => kernel,
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
        match list_plans(&kernel, now, true) {
            Ok(mut body) => {
                body["passkeysTrusted"] = json!(kernel.owner_passkey_count());
                if let Some(requests) = &state.requests {
                    match requests.list(&kernel, now) {
                        Ok(listed) => body["approvalRequests"] = json!(listed),
                        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    }
                    body["approvalPasskeys"] = passkey_summary(&kernel, &state.rp_id);
                }
                body
            }
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    };
    if let Some(syncer) = &state.peer_sync {
        body["peerKeys"] = peer_cards(syncer);
    }
    if state.linked.is_empty() {
        return Json(body).into_response();
    }
    let linked = Arc::clone(&state.linked);
    let Ok(listed) = tokio::task::spawn_blocking(move || linked_cards(&linked, now)).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if let Ok(mut waits) = state.linked_waits.lock() {
        keep_waits(&mut waits, &listed.plans, &listed.hosts);
    }
    if let Some(plans) = body["plans"].as_array_mut() {
        plans.extend(listed.plans);
    }
    if let Some(requests) = body["approvalRequests"].as_array_mut() {
        requests.extend(listed.requests);
    } else {
        body["approvalRequests"] = json!(listed.requests);
    }
    body["linkedHosts"] = json!(listed.hosts);
    Json(body).into_response()
}

/// Records how long an approval of each listed linked action may wait (`host\nid`). A host read just now replaces its
/// waits; one that could not be read keeps the waits it was last listed with.
fn keep_waits(waits: &mut HashMap<String, Duration>, rows: &[Value], hosts: &[Value]) {
    let read: HashSet<&str> = hosts
        .iter()
        .filter(|host| host["read"] == json!(true))
        .filter_map(|host| host["name"].as_str())
        .collect();
    waits.retain(|key, _| {
        key.split_once('\n')
            .is_some_and(|(host, _)| !read.contains(host))
    });
    for row in rows.iter().filter(|row| row["kind"] == json!("action")) {
        if let (Some(host), Some(id), Some(action)) = (
            row["linkedHost"].as_str(),
            row["id"].as_str(),
            row["action"].as_str(),
        ) {
            waits.insert(
                format!("{host}\n{id}"),
                linked::approval_wait(action, &row["args"]),
            );
        }
    }
}

/// Where a linked approval of `id` goes on `host`, and how long it waits: an action to `action_approve`, as long as the
/// card was listed to take; a delete plan's digest to `approval_submit`. `None` for any other id.
fn relay_route(
    waits: &HashMap<String, Duration>,
    host: &str,
    id: &str,
) -> Option<(&'static str, Duration)> {
    if id.starts_with("act-") {
        let wait = waits
            .get(&format!("{host}\n{id}"))
            .copied()
            .unwrap_or(linked::APPROVAL_TIMEOUT);
        Some(("action_approve", wait))
    } else if is_plan_digest(id) {
        Some(("approval_submit", linked::APPROVAL_TIMEOUT))
    } else {
        None
    }
}

/// The changed passkey lists waiting for the owner, one card per linked host: the host, the statement it issued, how many
/// passkeys the new list holds, and the card's words. No line is listed.
fn peer_cards(syncer: &PeerSyncer) -> Value {
    let cards: Vec<Value> = syncer
        .pending()
        .into_iter()
        .map(|(host, pending)| {
            let expires = serde_json::from_str::<Value>(&pending.statement)
                .ok()
                .and_then(|statement| statement["expiresAt"].as_str().map(str::to_string));
            json!({
                "linkedHost": host,
                "title": format!("Trust your new passkey list on {host}"),
                "keys": pending.keys,
                "statement": pending.statement,
                "expiresAt": expires,
            })
        })
        .collect();
    json!(cards)
}

/// Connector state is a separate read: the waiting cards and their challenges are untouched.
async fn reach(State(state): State<Arc<PageState>>) -> Response {
    let Some(reads) = state.reach.clone() else {
        return canvas_json(StatusCode::OK, json!({"connectors":[]}));
    };
    match tokio::task::spawn_blocking(move || {
        // Keep the lock through the read: concurrent GETs share its result, as peer-key sync does.
        let mut last = state
            .reach_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(snapshot) = last.as_ref()
            && (state.clock)().saturating_sub(snapshot.at) < REACH_READ_WINDOW_MS
        {
            return snapshot.rows.clone();
        }
        let rows = (reads.rows)().map(|rows| {
            rows.into_iter()
                .map(|row| {
                    // Cache only the fields the open page displays, including for future row additions.
                    Value::Object(
                        ["name", "kind", "state", "tailnetName"]
                            .into_iter()
                            .filter_map(|key| {
                                row.get(key).map(|value| (key.to_string(), value.clone()))
                            })
                            .collect(),
                    )
                })
                .collect()
        });
        *last = Some(ReachSnapshot {
            at: (state.clock)(),
            rows: rows.clone(),
        });
        rows
    })
    .await
    {
        Ok(Ok(rows)) => canvas_json(StatusCode::OK, json!({"connectors":rows})),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn reach_sign_in(State(state): State<Arc<PageState>>, body: Bytes) -> Response {
    let Ok(args) = serde_json::from_slice::<Value>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(name) = args["name"]
        .as_str()
        .filter(|name| crate::service::service_name_ok(name))
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let name = name.to_string();
    let Some(reads) = state.reach.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let result = tokio::task::spawn_blocking(move || -> Result<Value, Box<Response>> {
        let now = (state.clock)();
        // A begin holds no secret and persists nothing. The verifier binds host, action, target, args and expiry.
        if args.get("proof").is_none() && args.get("statement").is_none() {
            let nonce = fresh_nonce().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())?;
            let kernel = state.kernel.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())?;
            let statement = canonical_json(&json!({
                "host":kernel.host(), "action":ArcaAction::ReachSignIn.as_str(), "target":name,
                "paramsDigest":arca_kernel::canon::params_digest(&json!({})).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())?,
                "issuedAt":crate::handlers::iso_utc(now),
                "expiresAt":crate::handlers::iso_utc(now.saturating_add(arca_approval::TTL_MAX_MS.min(240_000))),
                "nonce":nonce,
            })).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())?;
            return Ok(json!({"statement":statement, "nonce":nonce}));
        }
        let statement = args["statement"].as_str().ok_or_else(|| change_refused(arca_approval::ApprovalRefusal::NoVerifier))?;
        let proof = args.get("proof").and_then(|proof| canonical_json(proof).ok())
            .filter(|proof| arca_approval::parse_proof(proof.as_bytes()).is_ok())
            .ok_or_else(|| change_refused(arca_approval::ApprovalRefusal::NoVerifier))?;
        let approval = format!("{}.{}", STANDARD.encode(statement), STANDARD.encode(proof));
        state.kernel.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())?
            .check_approval(ArcaAction::ReachSignIn, &name, &json!({}), &approval, now)
            .map_err(change_refused)?;
        match (reads.sign_in)(&name) {
            Ok(Some(url)) => {
                // Clear after any in-flight row read finishes, so it cannot put stale rows back after this proof.
                *state.reach_cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                Ok(json!({"signInUrl":url}))
            },
            Ok(None) => Err(Box::new(canvas_json(StatusCode::CONFLICT, json!({"refusal":"not_waiting", "message":"This connector is not waiting for sign-in."})))),
            Err(_) => Err(Box::new(canvas_json(StatusCode::NOT_FOUND, json!({"refusal":"not_found", "message":"Tailscale connector not found."})))),
        }
    }).await;
    match result {
        Ok(Ok(body)) => canvas_json(StatusCode::OK, body),
        Ok(Err(response)) => *response,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// `POST /approve/peer-keys/sync`: syncs this host's passkey list with every linked host now (at most once per thirty
/// seconds), and answers with the cards still waiting.
async fn peer_keys_sync(State(state): State<Arc<PageState>>) -> Response {
    let Some(syncer) = state.peer_sync.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(outcomes) = tokio::task::spawn_blocking(move || {
        let outcomes = syncer.sync_on_demand();
        (outcomes, peer_cards(&syncer))
    })
    .await
    else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let (outcomes, cards) = outcomes;
    let hosts: Vec<Value> = outcomes
        .into_iter()
        .map(|(name, outcome)| match outcome {
            crate::peer_sync::SyncOutcome::NotAsked => {
                json!({ "name": name, "status": "not_asked" })
            }
            crate::peer_sync::SyncOutcome::Synced(status) => {
                json!({ "name": name, "status": status })
            }
            crate::peer_sync::SyncOutcome::Failed(why) => {
                json!({ "name": name, "status": "failed", "reason": why })
            }
        })
        .collect();
    Json(json!({ "hosts": hosts, "peerKeys": cards })).into_response()
}

/// `POST /approve/peer-keys` `{host, statement, proof}`: relays this host's passkey list to `host` with the owner's passkey
/// proof over the statement that host issued, and answers with what the host said. The page never checks the proof itself.
async fn peer_keys_trust(State(state): State<Arc<PageState>>, body: Bytes) -> Response {
    let Some(syncer) = state.peer_sync.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(args) = serde_json::from_slice::<Value>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let host = match linked_host(&state, &args) {
        Ok(Some(host)) => host,
        Ok(None) => return StatusCode::BAD_REQUEST.into_response(),
        Err(refusal) => return refusal.into_response(),
    };
    let (Some(statement), Some(proof)) = (
        args.get("statement")
            .and_then(Value::as_str)
            .map(str::to_string),
        args.get("proof"),
    ) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let proof = match proof {
        Value::String(text) => text.clone(),
        Value::Object(_) => match canonical_json(proof) {
            Ok(text) => text,
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        },
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    let name = host.name.clone();
    let outcome =
        tokio::task::spawn_blocking(move || syncer.submit(&host, &statement, &proof)).await;
    match outcome {
        Ok(Ok(mut value)) => {
            value["host"] = json!(name);
            Json(value).into_response()
        }
        Ok(Err(error)) => relay_error_response(&name, "peer_keys_sync", error),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Default)]
struct LinkedCards {
    plans: Vec<Value>,
    requests: Vec<Value>,
    hosts: Vec<Value>,
}

/// The waiting action proposals and delete plans of every linked kernel, each with `linkedHost` naming it and a fresh
/// statement that names the host the linked kernel says its statements carry, and one `{name, read}` per linked kernel. A
/// kernel that does not answer adds no row. A delete plan is approved there with `approval_submit`: when the token this
/// page holds for that kernel does not admit it, the plan's row says so in `relayNote`, with what the owner changes.
/// Request cards get their statement on Approve, from their own kernel.
fn linked_cards(linked: &[LinkedHost], now: u64) -> LinkedCards {
    let mut cards = LinkedCards::default();
    for host in linked {
        let listed = linked::call(host, "plan_list", json!({}));
        cards
            .hosts
            .push(json!({ "name": host.name, "read": listed.is_ok() }));
        if let Ok(requests) = linked::call(host, "owner_approval_list", json!({})) {
            cards.requests.extend(
                requests["requests"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|row| row["state"] == "pending")
                    .cloned()
                    .map(|mut row| {
                        row["linkedHost"] = json!(host.name);
                        row
                    }),
            );
        }
        let Ok(listed) = listed else {
            continue;
        };
        let mut deletes = Vec::new();
        for row in listed["plans"].as_array().into_iter().flatten() {
            let Ok(nonce) = fresh_nonce() else {
                continue;
            };
            if row["kind"] != json!("action") {
                if let Some(row) = linked_delete_row(row, now, &nonce) {
                    deletes.push(row);
                }
                continue;
            }
            if let Some(row) = linked_action_row(row, &host.name, now, &nonce) {
                cards.plans.push(row);
            }
        }
        if deletes.is_empty() {
            continue;
        }
        // Read only when there is a delete plan to approve: the relay token is often minted for the action verbs alone.
        let note = match linked::admits(host, "approval_submit") {
            Some(false) => Some(token_words(&host.name, "approval_submit")),
            _ => None,
        };
        for mut row in deletes {
            row["linkedHost"] = json!(host.name);
            if let Some(note) = &note {
                row["relayNote"] = json!(note);
            }
            cards.plans.push(row);
        }
    }
    cards
}

/// A linked kernel's action row as the page lists it: the row, `linkedHost` naming the kernel `host`, and a fresh statement
/// minted here with `nonce` for the host the row names. A row whose statement this page cannot build (an action this build
/// does not know, or a card it cannot name) is listed as `unsupported`, with no statement, so the owner sees it and is told
/// where it can be approved; it is never left out. `None` only for a row with no id to show.
fn linked_action_row(row: &Value, host: &str, now: u64, nonce: &str) -> Option<Value> {
    row["id"].as_str()?;
    let statement = (|| {
        let (Some(target), Some(id), Some(action), Some(digest)) = (
            row["host"].as_str(),
            row["id"].as_str(),
            row["action"].as_str(),
            row["argsDigest"].as_str(),
        ) else {
            return None;
        };
        let card = crate::action_proposal::statement_target(id, action, row["card"].as_str())?;
        action_statement(target, &card, action, digest, now, nonce).ok()
    })();
    let mut row = row.clone();
    row["linkedHost"] = json!(host);
    match statement {
        Some(statement) => row["statement"] = json!(statement),
        None => {
            if let Some(object) = row.as_object_mut() {
                object.remove("statement");
            }
            row["unsupported"] = json!(true);
        }
    }
    Some(row)
}

/// A linked kernel's delete plan as the page lists it: its row with a fresh statement minted here, for the host its own
/// statement names. `None` for a row that is not a delete plan, or one whose statement names no host.
fn linked_delete_row(row: &Value, now: u64, nonce: &str) -> Option<Value> {
    let plan = row["plan"].as_str().filter(|plan| is_plan_digest(plan))?;
    let target = serde_json::from_str::<Value>(row["statement"].as_str()?)
        .ok()?
        .get("host")?
        .as_str()?
        .to_string();
    let statement = plan_statement(&target, plan, now, nonce).ok()?;
    let mut row = row.clone();
    row["statement"] = json!(statement);
    Some(row)
}

/// A delete plan's id: 64 lowercase hexadecimal digits.
fn is_plan_digest(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

/// What the owner reads when the token this page holds for linked host `name` does not admit `verb` there: what to change.
fn token_words(name: &str, verb: &str) -> String {
    format!(
        "{name} does not accept this page's token for {verb}. On {name}, mint the token this page holds for it again with \
         scope doctor and {verb} on its list of tools (beside plan_list, action_approve and plan_decline), and put it in \
         the token file approval.linkedHosts names for {name}."
    )
}

/// The linked host a request names, when it names one. `Ok(None)` is this page's own kernel; a name the page does not
/// list is refused with [`NOT_LINKED`].
fn linked_host(state: &PageState, args: &Value) -> Result<Option<LinkedHost>, HostRefusal> {
    match args.get("host") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(name)) => state
            .linked
            .iter()
            .find(|host| host.name == *name)
            .cloned()
            .map(Some)
            .ok_or(HostRefusal::NotLinked),
        Some(_) => Err(HostRefusal::NotAName),
    }
}

/// Why a page POST's `host` is refused before anything is relayed.
enum HostRefusal {
    /// The page does not list this host.
    NotLinked,
    /// `host` is not a string.
    NotAName,
}

impl IntoResponse for HostRefusal {
    fn into_response(self) -> Response {
        match self {
            Self::NotLinked => refused("NotLinked", NOT_LINKED),
            Self::NotAName => StatusCode::BAD_REQUEST.into_response(),
        }
    }
}

/// Relays one call to a linked kernel, waiting up to `wait`, and returns what it said: its result with `host` added, or
/// why it did not answer one.
async fn relay(
    host: LinkedHost,
    verb: &'static str,
    arguments: Value,
    wait: Duration,
) -> Result<Value, RelayError> {
    let name = host.name.clone();
    let outcome =
        tokio::task::spawn_blocking(move || linked::call_within(&host, verb, arguments, wait))
            .await;
    match outcome {
        Ok(Ok(mut value)) => {
            if let Some(object) = value.as_object_mut() {
                object.remove("truncated");
            }
            value["host"] = json!(name);
            Ok(value)
        }
        Ok(Err(error)) => Err(error),
        Err(_) => Err(RelayError::Unreachable),
    }
}

/// A relayed call's answer as the page sends it, and its log outcome.
fn relay_answer(name: &str, verb: &str, answer: Result<Value, RelayError>) -> (Outcome, Response) {
    match answer {
        Ok(value) => (Outcome::Approved, Json(value).into_response()),
        Err(error) => {
            let outcome = match &error {
                RelayError::Refused { code, message } => refusal_outcome(code, message),
                RelayError::Failed(message) => refusal_outcome("Failed", message),
                RelayError::Token => Outcome::Refused("LinkToken".to_string()),
                RelayError::Unreachable => Outcome::Unreachable,
            };
            (outcome, relay_error_response(name, verb, error))
        }
    }
}

/// A relayed call's failure as the page answers it: the linked kernel's exact refusal, or a plain reason when it could not
/// be asked. A token the linked kernel does not take for `verb` is told with what the owner changes.
fn relay_error_response(name: &str, verb: &str, error: RelayError) -> Response {
    match error {
        RelayError::Refused { code, message } => refused(&code, &message),
        RelayError::Failed(message) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "refusal": "Failed", "message": message })),
        )
            .into_response(),
        RelayError::Token => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "refusal": "LinkToken",
                "message": token_words(name, verb),
            })),
        )
            .into_response(),
        RelayError::Unreachable => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "refusal": "Unreachable",
                "message": format!("{name} could not be reached just now"),
            })),
        )
            .into_response(),
    }
}

/// What became of one approval or decline from the page, for its log line.
enum Outcome {
    Approved,
    /// The approval was accepted and spent, and the action then failed with this code.
    ApprovedThenFailed(String),
    Declined,
    Refused(String),
    Unreachable,
}

/// A refusal's outcome: an approval that was accepted and whose action then failed says so, not `refused`. Only the
/// message's opening words are read; the message never reaches the log.
fn refusal_outcome(code: &str, message: &str) -> Outcome {
    if message.starts_with(crate::handlers::APPROVED_BUT_FAILED) {
        Outcome::ApprovedThenFailed(code.to_string())
    } else {
        Outcome::Refused(code.to_string())
    }
}

/// The one log line of an approval or decline from the page: the id, the host and the outcome code. Never the statement,
/// the proof or a message; an id of any other shape is written as `-`.
fn log_outcome(state: &PageState, id: &str, host: &str, outcome: &Outcome) {
    write_outcome(&state.log, id, host, outcome);
}

/// [`log_outcome`] to the log `log`.
fn write_outcome(log: &Arc<dyn Fn(&str) + Send + Sync>, id: &str, host: &str, outcome: &Outcome) {
    let shaped = |text: &str| {
        !text.is_empty()
            && text.len() <= 80
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    };
    let id = if shaped(id) { id } else { "-" };
    let host = if shaped(host) { host } else { "-" };
    let said = match outcome {
        Outcome::Approved => "approved".to_string(),
        Outcome::ApprovedThenFailed(code) if shaped(code) => {
            format!("approved, then failed {code}")
        }
        Outcome::ApprovedThenFailed(_) => "approved, then failed -".to_string(),
        Outcome::Declined => "declined".to_string(),
        Outcome::Refused(code) if shaped(code) => format!("refused {code}"),
        Outcome::Refused(_) => "refused -".to_string(),
        Outcome::Unreachable => "unreachable".to_string(),
    };
    log(&format!("arca: approval of {id} on {host}: {said}"));
}

/// A local call's failure as its log outcome.
fn call_outcome(error: &CallError) -> Outcome {
    match error {
        CallError::Refused { code, message }
        | CallError::UntrustedRefused { code, message }
        | CallError::RefusedWith { code, message, .. } => refusal_outcome(code, message),
        CallError::Invalid(message) => refusal_outcome("Invalid", message),
        _ => Outcome::Refused("Internal".to_string()),
    }
}

/// The host name this page's own kernel puts in its statements, for a log line.
fn own_host(state: &PageState) -> String {
    state
        .kernel
        .lock()
        .map(|kernel| kernel.host().to_string())
        .unwrap_or_default()
}

fn refused(code: &str, message: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({ "refusal": code, "message": message })),
    )
        .into_response()
}

/// The plan or proposal id a page POST names.
fn plan_id(args: &Value) -> Option<&str> {
    args.get("plan")
        .or_else(|| args.get("id"))
        .and_then(Value::as_str)
}

async fn approve(State(state): State<Arc<PageState>>, body: Bytes) -> Response {
    let Ok(args) = serde_json::from_slice::<Value>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let now = (state.clock)();
    let id = plan_id(&args).unwrap_or_default().to_string();
    let action = id.starts_with("act-");
    match linked_host(&state, &args) {
        Err(refusal) => return refusal.into_response(),
        Ok(Some(host)) => {
            // Another host's approval is never checked here: its bytes go to that kernel's own verifier. An action goes to
            // its `action_approve`, waiting as long as the action can run; a delete plan to its `approval_submit`.
            let Some(approval) = args.get("approval").and_then(Value::as_str) else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            let route = state
                .linked_waits
                .lock()
                .ok()
                .and_then(|waits| relay_route(&waits, &host.name, &id));
            let Some((verb, wait)) = route else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            let name = host.name.clone();
            let answer = relay(
                host,
                verb,
                json!({ "plan": id, "approval": approval }),
                wait,
            )
            .await;
            let (outcome, response) = relay_answer(&name, verb, answer);
            log_outcome(&state, &id, &name, &outcome);
            return response;
        }
        Ok(None) => {}
    }
    let here = own_host(&state);
    let outcome = if action {
        let kernel = Arc::clone(&state.kernel);
        let actions = state.actions.clone();
        match tokio::task::spawn_blocking(move || {
            run_approved_action(&kernel, &actions, &args, now)
        })
        .await
        {
            Ok(outcome) => outcome,
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    } else {
        let mut kernel = match state.kernel.lock() {
            Ok(kernel) => kernel,
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
        approve_plan(&mut kernel, &args, now)
    };
    match outcome {
        Ok(result) => {
            log_outcome(&state, &id, &here, &Outcome::Approved);
            Json(result).into_response()
        }
        Err(error) => {
            log_outcome(&state, &id, &here, &call_outcome(&error));
            call_error_response(error)
        }
    }
}

async fn decline(State(state): State<Arc<PageState>>, body: Bytes) -> Response {
    let Ok(args) = serde_json::from_slice::<Value>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let action = plan_id(&args).is_some_and(|id| id.starts_with("act-"));
    if !action {
        return call_error_response(CallError::Refused {
            code: "DoctorRequired".to_string(),
            message: "the page declines only action proposals; a delete plan needs the doctor-scope plan_decline"
                .to_string(),
        });
    }
    let id = plan_id(&args).unwrap_or_default().to_string();
    match linked_host(&state, &args) {
        Err(refusal) => return refusal.into_response(),
        Ok(Some(host)) => {
            let name = host.name.clone();
            let answer = relay(
                host,
                "plan_decline",
                json!({ "plan": id }),
                linked::timeout_for("plan_decline"),
            )
            .await;
            let (outcome, response) = relay_answer(&name, "plan_decline", answer);
            let outcome = match outcome {
                Outcome::Approved => Outcome::Declined,
                other => other,
            };
            log_outcome(&state, &id, &name, &outcome);
            return response;
        }
        Ok(None) => {}
    }
    let here = own_host(&state);
    let mut kernel = match state.kernel.lock() {
        Ok(kernel) => kernel,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let outcome = decline_plan(&mut kernel, &args);
    drop(kernel);
    match outcome {
        Ok(result) => {
            log_outcome(&state, &id, &here, &Outcome::Declined);
            Json(result).into_response()
        }
        Err(error) => {
            log_outcome(&state, &id, &here, &call_outcome(&error));
            call_error_response(error)
        }
    }
}

/// Which step of an owner approval request a page POST takes.
#[derive(Clone, Copy)]
enum RequestStep {
    Begin,
    Approve,
    Deny,
}

impl RequestStep {
    fn relay_verb(self) -> &'static str {
        match self {
            Self::Begin => "owner_approval_begin",
            Self::Approve => "owner_approval_approve",
            Self::Deny => "owner_approval_deny",
        }
    }
}

async fn request_begin(
    State(state): State<Arc<PageState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    request_step(state, &headers, body, RequestStep::Begin).await
}

async fn request_approve(
    State(state): State<Arc<PageState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    request_step(state, &headers, body, RequestStep::Approve).await
}

async fn request_deny(
    State(state): State<Arc<PageState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    request_step(state, &headers, body, RequestStep::Deny).await
}

/// One step of an owner approval request: `{id}` to begin or deny, `{id, statement, proof}` to approve, as
/// `application/json`. An optional `host` sends the step to that linked kernel. A linked begin also takes the displayed card.
async fn request_step(
    state: Arc<PageState>,
    headers: &HeaderMap,
    body: Bytes,
    step: RequestStep,
) -> Response {
    if state.requests.is_none() && state.linked.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    // As droidd's: a step is a JSON body, so a form or a text/plain post (which a page elsewhere could send) is refused.
    if !is_json_content_type(headers) {
        return page_refusal(PageRefusal {
            status: 415,
            code: "invalid",
            message: "the body must be sent as application/json".to_string(),
            extra: serde_json::Map::new(),
        });
    }
    let invalid = || {
        page_refusal(PageRefusal {
            status: 400,
            code: "invalid",
            message: "the body must be a JSON object naming the request's id".to_string(),
            extra: serde_json::Map::new(),
        })
    };
    let mut args: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(value) => value,
            Err(_) => return invalid(),
        }
    };
    let Some(id) = args.get("id").and_then(Value::as_str).map(str::to_string) else {
        return invalid();
    };
    match linked_host(&state, &args) {
        Err(refusal) => return refusal.into_response(),
        Ok(Some(host)) => {
            if matches!(step, RequestStep::Begin) {
                return relay_request_begin(&state, host, &id, &args["card"]).await;
            }
            let name = host.name.clone();
            let verb = step.relay_verb();
            args.as_object_mut()
                .expect("request object with an id")
                .remove("host");
            return match relay(host, verb, args, linked::timeout_for(verb)).await {
                Ok(value) => canvas_json(StatusCode::OK, value),
                Err(error) => relay_error_response(&name, verb, error),
            };
        }
        Ok(None) => {}
    }
    let Some(requests) = state.requests.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let now = (state.clock)();
    let kernel = Arc::clone(&state.kernel);
    let rp_id = state.rp_id.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        let kernel = kernel.lock().map_err(|_| PageRefusal {
            status: 500,
            code: "internal",
            message: "the kernel could not be read".to_string(),
            extra: serde_json::Map::new(),
        })?;
        match step {
            RequestStep::Begin => requests.begin(&kernel, &id, &rp_id, now),
            RequestStep::Deny => requests.deny(&kernel, &id, now),
            RequestStep::Approve => {
                let (Some(statement), Some(proof)) = (
                    args.get("statement").and_then(Value::as_str),
                    args.get("proof"),
                ) else {
                    return Err(PageRefusal {
                        status: 400,
                        code: "invalid",
                        message: "the body is {id, statement, proof}".to_string(),
                        extra: serde_json::Map::new(),
                    });
                };
                requests.approve(&kernel, &id, statement, proof, now)
            }
        }
    })
    .await;
    match outcome {
        Ok(Ok(value)) => canvas_json(StatusCode::OK, value),
        Ok(Err(refusal)) => page_refusal(refusal),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn relay_request_begin(
    state: &PageState,
    host: LinkedHost,
    id: &str,
    card: &Value,
) -> Response {
    let Ok(entropy) = fresh_nonce() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let now = (state.clock)();
    let name = host.name.clone();
    let Some(expected) =
        linked_card_statement(card, id, &entropy, now).filter(|_| card["linkedHost"] == name)
    else {
        return canvas_json(
            StatusCode::BAD_REQUEST,
            json!({ "refusal": "invalid", "message": "the request card could not be checked; reload the page" }),
        );
    };
    let verb = RequestStep::Begin.relay_verb();
    let args = json!({ "id": id, "nonce": entropy, "issuedAt": iso_utc(now) });
    match relay(host, verb, args, linked::timeout_for(verb)).await {
        Ok(value) if value["statement"] == expected => canvas_json(
            StatusCode::OK,
            json!({ "statement": expected, "host": name }),
        ),
        Ok(_) => canvas_json(
            StatusCode::BAD_GATEWAY,
            json!({ "refusal": "InvalidStatement", "message": "the linked machine returned a statement that does not match this request card" }),
        ),
        Err(error) => relay_error_response(&name, verb, error),
    }
}

/// A request step's refusal: `{refusal, message}` and any extra fields, at its own status.
fn page_refusal(refusal: PageRefusal) -> Response {
    let mut body = serde_json::Map::new();
    body.insert("refusal".to_string(), json!(refusal.code));
    body.insert("message".to_string(), json!(refusal.message));
    body.extend(refusal.extra);
    let status = StatusCode::from_u16(refusal.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    canvas_json(status, Value::Object(body))
}

fn call_error_response(error: CallError) -> Response {
    match error {
        CallError::Refused { code, message } | CallError::UntrustedRefused { code, message } => (
            StatusCode::FORBIDDEN,
            Json(json!({ "refusal": code, "message": message })),
        )
            .into_response(),
        // A refusal for want of room, or for asking too often: its fields stand beside the code, as the MCP door
        // writes them.
        CallError::RefusedWith {
            code,
            message,
            mut fields,
        } => {
            fields.insert("refusal".to_string(), json!(code));
            fields.insert("message".to_string(), json!(message));
            (StatusCode::FORBIDDEN, Json(Value::Object(fields))).into_response()
        }
        CallError::Invalid(_) => StatusCode::BAD_REQUEST.into_response(),
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn passkeys(State(state): State<Arc<PageState>>) -> Response {
    let kernel = match state.kernel.lock() {
        Ok(kernel) => kernel,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    match passkey_change::listing(&kernel.owner_passkey_lines(), &state.state_dir) {
        Ok(keys) => canvas_json(StatusCode::OK, json!({ "passkeys": keys })),
        Err(error) => change_refused(error),
    }
}

/// Without a proof this prepares a removal statement by opaque target; with a proof it spends a signed change.
async fn passkey_change(State(state): State<Arc<PageState>>, body: Bytes) -> Response {
    let Ok(value) = serde_json::from_slice::<Value>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let mut kernel = match state.kernel.lock() {
        Ok(kernel) => kernel,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let now = (state.clock)();
    let line = if let Some(line) = value.get("line").and_then(Value::as_str) {
        line.to_string()
    } else if let Some(target) = value.get("target").and_then(Value::as_str) {
        match passkey_change::state_lines(&state.state_dir) {
            Ok(lines) => match lines
                .into_iter()
                .find(|line| passkey_change::target(line) == target)
            {
                Some(line) => line,
                None => {
                    return change_refused(arca_approval::ApprovalRefusal::Untrusted(
                        "only a state-file passkey can be removed".into(),
                    ));
                }
            },
            Err(error) => return change_refused(error),
        }
    } else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if let Some(statement) = value.get("statement").and_then(Value::as_str) {
        let Some(proof) = value.get("proof") else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let Ok(proof) = canonical_json(proof) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        match kernel.approve_passkey_change(
            &state.state_dir,
            &line,
            statement,
            proof.as_bytes(),
            now,
        ) {
            Ok(()) => {
                let count = kernel.owner_passkey_count();
                (state.log)(&format!("arca: passkeys changed, {count} passkey(s) kept"));
                canvas_json(StatusCode::OK, json!({ "trusted": true }))
            }
            Err(error) => change_refused(error),
        }
    } else {
        match passkey_change::statement(kernel.host(), ArcaAction::PasskeyRemove, &line, now) {
            Ok(statement) => canvas_json(StatusCode::OK, json!({ "statement": statement })),
            Err(error) => change_refused(error),
        }
    }
}

fn change_refused(error: arca_approval::ApprovalRefusal) -> Response {
    canvas_json(
        StatusCode::FORBIDDEN,
        json!({ "refusal": crate::handlers::refusal_code(&error), "message": error.to_string() }),
    )
}

async fn setup_code(State(state): State<Arc<PageState>>, headers: HeaderMap) -> Response {
    let now = (state.clock)();
    let mut setup = match state.setup.lock() {
        Ok(setup) => setup,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let kernel = match state.kernel.lock() {
        Ok(kernel) => kernel,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if kernel.owner_passkey_count() > 0 {
        return already_trusted();
    }
    setup.prune(now);
    let caller = state.caller(&headers);
    if let Some(minutes) = setup
        .locked_minutes(now)
        .or_else(|| setup.caller_locked_minutes(&caller, now))
    {
        return locked(minutes);
    }
    if setup.requests.len() >= MAX_CODE_REQUESTS {
        setup.lock(now);
        return locked(setup.locked_minutes(now).unwrap_or(1));
    }
    // Every request that passes the lock counts, including one refused while a code is live, so repeated clicks cannot
    // bypass the hourly bound.
    setup.requests.push(now);
    if let Some(live) = setup.live_if_fresh(now) {
        // The next code can be asked for once this one has expired.
        let seconds = live.expires.saturating_sub(now).div_ceil(1000);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(rate_body("A code is already on your screen", Some(seconds))),
        )
            .into_response();
    }
    if let Some(last) = setup.last_request
        && now.saturating_sub(last) < CODE_SPACING_MS
    {
        let seconds = (CODE_SPACING_MS - now.saturating_sub(last)).div_ceil(1000);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(rate_body(
                format!("Wait {seconds} more second(s)"),
                Some(seconds),
            )),
        )
            .into_response();
    }
    setup.last_request = Some(now);
    let Ok(code) = fresh_code() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if state.display.show(&code).is_err() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            // The answer names the way that needs no screen, so the page can show the exact line.
            Json(json!({ "message": "No screen to show the code on", "command": state.setup_command })),
        )
            .into_response();
    }
    setup.live = Some(LiveCode {
        code,
        expires: now.saturating_add(CODE_TTL_MS),
    });
    Json(json!({ "issued": true })).into_response()
}

/// The setup code for a terminal: the code that is live now, or a new one, in the answer itself. It is for a machine with
/// no screen to show a code on, and it is the unix socket's route alone.
///
/// The caller proves it can write the node's state directory: before it asks, it makes an empty file there named
/// [`LOCAL_PROOF_PREFIX`] and 32 hexadecimal digits of its own choosing, and sends those digits. The handler finds that
/// file (a regular file of this process's own user), removes it, and only then answers. The state directory is mode
/// 0700, so the caller is the node's user on this machine. A peer that reaches the socket some other way, such as
/// through a forward from another machine, can make no such file and gets 403; so does a request that carries an
/// `Origin`. Whoever can write the state directory could already write the passkeys file in it, so the route gives
/// that user nothing new.
///
/// No passkey may be trusted yet, as for the page's own request. A new code counts against the same hourly bound and
/// the same lock; the 60-second spacing between requests, which keeps a page from filling a screen with notifications,
/// does not apply to a terminal.
async fn local_setup_code(
    State(state): State<Arc<PageState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if headers.contains_key(header::ORIGIN) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let proof = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|value| {
            value
                .get("proof")
                .and_then(Value::as_str)
                .map(str::to_string)
        });
    let Some(proof) = proof.filter(|proof| {
        proof.len() == LOCAL_PROOF_LEN
            && proof
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if !take_local_proof(&state.state_dir, &proof) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "message": "The caller did not show that it can write this node's state directory" })),
        )
            .into_response();
    }
    // A code for a page that is closed would be typed into whatever answers at the page's address.
    if let Some(why) = state.gate.as_ref().and_then(|gate| gate()) {
        return page_closed(why);
    }
    let now = (state.clock)();
    let mut setup = match state.setup.lock() {
        Ok(setup) => setup,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let trusted = match state.kernel.lock() {
        Ok(kernel) => kernel.owner_passkey_count() > 0,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if trusted {
        return already_trusted();
    }
    setup.prune(now);
    if let Some(minutes) = setup.locked_minutes(now) {
        return locked(minutes);
    }
    let answer = |code: &str, expires: u64| {
        Json(json!({
            "code": code,
            "expiresInSeconds": expires.saturating_sub(now).div_ceil(1000),
        }))
        .into_response()
    };
    if let Some(live) = setup.live_if_fresh(now) {
        return answer(&live.code, live.expires);
    }
    if setup.requests.len() >= MAX_CODE_REQUESTS {
        setup.lock(now);
        return locked(setup.locked_minutes(now).unwrap_or(1));
    }
    setup.requests.push(now);
    let Ok(code) = fresh_code() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let expires = now.saturating_add(CODE_TTL_MS);
    let reply = answer(&code, expires);
    setup.live = Some(LiveCode { code, expires });
    reply
}

/// How old a terminal request's proof file may be. The command makes it and asks at once.
const LOCAL_PROOF_FRESH: Duration = Duration::from_secs(60);

/// Takes the proof file of one terminal request: `true` when the state directory, which is still a directory of this
/// process's own user at mode 0700, held a regular file of that user under the request's name, made within the last
/// [`LOCAL_PROOF_FRESH`], and the file was removed. A link, a directory, another user's file, a file that is not there,
/// an old file, a file that cannot be removed, and a state directory that was opened up since `serve` checked it at
/// start are all no proof.
pub(crate) fn take_local_proof(state_dir: &Path, proof: &str) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Ok(uid) = arca_approval::effective_uid() else {
        return false;
    };
    let private = fs::symlink_metadata(state_dir).is_ok_and(|dir| {
        dir.is_dir() && dir.uid() == uid && dir.permissions().mode() & 0o777 == 0o700
    });
    if !private {
        return false;
    }
    let path = state_dir.join(format!("{LOCAL_PROOF_PREFIX}{proof}"));
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return false;
    };
    let fresh = meta
        .modified()
        .ok()
        .and_then(|made| made.elapsed().ok())
        .is_some_and(|age| age <= LOCAL_PROOF_FRESH);
    meta.is_file() && meta.uid() == uid && fresh && fs::remove_file(&path).is_ok()
}

/// Checks a setup code before the page creates a credential, using the same wrong-try budgets as registration. A correct
/// code stays live for the registration that follows; this route never trusts or consumes a credential.
async fn verify_setup_code(
    State(state): State<Arc<PageState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok(value) = serde_json::from_slice::<Value>(&body) else {
        return missing_setup_code();
    };
    let Some(setup_code) = value.get("setupCode").and_then(Value::as_str) else {
        return missing_setup_code();
    };
    if setup_code.trim().is_empty() {
        return missing_setup_code();
    }
    let now = (state.clock)();
    let mut setup = match state.setup.lock() {
        Ok(setup) => setup,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let kernel = match state.kernel.lock() {
        Ok(kernel) => kernel,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if kernel.owner_passkey_count() > 0 {
        return already_trusted();
    }
    setup.prune(now);
    let caller = state.caller(&headers);
    if let Some(minutes) = setup
        .locked_minutes(now)
        .or_else(|| setup.caller_locked_minutes(&caller, now))
    {
        return locked(minutes);
    }
    let correct = setup
        .live_if_fresh(now)
        .is_some_and(|live| setup_code == live.code);
    if !correct {
        if setup.live.is_none() {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "message": "The setup code expired" })),
            )
                .into_response();
        }
        setup.wrong_code(caller.clone(), now);
        if let Some(minutes) = setup
            .locked_minutes(now)
            .or_else(|| setup.caller_locked_minutes(&caller, now))
        {
            return locked(minutes);
        }
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "message": "The setup code is wrong" })),
        )
            .into_response();
    }
    Json(json!({ "verified": true })).into_response()
}

async fn register(
    State(state): State<Arc<PageState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok(value) = serde_json::from_slice::<Value>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(credential_id) = value.get("credentialId").and_then(Value::as_str) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(public_key) = value.get("publicKey").and_then(Value::as_str) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    // ES256 (-7) or RS256 (-257), and the key the browser sent must be one of that algorithm.
    let Some(alg) = value
        .get("publicKeyAlgorithm")
        .and_then(Value::as_i64)
        .and_then(PasskeyAlg::from_cose)
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let key_alg = STANDARD
        .decode(public_key)
        .ok()
        .and_then(|spki| PasskeyAlg::of_key(&spki));
    if key_alg != Some(alg) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Ok(line) = format_passkey_line(&state.rp_id, &state.origin, credential_id, public_key)
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let now = (state.clock)();
    let label = value
        .get("label")
        .and_then(Value::as_str)
        .unwrap_or("My passkey");
    let line = match passkey_change::with_metadata(&line, label, now) {
        Ok(line) => line,
        Err(error) => return change_refused(error),
    };
    {
        let kernel = match state.kernel.lock() {
            Ok(kernel) => kernel,
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
        if kernel.owner_passkey_count() > 0 {
            if value.get("setupCode").is_some() {
                return already_trusted();
            }
            return match passkey_change::statement(
                kernel.host(),
                ArcaAction::PasskeyAdd,
                &line,
                now,
            ) {
                Ok(statement) => canvas_json(
                    StatusCode::OK,
                    json!({ "line": line, "statement": statement }),
                ),
                Err(error) => change_refused(error),
            };
        }
    }
    let Some(setup_code) = value.get("setupCode").and_then(Value::as_str) else {
        return missing_setup_code();
    };
    if setup_code.trim().is_empty() {
        return missing_setup_code();
    }
    let now = (state.clock)();
    let mut setup = match state.setup.lock() {
        Ok(setup) => setup,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let mut kernel = match state.kernel.lock() {
        Ok(kernel) => kernel,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if kernel.owner_passkey_count() > 0 {
        return already_trusted();
    }
    setup.prune(now);
    let caller = state.caller(&headers);
    // Refuse locked callers before inspecting the code so the wrong-try budgets bound guessing.
    if let Some(minutes) = setup
        .locked_minutes(now)
        .or_else(|| setup.caller_locked_minutes(&caller, now))
    {
        return locked(minutes);
    }
    let correct = setup
        .live_if_fresh(now)
        .is_some_and(|live| setup_code == live.code);
    if !correct {
        if setup.live.is_none() {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "message": "The setup code expired" })),
            )
                .into_response();
        }
        setup.wrong_code(caller.clone(), now);
        if let Some(minutes) = setup
            .locked_minutes(now)
            .or_else(|| setup.caller_locked_minutes(&caller, now))
        {
            return locked(minutes);
        }
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "message": "The setup code is wrong" })),
        )
            .into_response();
    }
    let state_path = state.state_dir.join(STATE_PASSKEYS_FILE);
    let previous = match write_state_line(&state.state_dir, &line) {
        Ok(previous) => previous,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "message": "The passkey could not be saved" })),
            )
                .into_response();
        }
    };
    let state_lines = match load_state_passkeys(&state_path) {
        Ok(lines) => lines,
        Err(_) => {
            let _ = restore_state(&state.state_dir, previous.as_deref());
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "message": "The passkey file could not be read" })),
            )
                .into_response();
        }
    };
    let mut lines = state.base_passkeys.clone();
    for line in state_lines {
        if !lines.iter().any(|seen| {
            seen.credential_id == line.credential_id || seen.fingerprint == line.fingerprint
        }) {
            lines.push(line);
        }
    }
    kernel.replace_owner_passkeys(lines);
    let count = kernel.owner_passkey_count();
    if count == 0 {
        let _ = restore_state(&state.state_dir, previous.as_deref());
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "message": "The passkey could not be trusted" })),
        )
            .into_response();
    }
    setup.live = None;
    (state.log)(&format!("arca: passkey trusted, {count} passkey(s) kept"));
    Json(json!({ "trusted": true })).into_response()
}

fn missing_setup_code() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "message": "Enter the setup code first" })),
    )
        .into_response()
}

fn already_trusted() -> Response {
    (
        StatusCode::CONFLICT,
        Json(json!({ "message": "A passkey is already trusted" })),
    )
        .into_response()
}

fn locked(minutes: u64) -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(rate_body(
            format!("Setup is locked for {minutes} more minute(s)"),
            Some(minutes.saturating_mul(60)),
        )),
    )
        .into_response()
}

/// The body of a page answer that says the caller asked too often (429): the sentence as `message`, the `rate` refusal
/// code beside it, and `retryAfterSeconds` when the wait is known. The page reads only `message` from these answers.
fn rate_body(message: impl Into<String>, retry_after_seconds: Option<u64>) -> Value {
    let mut body = arca_api::refusals::retry_after(retry_after_seconds);
    body.insert("refusal".to_string(), json!(arca_api::refusals::RATE));
    body.insert("message".to_string(), json!(message.into()));
    Value::Object(body)
}

fn fresh_code() -> Result<String, ()> {
    let mut bytes = [0u8; 4];
    if getrandom::fill(&mut bytes).is_err() {
        // The caller's process has no usable entropy; the code must not fall back to a weaker source.
        return Err(());
    }
    Ok(format!(
        "{:0width$}",
        u32::from_le_bytes(bytes) % CODE_MODULUS,
        width = CODE_DIGITS as usize
    ))
}

/// Writes `line` as a new line of the state passkeys file by atomic rename in `dir`. The file is mode 0600 and owned by this
/// process; the state directory is already 0700. Existing credentials or fingerprints are left unchanged. The returned
/// bytes allow rollback if reloading or trusting fails; `None` means the file did not exist.
fn write_state_line(dir: &Path, line: &str) -> std::io::Result<Option<Vec<u8>>> {
    let path = dir.join(STATE_PASSKEYS_FILE);
    let previous = match fs::read(&path) {
        Ok(body) => Some(body),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let invalid = || std::io::Error::new(std::io::ErrorKind::InvalidData, "Invalid passkeys file");
    let existing =
        parse_passkeys(previous.as_deref().unwrap_or_default()).map_err(|_| invalid())?;
    let incoming = parse_passkeys(line.as_bytes()).map_err(|_| invalid())?;
    let incoming = incoming.first().ok_or_else(invalid)?;
    if existing.iter().any(|seen| {
        seen.credential_id == incoming.credential_id || seen.fingerprint == incoming.fingerprint
    }) {
        return Ok(previous);
    }
    let mut body = previous.clone().unwrap_or_default();
    if !body.is_empty() && !body.ends_with(b"\n") {
        body.push(b'\n');
    }
    body.extend_from_slice(line.as_bytes());
    body.push(b'\n');
    write_state_bytes(dir, &body)?;
    Ok(previous)
}

fn restore_state(dir: &Path, previous: Option<&[u8]>) -> std::io::Result<()> {
    match previous {
        Some(body) => write_state_bytes(dir, body),
        None => fs::remove_file(dir.join(STATE_PASSKEYS_FILE)).or_else(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(error)
            }
        }),
    }
}

#[cfg(test)]
#[path = "../../arca-approval/tests/common/webauthn.rs"]
mod test_passkey;

#[cfg(test)]
mod tests {
    use super::*;

    /// A linked host's action row whose statement this page cannot build (a host setup row with no card, or an action
    /// this build does not know) is listed as unsupported, with no statement, never left out; one it can build gets a
    /// fresh statement of its own in place of any the row carried.
    #[test]
    fn a_linked_row_this_page_cannot_sign_is_listed_as_unsupported_never_left_out() {
        let nonce = "0123456789abcdef0123456789abcdef";
        let row = |action: &str, card: Option<&str>| {
            let mut row = json!({
                "kind": "action", "id": "act-0123456789ab", "action": action, "host": "beta.example",
                "argsDigest": "a".repeat(64), "summary": "a card", "statement": "{\"stray\":true}"
            });
            if let Some(card) = card {
                row["card"] = json!(card);
            }
            row
        };
        let shown = |row: Value| {
            linked_action_row(&row, "beta", 1_000, nonce).map(|row| {
                (
                    row["linkedHost"].clone(),
                    row.get("unsupported").cloned(),
                    row["statement"]
                        .as_str()
                        .and_then(|text| serde_json::from_str::<Value>(text).ok())
                        .map(|statement| statement["target"].clone()),
                )
            })
        };
        let card = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            [
                shown(row("host_setup", None)),
                shown(row("a_future_action", None)),
                shown(row("host_setup", Some(card))),
                shown(row("service_remove", None)),
            ],
            [
                Some((json!("beta"), Some(json!(true)), None)),
                Some((json!("beta"), Some(json!(true)), None)),
                Some((
                    json!("beta"),
                    None,
                    Some(json!(format!("act-0123456789ab.{card}")))
                )),
                Some((json!("beta"), None, Some(json!("act-0123456789ab")))),
            ]
        );
    }

    #[test]
    fn a_linked_approval_waits_as_long_as_its_card_was_listed_to_take_and_an_unread_host_keeps_its_waits()
     {
        let row = |host: &str, id: &str, action: &str, args: Value| json!({ "kind": "action", "linkedHost": host, "id": id, "action": action, "args": args });
        let update = linked::approval_wait("service_update", &json!({ "timeoutSeconds": 300 }));
        assert!(update > linked::APPROVAL_TIMEOUT);
        let mut waits = HashMap::new();
        keep_waits(
            &mut waits,
            &[
                row(
                    "beta",
                    "act-1",
                    "service_update",
                    json!({ "timeoutSeconds": 300 }),
                ),
                row(
                    "gamma",
                    "act-2",
                    "service_update",
                    json!({ "timeoutSeconds": 300 }),
                ),
                row("beta", "act-3", "instance_stop", json!({})),
            ],
            &[
                json!({ "name": "beta", "read": true }),
                json!({ "name": "gamma", "read": true }),
            ],
        );
        assert_eq!(
            relay_route(&waits, "beta", "act-1"),
            Some(("action_approve", update))
        );
        assert_eq!(
            relay_route(&waits, "beta", "act-3"),
            Some(("action_approve", linked::APPROVAL_TIMEOUT))
        );
        // The wait is the card's own host's: the same id on another host is not that card.
        assert_eq!(
            relay_route(&waits, "delta", "act-1"),
            Some(("action_approve", linked::APPROVAL_TIMEOUT))
        );
        // beta is read again without act-1; gamma cannot be read and keeps act-2's wait.
        keep_waits(
            &mut waits,
            &[],
            &[
                json!({ "name": "beta", "read": true }),
                json!({ "name": "gamma", "read": false }),
            ],
        );
        assert_eq!(
            relay_route(&waits, "beta", "act-1"),
            Some(("action_approve", linked::APPROVAL_TIMEOUT))
        );
        assert_eq!(
            relay_route(&waits, "gamma", "act-2"),
            Some(("action_approve", update))
        );
        // A delete plan's digest goes to approval_submit; any other id goes nowhere.
        let digest = "a".repeat(64);
        assert_eq!(
            relay_route(&waits, "beta", &digest),
            Some(("approval_submit", linked::APPROVAL_TIMEOUT))
        );
        assert_eq!(relay_route(&waits, "beta", "plan-1"), None);
    }

    #[test]
    fn an_approval_accepted_whose_action_then_failed_is_logged_as_approved_then_failed() {
        let failed = format!(
            "{} service_update did not complete: no room",
            crate::handlers::APPROVED_BUT_FAILED
        );
        let said = |outcome: Outcome| {
            let lines = Arc::new(Mutex::new(Vec::new()));
            let kept = Arc::clone(&lines);
            let log: Arc<dyn Fn(&str) + Send + Sync> =
                Arc::new(move |line: &str| kept.lock().expect("the log").push(line.to_string()));
            write_outcome(&log, "act-1", "beta", &outcome);
            let said = lines.lock().expect("the log").first().cloned();
            said.expect("one line")
        };
        assert_eq!(
            said(refusal_outcome("NoRoom", &failed)),
            "arca: approval of act-1 on beta: approved, then failed NoRoom"
        );
        assert_eq!(
            said(refusal_outcome("Expired", "the approval has expired")),
            "arca: approval of act-1 on beta: refused Expired"
        );
        assert_eq!(
            said(call_outcome(&CallError::Refused {
                code: "NoRoom".to_string(),
                message: failed.clone()
            })),
            "arca: approval of act-1 on beta: approved, then failed NoRoom"
        );
        assert_eq!(
            said(call_outcome(&CallError::Invalid("bad".to_string()))),
            "arca: approval of act-1 on beta: refused Invalid"
        );
        // The message never reaches the line.
        assert!(!said(refusal_outcome("NoRoom", &failed)).contains("no room"));
    }

    #[test]
    fn state_line_append_is_idempotent_by_credential_or_fingerprint() {
        let dir = std::env::temp_dir().join(format!(
            "arca-page-write-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        fs::create_dir(&dir).expect("test directory");
        let first = super::test_passkey::SoftPasskey::from_seed(1);
        let second = super::test_passkey::SoftPasskey::from_seed(2);
        let line = first.line(arca_approval::ARCA_NAMESPACE);
        assert!(
            write_state_line(&dir, &line)
                .expect("first write")
                .is_none()
        );
        let original = fs::read(dir.join(STATE_PASSKEYS_FILE)).expect("original bytes");
        let same_credential = format_passkey_line(
            super::test_passkey::RP,
            super::test_passkey::ORIGIN,
            &first.cred_text(),
            &second.key_text(),
        )
        .expect("same credential");
        let same_key = format_passkey_line(
            super::test_passkey::RP,
            super::test_passkey::ORIGIN,
            &second.cred_text(),
            &first.key_text(),
        )
        .expect("same fingerprint");
        for duplicate in [&line, &same_credential, &same_key] {
            assert!(
                write_state_line(&dir, duplicate)
                    .expect("idempotent write")
                    .as_deref()
                    == Some(original.as_slice())
            );
            let kept = fs::read(dir.join(STATE_PASSKEYS_FILE)).expect("kept bytes");
            assert!(kept == original);
            assert_eq!(parse_passkeys(&kept).expect("parseable file").len(), 1);
        }
        restore_state(&dir, None).expect("remove newly created file");
        assert!(!dir.join(STATE_PASSKEYS_FILE).exists());
        restore_state(&dir, Some(&original)).expect("restore existing file");
        assert!(fs::read(dir.join(STATE_PASSKEYS_FILE)).expect("restored bytes") == original);
        fs::remove_dir_all(dir).expect("remove test directory");
    }

    fn now() -> u64 {
        1_793_361_600_000
    }

    #[test]
    fn setup_limits_lock_after_ten_requests_and_unlock_after_the_hour() {
        let mut setup = SetupState::default();
        for _ in 0..MAX_CODE_REQUESTS {
            setup.prune(now());
            setup.requests.push(now());
        }
        assert!(setup.requests.len() >= MAX_CODE_REQUESTS);
        setup.lock(now());
        assert_eq!(setup.locked_minutes(now()), Some(60));
        assert_eq!(setup.locked_minutes(now() + CODE_HOUR_MS - 1), Some(1));
        setup.prune(now() + CODE_HOUR_MS);
        assert_eq!(setup.locked_minutes(now() + CODE_HOUR_MS), None);
        assert!(setup.requests.is_empty());
    }

    #[test]
    fn a_live_code_is_never_replaced_by_a_fresh_one() {
        let mut setup = SetupState {
            live: Some(LiveCode {
                code: "12345678".to_string(),
                expires: now() + CODE_TTL_MS,
            }),
            ..Default::default()
        };
        assert!(setup.live_if_fresh(now()).is_some());
        setup.lock(now());
        assert!(
            setup.live_if_fresh(now()).is_some(),
            "a lock preserves the live code"
        );
        assert!(setup.live_if_fresh(now() + CODE_TTL_MS).is_none());
        assert!(setup.live.is_none());
    }
}
