//! First-access APIs for the node's local listeners.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arca_incus::{IncusRead, UnixIncus};
use arca_link::{Link, Network, PairLink, State as LinkState};
use arca_mcp::http::UnixPeer;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State, rejection::JsonRejection};
use axum::http::{HeaderValue, Method, StatusCode, header, uri::Authority};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::adoptions::AdoptionRecord;

#[path = "local_doctor.rs"]
mod local_doctor;
use local_doctor::DeepSeek;
pub(crate) use local_doctor::ServiceFacts;

const PROVIDER_FILE: &str = "local-provider.json";
const MANAGED_LINK: &str = "local-link-enabled";
const INCUS_BUDGET: Duration = Duration::from_secs(2);
const JOIN_BUDGET: Duration = Duration::from_secs(15);
const DOCTOR_BUDGET: Duration = Duration::from_secs(60);
const USER_LOCAL_BIN_DIRS: [&str; 4] = [".local/bin", ".cargo/bin", ".bun/bin", ".npm-global/bin"];
const MESSAGE_LIMIT: usize = 4_000;
const HISTORY_LIMIT: usize = 100;
const DOCTOR_CONTEXT_LIMIT: usize = 12;

pub(crate) struct LocalOnboard {
    node_name: String,
    state_dir: PathBuf,
    incus_socket: Option<PathBuf>,
    has_managed_services: Box<dyn Fn() -> bool + Send + Sync>,
    service_facts: Box<dyn Fn() -> Option<ServiceFacts> + Send + Sync>,
    provider_path: Option<std::ffi::OsString>,
    provider_home: Option<PathBuf>,
    deepseek: DeepSeek,
    link_config: arca_link::Config,
    transfers: Vec<crate::raw_import::Protocol>,
    managed_link: Mutex<Option<(Link, Option<crate::fleet::Running>)>>,
    fleet: Option<Arc<crate::fleet::Fleet>>,
}

impl LocalOnboard {
    pub(crate) fn new(
        cfg: &crate::config::NodeConfig,
        node_name: String,
        has_managed_services: impl Fn() -> bool + Send + Sync + 'static,
        service_facts: impl Fn() -> Option<ServiceFacts> + Send + Sync + 'static,
    ) -> Self {
        let mut link_config = cfg.link_config();
        crate::http_ingress::register_forward(cfg, &mut link_config);
        link_config
            .forward
            .entry("arca/mcp/1".to_owned())
            .or_insert_with(|| cfg.listen.unix.clone());
        if link_config.name.is_none() && node_name.chars().count() <= 60 {
            link_config.name = Some(node_name.clone());
        }
        Self {
            node_name,
            state_dir: cfg.state_dir.clone(),
            incus_socket: cfg.incus.as_ref().map(|incus| incus.socket.clone()),
            has_managed_services: Box::new(has_managed_services),
            service_facts: Box::new(service_facts),
            provider_path: env::var_os("PATH"),
            provider_home: env::var_os("HOME").map(PathBuf::from),
            deepseek: DeepSeek::new("https://api.deepseek.com"),
            link_config,
            transfers: crate::raw_import::protocols(cfg),
            managed_link: Mutex::new(None),
            fleet: None,
        }
    }

    pub(crate) fn with_fleet(mut self, fleet: Option<Arc<crate::fleet::Fleet>>) -> Self {
        self.fleet = fleet;
        self
    }

    pub(crate) fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/local/bootstrap", get(bootstrap))
            .route("/api/local/provider", post(set_provider))
            .route("/api/local/cluster/join", post(join))
            .route("/api/local/cluster/pair", post(pair))
            .route("/api/local/doctor/chat", post(doctor))
            .layer(DefaultBodyLimit::max(320 * 1024))
            .with_state(self)
            .merge(crate::ui_embed::router())
            .route_layer(middleware::from_fn(local_request))
    }

    pub(crate) fn unix_router(self: Arc<Self>, router: Router) -> Router {
        router.route_layer(middleware::from_fn_with_state(
            self,
            require_direct_unix_peer,
        ))
    }

    async fn facts(self: Arc<Self>) -> Result<NodeFacts, ApiError> {
        tokio::task::spawn_blocking(move || {
            let client = self
                .incus_socket
                .as_ref()
                .map(|socket| UnixIncus::new(socket.clone()).with_total_budget(INCUS_BUDGET));
            let ready_client = client.filter(|client| client.get("/1.0").is_ok());
            let incus_projects = ready_client.as_ref().is_some_and(|client| {
                client
                    .get("/1.0/projects?recursion=1")
                    .is_ok_and(|projects| {
                        projects.as_array().is_some_and(|projects| {
                            projects.iter().any(|project| {
                                project["name"]
                                    .as_str()
                                    .is_some_and(|name| name != "default")
                            })
                        })
                    })
            });
            let adopted = AdoptionRecord::open(&self.state_dir)
                .is_ok_and(|record| !record.adopted().is_empty());
            NodeFacts {
                incus_ready: ready_client.is_some(),
                has_projects: incus_projects || adopted || (self.has_managed_services)(),
                peers: LinkState::new(&self.state_dir)
                    .map_or_else(|_| Vec::new(), |state| peers(&state)),
            }
        })
        .await
        .map_err(|_| ApiError::internal("Node status is unavailable."))
    }

    fn link_state(&self) -> Result<LinkState, ApiError> {
        LinkState::new(&self.state_dir)
            .map_err(|_| ApiError::internal("Cluster state is unavailable."))
    }

    /// Opens the link's state and makes sure that a link runs on it, within `JOIN_BUDGET`.
    async fn linked_state(
        self: &Arc<Self>,
        failed: fn() -> ApiError,
    ) -> Result<LinkState, ApiError> {
        let ready = async {
            let local = self.clone();
            let state = off_runtime(move || local.link_state())
                .await
                .map_err(|_| failed())??;
            self.ensure_link(&state, true).await.map_err(|_| failed())?;
            Ok::<_, ApiError>(state)
        };
        tokio::time::timeout(JOIN_BUDGET, ready)
            .await
            .map_err(|_| failed())?
    }

    async fn ensure_link(&self, state: &LinkState, remember: bool) -> arca_link::Result<()> {
        let mut managed = self.managed_link.lock().await;
        if link_runs(state).await {
            if self.fleet.is_some() && managed.is_none() {
                return Err(arca_link::Error::Runtime(
                    "fleet requires the link managed by arca serve",
                ));
            }
            if remember && managed.is_some() {
                self.remember_link().await?;
            }
            return Ok(());
        }
        let network = if self.link_config.local_only {
            Network::local()
        } else {
            Network::N0
        };
        let result = match &self.fleet {
            Some(fleet) => fleet
                .start(
                    state.clone(),
                    self.link_config.clone(),
                    network,
                    &self.state_dir,
                    self.transfers.clone(),
                )
                .await
                .map(|(link, running)| (link, Some(running))),
            None => Link::start_with_protocols(
                state.clone(),
                self.link_config.clone(),
                network,
                self.transfers.clone(),
            )
            .await
            .map(|link| (link, None)),
        };
        match result {
            Ok(link) => {
                // Kept before the disk is waited for: a caller that gives up then does not stop the link, and the next
                // caller saves the setting.
                *managed = Some(link);
                if remember {
                    self.remember_link().await?;
                }
                Ok(())
            }
            Err(error) => {
                // A simultaneous caller may have started a separate endpoint.
                if self.fleet.is_none() && link_runs(state).await {
                    Ok(())
                } else {
                    Err(error)
                }
            }
        }
    }

    async fn remember_link(&self) -> arca_link::Result<()> {
        let dir = self.state_dir.clone();
        off_runtime(move || {
            if dir.join(MANAGED_LINK).is_file() {
                return Ok(());
            }
            atomic_private(&dir, MANAGED_LINK, b"")
        })
        .await?
        .map_err(|_| arca_link::Error::Runtime("could not save the local link setting"))
    }

    pub(crate) async fn resume_link(self: &Arc<Self>) {
        let local = self.clone();
        let state = off_runtime(move || {
            let managed = local.fleet.is_some() || local.state_dir.join(MANAGED_LINK).is_file();
            managed.then(|| local.link_state())
        })
        .await;
        if let Ok(Some(Ok(state))) = state
            && self.ensure_link(&state, false).await.is_err()
        {
            eprintln!("arca: the local cluster link could not restart");
        }
    }

    /// Whether `pid` is a local process of its own, and not the link that carries a paired node's requests.
    fn is_direct_peer(&self, pid: u32) -> bool {
        is_direct_process(pid)
            && !(self.state_dir.join("status.json").is_file()
                && self
                    .link_state()
                    .is_ok_and(|state| state.status().is_ok_and(|status| status.pid == pid)))
    }

    pub(crate) async fn shutdown_link(&self) {
        if let Some((link, fleet)) = self.managed_link.lock().await.take() {
            drop(fleet);
            link.shutdown().await;
        }
    }
}

/// Works on the files away from the async threads, which run nothing else while a disk hangs. Work that has begun ends
/// even if the caller is gone.
async fn off_runtime<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> arca_link::Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| arca_link::Error::Runtime("work on the link's files stopped"))
}

async fn link_runs(state: &LinkState) -> bool {
    let state = state.clone();
    off_runtime(move || state.status().is_ok())
        .await
        .unwrap_or(false)
}

fn local_authority(text: &str) -> Option<Authority> {
    if text.contains('@') {
        return None;
    }
    let authority: Authority = text.parse().ok()?;
    let host = authority.host();
    let port_ok = text.get(host.len()..).is_some_and(|suffix| {
        suffix.is_empty()
            || suffix.strip_prefix(':').is_some_and(|port| {
                !port.is_empty()
                    && port.bytes().all(|byte| byte.is_ascii_digit())
                    && port.parse::<u16>().is_ok_and(|port| port != 0)
            })
    });
    (port_ok && (host.eq_ignore_ascii_case("localhost") || matches!(host, "127.0.0.1" | "[::1]")))
        .then_some(authority)
}

async fn local_request(request: Request, next: Next) -> Response {
    let mut hosts = request.headers().get_all(header::HOST).iter();
    let host = hosts
        .next()
        .and_then(|h| h.to_str().ok())
        .and_then(local_authority);
    let Some(host) = host.filter(|host| {
        hosts.next().is_none()
            && request
                .uri()
                .authority()
                .is_none_or(|authority| authority.as_str().eq_ignore_ascii_case(host.as_str()))
    }) else {
        return ApiError(StatusCode::FORBIDDEN, "A local Host is required.").into_response();
    };
    if request.method() == Method::POST {
        let mut origins = request.headers().get_all(header::ORIGIN).iter();
        if let Some(origin) = origins.next() {
            let same_origin = origin
                .to_str()
                .ok()
                .and_then(|origin| origin.strip_prefix("http://"))
                .and_then(local_authority)
                .is_some_and(|origin| {
                    origin.host().eq_ignore_ascii_case(host.host())
                        && origin.port_u16().unwrap_or(80) == host.port_u16().unwrap_or(80)
                });
            if !same_origin || origins.next().is_some() {
                return ApiError(
                    StatusCode::FORBIDDEN,
                    "A matching local Origin is required.",
                )
                .into_response();
            }
        }
    }
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

// Link streams carry HTTP unchanged. Authenticate the local Unix peer at the socket,
// where an HTTP header forwarded by a paired node cannot substitute for credentials.
async fn require_direct_unix_peer(
    State(local): State<Arc<LocalOnboard>>,
    request: Request,
    next: Next,
) -> Response {
    let pid = request
        .extensions()
        .get::<ConnectInfo<UnixPeer>>()
        .and_then(|ConnectInfo(peer)| peer.pid);
    let direct = match pid {
        Some(pid) => off_runtime(move || local.is_direct_peer(pid))
            .await
            .unwrap_or(false),
        None => false,
    };
    if !direct {
        return StatusCode::NOT_FOUND.into_response();
    }
    next.run(request).await
}

fn is_direct_process(pid: u32) -> bool {
    pid != std::process::id()
        && fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|command| {
            if command.is_empty() {
                return false;
            }
            let mut args = command.split(|&byte| byte == 0).skip(1);
            !matches!((args.next(), args.next()), (Some(b"link"), Some(b"serve")))
        })
}

#[derive(Debug)]
struct ApiError(StatusCode, &'static str);

impl ApiError {
    fn bad(message: &'static str) -> Self {
        Self(StatusCode::BAD_REQUEST, message)
    }
    fn internal(message: &'static str) -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, message)
    }
    fn peer() -> Self {
        Self(
            StatusCode::BAD_GATEWAY,
            "The peer is unreachable or the pairing link has expired.",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}

// JSON extractor errors can contain submitted text. Return a fixed message.
fn input<T>(body: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    body.map(|Json(value)| value)
        .map_err(|_| ApiError::bad("Invalid JSON request."))
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ProviderKind {
    ClaudeAcp,
    CodexAcp,
    DeepseekKey,
}

impl ProviderKind {
    fn label(self) -> &'static str {
        match self {
            Self::ClaudeAcp => "Claude Code (ACP)",
            Self::CodexAcp => "Codex (ACP)",
            Self::DeepseekKey => "DeepSeek (chave API)",
        }
    }

    fn acp(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::ClaudeAcp => Some(("claude", "Claude Code não está instalado nesta máquina.")),
            Self::CodexAcp => Some(("codex", "Codex não está instalado nesta máquina.")),
            Self::DeepseekKey => None,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Provider {
    kind: ProviderKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    api_key: Option<String>,
}

fn read_provider(dir: &Path) -> Option<Provider> {
    serde_json::from_slice(&fs::read(dir.join(PROVIDER_FILE)).ok()?).ok()
}

pub(crate) fn atomic_private(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| io::Error::other("random bytes unavailable"))?;
    let temp = dir.join(format!(".{name}-{:032x}", u128::from_ne_bytes(random)));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let result = (|| {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temp, dir.join(name))?;
        fs::File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

async fn set_provider(
    State(local): State<Arc<LocalOnboard>>,
    body: Result<Json<Provider>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let mut provider = input(body)?;
    if let Some((program, missing)) = provider.kind.acp() {
        if local.executable(program).is_none() {
            return Err(ApiError::bad(missing));
        }
        provider.api_key = None;
    } else {
        let key = provider.api_key.as_deref().unwrap_or_default().trim();
        if !valid_api_key(key) {
            return Err(ApiError::bad("Informe uma chave API DeepSeek válida."));
        }
        local.deepseek.validate(key).await?;
        provider.api_key = Some(key.to_owned());
    }
    let kind = provider.kind;
    let failed = || ApiError::internal("Não foi possível salvar o provedor de IA.");
    let bytes = serde_json::to_vec(&provider).map_err(|_| failed())?;
    tokio::task::spawn_blocking(move || atomic_private(&local.state_dir, PROVIDER_FILE, &bytes))
        .await
        .map_err(|_| failed())?
        .map_err(|_| failed())?;
    Ok(Json(
        json!({"ok": true, "configured": true, "kind": kind, "label": kind.label()}),
    ))
}

fn valid_api_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= 4096 && key.bytes().all(|byte| byte.is_ascii_graphic())
}

impl LocalOnboard {
    fn executable(&self, executable: &str) -> Option<PathBuf> {
        let path_dirs = self
            .provider_path
            .as_ref()
            .into_iter()
            .flat_map(env::split_paths)
            .filter(|dir| dir.is_absolute());
        let home_dirs = self
            .provider_home
            .as_ref()
            .filter(|home| home.is_absolute())
            .into_iter()
            .flat_map(|home| USER_LOCAL_BIN_DIRS.iter().map(move |sub| home.join(sub)));
        path_dirs
            .chain(home_dirs)
            .map(|dir| dir.join(executable))
            .find(|path| {
                path.is_file() && rustix::fs::access(path, rustix::fs::Access::EXEC_OK).is_ok()
            })
    }
}

#[derive(Serialize)]
struct PeerSummary {
    name: String,
    connected: bool,
}

fn peers(state: &LinkState) -> Vec<PeerSummary> {
    read_peers(state).unwrap_or_default()
}

fn read_peers(state: &LinkState) -> arca_link::Result<Vec<PeerSummary>> {
    let paths = state.paths().unwrap_or_default();
    Ok(state
        .peers()?
        .into_iter()
        .map(|peer| PeerSummary {
            connected: paths
                .get(&peer.name)
                .is_some_and(|path| matches!(path.via.as_str(), "direct" | "relay")),
            name: peer.name,
        })
        .collect())
}

pub(crate) fn linked_peer_summary(state_dir: &Path) -> Option<Value> {
    let state = LinkState::open(state_dir).ok()?;
    serde_json::to_value(read_peers(&state).ok()?).ok()
}

struct NodeFacts {
    incus_ready: bool,
    has_projects: bool,
    peers: Vec<PeerSummary>,
}

async fn bootstrap(State(local): State<Arc<LocalOnboard>>) -> Result<Json<Value>, ApiError> {
    let facts = local.clone().facts().await?;
    let kind = read_provider(&local.state_dir).map(|provider| provider.kind);
    Ok(Json(json!({
        "nodeName": local.node_name,
        "arcaVersion": env!("CARGO_PKG_VERSION"),
        "onboardingComplete": kind.is_some() || facts.has_projects,
        "hasProjects": facts.has_projects,
        "incusReady": facts.incus_ready,
        "idStatus": {"mode": "deferred", "connected": false, "providerUrl": "https://id.automagik.si", "userName": null},
        "provider": {
            "configured": kind.is_some(),
            "kind": kind,
            "label": kind.map(ProviderKind::label),
            "detectedAcp": [
                {"id": ProviderKind::ClaudeAcp, "label": ProviderKind::ClaudeAcp.label(), "available": local.executable("claude").is_some()},
                {"id": ProviderKind::CodexAcp, "label": ProviderKind::CodexAcp.label(), "available": local.executable("codex").is_some()}
            ]
        },
        "cluster": {"linked": !facts.peers.is_empty(), "peerCount": facts.peers.len(), "peers": facts.peers}
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinRequest {
    link: String,
}

async fn join(
    State(local): State<Arc<LocalOnboard>>,
    body: Result<Json<JoinRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let link = input(body)?.link;
    PairLink::parse(&link).map_err(|_| ApiError::bad("Invalid pairing link."))?;
    let state = local.linked_state(ApiError::peer).await?;
    // The link bounds the wait for the other node itself. A budget here could report a pairing as failed while a slow
    // disk still saves it.
    let peer = arca_link::join_running(&state, &link)
        .await
        .map_err(|_| ApiError::peer())?;
    // The pairing is saved by now, so nothing here may report it as failed.
    let members = off_runtime(move || peers(&state)).await.unwrap_or_default();
    Ok(Json(
        json!({"ok": true, "peerName": peer.name, "peerCount": members.len(), "peers": members}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairRequest {
    minutes: Option<u64>,
}

async fn pair(
    State(local): State<Arc<LocalOnboard>>,
    body: Result<Json<PairRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let minutes = input(body)?.minutes.unwrap_or(15).clamp(1, 60);
    let failed = || ApiError::internal("The local pairing link could not be created.");
    let state = local.linked_state(failed).await?;
    // It waits for the lock on the link's files, which another process can hold. A budget here could report a failure
    // while the new code still replaces the pending one.
    let output = off_runtime(move || state.pair(minutes))
        .await
        .map_err(|_| failed())?
        .map_err(|_| failed())?;
    Ok(Json(
        json!({"ok": true, "link": output.link, "expiresInMinutes": minutes}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DoctorRequest {
    message: String,
    #[serde(default)]
    history: Vec<ChatTurn>,
}

impl DoctorRequest {
    fn recent_history(&self) -> &[ChatTurn] {
        &self.history[self.history.len().saturating_sub(DOCTOR_CONTEXT_LIMIT)..]
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Role {
    User,
    Assistant,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChatTurn {
    role: Role,
    content: String,
}

async fn doctor(
    State(local): State<Arc<LocalOnboard>>,
    body: Result<Json<DoctorRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let request = input(body)?;
    if request.message.trim().is_empty()
        || request.message.len() > MESSAGE_LIMIT
        || request.history.len() > HISTORY_LIMIT
        || request
            .history
            .iter()
            .any(|turn| turn.content.len() > MESSAGE_LIMIT)
    {
        return Err(ApiError::bad(
            "A mensagem ou o histórico excede os limites da conversa.",
        ));
    }
    let unconfigured =
        || ApiError::bad("Configure um provedor de IA antes de conversar com o Doctor.");
    let provider = read_provider(&local.state_dir).ok_or_else(unconfigured)?;
    let reply = match provider.kind.acp() {
        Some((program, missing)) => {
            let path = local
                .executable(program)
                .ok_or(ApiError(StatusCode::BAD_GATEWAY, missing))?;
            local_doctor::acp_reply(local, provider.kind, path, &request).await?
        }
        None => {
            let key = provider
                .api_key
                .as_deref()
                .filter(|key| valid_api_key(key))
                .ok_or_else(unconfigured)?;
            local_doctor::deepseek_reply(local, key, &request).await?
        }
    };
    Ok(Json(json!(reply)))
}

#[test]
fn managed_link_merges_fabric_mesh_hints_and_defaults() {
    use base64::{Engine, engine::general_purpose::STANDARD};

    let mut cfg: crate::config::NodeConfig = serde_json::from_value(json!({
        "stateDir": "/nonexistent/state",
        "incus": { "socket": "/nonexistent/incus.sock" },
        "listen": { "unix": "/nonexistent/arca.sock" },
        "tokens": { "hashDir": "/nonexistent/tokens" },
        "kernel": { "droiddProjects": ["droid"] },
        "link": { "peers": { "node-b": ["192.0.2.2:7100"] } },
    }))
    .unwrap();
    let build = |cfg: &crate::config::NodeConfig| {
        LocalOnboard::new(cfg, "node-a".into(), || false, || None).link_config
    };
    let without_fabric = build(&cfg);
    let mut expected = cfg.link.clone().unwrap();
    expected.name = Some("node-a".into());
    expected
        .forward
        .insert("arca/mcp/1".into(), cfg.listen.unix.clone());
    assert_eq!(without_fabric, expected);

    cfg.fabric = Some(
        serde_json::from_value(json!({
            "storage": {
                "address": "192.0.2.5/30",
                "privateKeyFile": "/etc/arca/storage.key",
            },
            "mesh": {
                "address": "192.0.2.9/30",
                "privateKeyFile": "/etc/arca/mesh.key",
                "peers": [{
                    "name": "node-b",
                    "publicKey": STANDARD.encode([7; 32]),
                    "endpoint": "198.51.100.2:51821",
                    "allowedIps": ["192.0.2.10/32"],
                }],
            },
        }))
        .unwrap(),
    );
    let with_fabric = build(&cfg);
    assert_eq!(with_fabric.port, Some(7000));
    assert_eq!(
        with_fabric.peers["node-b"],
        [
            "192.0.2.2:7100".parse().unwrap(),
            "192.0.2.10:7000".parse().unwrap()
        ]
    );
    assert_eq!(with_fabric.forward, expected.forward);
    assert_eq!(with_fabric.name, expected.name);

    cfg.link.as_mut().unwrap().local_only = true;
    let local_only = build(&cfg);
    assert_eq!(local_only.port, None);
    assert_eq!(local_only.peers, with_fabric.peers);
}

#[test]
fn standalone_managed_link_defaults_http_forward_and_respects_an_override() {
    let mut cfg: crate::config::NodeConfig = serde_json::from_value(json!({
        "stateDir": "/nonexistent/state",
        "listen": {"unix":"/nonexistent/mcp.sock"},
        "tokens": {"hashDir":"/nonexistent/tokens"},
        "kernel": {"projects":[],"droiddProjects":[]}
    }))
    .unwrap();
    let config = |cfg: &crate::config::NodeConfig| {
        LocalOnboard::new(cfg, "fixture".into(), || false, || None).link_config
    };
    assert_eq!(
        config(&cfg).forward["arca/http/1"],
        cfg.state_dir.join(".http-ingress.sock")
    );
    cfg.link = Some(arca_link::Config {
        forward: std::collections::BTreeMap::from([(
            "arca/http/1".into(),
            "/nonexistent/override.sock".into(),
        )]),
        ..Default::default()
    });
    assert_eq!(
        config(&cfg).forward["arca/http/1"],
        Path::new("/nonexistent/override.sock")
    );
}

#[cfg(test)]
#[path = "local_onboard_tests.rs"]
mod tests;
