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

const PROVIDER_FILE: &str = "local-provider.json";
const MANAGED_LINK: &str = "local-link-enabled";
const INCUS_BUDGET: Duration = Duration::from_secs(2);
const JOIN_BUDGET: Duration = Duration::from_secs(15);
const DOCTOR_BUDGET: Duration = Duration::from_secs(20);
const MESSAGE_LIMIT: usize = 4_000;
const HISTORY_LIMIT: usize = 100;
const DOCTOR_CONTEXT_LIMIT: usize = 12;

pub(crate) struct LocalOnboard {
    node_name: String,
    state_dir: PathBuf,
    incus_socket: PathBuf,
    has_managed_services: Box<dyn Fn() -> bool + Send + Sync>,
    link_config: arca_link::Config,
    managed_link: Mutex<Option<Link>>,
}

impl LocalOnboard {
    pub(crate) fn new(
        cfg: &crate::config::NodeConfig,
        node_name: String,
        has_managed_services: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Self {
        let mut link_config = cfg.link.clone().unwrap_or_default();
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
            incus_socket: cfg.incus.socket.clone(),
            has_managed_services: Box::new(has_managed_services),
            link_config,
            managed_link: Mutex::new(None),
        }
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
            let client = UnixIncus::new(self.incus_socket.clone()).with_total_budget(INCUS_BUDGET);
            let incus_ready = client.get("/1.0").is_ok();
            let incus_projects = incus_ready
                && client
                    .get("/1.0/projects?recursion=1")
                    .is_ok_and(|projects| {
                        projects.as_array().is_some_and(|projects| {
                            projects.iter().any(|project| {
                                project["name"]
                                    .as_str()
                                    .is_some_and(|name| name != "default")
                            })
                        })
                    });
            let adopted = AdoptionRecord::open(&self.state_dir)
                .is_ok_and(|record| !record.adopted().is_empty());
            NodeFacts {
                incus_ready,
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

    async fn ensure_link(&self, state: &LinkState) -> arca_link::Result<()> {
        let mut managed = self.managed_link.lock().await;
        if state.status().is_ok() {
            return Ok(());
        }
        let network = if self.link_config.local_only {
            Network::local()
        } else {
            Network::N0
        };
        let result = Link::start(state.clone(), self.link_config.clone(), network).await;
        match result {
            Ok(link) => {
                atomic_private(&self.state_dir, MANAGED_LINK, b"").map_err(|_| {
                    arca_link::Error::Runtime("could not save the local link setting")
                })?;
                *managed = Some(link);
                Ok(())
            }
            // A simultaneous caller (including the separate CLI) may have started the endpoint.
            Err(_) if state.status().is_ok() => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub(crate) async fn resume_link(&self) {
        if self.state_dir.join(MANAGED_LINK).is_file()
            && let Ok(state) = self.link_state()
            && self.ensure_link(&state).await.is_err()
        {
            eprintln!("arca: the local cluster link could not restart");
        }
    }

    pub(crate) async fn shutdown_link(&self) {
        if let Some(link) = self.managed_link.lock().await.take() {
            link.shutdown().await;
        }
    }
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
    let direct = request
        .extensions()
        .get::<ConnectInfo<UnixPeer>>()
        .and_then(|ConnectInfo(peer)| peer.pid)
        .is_some_and(|pid| {
            is_direct_process(pid)
                && !(local.state_dir.join("status.json").is_file()
                    && local
                        .link_state()
                        .is_ok_and(|state| state.status().is_ok_and(|status| status.pid == pid)))
        });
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
    DeepseekAccount,
}

impl ProviderKind {
    fn label(self) -> &'static str {
        match self {
            Self::ClaudeAcp => "Claude Code (ACP)",
            Self::CodexAcp => "Codex (ACP)",
            Self::DeepseekKey => "DeepSeek (API key)",
            Self::DeepseekAccount => "DeepSeek (account)",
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

fn atomic_private(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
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
    if provider.kind == ProviderKind::DeepseekKey {
        let key = provider.api_key.as_deref().unwrap_or_default().trim();
        if key.is_empty() || key.len() > 4096 || !key.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(ApiError::bad("A valid DeepSeek API key is required."));
        }
        provider.api_key = Some(key.to_owned());
    } else {
        provider.api_key = None;
    }
    let kind = provider.kind;
    let failed = || ApiError::internal("Provider settings could not be saved.");
    let bytes = serde_json::to_vec(&provider).map_err(|_| failed())?;
    tokio::task::spawn_blocking(move || atomic_private(&local.state_dir, PROVIDER_FILE, &bytes))
        .await
        .map_err(|_| failed())?
        .map_err(|_| failed())?;
    Ok(Json(
        json!({"ok": true, "configured": true, "kind": kind, "label": kind.label()}),
    ))
}

fn executable_on_path(executable: &str) -> bool {
    env::var_os("PATH").is_some_and(|path| {
        env::split_paths(&path)
            .filter(|dir| dir.is_absolute())
            .any(|dir| {
                let path = dir.join(executable);
                path.is_file() && rustix::fs::access(path, rustix::fs::Access::EXEC_OK).is_ok()
            })
    })
}

#[derive(Serialize)]
struct PeerSummary {
    name: String,
    connected: bool,
}

fn peers(state: &LinkState) -> Vec<PeerSummary> {
    let paths = state.paths().unwrap_or_default();
    state
        .peers()
        .unwrap_or_default()
        .into_iter()
        .map(|peer| PeerSummary {
            connected: paths
                .get(&peer.name)
                .is_some_and(|path| matches!(path.via.as_str(), "direct" | "relay")),
            name: peer.name,
        })
        .collect()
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
                {"id": ProviderKind::ClaudeAcp, "label": ProviderKind::ClaudeAcp.label(), "available": executable_on_path("claude")},
                {"id": ProviderKind::CodexAcp, "label": ProviderKind::CodexAcp.label(), "available": executable_on_path("codex")}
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
    let state = local.link_state()?;
    let operation = async {
        local.ensure_link(&state).await?;
        arca_link::join_running(&state, &link).await
    };
    let peer = tokio::time::timeout(JOIN_BUDGET, operation)
        .await
        .map_err(|_| ApiError::peer())?
        .map_err(|_| ApiError::peer())?;
    let members = peers(&state);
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
    let state = local.link_state()?;
    let operation = async {
        local.ensure_link(&state).await?;
        state.pair(minutes)
    };
    let output = tokio::time::timeout(JOIN_BUDGET, operation)
        .await
        .map_err(|_| ApiError::internal("The local pairing link could not be created."))?
        .map_err(|_| ApiError::internal("The local pairing link could not be created."))?;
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

fn doctor_status(node: &str, facts: &NodeFacts) -> String {
    let incus = if facts.incus_ready {
        "responde"
    } else {
        "indisponível"
    };
    let projects = if facts.has_projects {
        "encontrados"
    } else {
        "nenhum encontrado"
    };
    format!(
        "Nó {node}. Incus: {incus}. Projetos ou serviços: {projects}. Pares na malha: {}.",
        facts.peers.len()
    )
}

async fn deepseek_reply(key: &str, request: &DoctorRequest, status: &str) -> Option<String> {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .ok()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let client = reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(DOCTOR_BUDGET)
        .build()
        .ok()?;
    let prompt = format!(
        "Você é o Doctor do Arca. Responda em português do Brasil, de forma breve e prática. Use o estado do nó informado, indique quando não souber e nunca alegue ter executado ações. Estado: {status}"
    );
    let mut messages = vec![json!({"role": "system", "content": prompt})];
    messages.extend(request.recent_history().iter().map(|turn| json!(turn)));
    messages.push(json!({"role": "user", "content": request.message}));
    let mut response = client
        .post("https://api.deepseek.com/chat/completions")
        .bearer_auth(key)
        .header(header::CONTENT_TYPE, "application/json")
        .body(
            json!({"model": "deepseek-chat", "messages": messages, "max_tokens": 512}).to_string(),
        )
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len() + chunk.len() > 64 * 1024 {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    let reply: Value = serde_json::from_slice(&bytes).ok()?;
    let reply = reply["choices"][0]["message"]["content"].as_str()?.trim();
    (!reply.is_empty()).then(|| reply.replace(key, "[redigido]"))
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
            "The message or chat history is out of bounds.",
        ));
    }
    let facts = local.clone().facts().await?;
    let status = doctor_status(&local.node_name, &facts);
    let mut deepseek_unavailable = false;
    if let Some(Provider {
        kind: ProviderKind::DeepseekKey,
        api_key: Some(key),
    }) = read_provider(&local.state_dir)
        && !key.is_empty()
    {
        if let Ok(Some(reply)) =
            tokio::time::timeout(DOCTOR_BUDGET, deepseek_reply(&key, &request, &status)).await
        {
            return Ok(Json(
                json!({"reply": reply, "provider": "deepseek-key", "cards": [], "hasProjects": facts.has_projects}),
            ));
        }
        deepseek_unavailable = true;
    }

    let message = request.message.to_lowercase();
    let guidance = if ["cluster", "pair", "pare", "malha"]
        .iter()
        .any(|word| message.contains(word))
    {
        "Na seção de cluster, gere um link para outro nó ou cole o link recebido. Use o link antes que ele expire."
    } else {
        "Você pode consultar o estado do nó, configurar um provedor ou parear outro nó pela interface local."
    };
    let incus_guidance = if facts.incus_ready {
        ""
    } else {
        " Confira se o Incus está rodando e se o usuário do Arca tem acesso ao socket configurado."
    };
    let mode = if deepseek_unavailable {
        "A consulta ao DeepSeek falhou. Resposta do Doctor local."
    } else {
        "Resposta do Doctor local."
    };
    Ok(Json(
        json!({"reply": format!("{mode} {status} {guidance}{incus_guidance}"), "provider": "local", "cards": [], "hasProjects": facts.has_projects}),
    ))
}

#[cfg(test)]
#[path = "local_onboard_tests.rs"]
mod tests;
