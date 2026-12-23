use crate::{
    Config, Result,
    scaler::{Ask, Fabric, Lease, Registration, RegistryError},
};
use arca_provider::compute_profile::ComputeProfile;
use axum::{
    Extension, Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::{ConnectInfo, DefaultBodyLimit, Path, Request, State, rejection::JsonRejection},
    http::{HeaderMap, Method, StatusCode, header},
    middleware::{Next, from_fn},
    response::{IntoResponse, Response},
    routing::{delete, get},
};
use futures_util::stream;
use serde_json::{Map, Value, json};
use std::{collections::HashSet, net::SocketAddr, pin::pin, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{mpsc, watch},
    time::Instant,
};

const STATUS: &str = "/_arca/fabric/status";
const SLOTS: &str = "/_arca/fabric/slots";
const SLOT: &str = "/_arca/fabric/slots/{id}";
const MAX_REGISTRATION: usize = 64 * 1024;

async fn status(State(f): State<Arc<Fabric>>) -> Json<Value> {
    Json(f.status())
}

fn refuse(status: StatusCode, reason: &str) -> Response {
    (status, Json(json!({"error": reason}))).into_response()
}

// A paid rental is booting for this request, so tell the caller when to come back.
fn cold_start(retry_after_s: u64) -> Response {
    let minutes = retry_after_s.div_ceil(60).max(1);
    let reason = format!("starting, try again in {minutes} minutes");
    unavailable(&reason, retry_after_s.max(1))
}

fn unavailable(reason: &str, retry_after_s: u64) -> Response {
    let mut response = refuse(StatusCode::SERVICE_UNAVAILABLE, reason);
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, retry_after_s.into());
    response
}

// The listener address is already loopback. Check the peer too, and refuse a
// request when the server did not record one.
async fn loopback_only(req: Request, next: Next) -> Response {
    let local = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .is_some_and(|peer| peer.0.ip().to_canonical().is_loopback());
    if local {
        next.run(req).await
    } else {
        refuse(StatusCode::FORBIDDEN, "slot registry requires loopback")
    }
}

async fn list_slots(State(f): State<Arc<Fabric>>) -> Json<Value> {
    Json(f.registrations())
}

async fn register_slot(
    State(f): State<Arc<Fabric>>,
    body: std::result::Result<Json<Registration>, JsonRejection>,
) -> Response {
    let Json(slot) = match body {
        Ok(slot) => slot,
        Err(rejection) => return refuse(rejection.status(), "invalid slot registration"),
    };
    match f.register(slot) {
        Ok((true, slot)) => (StatusCode::CREATED, Json(slot)).into_response(),
        Ok((false, slot)) => Json(slot).into_response(),
        Err(RegistryError::Invalid(reason)) => refuse(StatusCode::BAD_REQUEST, reason),
        Err(RegistryError::Conflict(reason)) => refuse(StatusCode::CONFLICT, reason),
    }
}

async fn deregister_slot(State(f): State<Arc<Fabric>>, Path(id): Path<String>) -> StatusCode {
    if f.deregister(&id) {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    }
}

fn control_router() -> Router<Arc<Fabric>> {
    Router::new()
        .route(SLOTS, get(list_slots).post(register_slot))
        .route(SLOT, delete(deregister_slot))
        .layer(DefaultBodyLimit::max(MAX_REGISTRATION))
        .route_layer(from_fn(loopback_only))
        .route(STATUS, get(status))
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

// Audio uploads name their model in a form field, before or after the file.
fn form_model(boundary: &str, body: &[u8]) -> Option<String> {
    let delimiter = format!("--{boundary}");
    let mut rest = &body[find(body, delimiter.as_bytes())? + delimiter.len()..];
    let delimiter = format!("\r\n{delimiter}");
    while let Some(part) = rest.strip_prefix(b"\r\n") {
        let end = find(part, delimiter.as_bytes())?;
        let head = find(&part[..end], b"\r\n\r\n")?;
        let named = std::str::from_utf8(&part[..head]).is_ok_and(|head| {
            head.split("\r\n").any(|line| {
                line.split_once(':').is_some_and(|(name, value)| {
                    name.trim().eq_ignore_ascii_case("content-disposition")
                        && value
                            .split(';')
                            .any(|p| matches!(p.trim(), "name=\"model\"" | "name=model"))
                })
            })
        });
        if named {
            let value = std::str::from_utf8(&part[head + 4..end]).ok()?;
            return Some(value.trim().to_owned());
        }
        rest = &part[end + delimiter.len()..];
    }
    None
}

fn audio_model(headers: &HeaderMap, body: &[u8]) -> Option<String> {
    let content_type = headers.get(header::CONTENT_TYPE)?.to_str().ok()?;
    let (mime, params) = content_type.split_once(';').unwrap_or((content_type, ""));
    if mime.trim().eq_ignore_ascii_case("application/json") {
        let v: Value = serde_json::from_slice(body).ok()?;
        return v["model"].as_str().map(str::to_owned);
    }
    if !mime.trim().eq_ignore_ascii_case("multipart/form-data") {
        return None;
    }
    let boundary = params.split(';').find_map(|p| {
        let (name, value) = p.split_once('=')?;
        name.trim()
            .eq_ignore_ascii_case("boundary")
            .then(|| value.trim().trim_matches('"'))
    })?;
    form_model(boundary, body)
}

// A server may accept a part that has one of these fields and no type.
const IMAGE_KEYS: [&str; 2] = ["image_url", "input_image"];
// The fields of a message or content part that hold more content. Every other field is data,
// such as the arguments of a tool call, whose names mean nothing here.
const CONTENT_KEYS: [&str; 6] = [
    "content",
    "output",
    "outputs",
    "attachments",
    "images",
    "source",
];
// A stored prompt takes content under names that the caller chose.
const VARIABLES: &str = "variables";
const BYTES_PER_TOKEN: usize = 4;

/// Whether this message or content part, or any content inside it, is an image input. Chat
/// completions name the part `image_url`, responses `input_image` and Anthropic messages
/// `image`.
fn holds_image(v: &Value) -> bool {
    match v {
        Value::Array(items) => items.iter().any(holds_image),
        Value::Object(part) => {
            image_part(part)
                || part.iter().any(|(key, v)| match (key.as_str(), v) {
                    (VARIABLES, Value::Object(named)) => named.values().any(holds_image),
                    (key, v) if IMAGE_KEYS.contains(&key) => !v.is_null(),
                    (key, v) => CONTENT_KEYS.contains(&key) && holds_image(v),
                })
        }
        _ => false,
    }
}

fn image_part(part: &Map<String, Value>) -> bool {
    part.get("type")
        .and_then(Value::as_str)
        .is_some_and(|kind| kind == "input_image" || kind.starts_with("image"))
}

/// The size of the text in this message or content part, without its images.
fn text_bytes(v: &Value) -> usize {
    match v {
        Value::Array(items) => items.iter().map(text_bytes).sum(),
        Value::Object(part) if image_part(part) => 0,
        Value::Object(part) => part
            .iter()
            .map(|(key, v)| match (key.as_str(), v) {
                (VARIABLES, Value::Object(named)) => named
                    .iter()
                    .map(|(name, v)| name.len() + text_bytes(v))
                    .sum(),
                (key, _) if IMAGE_KEYS.contains(&key) => 0,
                (key, v) if CONTENT_KEYS.contains(&key) => key.len() + text_bytes(v),
                (key, v) => key.len() + data_bytes(v),
            })
            .sum(),
        _ => data_bytes(v),
    }
}

/// The size of data that a prompt repeats in full, such as a tool schema or the arguments of
/// a tool call. A number counts as one token, because it can be a token ID.
fn data_bytes(v: &Value) -> usize {
    match v {
        Value::String(text) => text.len(),
        Value::Number(_) => BYTES_PER_TOKEN,
        Value::Array(items) => items.iter().map(data_bytes).sum(),
        Value::Object(fields) => fields
            .iter()
            .map(|(key, v)| key.len() + data_bytes(v))
            .sum(),
        _ => 0,
    }
}

/// Estimate the prompt of a request in tokens. The answer that it asks for does not count.
fn prompt_tokens(input: &Value) -> usize {
    let content = ["messages", "input", "prompt", "system", "instructions"];
    let content = content.iter().filter_map(|key| input.get(key));
    let bytes = content.map(text_bytes).sum::<usize>() + input.get("tools").map_or(0, data_bytes);
    bytes.div_ceil(BYTES_PER_TOKEN)
}

fn inference(path: &str) -> bool {
    matches!(
        path,
        "/v1/chat/completions"
            | "/v1/responses"
            | "/v1/messages"
            | "/v1/embeddings"
            | "/v1/completions"
    ) || path.strip_prefix("/v1/audio/").is_some_and(|op| {
        !op.is_empty() && op.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    })
}

fn end_to_end(mut headers: HeaderMap) -> HeaderMap {
    let nominated: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_owned())
        .collect();
    for key in nominated {
        headers.remove(key);
    }
    for key in [
        "host",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(key);
    }
    headers
}

async fn gateway(
    State(f): State<Arc<Fabric>>,
    profile: Option<Extension<Arc<ComputeProfile>>>,
    req: Request,
) -> Response {
    let profile = profile.as_ref().map(|Extension(p)| p.as_ref());
    let path = req.uri().path();
    if req.method() == Method::HEAD || req.method() == Method::OPTIONS {
        return StatusCode::NO_CONTENT.into_response();
    }
    if req.method() == Method::GET {
        return match path {
            "/health" => StatusCode::OK.into_response(),
            "/ready" if f.ready() => StatusCode::OK.into_response(),
            "/ready" => StatusCode::SERVICE_UNAVAILABLE.into_response(),
            "/metrics" => {
                let active = f.status()["active_streams"].clone();
                format!("arca_gpu_fabric_active_streams {active}\n").into_response()
            }
            "/v1/models" => {
                let models: Vec<_> = f
                    .models_for_profile(profile)
                    .iter()
                    .map(|id| json!({"object":"model","id":id}))
                    .collect();
                Json(json!({"object":"list","data":models})).into_response()
            }
            _ => StatusCode::NOT_FOUND.into_response(),
        };
    }
    if req.method() != Method::POST || !inference(path) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let (mut parts, body) = req.into_parts();
    if profile.is_some() {
        for key in [
            "x-arca-custody",
            "x-arca-profile",
            "x-arca-country",
            "x-arca-tier",
        ] {
            parts.headers.remove(key);
        }
    }
    let Ok(bytes) = to_bytes(body, 64 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let audio = parts.uri.path().starts_with("/v1/audio/");
    let input = if audio {
        None
    } else {
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(v) if v.is_object() => Some(v),
            _ => return StatusCode::BAD_REQUEST.into_response(),
        }
    };
    let requested = if audio {
        audio_model(&parts.headers, &bytes)
    } else {
        input
            .as_ref()
            .and_then(|v| v["model"].as_str())
            .map(str::to_owned)
    };
    let too_long = input
        .as_ref()
        .is_some_and(|v| prompt_tokens(v) > f.cfg.policy.tier0_max_context);
    let heavy = too_long || parts.headers.get("x-arca-tier").is_some_and(|v| v == "1");
    let ask = Ask {
        model: requested.as_deref(),
        heavy,
        too_long,
        // Only these fields carry content. A tool schema may name an image field too.
        image: input.as_ref().is_some_and(|v| {
            let content = ["messages", "input", "prompt"];
            content.iter().filter_map(|key| v.get(key)).any(holds_image)
        }),
        audio,
    };
    // Not 400 or 413: callers answer those by sending the text again without the image.
    if f.cannot_read(profile, &ask) {
        return refuse(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "this model cannot read images",
        );
    }
    let uri = parts.uri.path_and_query().expect("inference path").as_str();
    let headers = end_to_end(parts.headers);
    let policy = &f.cfg.policy;
    let mut excluded = HashSet::new();
    let mut last_failure = None;
    // Replay is safe only under the placement policy of a pinned listener, or onto the
    // floor that the operator named as the fallback for this model.
    for _ in 0..policy.max_pre_first_byte_attempts {
        let Some(mut lease) = f.route_request(profile, &ask, &excluded) else {
            if let Some(seconds) = f.starting(profile, requested.as_deref(), &excluded) {
                return cold_start(seconds);
            }
            break;
        };
        if let Some(seconds) = lease.starting {
            return cold_start(seconds);
        }
        if lease.floor() {
            let limit = policy.tier0_queue_timeout_s.map(Duration::from_secs);
            let wake_wait = Duration::from_millis(policy.wake_queue_ms);
            let first_wait = limit.map_or(wake_wait, |limit| wake_wait.min(limit));
            let queued = Instant::now();
            // Both waits share one place in the queue.
            let mut slot = pin!(f.slots.clone().acquire_owned());
            let mut permit = tokio::time::timeout(first_wait, &mut slot).await;
            // A request that is refused before the wake time must not start paid work.
            if permit.is_err() && first_wait == wake_wait {
                if lease.burst_eligible {
                    f.press_for_profile(profile, requested.as_deref(), heavy, &excluded);
                }
                if let Some(limit) = limit {
                    let rest = limit.saturating_sub(queued.elapsed());
                    permit = tokio::time::timeout(rest, slot).await;
                }
            }
            if let Ok(Ok(permit)) = permit {
                lease.permit = Some(permit);
                lease.activate_floor();
            } else if let Some(seconds) = policy.tier0_queue_timeout_s {
                return unavailable("floor busy, try again shortly", seconds.clamp(1, 30));
            }
        }
        let (mut headers, mut body) = (headers.clone(), bytes.clone());
        if let Some((model, input)) = lease.rewrite_model.as_ref().zip(input.as_ref()) {
            let mut input = input.clone();
            input["model"] = json!(model);
            body = Bytes::from(input.to_string());
            headers.remove(header::CONTENT_LENGTH);
        }
        let replays = profile.is_some() || (lease.burst.is_some() && f.covers(&ask));
        let request = f
            .upstream
            .post(format!("{}{uri}", lease.endpoint().trim_end_matches('/')))
            .headers(headers)
            .body(body)
            .send();
        let failure = match tokio::time::timeout(
            Duration::from_secs(policy.response_header_timeout_s.into()),
            request,
        )
        .await
        {
            Ok(Ok(response))
                if replays && matches!(response.status().as_u16(), 529 | 503 | 502) =>
            {
                response.status()
            }
            Ok(Ok(response)) => {
                if profile.is_some() {
                    lease.record_response(false);
                }
                return stream_response(lease, response);
            }
            Ok(Err(_)) => StatusCode::BAD_GATEWAY,
            Err(_) => StatusCode::GATEWAY_TIMEOUT,
        };
        if !replays {
            return failure.into_response();
        }
        if profile.is_some() {
            lease.record_response(true);
        }
        excluded.insert(lease.id());
        last_failure = Some(failure);
    }
    if let Some(status) = last_failure {
        return status.into_response();
    }
    if too_long {
        // Waiting does not help, but a shorter chat does. Some clients compact on the code,
        // and others only on the lowercase words "maximum context length".
        let message = format!(
            "This chat exceeds the maximum context length of {} tokens; \
             shorten or compact the conversation",
            policy.tier0_max_context
        );
        let error = json!({"type":"invalid_request_error","code":"context_length_exceeded",
            "message":message});
        return (StatusCode::BAD_REQUEST, Json(json!({"error":error}))).into_response();
    }
    refuse(
        StatusCode::SERVICE_UNAVAILABLE,
        if profile.is_some() {
            "no eligible backend serves this model for compute profile"
        } else {
            "no healthy backend serves this model"
        },
    )
}

// Response headers commit the attempt. The stream pump never replays a request.
fn stream_response(lease: Lease, upstream: reqwest::Response) -> Response {
    let status = upstream.status();
    let headers = end_to_end(upstream.headers().clone());
    let inactivity = Duration::from_secs(lease.fabric.cfg.policy.stream_inactivity_s.into());
    let (tx, rx) = mpsc::channel(1);
    tokio::spawn(async move {
        let _lease = lease;
        let mut upstream = upstream;
        loop {
            let chunk = tokio::select! {
                _ = tx.closed() => return,
                result = tokio::time::timeout(inactivity, upstream.chunk()) => result,
            };
            let chunk = match chunk {
                Ok(Ok(chunk)) => chunk,
                _ => return,
            };
            let eof = chunk.is_none();
            if !matches!(
                tokio::time::timeout(inactivity, tx.send(chunk)).await,
                Ok(Ok(()))
            ) || eof
            {
                return;
            }
        }
    });
    // Only upstream EOF sends the sentinel. A pump timeout truncates the HTTP body.
    let chunks = stream::try_unfold(rx, |mut rx| async move {
        let chunk = rx
            .recv()
            .await
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
        Ok::<_, std::io::Error>(chunk.map(|bytes| (bytes, rx)))
    });
    let mut response = Response::new(Body::from_stream(chunks));
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

pub(super) fn inference_router(f: Arc<Fabric>, shared_admin: bool) -> Router {
    let mut app = Router::new();
    if shared_admin {
        app = app.merge(control_router());
    }
    app.fallback(gateway).with_state(f)
}

pub async fn serve(mut cfg: Config) -> Result<()> {
    cfg.validate_service()?;
    let public = TcpListener::bind(cfg.listen)
        .await
        .map_err(|_| "cannot bind inference listener")?;
    let admin = match cfg.admin_listen {
        Some(addr) if addr != cfg.listen => Some(
            TcpListener::bind(addr)
                .await
                .map_err(|_| "cannot bind admin listener")?,
        ),
        _ => None,
    };
    let mut profiles = Vec::new();
    for pl in &mut cfg.profile_listeners {
        let listener = TcpListener::bind(pl.listen)
            .await
            .map_err(|_| "cannot bind profile listener")?;
        // Port zero is assigned at bind time. Reject registrations pointing to it too.
        pl.listen = listener
            .local_addr()
            .map_err(|_| "cannot read profile address")?;
        profiles.push((listener, ComputeProfile::builtin(pl.profile)));
    }
    let f = Fabric::new(cfg)?;
    let app = inference_router(f.clone(), admin.is_none());
    let (shutdown, rx) = watch::channel(false);
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| "cannot listen for termination")?;
    let signal = async {
        tokio::select! { _=tokio::signal::ctrl_c()=>{}, _=term.recv()=>{} }
        shutdown.send_replace(true);
    };
    let serve_http = |listener, router: Router, mut stop: watch::Receiver<bool>| async move {
        let service = router.into_make_service_with_connect_info::<SocketAddr>();
        axum::serve(listener, service)
            .with_graceful_shutdown(async move {
                let _ = stop.wait_for(|v| *v).await;
            })
            .await
            .map_err(|_| "fabric listener failed")
    };
    let mut servers = vec![serve_http(public, app, rx.clone())];
    if let Some(listener) = admin {
        servers.push(serve_http(
            listener,
            control_router().with_state(f.clone()),
            rx.clone(),
        ));
    }
    for (listener, profile) in profiles {
        let router = inference_router(f.clone(), false).layer(Extension(Arc::new(profile)));
        servers.push(serve_http(listener, router, rx.clone()));
    }
    let listeners = futures_util::future::try_join_all(servers);
    let lifecycle = async {
        let result = tokio::select! {
            result = async { f.initialize().await; f.run().await } => result,
            () = f.clone().canaries() => Ok(()),
            _ = signal => Ok(()),
        };
        // Persist now in case open streams outlast the time allowed for shutdown.
        f.flush();
        result
    };
    let result = tokio::try_join!(listeners, lifecycle);
    f.flush();
    result.map(drop)
}
