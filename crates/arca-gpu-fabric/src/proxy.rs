use crate::{Config, Result, scaler::Fabric};
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use futures_util::stream;
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{mpsc, watch},
};

const STATUS: &str = "/_arca/fabric/status";

async fn status(State(f): State<Arc<Fabric>>) -> Json<Value> {
    Json(f.status())
}

fn inference(path: &str) -> bool {
    matches!(
        path,
        "/v1/chat/completions" | "/v1/responses" | "/v1/embeddings" | "/v1/completions"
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

async fn gateway(State(f): State<Arc<Fabric>>, req: Request) -> Response {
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
                    .cfg
                    .tier0
                    .model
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
    let (parts, body) = req.into_parts();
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
    let requested = input.as_ref().and_then(|v| v["model"].as_str());
    let model_trigger = requested.is_some()
        && requested != f.cfg.tier0.model.as_deref()
        && [Some(&f.cfg.tier1), f.cfg.fallback.as_ref()]
            .into_iter()
            .flatten()
            .any(|s| s.model.as_deref() == requested);
    let completion = input
        .as_ref()
        .and_then(|v| {
            v.get("max_completion_tokens")
                .or_else(|| v.get("max_output_tokens"))
                .or_else(|| v.get("max_tokens"))
        })
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let heavy = parts.headers.get("x-arca-tier").is_some_and(|v| v == "1")
        || model_trigger
        || (!audio
            && (bytes.len().div_ceil(4) as u64).saturating_add(completion)
                > f.cfg.policy.tier0_max_context as u64);
    let mut lease = f.admit(heavy);
    let slot = if let Some(idx) = lease.burst {
        f.slot(idx)
    } else {
        // Bound time in the floor's local admission queue. Continue on the floor while the rental boots.
        match tokio::time::timeout(
            Duration::from_millis(f.cfg.policy.wake_queue_ms),
            f.slots.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => lease.permit = Some(permit),
            _ => f.queue_pressure(),
        }
        &f.cfg.tier0
    };
    let uri = parts.uri.path_and_query().expect("inference path").as_str();
    let request = f
        .upstream
        .post(format!("{}{uri}", slot.endpoint.trim_end_matches('/')))
        .headers(end_to_end(parts.headers))
        .body(bytes)
        .send();
    let upstream = match tokio::time::timeout(
        Duration::from_secs(f.cfg.policy.response_header_timeout_s.into()),
        request,
    )
    .await
    {
        Ok(Ok(response)) => response,
        Ok(Err(_)) => return StatusCode::BAD_GATEWAY.into_response(),
        Err(_) => return StatusCode::GATEWAY_TIMEOUT.into_response(),
    };
    let status = upstream.status();
    let headers = end_to_end(upstream.headers().clone());
    let inactivity = Duration::from_secs(f.cfg.policy.stream_inactivity_s.into());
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
    let mut app = Router::new().fallback(gateway);
    if shared_admin {
        app = app.route(STATUS, get(status));
    }
    app.with_state(f)
}

pub async fn serve(cfg: Config) -> Result<()> {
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
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = stop.wait_for(|v| *v).await;
            })
            .await
            .map_err(|_| "fabric listener failed")
    };
    let listeners = async {
        let admin_http = async {
            if let Some(listener) = admin {
                serve_http(
                    listener,
                    Router::new()
                        .route(STATUS, get(status))
                        .with_state(f.clone()),
                    rx.clone(),
                )
                .await?;
            }
            Ok(())
        };
        tokio::try_join!(serve_http(public, app, rx.clone()), admin_http)?;
        Ok(())
    };
    let lifecycle = async {
        tokio::select! { result=async {f.initialize().await; f.run().await}=>result, _=signal=>Ok(()) }
    };
    tokio::try_join!(listeners, lifecycle)?;
    Ok(())
}
