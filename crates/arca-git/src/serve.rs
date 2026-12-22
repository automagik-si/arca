//! `POST /v1/land`. Loopback only: TLS and other machines come with Arca's router.

use crate::land::Lander;
use crate::wire::{MAX_BUNDLE_BYTES, Outcome, parse_request};
use crate::{Error, Result, refuse, sha256};
use axum::Router;
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use std::sync::Arc;

pub fn router(lander: Arc<Lander>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/land", post(land))
        .with_state(lander)
}

async fn land(State(lander): State<Arc<Lander>>, request: Request) -> Response {
    let (code, json) = match answer(lander, request).await {
        Ok(outcome) => (
            outcome.http_code(),
            serde_json::to_string(&outcome).unwrap_or_default(),
        ),
        Err(e) => {
            let code = match &e {
                Error::Refused(code, _) => *code,
                Error::Internal(why) => {
                    eprintln!("{why}");
                    500
                }
            };
            (
                code,
                serde_json::json!({ "error": e.to_string() }).to_string(),
            )
        }
    };
    let code = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (code, [(header::CONTENT_TYPE, "application/json")], json).into_response()
}

async fn answer(lander: Arc<Lander>, request: Request) -> Result<Outcome> {
    let (head, body) = request.into_parts();
    let text = |name| {
        head.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    // Before the body is read. Which repository the token is for is checked after.
    let token = match text(header::AUTHORIZATION)
        .strip_prefix("Bearer ")
        .map(|t| sha256(t.as_bytes()))
    {
        Some(token) if lander.knows_token(&token) => token,
        _ => return refuse(401, "a valid token is required"),
    };
    let content_type = text(header::CONTENT_TYPE);
    let body = to_bytes(body, MAX_BUNDLE_BYTES + 64 * 1024)
        .await
        .or_else(|_| refuse(413, "the request is too large or broke off"))?;
    // A landing goes on when its client leaves; a retry with the same id then gets the answer.
    let work = tokio::task::spawn_blocking(move || {
        let (meta, bundle) = parse_request(&content_type, &body)?;
        if lander.config(&meta.repo)?.token_sha256.as_ref() != Some(&token) {
            return refuse(404, "no such repository");
        }
        let outcome = lander.land(&meta, bundle)?;
        if let Outcome::Landed { commit_sha, .. } = &outcome {
            let commit = commit_sha.clone();
            tokio::task::spawn_blocking(move || match lander.follow_up(&meta.repo, &commit) {
                Ok(problems) => problems
                    .iter()
                    .for_each(|p| eprintln!("{}: {p}", meta.repo)),
                Err(e) => eprintln!("{}: {e}", meta.repo),
            });
        }
        Ok(outcome)
    });
    work.await.map_err(|e| Error::Internal(e.to_string()))?
}
