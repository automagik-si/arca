//! The first-access UI and the shared assets bundled with this binary.

use axum::extract::Path;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Router, routing::get};

include!(concat!(env!("OUT_DIR"), "/ui_embed_generated.rs"));

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

pub(crate) fn router() -> Router {
    Router::new()
        .route(
            "/onboard",
            get(|| async { asset("self-hosted", "index.html") }),
        )
        .route(
            "/onboard/",
            get(|| async { asset("self-hosted", "index.html") }),
        )
        .route(
            "/onboard/{*path}",
            get(|Path(path): Path<String>| async move { asset("self-hosted", &path) }),
        )
        .merge(shared_router())
}

pub(crate) fn shared_router() -> Router {
    Router::new().route(
        "/shared/{*path}",
        get(|Path(path): Path<String>| async move { asset("shared", &path) }),
    )
}

fn content_type(path: &str) -> Option<&'static str> {
    Some(match path.rsplit_once('.')?.1 {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "woff2" => "font/woff2",
        "json" => "application/json",
        _ => return None,
    })
}

fn asset(directory: &str, path: &str) -> Response {
    if path.contains(['\\', '\0']) || path.split('/').any(|part| matches!(part, "" | "." | "..")) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(mime) = content_type(path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let key = format!("{directory}/{path}");
    let Some((_, body)) = ASSETS.iter().find(|(name, _)| *name == key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    (
        [
            (header::CONTENT_TYPE, mime),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::CONTENT_SECURITY_POLICY, CSP),
        ],
        *body,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::content_type;

    #[test]
    fn the_bundle_serves_only_the_supported_asset_types() {
        for (name, mime) in [
            ("app.html", "text/html; charset=utf-8"),
            ("app.js", "text/javascript; charset=utf-8"),
            ("app.css", "text/css; charset=utf-8"),
            ("logo.svg", "image/svg+xml"),
            ("logo.png", "image/png"),
            ("typeface.woff2", "font/woff2"),
            ("data.json", "application/json"),
        ] {
            assert_eq!(content_type(name), Some(mime));
        }
        assert_eq!(content_type("data.txt"), None);
        assert_eq!(content_type("data"), None);
    }
}
