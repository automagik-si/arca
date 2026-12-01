//! `ws-sweep` and `ws-release`. Skeleton: they take the host lock and settle nothing, until their tests come.

use serde_json::json;

use super::WsHost;

pub fn ws_sweep(host: &WsHost<'_>) -> Result<String, String> {
    let _held = host.hold()?;
    Ok(json!({ "swept": [], "fenced": [] }).to_string())
}

pub fn ws_release(
    host: &WsHost<'_>,
    svc: &str,
    _generation: u64,
    _token: &str,
) -> Result<String, String> {
    let _held = host.hold()?;
    Err(format!(
        "workspace {svc}: release refused: it is not that crash_orphan fence"
    ))
}
