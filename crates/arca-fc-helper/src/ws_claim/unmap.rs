//! `ws-unmap`. Skeleton: it takes the host lock and removes nothing, until its tests come.

use serde_json::json;

use super::WsHost;

pub fn ws_unmap(host: &WsHost<'_>, _svc: &str) -> Result<String, String> {
    let _held = host.hold()?;
    Ok(json!({ "unmapped": null }).to_string())
}
