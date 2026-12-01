//! `ws-state` and `ws-forget`. Skeleton: they take the host lock and look at nothing, until their tests come.

use serde_json::json;

use super::WsHost;

pub fn ws_state(host: &WsHost<'_>, svc: &str, pool: &str, image: &str) -> Result<String, String> {
    let _held = host.hold()?;
    Ok(json!({
        "target": { "svc": svc, "pool": pool, "poolNs": "", "image": image },
        "covers": null, "state": "absent", "image": null, "imageId": null, "generation": null, "boot": null,
        "bound": null, "removing": null, "fence": null, "handle": null, "mapped": [],
    })
    .to_string())
}

pub fn ws_forget(host: &WsHost<'_>, svc: &str, _token: &str) -> Result<String, String> {
    let _held = host.hold()?;
    Err(format!("workspace {svc}: forget refused: no claim"))
}
