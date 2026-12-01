//! `ws-map`. Skeleton: it takes the host lock and maps nothing, until its tests come.

use super::WsHost;

pub fn ws_map(
    host: &WsHost<'_>,
    svc: &str,
    _generation: u64,
    _pool: &str,
    _image: &str,
) -> Result<String, String> {
    let _held = host.hold()?;
    Err(format!("workspace {svc}: no map was made"))
}
