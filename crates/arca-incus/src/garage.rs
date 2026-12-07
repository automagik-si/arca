//! Write the pinned Garage image's native config before Incus starts it.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::SocketAddr;

use crate::exec::{SERVICE_PROJECT, ServiceFile};
use crate::{IncusError, Owned, UnixIncusWriter};

pub(crate) fn is_member(project: &str, config: &BTreeMap<String, String>) -> bool {
    project == SERVICE_PROJECT
        && config
            .get("user.arca.template")
            .is_some_and(|name| name == "garage")
}

pub(crate) fn prepare(writer: &UnixIncusWriter, owned: &Owned) -> Result<(), IncusError> {
    let config = render(owned.config())?;
    writer.write_service_file(owned, &ServiceFile::GarageConfig, config.as_bytes())
}

fn invalid(key: &str) -> IncusError {
    IncusError::Refused(format!("Garage needs a valid {key} before it can start"))
}

fn render(config: &BTreeMap<String, String>) -> Result<String, IncusError> {
    let get = |key| {
        config
            .get(&format!("environment.{key}"))
            .map(String::as_str)
    };
    let required = |key| {
        get(key)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| invalid(key))
    };
    let endpoint = |key| {
        required(key).and_then(|value| {
            endpoint_text(value)
                .then(|| quote(value))
                .ok_or_else(|| invalid(key))
        })
    };
    let bind = |key| {
        required(key).and_then(|value| {
            value
                .parse::<SocketAddr>()
                .ok()
                .filter(|addr| addr.port() > 0)
                .map(|addr| quote(&addr.to_string()))
                .ok_or_else(|| invalid(key))
        })
    };
    let rpc_secret = required("GARAGE_RPC_SECRET")?;
    if rpc_secret.len() != 64 || !rpc_secret.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid("GARAGE_RPC_SECRET"));
    }
    let token = required("GARAGE_ADMIN_TOKEN")?;
    if !token
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(invalid("GARAGE_ADMIN_TOKEN"));
    }
    let peers = get("GARAGE_BOOTSTRAP_PEERS").unwrap_or("");
    let peers = if peers.is_empty() {
        Vec::new()
    } else {
        peers
            .split(',')
            .map(|peer| {
                let valid = peer.split_once('@').is_some_and(|(id, address)| {
                    id.len() == 64
                        && id.bytes().all(|byte| byte.is_ascii_hexdigit())
                        && endpoint_text(address)
                });
                valid
                    .then(|| quote(peer))
                    .ok_or_else(|| invalid("GARAGE_BOOTSTRAP_PEERS"))
            })
            .collect::<Result<Vec<_>, _>>()?
    };
    let replication = required("GARAGE_REPLICATION_FACTOR")?
        .parse::<u8>()
        .ok()
        .filter(|factor| (1..=3).contains(factor))
        .ok_or_else(|| invalid("GARAGE_REPLICATION_FACTOR"))?;

    Ok(format!(
        "metadata_dir = {}\ndata_dir = {}\ndb_engine = {}\nreplication_factor = {replication}\n\
         consistency_mode = {}\nrpc_bind_addr = {}\nrpc_public_addr = {}\nbootstrap_peers = [{}]\n\
         [s3_api]\napi_bind_addr = {}\ns3_region = {}\n[admin]\napi_bind_addr = {}\n",
        quote(required("GARAGE_METADATA_DIR")?),
        quote(required("GARAGE_DATA_DIR")?),
        quote(required("GARAGE_DB_ENGINE")?),
        quote(required("GARAGE_CONSISTENCY_MODE")?),
        bind("GARAGE_RPC_BIND_ADDR")?,
        endpoint("GARAGE_RPC_PUBLIC_ADDR")?,
        peers.join(", "),
        bind("GARAGE_S3_API_BIND_ADDR")?,
        quote(required("GARAGE_S3_API_S3_REGION")?),
        bind("GARAGE_ADMIN_API_BIND_ADDR")?,
    ))
}

fn quote(value: &str) -> String {
    // JSON and TOML basic strings share these escapes, except JSON can leave DEL literal.
    serde_json::Value::String(value.to_owned())
        .to_string()
        .replace('\u{7f}', "\\u007f")
}

fn endpoint_text(value: &str) -> bool {
    value.rsplit_once(':').is_some_and(|(host, port)| {
        !host.is_empty()
            && host.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']')
            })
            && port.parse::<u16>().is_ok_and(|port| port > 0)
    })
}
