//! Write the pinned Garage image's native config before Incus starts it.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::SocketAddr;

use arca_kernel::net::canonical_routable_endpoint;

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

pub(crate) fn render(config: &BTreeMap<String, String>) -> Result<String, IncusError> {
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
            canonical_routable_endpoint(value)
                .map(|_| quote(value))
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
    if get("GARAGE_CONFIG_FILE").is_some_and(|path| path != ServiceFile::GarageConfig.path()) {
        return Err(invalid("GARAGE_CONFIG_FILE"));
    }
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
                        && id
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                        && canonical_routable_endpoint(address).is_some()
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

#[cfg(test)]
mod tests {
    use super::*;

    const RPC_SECRET: &str = "aBcDaBcDaBcDaBcDaBcDaBcDaBcDaBcDaBcDaBcDaBcDaBcDaBcDaBcDaBcDaBcD";
    const ADMIN_TOKEN: &str = "fixture-admin_00";

    fn config() -> BTreeMap<String, String> {
        [
            ("GARAGE_CONFIG_FILE", "/garage.toml"),
            ("GARAGE_METADATA_DIR", "/data/meta"),
            ("GARAGE_DATA_DIR", "/data/data"),
            ("GARAGE_DB_ENGINE", "lmdb"),
            ("GARAGE_REPLICATION_FACTOR", "2"),
            ("GARAGE_CONSISTENCY_MODE", "consistent"),
            ("GARAGE_RPC_BIND_ADDR", "0.0.0.0:3901"),
            ("GARAGE_RPC_PUBLIC_ADDR", "node-a.example.test:3901"),
            ("GARAGE_S3_API_BIND_ADDR", "0.0.0.0:3900"),
            ("GARAGE_S3_API_S3_REGION", "garage"),
            ("GARAGE_ADMIN_API_BIND_ADDR", "127.0.0.1:3903"),
            ("GARAGE_RPC_SECRET", RPC_SECRET),
            ("GARAGE_ADMIN_TOKEN", ADMIN_TOKEN),
        ]
        .into_iter()
        .map(|(key, value)| (format!("environment.{key}"), value.to_owned()))
        .collect()
    }

    #[test]
    fn renders_native_config_with_zero_or_multiple_peers_and_no_secrets() {
        let mut config = config();
        let first = format!("{}@node-b.example.test:3901", "b".repeat(64));
        let second = format!("{}@[2001:db8::c]:3901", "c".repeat(64));
        let expected = "\
metadata_dir = \"/data/meta\"
data_dir = \"/data/data\"
db_engine = \"lmdb\"
replication_factor = 2
consistency_mode = \"consistent\"
rpc_bind_addr = \"0.0.0.0:3901\"
rpc_public_addr = \"node-a.example.test:3901\"
bootstrap_peers = []
[s3_api]
api_bind_addr = \"0.0.0.0:3900\"
s3_region = \"garage\"
[admin]
api_bind_addr = \"127.0.0.1:3903\"
";
        assert_eq!(render(&config).unwrap(), expected, "unset peers");
        for (peers, expected_peers) in [
            (String::new(), "[]".into()),
            (
                format!("{first},{second}"),
                format!("[\"{first}\", \"{second}\"]"),
            ),
        ] {
            config.insert("environment.GARAGE_BOOTSTRAP_PEERS".into(), peers);
            let rendered = render(&config).unwrap();
            assert_eq!(rendered, expected.replace("[]", &expected_peers));
            for forbidden in [
                "GARAGE_RPC_SECRET",
                "GARAGE_ADMIN_TOKEN",
                RPC_SECRET,
                ADMIN_TOKEN,
            ] {
                assert!(!rendered.contains(forbidden));
            }
        }
    }

    fn assert_invalid(key: &str, value: &str) {
        let mut config = config();
        config.insert(format!("environment.{key}"), value.to_owned());
        assert_eq!(render(&config), Err(invalid(key)), "invalid {key} accepted");
    }

    #[test]
    fn rejects_invalid_secrets_and_config_path() {
        for value in ["a".repeat(63), "g".repeat(64)] {
            assert_invalid("GARAGE_RPC_SECRET", &value);
        }
        for value in [
            "",
            "admin+",
            "admin/",
            "admin=",
            "admin token",
            "admin\ntoken",
        ] {
            assert_invalid("GARAGE_ADMIN_TOKEN", value);
        }
        for value in ["", "/data/garage.toml"] {
            assert_invalid("GARAGE_CONFIG_FILE", value);
        }
        let mut config = config();
        config.remove("environment.GARAGE_CONFIG_FILE");
        assert!(render(&config).is_ok(), "only path overrides are validated");
    }

    #[test]
    fn rejects_invalid_rpc_addresses_and_bootstrap_peers() {
        let peer_id = "a".repeat(64);
        for address in [
            "node-a",
            "node-a:",
            "node-a:http",
            "node-a:65536",
            "node-a:0",
            "node-a:03901",
            "127.0.0.1:3901",
            "[::1]:3901",
            "0.0.0.0:3901",
            "[::]:3901",
            "[::ffff:127.0.0.1]:3901",
            "[::ffff:0.0.0.0]:3901",
            "localhost:3901",
            "node-a.localhost:3901",
            "fe80::1:3901",
            "node_a:3901",
            "node-a/extra:3901",
        ] {
            assert_invalid("GARAGE_RPC_PUBLIC_ADDR", address);
            assert_invalid("GARAGE_BOOTSTRAP_PEERS", &format!("{peer_id}@{address}"));
        }
        for id in ["a".repeat(63), "A".repeat(64), "g".repeat(64)] {
            assert_invalid("GARAGE_BOOTSTRAP_PEERS", &format!("{id}@node-a:3901"));
        }
        assert_invalid("GARAGE_BOOTSTRAP_PEERS", &format!("{peer_id}node-a:3901"));
        assert_invalid("GARAGE_BOOTSTRAP_PEERS", &format!("{peer_id}@node-a:3901,"));
    }

    #[test]
    fn quotes_controls_and_toml_injection_as_one_basic_string() {
        for (value, escaped) in [
            ("\"", r#""\"""#),
            ("\\", r#""\\""#),
            ("\n", r#""\n""#),
            ("\r", r#""\r""#),
            ("\t", r#""\t""#),
            ("\u{7f}", r#""\u007f""#),
            (
                "\"]\n[admin]\napi_bind_addr = \"0.0.0.0:9999",
                r#""\"]\n[admin]\napi_bind_addr = \"0.0.0.0:9999""#,
            ),
        ] {
            assert_eq!(quote(value), escaped);
            assert_eq!(serde_json::from_str::<String>(escaped).unwrap(), value);
        }
    }
}
