//! One private work directory and one pinned policy per stdio session.
#![forbid(unsafe_code)]
mod aws;
mod inventory;
pub mod lifecycle;
mod opaque;
mod quote;
mod sts;
mod xml;

use arca_provider::wire::*;
use aws::Http;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json, value::RawValue};
use std::{
    fs::{self, OpenOptions},
    io::Read,
    net::SocketAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use sts::Federation;

type Result<T> = std::result::Result<T, Failure>;
fn now_ms() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Failure::Incomplete)?
        .as_millis()
        .try_into()
        .map_err(|_| Failure::Incomplete)
}

fn id(raw: &str) -> Result<Id> {
    raw.to_owned().try_into().map_err(|_| Failure::Incomplete)
}

pub fn parse<T: DeserializeOwned>(raw: &str) -> Result<T> {
    serde_json::from_str(raw).map_err(|_| Failure::PolicyDenied)
}

fn forbidden(text: &str) -> bool {
    if text.contains("AKIA") || text.contains("ASIA") {
        return true;
    }
    let text = text.to_ascii_lowercase().replace(['_', '-'], "");
    [
        "accesskeyid",
        "secretaccesskey",
        "sessiontoken",
        "awssharedcredentialsfile",
        "awsconfigfile",
        "awsprofile",
        "awsdefaultprofile",
        "awsaccesskey",
        "awssecretkey",
        "privatekey",
    ]
    .iter()
    .any(|s| text.contains(s))
}

fn private_file(work: &Path, path: &str) -> Result<String> {
    let dir = fs::metadata(work).map_err(|_| Failure::PolicyDenied)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(work.join(path))
        .map_err(|_| Failure::PolicyDenied)?;
    let meta = file.metadata().map_err(|_| Failure::PolicyDenied)?;
    if dir.mode() & 0o7777 != 0o700
        || !meta.is_file()
        || meta.mode() & 0o7777 != 0o600
        || meta.uid() != dir.uid()
    {
        return Err(Failure::PolicyDenied);
    }
    let mut data = String::new();
    file.take(256 * 1024 + 1)
        .read_to_string(&mut data)
        .map_err(|_| Failure::PolicyDenied)?;
    if data.len() > 256 * 1024 {
        return Err(Failure::PolicyDenied);
    }
    Ok(data)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    scope: Scope,
    purpose: Id,
    policy_rev: Digest,
    region: Id,
    federation: Federation,
    test_loopback: Option<SocketAddr>,
    #[serde(default)]
    rates: Vec<quote::Rate>,
}

pub struct Plugin {
    config: Config,
    http: Http,
    snapshot: Option<inventory::Snapshot>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Params {
    scope: Scope,
    purpose: Id,
    policy_rev: Digest,
    input: Box<RawValue>,
}

enum Input {
    Quote(Box<quote::Query>),
    Discover(PageQuery),
    Poll(OpId),
    Resource(ResourceKey),
}

impl Config {
    fn load(work: &Path) -> Result<Self> {
        let raw = private_file(work, "aws.json")?;
        // Scan configuration here. JWT header and claims are scanned after
        // decoding in sts::segment, since the signature is opaque.
        if forbidden(&raw) || forbidden(&parse::<Value>(&raw)?.to_string()) {
            return Err(Failure::PolicyDenied);
        }
        parse(&raw)
    }
}

impl Plugin {
    pub fn load() -> Result<Self> {
        check_environment()?;
        let config = Config::load(Path::new("."))?;
        let http = Http::new(config.test_loopback)?;
        Ok(Self {
            config,
            http,
            snapshot: None,
        })
    }

    pub async fn read(&mut self, method: Method, params: Params) -> Result<Value> {
        let cfg = &mut self.config;
        if params.scope != cfg.scope
            || params.purpose != cfg.purpose
            || params.policy_rev != cfg.policy_rev
        {
            return Err(Failure::PolicyDenied);
        }
        let raw = params.input.get();
        let scope = &cfg.scope;
        let read = match method {
            Method::Quote => Input::Quote(parse(raw)?),
            Method::Discover => Input::Discover(parse(raw)?),
            Method::Poll => Input::Poll(parse(raw)?),
            Method::Observe | Method::CapacityObserve | Method::Inventory => {
                let key: ResourceKey = parse(raw)?;
                if key.scope != *scope || key.region != cfg.region {
                    return Err(Failure::PolicyDenied);
                }
                Input::Resource(key)
            }
        };
        if matches!(&read, Input::Discover(q) if *q == PageQuery::default()) {
            self.snapshot = None;
        }
        if cfg
            .rates
            .iter()
            .any(|r| r.region != cfg.region || r.linked != scope.provider_account)
        {
            return Err(Failure::PolicyDenied);
        }
        let credentials = cfg
            .federation
            .exchange(
                &self.http,
                &scope.provider_account,
                &cfg.region,
                Path::new("."),
                sts::AccessMode::ReadOnly,
            )
            .await?;
        match read {
            Input::Quote(query) => Ok(json!(quote::offers(scope, &cfg.rates, *query)?)),
            Input::Discover(query) => {
                if query == PageQuery::default() {
                    self.snapshot =
                        Some(inventory::scan(&self.http, scope, &cfg.region, &credentials).await?);
                }
                Ok(json!(
                    self.snapshot
                        .as_ref()
                        .ok_or(Failure::Incomplete)?
                        .page(query)?
                ))
            }
            Input::Poll(operation) => {
                let snapshot = self.snapshot.as_ref().ok_or(Failure::Incomplete)?;
                if operation != snapshot.digest {
                    return Err(Failure::Incomplete);
                }
                Ok(json!(Progress {
                    operation,
                    complete: true
                }))
            }
            Input::Resource(key) => {
                let current = inventory::scan(&self.http, scope, &cfg.region, &credentials).await?;
                if method == Method::Inventory {
                    Ok(json!(current.graph(key)?))
                } else {
                    Ok(json!(current.observe(&key)?))
                }
            }
        }
    }
}

fn check_environment() -> Result<()> {
    for (name, value) in std::env::vars_os() {
        let value = value.to_string_lossy();
        if forbidden(&name.to_string_lossy())
            || forbidden(&value)
            || serde_json::from_str::<Value>(&value).is_ok_and(|v| forbidden(&v.to_string()))
        {
            return Err(Failure::PolicyDenied);
        }
    }
    Ok(())
}
