//! One private work directory and one pinned policy per stdio session.
#![forbid(unsafe_code)]
mod gcp;
mod inventory;
mod quote;
mod wif;

use arca_provider::wire::*;
use gcp::Http;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json, value::RawValue};
use std::{
    fs::{self, File},
    io::{self, BufRead, Read, Write},
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    time::{SystemTime, UNIX_EPOCH},
};
use wif::{Federation, IdentityRole};

type Result<T> = std::result::Result<T, Failure>;
const FRAME: u64 = 2 << 20;
const METHODS: [Method; 6] = [
    Method::Discover,
    Method::Observe,
    Method::Poll,
    Method::CapacityObserve,
    Method::Quote,
    Method::Inventory,
];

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

fn parse<T: DeserializeOwned>(raw: &str) -> Result<T> {
    serde_json::from_str(raw).map_err(|_| Failure::PolicyDenied)
}

fn forbidden(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    [
        "google_application_credentials",
        "private_key",
        "private key-----",
        "service_account",
    ]
    .iter()
    .any(|s| text.contains(s))
}

fn private_file(path: &str) -> Result<String> {
    let dir = fs::metadata(".").map_err(|_| Failure::PolicyDenied)?;
    let meta = fs::symlink_metadata(path).map_err(|_| Failure::PolicyDenied)?;
    if dir.mode() & 0o077 != 0
        || !meta.is_file()
        || meta.mode() & 0o077 != 0
        || meta.uid() != dir.uid()
    {
        return Err(Failure::PolicyDenied);
    }
    let mut data = String::new();
    File::open(path)
        .and_then(|file| file.take(256 * 1024 + 1).read_to_string(&mut data))
        .map_err(|_| Failure::PolicyDenied)?;
    if data.len() > 256 * 1024 || forbidden(&data) {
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
    federation: Federation,
    test_loopback: Option<SocketAddr>,
    #[serde(default)]
    rates: Vec<quote::Rate>,
}

struct Plugin {
    config: Config,
    http: Http,
    snapshot: Option<inventory::Snapshot>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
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

impl Plugin {
    fn load() -> Result<Self> {
        for (name, value) in std::env::vars_os() {
            let value = value.to_string_lossy();
            if forbidden(&name.to_string_lossy())
                || forbidden(&value)
                || serde_json::from_str::<Value>(&value).is_ok_and(|v| forbidden(&v.to_string()))
            {
                return Err(Failure::PolicyDenied);
            }
        }
        let raw = private_file("gcp.json")?;
        let config: Config = parse(&raw)?;
        if forbidden(&parse::<Value>(&raw)?.to_string()) {
            return Err(Failure::PolicyDenied);
        }
        let http = Http::new(config.test_loopback)?;
        Ok(Self {
            config,
            http,
            snapshot: None,
        })
    }

    async fn read(&mut self, method: Method, params: Params) -> Result<Value> {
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
                if key.scope != *scope {
                    return Err(Failure::PolicyDenied);
                }
                Input::Resource(key)
            }
        };
        let token = cfg
            .federation
            .exchange(&self.http, IdentityRole::Lifecycle, &scope.provider_account)
            .await?;
        match read {
            Input::Quote(query) => Ok(json!(quote::offers(scope, &cfg.rates, *query)?)),
            Input::Discover(query) => {
                if query == PageQuery::default() {
                    self.snapshot = None;
                    self.snapshot = Some(inventory::scan(&self.http, scope, &token, None).await?);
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
                let target = (method != Method::Inventory).then_some(&key);
                let current = inventory::scan(&self.http, scope, &token, target).await?;
                if method == Method::Inventory {
                    Ok(json!(current.graph(key)?))
                } else {
                    Ok(json!(current.observe(&key)?))
                }
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    jsonrpc: String,
    id: u64,
    method: String,
    params: Box<RawValue>,
}

fn error(id: u64, code: i32, failure: Failure) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":"request refused","data":failure}})
}

async fn dispatch(plugin: &mut Option<Plugin>, request: Request) -> Value {
    let id = request.id;
    let raw = request.params.get();
    let result = if request.method == "initialize" {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Init {
            protocol: String,
            schema: u32,
        }
        match parse::<Init>(raw) {
            Ok(init) if plugin.is_none() && init.protocol == PROTOCOL && init.schema == SCHEMA => {
                Plugin::load().map(|session| {
                    *plugin = Some(session);
                    json!({"protocol":PROTOCOL,"schema":SCHEMA,"capabilities":METHODS})
                })
            }
            _ => Err(Failure::Unsupported),
        }
    } else {
        let Ok(method) = serde_json::from_value::<Method>(Value::String(request.method)) else {
            return error(id, -32601, Failure::Unsupported);
        };
        match (plugin, parse(raw)) {
            (Some(session), Ok(params)) => session.read(method, params).await,
            _ => Err(Failure::PolicyDenied),
        }
    };
    match result {
        Ok(value) => json!({"jsonrpc":"2.0","id":id,"result":value}),
        Err(failure) => error(id, -32000, failure),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut plugin = None;
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    loop {
        let mut frame = Vec::new();
        if input
            .by_ref()
            .take(FRAME)
            .read_until(b'\n', &mut frame)
            .is_err()
            || frame.last() != Some(&b'\n')
        {
            break;
        }
        let Ok(request) = serde_json::from_slice::<Request>(&frame) else {
            break;
        };
        if request.jsonrpc != "2.0" {
            break;
        }
        let id = request.id;
        let response = dispatch(&mut plugin, request).await;
        let mut bytes = response.to_string();
        if bytes.len() as u64 >= FRAME {
            bytes = error(id, -32000, Failure::Incomplete).to_string();
        }
        if writeln!(output, "{bytes}")
            .and_then(|_| output.flush())
            .is_err()
        {
            break;
        }
    }
}
