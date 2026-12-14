//! One private work directory and one pinned policy per stdio session.
#![forbid(unsafe_code)]
use arca_provider::wire::*;
use arca_provider_gcp::{Plugin, parse};
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};
use std::io::{self, BufRead, Read, Write};

const FRAME: u64 = 2 << 20;
const METHODS: [Method; 6] = [
    Method::Discover,
    Method::Observe,
    Method::Poll,
    Method::CapacityObserve,
    Method::Quote,
    Method::Inventory,
];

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
