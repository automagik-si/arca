//! The offline boundary is shared by the CLI and MCP. Construct a fixture only
//! after validating the verb, mock opt-in, tenant and delegated source.
mod fixture;

use arca_mcp::{CallError, Caller, ToolHandler};
use arca_provider::{
    ComputeSourceV1, ProviderV1,
    client::Clock,
    planner::{self, Resource, Role, Snapshot},
    registry::{Event, Registry},
    wire::Failure,
};
use futures_util::FutureExt;
use serde_json::{Value, json};

use fixture::{Fixture, MockClock};

pub(crate) struct Read(pub &'static str);

impl ToolHandler for Read {
    fn call(&self, mut args: Value, caller: &Caller) -> Result<Value, CallError> {
        let verb = arca_api::verb(self.0).ok_or(CallError::NotFound)?;
        if !caller.admits(verb) || caller.limits.services.is_some() {
            return Err(CallError::Forbidden {
                verb: self.0.into(),
            });
        }
        if let Some(tenant) = &caller.limits.tenant {
            arca_api::tenant::resolve(verb, tenant, &mut args)
                .map_err(|_| CallError::Invalid("outside tenant".into()))?;
        }
        run(self.0, args).map_err(|_| CallError::Refused {
            code: "OfflineReadRefused".into(),
            message: "Check the mock tenant and delegated source.".into(),
        })
    }
}

pub(super) fn run(name: &str, args: Value) -> Result<Value, Failure> {
    if !arca_api::verbs::PROVIDER_READS.contains(&name) {
        return Err(Failure::Unsupported);
    }
    let verb = arca_api::verb(name).ok_or(Failure::Unsupported)?;
    arca_api::conforms(&(verb.params)(), &args).map_err(|_| Failure::PolicyDenied)?;
    let tenant = args["tenant"].as_str().unwrap_or("abcdefgh");
    let source = match tenant {
        "abcdefgh" => "east",
        "ijklmnop" => "west",
        _ => return Err(Failure::PolicyDenied),
    };
    if args.get("source").is_some_and(|v| v != source) {
        return Err(Failure::PolicyDenied);
    }
    // A fresh in-process mock never waits for I/O or shares a lock. A pending
    // transport is outside this frontend's offline contract.
    read(name, Fixture::new(tenant, source)?)
        .now_or_never()
        .ok_or(Failure::Incomplete)?
}

// The only progress payload exposed to viewers and event consumers.
fn progress(complete: bool) -> Value {
    let event = if complete {
        "inventory_complete"
    } else {
        "inventory_partial"
    };
    json!({"event": event, "complete": complete})
}

async fn read(name: &str, f: Fixture) -> Result<Value, Failure> {
    let c = &f.context;
    let client = &f.client;
    match name {
        "provider_list" => Ok(json!({"mock":true,"sources":[c.scope.connection]})),
        "provider_observe" => {
            let observation = client.observe(c, f.key.clone()).await?;
            Ok(json!({"mock":true,"observation":observation}))
        }
        "provider_quote" => {
            let quotes = client.quote(c, f.policy.spec()).await?;
            let decision = f.policy.rank(&quotes, MockClock.now_ms())?;
            Ok(json!({"mock":true,"decision":decision}))
        }
        "absorb_status" => {
            let status = client.poll(c, f.revision.clone()).await?;
            Ok(json!({"mock":true,"progress":progress(status.complete)}))
        }
        "absorb_discover" | "absorb_plan" => {
            let mut registry = Registry::default();
            let complete = registry.refresh(client, c).await? == Event::InventoryComplete;
            let record = registry.get(c, &f.key)?.ok_or(Failure::Incomplete)?;
            let inventory = Snapshot {
                scope: c.scope.clone(),
                revision: f.revision.clone(),
                status: registry.status(&c.scope),
                resources: vec![Resource {
                    observation: record.observation.clone(),
                    shared: false,
                    role: Role::Service,
                }],
            };
            if name == "absorb_discover" {
                return Ok(
                    json!({"mock":true,"inventory":inventory,"progress":progress(complete)}),
                );
            }
            let quotes = client.quote(c, f.policy.spec()).await?;
            let inputs = f.inputs(inventory, quotes)?;
            let plan = planner::plan(&inputs, &MockClock)?;
            let envelope = plan.sign(&f.signer)?;
            planner::verify_plan(&plan, &envelope, &inputs, &f.signer, &MockClock)?;
            Ok(json!({"mock":true,"plan":plan,"envelope":envelope,"progress":progress(complete)}))
        }
        _ => Err(Failure::Unsupported),
    }
}
