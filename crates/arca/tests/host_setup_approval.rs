//! `host_setup`: proposed for one change list and one operator token, approved by the owner's statement for this host, and
//! run once from that approval. A statement for another host, another change list or another token approves nothing.

mod common;

use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use arca::cmd_serve::HostSetupApproved;
use arca::handlers::{ActionExecutor, run_approved_action};
use arca_api::{Scope, conforms, verb};
use arca_kernel::canon::Digest;
use arca_mcp::{CallError, ToolHandler};
use common::{HOST, NOW, Scratch, SkKey, approve_statement, caller, plan_verbs, verifier_for};
use serde_json::{Value, json};

fn code(result: Result<Value, CallError>) -> String {
    match result {
        Err(CallError::Refused { code, .. }) => code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The digest an action proposal names for `host_setup` with these arguments.
fn digest_of(args: &Value) -> String {
    arca::action_proposal::action_args_digest("host_setup", args).expect("a digest")
}

#[test]
fn only_the_statement_for_this_host_change_list_and_operator_runs_a_host_setup() {
    let scratch = Scratch::new("host-setup");
    let fake = common::start_fake(&scratch);
    let key = SkKey::from_seed(3);
    let verifier = verifier_for(&scratch, &[&key], "host-setup");
    let kernel = Arc::new(Mutex::new(
        common::kernel(&scratch, &fake, verifier, NOW).expect("kernel"),
    ));
    let mut handlers = plan_verbs(Arc::clone(&kernel), Arc::new(AtomicU64::new(NOW)));
    let host_setup: Arc<dyn ToolHandler> = Arc::new(HostSetupApproved {
        kernel: Arc::clone(&kernel),
    });
    handlers.insert("host_setup", Arc::clone(&host_setup));
    let executor = ActionExecutor::new(handlers.iter().map(|(name, h)| (*name, Arc::clone(h))));

    let manifest = "e".repeat(64);
    let args = json!({ "manifest": manifest, "executor": "operator-1" });
    let proposal = handlers["action_propose"]
        .call(
            json!({ "action": "host_setup", "args": args }),
            &caller(Scope::Viewer),
        )
        .expect("proposed");
    let id = proposal["id"].as_str().expect("an id").to_string();
    assert_eq!(proposal["argsDigest"], json!(digest_of(&args)));

    let approve = |host: &str, digest: &str, nonce: u64| {
        let statement = arca::handlers::action_statement(
            host,
            &id,
            "host_setup",
            digest,
            NOW,
            &Digest::of(format!("{id}{nonce}").as_bytes()).to_hex()[..32],
        )
        .expect("a statement");
        let call = json!({ "plan": id, "approval": approve_statement(&key, &statement) });
        run_approved_action(&kernel, &executor, &call, NOW)
    };
    // Another host, another change list, another operator: refused, and the proposal still waits.
    assert_eq!(code(approve("node2", &digest_of(&args), 1)), "WrongHost");
    let other = json!({ "manifest": "f".repeat(64), "executor": "operator-1" });
    assert_eq!(code(approve(HOST, &digest_of(&other), 2)), "WrongParams");
    let other = json!({ "manifest": manifest, "executor": "operator-2" });
    assert_eq!(code(approve(HOST, &digest_of(&other), 3)), "WrongParams");
    assert!(
        kernel
            .lock()
            .expect("kernel")
            .action_proposals()
            .iter()
            .any(|p| p.id == id)
    );

    // A direct call, with no grant or a made-up one, is not approved.
    let operator = caller(Scope::Operator);
    let direct = host_setup.call(args.clone(), &operator);
    assert!(matches!(direct, Err(CallError::Invalid(_))), "{direct:?}");
    let mut forged = args.clone();
    forged["approval"] = json!("forged");
    assert_eq!(code(host_setup.call(forged, &operator)), "NotApproved");

    // The statement for this host and these arguments runs it, once, and the answer names what was approved.
    let answer = approve(HOST, &digest_of(&args), 4).expect("approved")["result"].clone();
    conforms(
        &(verb("host_setup").expect("in the table").result)(),
        &answer,
    )
    .expect("the schema");
    assert_eq!(answer["proposal"], json!(id));
    assert_eq!(answer["manifest"], json!(manifest));
    assert_eq!(answer["executor"], "operator-1");
    assert_eq!(answer["state"], "approved");
    assert_eq!(code(approve(HOST, &digest_of(&args), 5)), "NoSuchPlan");
}
