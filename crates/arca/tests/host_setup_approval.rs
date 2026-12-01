//! `host_setup`: proposed for one change list and one operator token, approved by the owner's page passkey statement for
//! this host, and answered once from that approval. A statement for another host, another change list or another token
//! approves nothing, and the card keeps waiting.

mod common;
#[path = "../../arca-approval/tests/common/webauthn.rs"]
mod webauthn;

use std::collections::HashMap;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use arca::handlers::{ActionExecutor, run_approved_action};
use arca::kernel::Kernel;
use arca_api::{Scope, conforms, verb};
use arca_incus::FakeIncus;
use arca_kernel::canon::Digest;
use arca_mcp::{CallError, ToolHandler};
use common::{HOST, NAMESPACE, NOW, Scratch, SkKey, caller, plan_verbs, verifier_with_passkeys};
use serde_json::{Value, json};
use webauthn::{Assert, SoftPasskey, passkey_approval};

/// The refusal code of `result`, or what it was instead.
fn code(result: &Result<Value, CallError>) -> String {
    match result {
        Err(CallError::Refused { code, .. }) => code.clone(),
        other => format!("not a refusal: {other:?}"),
    }
}

/// The digest an action proposal names for `host_setup` with these arguments.
fn digest_of(args: &Value) -> String {
    arca::action_proposal::action_args_digest("host_setup", args).expect("a digest")
}

/// A kernel whose owner has enrolled one page passkey and also trusts one SSH hardware key, with the plan verbs, and one
/// host setup proposed for a change list and an operator token.
struct Rig {
    scratch: Scratch,
    _fake: FakeIncus,
    kernel: Arc<Mutex<Kernel>>,
    handlers: HashMap<&'static str, Arc<dyn ToolHandler>>,
    executor: ActionExecutor,
    ssh: SkKey,
    passkey: SoftPasskey,
    /// What `action_propose` answered.
    proposal: Value,
    id: String,
    created: u64,
    args: Value,
}

impl Rig {
    fn new(tag: &str) -> Rig {
        let scratch = Scratch::new(tag);
        let fake = common::start_fake(&scratch);
        let ssh = SkKey::from_seed(3);
        let passkey = SoftPasskey::from_seed(4);
        let enrolled = format!("{}\n", passkey.line(NAMESPACE));
        let verifier = verifier_with_passkeys(&scratch, &[&ssh], &enrolled, tag);
        let kernel = Arc::new(Mutex::new(
            common::kernel(&scratch, &fake, verifier, NOW).expect("kernel"),
        ));
        let handlers = plan_verbs(Arc::clone(&kernel), Arc::new(AtomicU64::new(NOW)));
        let executor = ActionExecutor::new(handlers.iter().map(|(name, h)| (*name, Arc::clone(h))));
        let args = json!({ "manifest": "e".repeat(64), "executor": "operator-1" });
        let proposal = handlers["action_propose"].call(
            json!({ "action": "host_setup", "args": args }),
            &caller(Scope::Viewer),
        );
        assert!(
            proposal
                .as_ref()
                .is_ok_and(|p| p["argsDigest"] == json!(digest_of(&args))),
            "a host setup is proposed for its change list and operator token: {proposal:?}"
        );
        let proposal = proposal.expect("proposed");
        Rig {
            scratch,
            _fake: fake,
            kernel,
            handlers,
            executor,
            ssh,
            passkey,
            id: proposal["id"].as_str().expect("an id").to_string(),
            created: proposal["createdAt"].as_u64().expect("a creation time"),
            proposal,
            args,
        }
    }

    /// The owner's statement approving this proposal on `host` for the arguments whose digest is `digest`.
    fn statement(&self, host: &str, digest: &str, nonce: u64) -> String {
        let nonce = Digest::of(format!("{}{nonce}", self.id).as_bytes()).to_hex();
        arca::handlers::action_statement(host, &self.id, "host_setup", digest, NOW, &nonce[..32])
            .expect("a statement")
    }

    /// The owner's page passkey over `statement`.
    fn by_passkey(&self, statement: &str) -> String {
        let assertion = Assert::over(NAMESPACE, statement.as_bytes());
        passkey_approval(statement, &self.passkey.assert(&assertion))
    }

    /// Submits `approval` for this proposal, as the approval page does.
    fn submit(&self, approval: String) -> Result<Value, CallError> {
        let call = json!({ "plan": self.id, "approval": approval });
        run_approved_action(&self.kernel, &self.executor, &call, NOW)
    }

    /// Whether the very proposal the owner was shown still waits.
    fn waiting(&self) -> bool {
        self.kernel
            .lock()
            .expect("kernel")
            .action_proposals()
            .iter()
            .any(|p| p.id == self.id && p.created_ms == self.created)
    }
}

#[test]
fn a_statement_for_another_host_change_list_or_operator_token_approves_no_host_setup() {
    let rig = Rig::new("hs-bind");
    let approve = |host: &str, digest: &str, nonce: u64| {
        code(&rig.submit(rig.by_passkey(&rig.statement(host, digest, nonce))))
    };
    let other_list = json!({ "manifest": "f".repeat(64), "executor": "operator-1" });
    let other_token = json!({ "manifest": "e".repeat(64), "executor": "operator-2" });
    assert_eq!(
        [
            approve("node2", &digest_of(&rig.args), 1),
            approve(HOST, &digest_of(&other_list), 2),
            approve(HOST, &digest_of(&other_token), 3),
        ],
        ["WrongHost", "WrongParams", "WrongParams"]
    );
    assert!(rig.waiting(), "a refused statement spent the card");
}

#[test]
fn the_owners_page_passkey_approves_a_host_setup_once_and_the_answer_names_what_was_approved() {
    let rig = Rig::new("hs-approve");
    let statement = rig.statement(HOST, &digest_of(&rig.args), 1);
    let answer = rig.submit(rig.by_passkey(&statement));
    let result = answer.as_ref().map(|a| a["result"].clone()).unwrap_or_default();
    assert_eq!(
        (
            result["state"].clone(),
            result["proposal"].clone(),
            result["manifest"].clone(),
            result["executor"].clone(),
        ),
        (
            json!("approved"),
            json!(rig.id),
            json!("e".repeat(64)),
            json!("operator-1")
        ),
        "{answer:?}"
    );
    conforms(&(verb("host_setup").expect("the verb").result)(), &result).expect("its schema");
    assert!(!rig.waiting(), "the approved card still waits");
    // The same statement again finds no card: it ran once.
    let again = rig.statement(HOST, &digest_of(&rig.args), 2);
    assert_eq!(code(&rig.submit(rig.by_passkey(&again))), "NoSuchPlan");
}

#[test]
fn host_setup_answers_only_from_its_own_live_grant_and_only_once() {
    let rig = Rig::new("hs-grant");
    let operator = caller(Scope::Operator);
    // A direct call carries no grant: refused before anything is read.
    let direct = rig
        .handlers
        .get("host_setup")
        .map(|handler| handler.call(rig.args.clone(), &operator));
    assert!(
        matches!(direct, Some(Err(CallError::Invalid(_)))),
        "{direct:?}"
    );
    // A made-up grant is not one.
    assert_eq!(
        code(&rig.executor.run("host_setup", &rig.args, "forged")),
        "NotApproved"
    );
    // The owner's approval arms one grant for these arguments. Another change list or token does not take it, and it
    // stays for its own.
    let statement = rig.statement(HOST, &digest_of(&rig.args), 1);
    let approved = rig
        .kernel
        .lock()
        .expect("kernel")
        .approve_action(&rig.id, &rig.by_passkey(&statement), NOW)
        .expect("approved");
    let other = json!({ "manifest": "e".repeat(64), "executor": "operator-2" });
    assert_eq!(
        code(&rig.executor.run("host_setup", &other, &approved.grant)),
        "NotApproved"
    );
    let first = rig.executor.run("host_setup", &rig.args, &approved.grant);
    assert_eq!(
        first.as_ref().map(|a| a["state"].clone()).ok(),
        Some(json!("approved")),
        "{first:?}"
    );
    // The grant is spent: the same call again is not approved.
    assert_eq!(
        code(&rig.executor.run("host_setup", &rig.args, &approved.grant)),
        "NotApproved"
    );
}
