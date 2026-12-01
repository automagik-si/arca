//! `host_setup`: proposed for one change list and one operator token, approved by the owner's page passkey statement for
//! this host, and answered once from that approval. A statement for another host, another change list or another token
//! approves nothing.

mod common;
#[path = "../../arca-approval/tests/common/webauthn.rs"]
mod webauthn;

use std::collections::HashMap;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use arca::cmd_serve::HostSetupApproved;
use arca::handlers::{
    ActionExecutor, OWNER_APPROVAL_PENDING, OwnerApprovalPending, TerminalApproval,
    run_approved_action,
};
use arca::kernel::Kernel;
use arca_api::{Scope, conforms, verb};
use arca_incus::FakeIncus;
use arca_kernel::canon::Digest;
use arca_mcp::{CallError, Caller, TerminalApprover, ToolHandler};
use common::{
    HOST, NAMESPACE, NOW, Scratch, SkKey, approve_statement, caller, plan_verbs,
    verifier_with_passkeys,
};
use serde_json::{Value, json};
use webauthn::{Assert, SoftPasskey, passkey_approval};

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

/// A kernel whose owner has enrolled one page passkey and also trusts one SSH hardware key, its plan verbs and
/// `host_setup`, and one host setup proposed for a change list and an operator token.
struct Rig {
    _scratch: Scratch,
    _fake: FakeIncus,
    kernel: Arc<Mutex<Kernel>>,
    handlers: HashMap<&'static str, Arc<dyn ToolHandler>>,
    executor: ActionExecutor,
    ssh: SkKey,
    passkey: SoftPasskey,
    /// What `action_propose` answered: what a terminal is asked about.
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
        let mut handlers = plan_verbs(Arc::clone(&kernel), Arc::new(AtomicU64::new(NOW)));
        handlers.insert(
            "host_setup",
            Arc::new(HostSetupApproved {
                kernel: Arc::clone(&kernel),
            }),
        );
        let executor = ActionExecutor::new(handlers.iter().map(|(name, h)| (*name, Arc::clone(h))));
        let args = json!({ "manifest": "e".repeat(64), "executor": "operator-1" });
        let proposal = handlers["action_propose"]
            .call(
                json!({ "action": "host_setup", "args": args }),
                &caller(Scope::Viewer),
            )
            .expect("proposed");
        assert_eq!(proposal["argsDigest"], json!(digest_of(&args)));
        Rig {
            _scratch: scratch,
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
fn only_the_page_passkey_statement_for_this_host_change_list_and_operator_runs_a_host_setup() {
    let rig = Rig::new("host-setup");
    let approve = |host: &str, digest: &str, nonce: u64| {
        rig.submit(rig.by_passkey(&rig.statement(host, digest, nonce)))
    };
    // Another host, another change list, another operator token: refused, and the proposal still waits.
    assert_eq!(
        code(approve("node2", &digest_of(&rig.args), 1)),
        "WrongHost"
    );
    let other = json!({ "manifest": "f".repeat(64), "executor": "operator-1" });
    assert_eq!(code(approve(HOST, &digest_of(&other), 2)), "WrongParams");
    let other = json!({ "manifest": "e".repeat(64), "executor": "operator-2" });
    assert_eq!(code(approve(HOST, &digest_of(&other), 3)), "WrongParams");
    assert!(rig.waiting());

    // A direct call, with no grant or a made-up one, is not approved.
    let operator = caller(Scope::Operator);
    let direct = rig.handlers["host_setup"].call(rig.args.clone(), &operator);
    assert!(matches!(direct, Err(CallError::Invalid(_))), "{direct:?}");
    let mut forged = rig.args.clone();
    forged["approval"] = json!("forged");
    assert_eq!(
        code(rig.handlers["host_setup"].call(forged, &operator)),
        "NotApproved"
    );

    // The owner's page passkey over the statement for this host and these arguments approves it, once, and the answer
    // names what was approved.
    let answer = approve(HOST, &digest_of(&rig.args), 4).expect("approved");
    let result = &answer["result"];
    conforms(
        &(verb("host_setup").expect("in the table").result)(),
        result,
    )
    .expect("the schema");
    assert_eq!(result["proposal"], json!(rig.id));
    assert_eq!(result["manifest"], json!("e".repeat(64)));
    assert_eq!(result["executor"], "operator-1");
    assert_eq!(result["state"], "approved");
    assert!(!rig.waiting());
    assert_eq!(code(approve(HOST, &digest_of(&rig.args), 5)), "NoSuchPlan");
}

/// A caller holding a token: the admin token, a doctor or operator token, or (`oauth:…`) a session the node issued.
fn token(id: &str, scope: Scope) -> Caller {
    Caller {
        token_id: id.to_string(),
        scope,
        tools: None,
        limits: Default::default(),
    }
}

/// The page passkey approves after every other way was refused, so the refusals spent nothing.
fn the_page_passkey_still_approves(rig: &Rig) {
    let statement = rig.statement(HOST, &digest_of(&rig.args), 9);
    let answer = rig.submit(rig.by_passkey(&statement)).expect("approved");
    assert_eq!(answer["result"]["state"], "approved");
    assert!(!rig.waiting());
}

#[test]
fn an_ssh_signed_host_setup_statement_is_refused_even_from_a_key_the_owner_trusts() {
    let rig = Rig::new("host-setup-ssh");
    let statement = rig.statement(HOST, &digest_of(&rig.args), 1);
    // The owner's SSH hardware key is trusted for other actions and signed the right statement: refused all the same.
    assert_eq!(
        code(rig.submit(approve_statement(&rig.ssh, &statement))),
        "Malformed"
    );
    assert!(rig.waiting(), "the SSH signature spent the proposal");
    // Its nonce was not spent: the same statement under the owner's page passkey approves it.
    let answer = rig.submit(rig.by_passkey(&statement)).expect("approved");
    assert_eq!(answer["result"]["state"], "approved");
}

#[test]
fn no_terminal_answer_approves_declines_or_is_asked_about_a_host_setup() {
    let rig = Rig::new("host-setup-terminal");
    let terminal = TerminalApproval {
        kernel: Arc::clone(&rig.kernel),
        clock: Arc::new(|| NOW),
        actions: rig.executor.clone(),
        oauth: None,
    };
    let admin = token("admin-1", Scope::Admin);
    // The admin token's terminal is never asked: the card waits on the approval page.
    assert!(
        terminal
            .pending("action_propose", &rig.proposal, &admin)
            .is_none()
    );
    assert!(terminal.waiting_now(&admin).is_empty());
    assert!(!terminal.approvable_on_stream(&rig.id, rig.created));
    // Its yes, had it come, is refused, and the proposal still waits.
    let answer = terminal.approve(&rig.id, rig.created, &admin);
    assert_eq!(code(answer), "PasskeyOnly");
    assert!(rig.waiting(), "the admin token's yes spent the proposal");
    // The kernel arms no grant for any terminal answer, the admin token's or a signed-in session's, and the session's no
    // declines nothing.
    for by in ["admin-1", "oauth:mcpc-session-1"] {
        let mut kernel = rig.kernel.lock().expect("kernel");
        let approved = kernel.approve_action_in_terminal(&rig.id, by, rig.created, NOW);
        assert!(approved.is_err(), "{by} armed a grant");
        let declined = kernel.decline_action_in_session(&rig.id, by, rig.created);
        assert_eq!(declined.ok(), Some(false), "{by} declined it");
        drop(kernel);
        assert!(rig.waiting(), "{by} spent the proposal");
    }
    the_page_passkey_still_approves(&rig);
}

#[test]
fn owner_approval_pending_asks_no_terminal_about_a_host_setup() {
    let rig = Rig::new("host-setup-pending");
    let requests = rig._scratch.path("requests");
    std::fs::create_dir(&requests).expect("the requests' directory");
    let pending = OwnerApprovalPending {
        kernel: Arc::clone(&rig.kernel),
        clock: Arc::new(|| NOW),
        requests: Arc::new(
            arca::approval_requests::ApprovalRequests::open(&requests, None, NOW)
                .expect("the requests open"),
        ),
        oauth: None,
        page: None,
    };
    let terminal = TerminalApproval {
        kernel: Arc::clone(&rig.kernel),
        clock: Arc::new(|| NOW),
        actions: rig.executor.clone(),
        oauth: None,
    };
    for who in [
        token("admin-1", Scope::Admin),
        token("oauth:mcpc-session-1", Scope::Operator),
    ] {
        let listed = pending.call(json!({}), &who).expect("listed");
        let row = listed["plans"]
            .as_array()
            .expect("plans")
            .iter()
            .find(|plan| plan["id"] == json!(rig.id))
            .cloned()
            .expect("the card is listed");
        assert_eq!(row["askedHere"], json!(false), "{}: {row}", who.token_id);
        assert!(
            row["why"]
                .as_str()
                .is_some_and(|why| why.contains("passkey")),
            "{row}"
        );
        assert!(
            terminal
                .waiting(OWNER_APPROVAL_PENDING, &listed, &who)
                .is_empty()
        );
    }
    assert!(rig.waiting());
}

#[test]
fn no_token_or_session_declines_a_host_setup_with_plan_decline() {
    let rig = Rig::new("host-setup-decline");
    for who in [
        token("oauth:mcpc-session-1", Scope::Doctor),
        token("admin-1", Scope::Admin),
        token("doctor-1", Scope::Doctor),
    ] {
        let declined = rig.handlers["plan_decline"].call(json!({ "plan": rig.id }), &who);
        assert_eq!(code(declined), "PasskeyOnly", "{}", who.token_id);
        assert!(rig.waiting(), "{} removed the card", who.token_id);
    }
    the_page_passkey_still_approves(&rig);
}

/// The kernel's own decline, under every decline the page, the verb and a linked page's relay make, never ends a host
/// setup card: it ends only by the owner's passkey approval or by its own expiry.
#[test]
fn the_kernel_never_declines_a_host_setup() {
    let rig = Rig::new("host-setup-kernel-decline");
    let declined = rig.kernel.lock().expect("kernel").decline_action(&rig.id);
    // One comparison, so a failing run shows the answer and whether the card still waits together.
    assert_eq!(
        (format!("{declined:?}").contains("passkey"), rig.waiting()),
        (true, true),
        "the kernel declined it: {declined:?}"
    );
    the_page_passkey_still_approves(&rig);
}
