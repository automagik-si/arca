//! `host_setup`: proposed for one change list and one operator token, approved by the owner's statement for this host, and
//! run once from that approval. A statement for another host, another change list or another token approves nothing.

mod common;
#[path = "../../arca-approval/tests/common/webauthn.rs"]
mod webauthn;

use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use arca::cmd_serve::HostSetupApproved;
use arca::handlers::{ActionExecutor, TerminalApproval, run_approved_action};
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

/// A kernel whose owner trusts one SSH hardware key and one page passkey, its plan verbs and `host_setup`, and one host
/// setup proposed for a change list and an operator.
struct Rig {
    _scratch: Scratch,
    _fake: FakeIncus,
    kernel: Arc<Mutex<Kernel>>,
    executor: ActionExecutor,
    host_setup: Arc<dyn ToolHandler>,
    ssh: SkKey,
    passkey: SoftPasskey,
    id: String,
    created: u64,
    manifest: String,
    args: Value,
}

impl Rig {
    fn new(tag: &str) -> Rig {
        let scratch = Scratch::new(tag);
        let fake = common::start_fake(&scratch);
        let ssh = SkKey::from_seed(3);
        let passkey = SoftPasskey::from_seed(4);
        let lines = format!("{}\n", passkey.line(NAMESPACE));
        let verifier = verifier_with_passkeys(&scratch, &[&ssh], &lines, tag);
        let kernel = Arc::new(Mutex::new(
            common::kernel(&scratch, &fake, verifier, NOW).expect("kernel"),
        ));
        let mut handlers = plan_verbs(Arc::clone(&kernel), Arc::new(AtomicU64::new(NOW)));
        let host_setup: Arc<dyn ToolHandler> = Arc::new(HostSetupApproved {
            kernel: Arc::clone(&kernel),
        });
        handlers.insert("host_setup", Arc::clone(&host_setup));
        let executor =
            ActionExecutor::new(handlers.iter().map(|(name, h)| (*name, Arc::clone(h))));

        let manifest = "e".repeat(64);
        let args = json!({ "manifest": manifest, "executor": "operator-1" });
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
            executor,
            host_setup,
            ssh,
            passkey,
            id: proposal["id"].as_str().expect("an id").to_string(),
            created: proposal["createdAt"].as_u64().expect("a creation time"),
            manifest,
            args,
        }
    }

    /// The owner's statement approving this proposal on `host` for the arguments whose digest is `digest`.
    fn statement(&self, host: &str, digest: &str, nonce: u64) -> String {
        arca::handlers::action_statement(
            host,
            &self.id,
            "host_setup",
            digest,
            NOW,
            &Digest::of(format!("{}{nonce}", self.id).as_bytes()).to_hex()[..32],
        )
        .expect("a statement")
    }

    /// Submits `approval` for this proposal, as the approval page does.
    fn submit(&self, approval: String) -> Result<Value, CallError> {
        let call = json!({ "plan": self.id, "approval": approval });
        run_approved_action(&self.kernel, &self.executor, &call, NOW)
    }

    /// The owner's page passkey approving the statement.
    fn by_passkey(&self, statement: &str) -> String {
        let assertion = Assert::over(NAMESPACE, statement.as_bytes());
        passkey_approval(statement, &self.passkey.assert(&assertion))
    }

    /// Whether the proposal still waits, the record the owner was shown.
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
fn only_the_statement_for_this_host_change_list_and_operator_runs_a_host_setup() {
    let rig = Rig::new("host-setup");
    let id = rig.id.clone();
    let args = rig.args.clone();
    let approve =
        |host: &str, digest: &str, nonce: u64| rig.submit(rig.by_passkey(&rig.statement(host, digest, nonce)));
    // Another host, another change list, another operator: refused, and the proposal still waits.
    assert_eq!(code(approve("node2", &digest_of(&args), 1)), "WrongHost");
    let other = json!({ "manifest": "f".repeat(64), "executor": "operator-1" });
    assert_eq!(code(approve(HOST, &digest_of(&other), 2)), "WrongParams");
    let other = json!({ "manifest": rig.manifest, "executor": "operator-2" });
    assert_eq!(code(approve(HOST, &digest_of(&other), 3)), "WrongParams");
    assert!(rig.waiting());

    // A direct call, with no grant or a made-up one, is not approved.
    let operator = caller(Scope::Operator);
    let direct = rig.host_setup.call(args.clone(), &operator);
    assert!(matches!(direct, Err(CallError::Invalid(_))), "{direct:?}");
    let mut forged = args.clone();
    forged["approval"] = json!("forged");
    assert_eq!(code(rig.host_setup.call(forged, &operator)), "NotApproved");

    // The statement for this host and these arguments runs it, once, and the answer names what was approved.
    let answer = approve(HOST, &digest_of(&args), 4).expect("approved")["result"].clone();
    conforms(
        &(verb("host_setup").expect("in the table").result)(),
        &answer,
    )
    .expect("the schema");
    assert_eq!(answer["proposal"], json!(id));
    assert_eq!(answer["manifest"], json!(rig.manifest));
    assert_eq!(answer["executor"], "operator-1");
    assert_eq!(answer["state"], "approved");
    assert_eq!(code(approve(HOST, &digest_of(&args), 5)), "NoSuchPlan");
}

#[test]
fn a_terminal_answer_never_approves_a_host_setup() {
    let rig = Rig::new("host-setup-terminal");
    let approver = TerminalApproval {
        kernel: Arc::clone(&rig.kernel),
        clock: Arc::new(|| NOW),
        actions: rig.executor.clone(),
        oauth: None,
    };
    let admin = Caller {
        token_id: "admin-1".to_string(),
        scope: Scope::Admin,
        tools: None,
        limits: Default::default(),
    };
    // The admin token's yes in its terminal is refused: no grant is armed and the proposal still waits for the passkey.
    let answer = approver.approve(&rig.id, rig.created, &admin);
    assert!(answer.is_err(), "the terminal approved it: {answer:?}");
    assert!(rig.waiting(), "the terminal's yes spent the proposal");
    // The kernel arms no grant for any terminal answer: the admin token's, or a signed-in session's.
    for token in ["admin-1", "oauth:session-1"] {
        let approved = rig.kernel.lock().expect("kernel").approve_action_in_terminal(
            &rig.id,
            token,
            rig.created,
            NOW,
        );
        assert!(approved.is_err(), "{token} armed a grant");
        assert!(rig.waiting(), "{token} spent the proposal");
    }

    // The owner's page passkey still approves it, once.
    let digest = digest_of(&rig.args);
    let statement = rig.statement(HOST, &digest, 1);
    let answer = rig.submit(rig.by_passkey(&statement)).expect("approved");
    assert_eq!(answer["result"]["state"], "approved");
    assert!(!rig.waiting());
}

#[test]
fn an_ssh_signed_host_setup_statement_is_refused_even_from_a_trusted_key() {
    let rig = Rig::new("host-setup-ssh");
    let statement = rig.statement(HOST, &digest_of(&rig.args), 1);
    // The owner's SSH hardware key is trusted for other actions, and it signed the right statement: refused all the same.
    let answer = rig.submit(approve_statement(&rig.ssh, &statement));
    assert_eq!(code(answer), "Malformed");
    assert!(rig.waiting(), "the SSH signature spent the proposal");
    // Its nonce was not spent: the same statement, signed by the owner's page passkey, approves it.
    let answer = rig.submit(rig.by_passkey(&statement)).expect("approved");
    assert_eq!(answer["result"]["state"], "approved");
}
