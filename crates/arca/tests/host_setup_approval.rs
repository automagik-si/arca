//! `host_setup`: proposed for one change list and one operator token, approved by the owner's page passkey statement for
//! this host, and answered once from that approval. A statement for another host, another change list or another token
//! approves nothing, and the card keeps waiting.

mod common;
#[path = "../../arca-approval/tests/common/webauthn.rs"]
mod webauthn;

use std::collections::HashMap;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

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
    let result = answer
        .as_ref()
        .map(|a| a["result"].clone())
        .unwrap_or_default();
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

/// A caller holding a token: the admin token, a doctor token, or (`oauth:…`) a session the node issued.
fn token(id: &str, scope: Scope) -> Caller {
    Caller {
        token_id: id.to_string(),
        scope,
        tools: None,
        limits: Default::default(),
    }
}

impl Rig {
    /// The terminal side of approval, with no signed-in session wired.
    fn terminal(&self) -> TerminalApproval {
        TerminalApproval {
            kernel: Arc::clone(&self.kernel),
            clock: Arc::new(|| NOW),
            actions: self.executor.clone(),
            oauth: None,
        }
    }

    /// The owner's page passkey approves the card after every other way was refused: the refusals spent nothing.
    fn page_passkey_still_approves(&self) {
        let statement = self.statement(HOST, &digest_of(&self.args), 9);
        let answer = self.submit(self.by_passkey(&statement));
        assert_eq!(
            answer.as_ref().map(|a| a["result"]["state"].clone()).ok(),
            Some(json!("approved")),
            "{answer:?}"
        );
    }
}

#[test]
fn an_ssh_signed_host_setup_statement_is_refused_even_from_a_key_the_owner_trusts() {
    let rig = Rig::new("hs-ssh");
    let statement = rig.statement(HOST, &digest_of(&rig.args), 1);
    // The owner's SSH hardware key is trusted for other actions and signed the right statement: refused all the same.
    let ssh = rig.submit(approve_statement(&rig.ssh, &statement));
    assert_eq!(
        (code(&ssh), rig.waiting()),
        ("Malformed".to_string(), true),
        "{ssh:?}"
    );
    // Its nonce was not spent: the same statement under the owner's page passkey approves it.
    let answer = rig.submit(rig.by_passkey(&statement));
    assert_eq!(
        answer.as_ref().map(|a| a["result"]["state"].clone()).ok(),
        Some(json!("approved")),
        "{answer:?}"
    );
}

#[test]
fn no_terminal_is_asked_about_a_host_setup() {
    let rig = Rig::new("hs-asked");
    let terminal = rig.terminal();
    let admin = token("admin-1", Scope::Admin);
    let asked = terminal
        .pending("action_propose", &rig.proposal, &admin)
        .is_some();
    let streamed = terminal
        .waiting_now(&admin)
        .iter()
        .any(|plan| plan.id == rig.id);
    let on_stream = terminal.approvable_on_stream(&rig.id, rig.created);
    assert_eq!((asked, streamed, on_stream), (false, false, false));
    assert!(rig.waiting());
}

#[test]
fn the_admin_tokens_yes_in_the_terminal_approves_no_host_setup() {
    let rig = Rig::new("hs-yes");
    let answer = rig
        .terminal()
        .approve(&rig.id, rig.created, &token("admin-1", Scope::Admin));
    assert_eq!(
        (code(&answer), rig.waiting()),
        ("PasskeyOnly".to_string(), true),
        "{answer:?}"
    );
    rig.page_passkey_still_approves();
}

#[test]
fn the_kernel_arms_no_grant_for_any_terminal_answer_on_a_host_setup() {
    let rig = Rig::new("hs-kterm");
    for by in ["admin-1", "oauth:mcpc-session-1"] {
        let approved = rig
            .kernel
            .lock()
            .expect("kernel")
            .approve_action_in_terminal(&rig.id, by, rig.created, NOW);
        assert_eq!(
            (
                format!("{approved:?}").contains("PasskeyOnly"),
                rig.waiting()
            ),
            (true, true),
            "{by}: {approved:?}"
        );
    }
    rig.page_passkey_still_approves();
}

#[test]
fn owner_approval_pending_lists_a_host_setup_as_passkey_only_and_asks_no_terminal() {
    let rig = Rig::new("hs-pending");
    let requests = rig.scratch.path("requests");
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
    let terminal = rig.terminal();
    for who in [
        token("admin-1", Scope::Admin),
        token("oauth:mcpc-session-1", Scope::Operator),
    ] {
        let listed = pending.call(json!({}), &who).expect("listed");
        let row = listed["plans"]
            .as_array()
            .and_then(|plans| plans.iter().find(|plan| plan["id"] == json!(rig.id)))
            .cloned()
            .unwrap_or_default();
        let asked = terminal
            .waiting(OWNER_APPROVAL_PENDING, &listed, &who)
            .len();
        assert_eq!(
            (row["askedHere"].clone(), row["passkeyOnly"].clone(), asked),
            (json!(false), json!(true), 0),
            "{}: {row}",
            who.token_id
        );
        assert!(
            row["why"]
                .as_str()
                .is_some_and(|why| why.contains("passkey")),
            "{row}"
        );
    }
    assert!(rig.waiting());
}

#[test]
fn no_token_or_session_declines_a_host_setup_with_plan_decline() {
    let rig = Rig::new("hs-verb-decline");
    for who in [
        token("oauth:mcpc-session-1", Scope::Doctor),
        token("admin-1", Scope::Admin),
        token("doctor-1", Scope::Doctor),
    ] {
        let declined = rig.handlers["plan_decline"].call(json!({ "plan": rig.id }), &who);
        assert_eq!(
            (code(&declined), rig.waiting()),
            ("PasskeyOnly".to_string(), true),
            "{}: {declined:?}",
            who.token_id
        );
    }
    rig.page_passkey_still_approves();
}

/// The kernel's own decline, under the page's, the verb's and a linked page's relay, refuses a host setup card in words a
/// caller tells apart from a card that is missing: it ends only by the owner's passkey approval or its own expiry.
#[test]
fn the_kernel_refuses_to_decline_a_host_setup() {
    let rig = Rig::new("hs-kdecline");
    let declined = rig.kernel.lock().expect("kernel").decline_action(&rig.id);
    let missing = rig
        .kernel
        .lock()
        .expect("kernel")
        .decline_action("act-000000000000");
    assert_eq!(
        (
            format!("{declined:?}").contains("PasskeyOnly"),
            format!("{missing:?}"),
            rig.waiting()
        ),
        (true, "Ok(false)".to_string(), true),
        "the kernel declined it: {declined:?}"
    );
    rig.page_passkey_still_approves();
}

/// A signed-in session's no is refused for a host setup card in words a caller tells apart from a card that is missing or
/// that this session may not decide, and the card still waits.
#[test]
fn the_kernel_refuses_a_sessions_decline_of_a_host_setup() {
    let rig = Rig::new("hs-ksession");
    let by = "oauth:mcpc-session-1 (passkey SHA256:x)";
    let declined = rig
        .kernel
        .lock()
        .expect("kernel")
        .decline_action_in_session(&rig.id, by, rig.created);
    let missing = rig
        .kernel
        .lock()
        .expect("kernel")
        .decline_action_in_session("act-000000000000", by, rig.created);
    assert_eq!(
        (
            format!("{declined:?}").contains("PasskeyOnly"),
            format!("{missing:?}"),
            rig.waiting()
        ),
        (true, "Ok(false)".to_string(), true),
        "the session declined it: {declined:?}"
    );
    rig.page_passkey_still_approves();
}

/// What outlives a stopped Arca: its state directory, the fake Incus and the owner's keys.
struct Stopped {
    scratch: Scratch,
    fake: FakeIncus,
    ssh: SkKey,
    passkey: SoftPasskey,
}

impl Rig {
    /// Stops Arca: the kernel and every handler holding it are dropped, so its state directory is free.
    fn stop(self) -> Stopped {
        Stopped {
            scratch: self.scratch,
            fake: self._fake,
            ssh: self.ssh,
            passkey: self.passkey,
        }
    }
}

impl Stopped {
    /// Arca opened again over the same state directory at `now`: a restart.
    fn start(&self, tag: &str, now: u64) -> Kernel {
        let enrolled = format!("{}\n", self.passkey.line(NAMESPACE));
        let verifier = verifier_with_passkeys(&self.scratch, &[&self.ssh], &enrolled, tag);
        common::kernel(&self.scratch, &self.fake, verifier, now).expect("the kernel opens again")
    }
}

/// An approval runs in steps: the card is retired and its grant armed, the run answers, its result is journalled. The same
/// change list and token proposed again while the first approval is in flight is a newer card with the same id. Arca
/// restarting between those steps, and the first approval's result landing after it, never ends that newer card.
#[test]
fn a_restart_between_an_approvals_steps_keeps_a_newer_host_setup_card_waiting() {
    let rig = Rig::new("hs-newer");
    let statement = rig.statement(HOST, &digest_of(&rig.args), 1);
    let mut kernel = rig.kernel.lock().expect("kernel");
    let approved = kernel
        .approve_action(&rig.id, &rig.by_passkey(&statement), NOW)
        .expect("approved");
    let newer = kernel
        .propose_action(
            arca::action_proposal::ActionKind::HostSetup,
            rig.args.clone(),
            NOW + 1_000,
            None,
        )
        .expect("proposed again");
    drop(kernel);
    assert_eq!(newer.id, rig.id);
    // Arca restarts between the approval's steps; the first approval's result lands after it.
    let stopped = rig.stop();
    let mut restarted = stopped.start("hs-newer-1", NOW + 2_000);
    let after_restart = restarted.action_proposals().to_vec();
    restarted.journal_late_result(&approved.id, true, "Approved");
    let after_result = restarted.action_proposals().to_vec();
    drop(restarted);
    let again = stopped.start("hs-newer-2", NOW + 3_000);
    assert_eq!(
        (
            after_restart,
            after_result,
            again.action_proposals().to_vec()
        ),
        (vec![newer.clone()], vec![newer.clone()], vec![newer]),
        "a newer host setup card was ended by an older approval"
    );
}
