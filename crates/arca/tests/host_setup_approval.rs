//! `host_setup`: proposed for one change list and one operator token, approved by the owner's page passkey statement for
//! this host and this one card, and answered once from that approval. A statement for another host, another change list,
//! another token or another card approves nothing, and the card keeps waiting.

mod common;
#[path = "../../arca-approval/tests/common/webauthn.rs"]
mod webauthn;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arca::handlers::{
    ActionExecutor, OWNER_APPROVAL_PENDING, OwnerApprovalPending, TerminalApproval,
    run_approved_action,
};
use arca::kernel::Kernel;
use arca_api::{Scope, conforms, verb};
use arca_incus::FakeIncus;
use arca_kernel::canon::Digest;
use arca_mcp::{CallError, Caller, Decline, TerminalApprover, ToolHandler};
use common::{
    HOST, NAMESPACE, NOW, Scratch, SkKey, approve_statement, caller, verifier_with_passkeys,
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

/// The change list and operator token every rig proposes.
fn setup_args() -> Value {
    json!({ "manifest": "e".repeat(64), "executor": "operator-1" })
}

/// A node config with `extra` (top-level keys) on top: by default it serves the approval page of this machine alone, at
/// `http://localhost:8787` on its loopback listener.
fn node(extra: Value) -> arca::config::NodeConfig {
    let mut base = json!({
        "stateDir": "/nonexistent/state",
        "incus": { "socket": "/nonexistent/incus.sock", "pools": [] },
        "listen": { "unix": "/nonexistent/arca.sock", "loopback": "127.0.0.1:8787" },
        "tokens": { "hashDir": "/nonexistent/tokens" },
        "kernel": { "droiddProjects": ["droid"] },
        "approvalOrigin": "http://localhost:8787"
    });
    for (key, value) in extra.as_object().expect("an object") {
        if value.is_null() {
            base.as_object_mut().expect("an object").remove(key);
        } else {
            base[key.as_str()] = value.clone();
        }
    }
    serde_json::from_value(base).expect("the fixture config parses")
}

/// The plan verbs of a served node whose config is `node`, over `kernel`, with the clock `clock`.
fn served(
    kernel: &Arc<Mutex<Kernel>>,
    clock: &Arc<AtomicU64>,
    node: arca::config::NodeConfig,
) -> HashMap<&'static str, Arc<dyn ToolHandler>> {
    let clock = Arc::clone(clock);
    arca::handlers::plan_handlers_served(
        Arc::clone(kernel),
        Arc::new(move || clock.load(Ordering::SeqCst)),
        None,
        None,
        None,
        None,
        arca::handlers::ActionSlot::default(),
        Some(Arc::new(node)),
    )
    .into_iter()
    .collect()
}

/// A kernel whose owner has enrolled one page passkey and also trusts one SSH hardware key, served with the plan verbs on
/// a node with its own approval page, and one host setup proposed for a change list and an operator token.
struct Rig {
    tag: String,
    scratch: Scratch,
    /// Kept for the life of the rig: the kernel talks to it.
    _fake: FakeIncus,
    kernel: Arc<Mutex<Kernel>>,
    clock: Arc<AtomicU64>,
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
        let clock = Arc::new(AtomicU64::new(NOW));
        let handlers = served(&kernel, &clock, node(json!({})));
        let executor = ActionExecutor::new(handlers.iter().map(|(name, h)| (*name, Arc::clone(h))));
        let args = setup_args();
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
            tag: tag.to_string(),
            scratch,
            _fake: fake,
            kernel,
            clock,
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

    fn now(&self) -> u64 {
        self.clock.load(Ordering::SeqCst)
    }

    /// The kernel restarts over the same state directory, with the same owner keys, at the clock's time.
    fn restart(&self) {
        let mut kernel = self.kernel.lock().expect("kernel");
        // The old kernel holds the state directory's files until it is dropped: a placeholder stands in meanwhile.
        let stand_in = Scratch::new(&format!("{}-stand-in", self.tag));
        let stand_in_fake = common::start_fake(&stand_in);
        let stand_in_verifier = common::verifier_for(&stand_in, &[], "stand-in");
        drop(std::mem::replace(
            &mut *kernel,
            common::kernel(&stand_in, &stand_in_fake, stand_in_verifier, NOW).expect("stand-in"),
        ));
        let enrolled = format!("{}\n", self.passkey.line(NAMESPACE));
        let verifier = verifier_with_passkeys(&self.scratch, &[&self.ssh], &enrolled, &self.tag);
        *kernel = common::kernel(&self.scratch, &self._fake, verifier, self.now()).expect("kernel");
    }

    /// The proposals journal as it is on disk now; empty when there is none.
    fn journal(&self) -> String {
        std::fs::read_to_string(
            self.scratch
                .path(arca::action_proposal::ACTION_PROPOSALS_FILE),
        )
        .unwrap_or_default()
    }

    /// The row `plan_list` lists for this rig's card now, if one is listed.
    fn listed(&self) -> Option<Value> {
        let listed = self.handlers["plan_list"]
            .call(json!({}), &caller(Scope::Viewer))
            .expect("plan_list answers");
        listed["plans"]
            .as_array()
            .and_then(|plans| plans.iter().find(|plan| plan["id"] == json!(self.id)))
            .cloned()
    }

    /// The target the owner's statement names for the card the listing shows now.
    fn listed_target(&self) -> String {
        let row = self.listed().expect("the card is listed");
        arca::action_proposal::statement_target(&self.id, "host_setup", row["card"].as_str())
            .expect("a target")
    }

    /// The owner's statement on `host`, issued now, for `target` and the arguments whose digest is `digest`.
    fn statement_for(&self, host: &str, target: &str, digest: &str, nonce: u64) -> String {
        let nonce = Digest::of(format!("{}{nonce}", self.id).as_bytes()).to_hex();
        arca::handlers::action_statement(
            host,
            target,
            "host_setup",
            digest,
            self.now(),
            &nonce[..32],
        )
        .expect("a statement")
    }

    /// The owner's statement on `host` for the card listed now and the arguments whose digest is `digest`.
    fn statement(&self, host: &str, digest: &str, nonce: u64) -> String {
        self.statement_for(host, &self.listed_target(), digest, nonce)
    }

    /// The owner's page passkey over `statement`.
    fn by_passkey(&self, statement: &str) -> String {
        let assertion = Assert::over(NAMESPACE, statement.as_bytes());
        passkey_approval(statement, &self.passkey.assert(&assertion))
    }

    /// Submits `approval` for this proposal, as the approval page does.
    fn submit(&self, approval: String) -> Result<Value, CallError> {
        let call = json!({ "plan": self.id, "approval": approval });
        run_approved_action(&self.kernel, &self.executor, &call, self.now())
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
    // The same card's statement again finds no card: it ran once.
    let again = rig.statement_for(HOST, &rig.id, &digest_of(&rig.args), 2);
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
        let clock = Arc::clone(&self.clock);
        TerminalApproval {
            kernel: Arc::clone(&self.kernel),
            clock: Arc::new(move || clock.load(Ordering::SeqCst)),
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
    // A stale creation time still answers as missing, before any rule about the card.
    let stale = rig
        .kernel
        .lock()
        .expect("kernel")
        .approve_action_in_terminal(&rig.id, "admin-1", rig.created + 1, NOW);
    assert!(format!("{stale:?}").contains("NoSuch"), "{stale:?}");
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
        conforms(
            &(verb(OWNER_APPROVAL_PENDING).expect("the verb").result)(),
            &listed,
        )
        .expect("the listing fits its schema");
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

/// Only a host setup row says it is decided by the page passkey alone: a service card waiting beside it does not.
#[test]
fn only_a_host_setup_row_is_marked_passkey_only() {
    let rig = Rig::new("hs-mark");
    let service = rig
        .kernel
        .lock()
        .expect("kernel")
        .propose_action(
            arca::action_proposal::ActionKind::ServiceRemove,
            json!({ "name": "demo" }),
            NOW,
            None,
        )
        .expect("a service card")
        .id;
    let listed = rig.handlers["plan_list"]
        .call(json!({}), &caller(Scope::Viewer))
        .expect("plan_list answers");
    let mark = |id: &str| {
        listed["plans"]
            .as_array()
            .and_then(|plans| plans.iter().find(|plan| plan["id"] == json!(id)))
            .map(|row| row.get("passkeyOnly").cloned())
    };
    assert_eq!(
        (
            rig.proposal.get("passkeyOnly").cloned(),
            mark(&rig.id),
            mark(&service),
        ),
        (Some(json!(true)), Some(Some(json!(true))), Some(None)),
        "{listed}"
    );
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
        let missing =
            rig.handlers["plan_decline"].call(json!({ "plan": "act-000000000000" }), &who);
        assert_eq!(
            (code(&declined), code(&missing), rig.waiting()),
            ("PasskeyOnly".to_string(), "NoSuchPlan".to_string(), true),
            "{}: {declined:?}",
            who.token_id
        );
    }
    rig.page_passkey_still_approves();
}

/// The kernel's own decline refuses a host setup card in words a caller tells apart from a card that is missing.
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
/// one made at another time, and the card still waits.
#[test]
fn the_kernel_refuses_a_sessions_decline_of_a_host_setup() {
    let rig = Rig::new("hs-ksession");
    let by = "oauth:mcpc-session-1 (passkey SHA256:x)";
    let mut kernel = rig.kernel.lock().expect("kernel");
    let declined = kernel.decline_action_in_session(&rig.id, by, rig.created);
    let missing = kernel.decline_action_in_session("act-000000000000", by, rig.created);
    let stale = kernel.decline_action_in_session(&rig.id, by, rig.created + 1);
    drop(kernel);
    assert_eq!(
        (
            format!("{declined:?}").contains("PasskeyOnly"),
            format!("{missing:?}"),
            format!("{stale:?}"),
            rig.waiting()
        ),
        (true, "Ok(false)".to_string(), "Ok(false)".to_string(), true),
        "the session declined it: {declined:?}"
    );
    rig.page_passkey_still_approves();
}

/// The terminal's no, whoever says it, is refused for a host setup card with a code the door tells apart from a plan that
/// is not waiting.
#[test]
fn the_terminals_no_to_a_host_setup_is_a_refusal_with_its_code() {
    let rig = Rig::new("hs-tdecline");
    let terminal = rig.terminal();
    for who in [
        token("admin-1", Scope::Admin),
        token("oauth:mcpc-session-1", Scope::Operator),
    ] {
        let said = terminal.decline(&rig.id, rig.created, &who);
        let missing = terminal.decline("act-000000000000", rig.created, &who);
        assert_eq!(
            (
                matches!(&said, Decline::Refused { code, .. } if code == "PasskeyOnly"),
                missing,
                rig.waiting()
            ),
            (true, Decline::NotWaiting, true),
            "{}: {said:?}",
            who.token_id
        );
    }
    rig.page_passkey_still_approves();
}

/// Whether `card` is a card nonce: 32 lowercase hex digits.
fn is_card(card: &Value) -> bool {
    card.as_str().is_some_and(|card| {
        card.len() == 32
            && card
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// A host setup card carries its own random card nonce on its answer and its row, and the statement the owner signs names
/// `<id>.<card>`; a service row carries no card and still names its id alone.
#[test]
fn a_host_setup_row_carries_its_card_and_the_statement_names_it() {
    let rig = Rig::new("hs-card");
    let service = rig
        .kernel
        .lock()
        .expect("kernel")
        .propose_action(
            arca::action_proposal::ActionKind::ServiceRemove,
            json!({ "name": "demo" }),
            NOW,
            None,
        )
        .expect("a service card")
        .id;
    let listed = rig.handlers["plan_list"]
        .call(json!({}), &caller(Scope::Viewer))
        .expect("plan_list answers");
    let row = |id: &str| {
        listed["plans"]
            .as_array()
            .and_then(|plans| plans.iter().find(|plan| plan["id"] == json!(id)))
            .cloned()
            .unwrap_or_default()
    };
    let card = rig.proposal["card"].clone();
    assert_eq!(
        (
            is_card(&card),
            row(&rig.id).get("card") == Some(&card),
            row(&service).get("card").cloned(),
        ),
        (true, true, None),
        "{listed}"
    );
    let card = card.as_str().unwrap_or_default();
    use arca::action_proposal::statement_target;
    assert_eq!(
        [
            statement_target(&rig.id, "host_setup", Some(card)),
            statement_target(&rig.id, "host_setup", None),
            statement_target(&rig.id, "host_setup", Some(&card.to_uppercase())),
            statement_target(&rig.id, "host_setup", Some(&card[..31])),
            statement_target(&service, "service_remove", None),
        ],
        [
            Some(format!("{}.{card}", rig.id)),
            None,
            None,
            None,
            Some(service.clone())
        ]
    );
}

/// Proposed again while it waits, a host setup answers the very card it was: its card nonce, its creation time and its
/// expiry unchanged.
#[test]
fn a_host_setup_proposed_again_while_it_waits_keeps_its_card_and_its_expiry() {
    let rig = Rig::new("hs-again");
    rig.clock.store(NOW + 60_000, Ordering::SeqCst);
    let again = rig.handlers["action_propose"]
        .call(
            json!({ "action": "host_setup", "args": rig.args }),
            &caller(Scope::Viewer),
        )
        .expect("proposed again");
    let keys = |answer: &Value| {
        (
            answer["id"].clone(),
            answer["card"].clone(),
            answer["createdAt"].clone(),
            answer["expiresAt"].clone(),
        )
    };
    assert_eq!(keys(&again), keys(&rig.proposal));
    assert!(is_card(&again["card"]), "{again}");
}

/// A card that lapsed and was proposed again at the very same time has the same id and creation time but a new card
/// nonce: a statement the owner took for the earlier card is refused as for another card, its nonce is not spent, and a
/// statement for the card waiting now approves it.
#[test]
fn a_statement_for_a_lapsed_card_approves_no_later_card_with_the_same_id_and_time() {
    let rig = Rig::new("hs-stale");
    let earlier = rig.statement(HOST, &digest_of(&rig.args), 1);
    // The earlier card lapses: anything proposed after its fifteen minutes lets it go.
    rig.kernel
        .lock()
        .expect("kernel")
        .propose_action(
            arca::action_proposal::ActionKind::ServiceRemove,
            json!({ "name": "demo" }),
            rig.proposal["expiresAt"].as_u64().expect("an expiry") + 1,
            None,
        )
        .expect("a later card");
    assert!(!rig.waiting(), "the earlier card lapsed");
    // The wall clock stepped back: the same host setup is proposed at the earlier card's very time.
    let later = rig.handlers["action_propose"]
        .call(
            json!({ "action": "host_setup", "args": rig.args }),
            &caller(Scope::Viewer),
        )
        .expect("proposed again");
    assert_eq!(
        (later["id"].clone(), later["createdAt"].clone()),
        (json!(rig.id), json!(rig.created))
    );
    let stale = rig.submit(rig.by_passkey(&earlier));
    assert_eq!(
        (code(&stale), rig.waiting()),
        ("WrongTarget".to_string(), true),
        "{stale:?}"
    );
    // The same nonce, in a statement for the card waiting now, approves it: the refusal spent nothing.
    let fresh = rig.statement(HOST, &digest_of(&rig.args), 1);
    assert_ne!(fresh, earlier, "the card waiting now is another card");
    let answer = rig.submit(rig.by_passkey(&fresh));
    assert_eq!(
        answer.as_ref().map(|a| a["result"]["state"].clone()).ok(),
        Some(json!("approved")),
        "{answer:?}"
    );
}

/// A restart drops a waiting host setup card: nothing runs, no grant is armed, the card is gone from every list, and no
/// journal line names it. Proposed again, it is a new card: a statement taken before the restart is refused as for another
/// card, spending nothing, and the new card's own statement approves it.
#[test]
fn a_restart_drops_a_waiting_host_setup_card_and_proposing_again_makes_a_new_card() {
    let rig = Rig::new("hs-restart");
    let before = rig.statement(HOST, &digest_of(&rig.args), 1);
    let card = rig.proposal["card"].clone();
    rig.restart();
    let gone = rig
        .kernel
        .lock()
        .expect("kernel")
        .action_proposals()
        .iter()
        .all(|proposal| proposal.action != "host_setup");
    assert_eq!(
        (
            gone,
            rig.listed().is_none(),
            rig.journal().contains("host_setup")
        ),
        (true, true, false),
        "{}",
        rig.journal()
    );
    assert_eq!(code(&rig.submit(rig.by_passkey(&before))), "NoSuchPlan");
    let again = rig.handlers["action_propose"]
        .call(
            json!({ "action": "host_setup", "args": rig.args }),
            &caller(Scope::Viewer),
        )
        .expect("proposed again");
    assert_eq!(
        (
            again["id"].clone(),
            again["card"] != card,
            is_card(&again["card"])
        ),
        (json!(rig.id), true, true)
    );
    assert_eq!(code(&rig.submit(rig.by_passkey(&before))), "WrongTarget");
    let fresh = rig.statement(HOST, &digest_of(&rig.args), 1);
    let answer = rig.submit(rig.by_passkey(&fresh));
    assert_eq!(
        answer.as_ref().map(|a| a["result"]["state"].clone()).ok(),
        Some(json!("approved")),
        "{answer:?}"
    );
    assert!(!rig.journal().contains("host_setup"), "{}", rig.journal());
}

/// Every way a host setup card ends leaves no trace in the journal: approved and run, declined by nobody, lapsed, or
/// dropped by a restart. The waiting count the updater reads still counts a waiting host setup card.
#[test]
fn no_journal_line_ever_names_a_host_setup_card_and_the_waiting_count_includes_it() {
    let rig = Rig::new("hs-journal");
    let requests = rig.scratch.path("requests");
    std::fs::create_dir(&requests).expect("the requests' directory");
    let requests = arca::approval_requests::ApprovalRequests::open(&requests, None, NOW)
        .expect("the requests open");
    assert_eq!(
        arca::handlers::waiting_cards(&rig.kernel, &requests, NOW),
        Some(1)
    );
    rig.kernel
        .lock()
        .expect("kernel")
        .propose_action(
            arca::action_proposal::ActionKind::ServiceRemove,
            json!({ "name": "demo" }),
            NOW,
            None,
        )
        .expect("a service card");
    let statement = rig.statement(HOST, &digest_of(&rig.args), 1);
    let answer = rig.submit(rig.by_passkey(&statement));
    assert!(answer.is_ok(), "{answer:?}");
    let journal = rig.journal();
    assert_eq!(
        (
            journal.contains("host_setup"),
            journal.contains(&rig.id),
            journal.lines().count()
        ),
        (false, false, 1),
        "{journal}"
    );
    rig.restart();
    assert!(!rig.journal().contains("host_setup"), "{}", rig.journal());
}

/// What `action_propose` answers for `action` with `args` on a fresh kernel served with the node config `node` (`None`:
/// no node config at all), and how many cards wait after it.
fn proposed_on(
    tag: &str,
    node: Option<arca::config::NodeConfig>,
    action: &str,
    args: Value,
) -> (Result<Value, CallError>, usize) {
    let scratch = Scratch::new(tag);
    let fake = common::start_fake(&scratch);
    let verifier = verifier_with_passkeys(&scratch, &[], "", tag);
    let kernel = Arc::new(Mutex::new(
        common::kernel(&scratch, &fake, verifier, NOW).expect("kernel"),
    ));
    let handlers: HashMap<&'static str, Arc<dyn ToolHandler>> =
        arca::handlers::plan_handlers_served(
            Arc::clone(&kernel),
            Arc::new(|| NOW),
            None,
            None,
            None,
            None,
            arca::handlers::ActionSlot::default(),
            node.map(Arc::new),
        )
        .into_iter()
        .collect();
    let answer = handlers["action_propose"].call(
        json!({ "action": action, "args": args }),
        &caller(Scope::Viewer),
    );
    let waiting = kernel.lock().expect("kernel").action_proposals().len();
    (answer, waiting)
}

/// A host setup card is made only where the owner can approve it: on a kernel whose own approval page a listener serves,
/// or that takes approvals relayed from another Arca's page. Anywhere else it is refused, in words that say so, and no
/// card waits; every other action is proposed there as before.
#[test]
fn a_host_setup_card_is_made_only_where_an_approval_page_can_reach_it() {
    let no_page = node(json!({ "approvalOrigin": null }));
    let https_alone = node(json!({ "approvalOrigin": "https://arca.example.com" }));
    let refused = |tag: &str, node: Option<arca::config::NodeConfig>| {
        let (answer, waiting) = proposed_on(tag, node, "host_setup", setup_args());
        let words = match &answer {
            Err(CallError::Refused { message, .. }) => message.contains("approval page"),
            _ => false,
        };
        (code(&answer), words, waiting)
    };
    let refusal = ("NoApprovalPage".to_string(), true, 0);
    assert_eq!(refused("hs-gate-none", Some(no_page.clone())), refusal);
    assert_eq!(refused("hs-gate-https", Some(https_alone)), refusal);
    assert_eq!(refused("hs-gate-nonode", None), refusal);
    // Another action is proposed on that kernel as before.
    let (service, waiting) = proposed_on(
        "hs-gate-service",
        Some(no_page),
        "service_remove",
        json!({ "name": "demo" }),
    );
    assert_eq!((service.is_ok(), waiting), (true, 1), "{service:?}");
}

#[test]
fn a_host_setup_card_is_made_where_a_listener_serves_the_page_or_approvals_are_relayed() {
    let listen = |extra: Value| {
        let mut listen = json!({ "unix": "/nonexistent/arca.sock" });
        for (key, value) in extra.as_object().expect("an object") {
            listen[key.as_str()] = value.clone();
        }
        listen
    };
    let made = |tag: &str, node: arca::config::NodeConfig| {
        let (answer, waiting) = proposed_on(tag, Some(node), "host_setup", setup_args());
        (answer.map(|a| a["action"].clone()).ok(), waiting)
    };
    let card = (Some(json!("host_setup")), 1);
    assert_eq!(made("hs-gate-local", node(json!({}))), card);
    assert_eq!(
        made(
            "hs-gate-tailnet",
            node(json!({
                "approvalOrigin": "https://arca.example.com",
                "listen": listen(json!({ "tailnet": "198.51.100.7:8443" }))
            }))
        ),
        card
    );
    assert_eq!(
        made(
            "hs-gate-proxy",
            node(json!({
                "approvalOrigin": "https://arca.example.com",
                "listen": listen(json!({ "proxy": { "addr": "198.51.100.7:8080", "peer": "198.51.100.8" } }))
            }))
        ),
        card
    );
    assert_eq!(
        made(
            "hs-gate-relayed",
            node(json!({
                "approvalOrigin": null,
                "approval": {
                    "trustOwnerKeysFrom": ["/nonexistent/owner-passkeys"],
                    "origins": ["https://page.example.com"]
                }
            }))
        ),
        card
    );
}
