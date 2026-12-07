//! `instance_start`, `instance_stop` and `instance_restart`, run against the fake Incus through the real handlers, the real
//! kernel and the real owner-approval verifier, and through the MCP door with the real verb table. A start runs for a
//! doctor; a stop and a restart run only from an approved action proposal; every one of them acts only on an instance of
//! Arca's, is idempotent, forces nothing and is journalled.

mod common;

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arca::handlers::{ActionExecutor, ActionSlot, Clock, plan_handlers_node};
use arca::kernel::Kernel;
use arca::lifecycle::{INSTANCE_ACTIONS_FILE, InstanceLifecycle};
use arca_api::{Scope, conforms, verb};
use arca_incus::{FakeIncus, ProjectFamily};
use arca_kernel::canon::Digest;
use arca_kernel::desired::{EntryId, PluginId};
use arca_mcp::{CallError, Caller, ToolHandler};
use common::*;
use serde_json::{Value, json};

/// A project outside the kernel's family.
const OUTSIDE: &str = "elsewhere";

/// One instance of the fake: its project, its name, its status and its own config beside its uuid.
fn instance(project: &str, name: &str, status: &str, config: Value) -> Value {
    let mut config = config;
    config["volatile.uuid"] = json!(format!("00000000-0000-4000-8000-{name:0>12}"));
    json!({
        "name": name,
        "project": project,
        "type": "container",
        "status": status,
        "profiles": [],
        "config": config,
        "devices": {},
    })
}

/// A kernel in kernel mode over a fake Incus that holds one instance of every ownership class, and the handlers a served
/// node builds over it.
struct Rig {
    scratch: Scratch,
    fake: FakeIncus,
    kernel: Arc<Mutex<Kernel>>,
    key: SkKey,
    handlers: HashMap<&'static str, Arc<dyn ToolHandler>>,
    executor: ActionExecutor,
    /// The kernel's clock, which a test moves on.
    now: Arc<std::sync::atomic::AtomicU64>,
}

impl Rig {
    fn new(tag: &str) -> Rig {
        Self::build(tag, true)
    }

    /// `kernel_mode: false` is a watch-only node: it builds no state writer.
    fn build(tag: &str, kernel_mode: bool) -> Rig {
        Self::build_with(tag, kernel_mode, None)
    }

    /// A kernel-mode rig whose state writer waits at most `deadline` on one state change.
    fn with_deadline(tag: &str, deadline: Duration) -> Rig {
        Self::build_with(tag, true, Some(deadline))
    }

    fn build_with(tag: &str, kernel_mode: bool, deadline: Option<Duration>) -> Rig {
        let scratch = Scratch::new(tag);
        let mut state = fake_state();
        state.projects.push(json!({ "name": OUTSIDE }));
        state.instances.extend([
            // Arca's own: a kernel entry's mark.
            instance(PROJECT, "web", "Stopped", json!({ MARK: "app-web" })),
            instance(PROJECT, "api", "Running", json!({ MARK: "app-api" })),
            // Adopted: the mark an adoption leaves.
            instance(
                PROJECT,
                "legacy",
                "Stopped",
                json!({ MARK: "adopt-legacy" }),
            ),
            // Not Arca's, each for its own reason.
            instance(PROJECT, "stray", "Stopped", json!({})),
            instance(
                PROJECT,
                "phone",
                "Stopped",
                json!({ "user.droid.id": "d1" }),
            ),
            instance(
                PROJECT,
                "both",
                "Stopped",
                json!({ MARK: "app-both", "user.droid.id": "d2" }),
            ),
            instance(PROJECT, "kept", "Stopped", json!({ MARK: "app-kept" })),
            instance(OUTSIDE, "far", "Stopped", json!({ MARK: "app-far" })),
            instance(PROJECT, "paused", "Frozen", json!({ MARK: "app-paused" })),
        ]);
        let fake = FakeIncus::start(&scratch.dir, state).expect("the fake serves");
        let key = SkKey::from_seed(7);
        let kernel = Arc::new(Mutex::new(
            kernel(
                &scratch,
                &fake,
                verifier_for(&scratch, &[&key], "life"),
                NOW,
            )
            .expect("the kernel opens"),
        ));
        let lifecycle = kernel_mode.then(|| {
            let family = ProjectFamily::new([PROJECT], ["droid"]).expect("the family is valid");
            let lifecycle = InstanceLifecycle::new(
                fake.socket().to_path_buf(),
                family.clone(),
                // The entry of `kept` is retained: its delete plan was declined.
                || {
                    Ok(BTreeMap::from([(
                        EntryId("app-kept".to_string()),
                        (PluginId("toy.scratch".to_string()), Digest::of(b"plan")),
                    )]))
                },
                &scratch.dir,
            );
            Arc::new(match deadline {
                Some(deadline) => lifecycle.with_changer(
                    arca_incus::StateChanger::new(fake.socket().to_path_buf(), family)
                        .with_deadline(deadline),
                ),
                None => lifecycle,
            })
        });
        let now = Arc::new(std::sync::atomic::AtomicU64::new(NOW));
        let clock: Clock = {
            let now = Arc::clone(&now);
            Arc::new(move || now.load(std::sync::atomic::Ordering::SeqCst))
        };
        let handlers: HashMap<&'static str, Arc<dyn ToolHandler>> = plan_handlers_node(
            Arc::clone(&kernel),
            clock,
            None,
            None,
            None,
            lifecycle,
            ActionSlot::default(),
        )
        .into_iter()
        .collect();
        let executor = ActionExecutor::new(
            handlers
                .iter()
                .map(|(verb, handler)| (*verb, Arc::clone(handler))),
        );
        Rig {
            scratch,
            fake,
            kernel,
            key,
            handlers,
            executor,
            now,
        }
    }

    /// A direct call, as a token of `scope` makes it.
    fn call(&self, scope: Scope, name: &str, args: Value) -> Result<Value, CallError> {
        let result = self.handlers[name].call(
            args,
            &Caller {
                token_id: "doctor-1".to_string(),
                scope,
                tools: None,
                limits: Default::default(),
            },
        );
        if let Ok(value) = &result {
            conforms(&(verb(name).expect("in the table").result)(), value)
                .unwrap_or_else(|why| panic!("{name} result does not meet its schema: {why}"));
        }
        result
    }

    fn status(&self, project: &str, name: &str) -> String {
        get(
            &self.fake,
            &format!("/1.0/instances/{name}?project={project}"),
        )
        .expect("the instance is there")["status"]
            .as_str()
            .expect("a status")
            .to_string()
    }

    /// How many state changes the fake received, refused ones included.
    fn state_writes(&self) -> usize {
        self.fake
            .requests()
            .iter()
            .filter(|request| request.method == "PUT" && request.path.contains("/state"))
            .count()
    }

    fn journal(&self) -> Vec<Value> {
        match fs::read_to_string(self.scratch.path(INSTANCE_ACTIONS_FILE)) {
            Ok(text) => text
                .lines()
                .map(|line| serde_json::from_str(line).expect("a JSON line"))
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Proposes `action` as a viewer, has the owner approve it, and runs it once through the executor.
    fn approved(&self, action: &str, args: Value) -> Result<Value, CallError> {
        let proposal = self.call(
            Scope::Viewer,
            "action_propose",
            json!({ "action": action, "args": args }),
        )?;
        self.approve_by_card(&proposal)
    }

    /// The owner approves the shown proposal on its card (a passkey approval), and it runs once.
    fn approve_by_card(&self, proposal: &Value) -> Result<Value, CallError> {
        let id = proposal["id"].as_str().expect("an id").to_string();
        let action = proposal["action"].as_str().expect("an action").to_string();
        let statement = arca::handlers::action_statement(
            HOST,
            &id,
            &action,
            proposal["argsDigest"].as_str().expect("a digest"),
            NOW,
            &Digest::of(format!("{id}{}", self.state_writes()).as_bytes()).to_hex()[..32],
        )
        .expect("the statement");
        let approval = approve_statement(&self.key, &statement);
        arca::handlers::run_approved_action(
            &self.kernel,
            &self.executor,
            &json!({ "plan": id, "approval": approval }),
            NOW,
        )
        .map(|answer| answer["result"].clone())
    }
}

fn refusal(result: Result<Value, CallError>) -> (String, String) {
    match result {
        Err(CallError::Refused { code, message }) => (code, message),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn at(project: &str, name: &str) -> Value {
    json!({ "project": project, "instance": name })
}

#[test]
fn a_doctor_starts_a_stopped_instance_of_arcas_and_a_second_start_says_it_already_runs() {
    let rig = Rig::new("life-start");
    let started = rig
        .call(Scope::Doctor, "instance_start", at(PROJECT, "web"))
        .expect("a doctor starts Arca's instance with no approval");
    assert_eq!(
        started,
        json!({
            "project": PROJECT,
            "instance": "web",
            "action": "start",
            "status": "Running",
            "changed": true,
            "message": format!("started the instance web in project {PROJECT}"),
        })
    );
    assert_eq!(rig.status(PROJECT, "web"), "Running");

    let again = rig
        .call(Scope::Doctor, "instance_start", at(PROJECT, "web"))
        .expect("a start of a running instance succeeds");
    assert_eq!(again["changed"], json!(false));
    assert_eq!(again["status"], json!("Running"));
    assert_eq!(
        again["message"],
        json!(format!(
            "the instance web in project {PROJECT} is already running; nothing was started"
        ))
    );
    assert_eq!(rig.state_writes(), 1, "the second start sent nothing");

    // Each action is journalled: a begin before anything is sent, and an end with what happened.
    let journal = rig.journal();
    assert_eq!(journal.len(), 4, "{journal:?}");
    assert_eq!(journal[0]["kind"], json!("begin"));
    assert_eq!(journal[0]["action"], json!("start"));
    assert_eq!(journal[0]["project"], json!(PROJECT));
    assert_eq!(journal[0]["instance"], json!("web"));
    assert_eq!(journal[0]["token_id"], json!("doctor-1"));
    assert_eq!(journal[0]["proposal"], Value::Null, "a direct start");
    assert_eq!(journal[0]["at_ms"], json!(NOW));
    assert_eq!(journal[1]["kind"], json!("end"));
    assert_eq!(journal[1]["id"], journal[0]["id"]);
    assert_eq!(journal[1]["outcome"], json!("started"));
    assert_eq!(journal[1]["status"], json!("Running"));
    assert!(journal[1]["uuid"].is_string());
    assert_eq!(journal[3]["outcome"], json!("already_running"));
    assert_ne!(journal[2]["id"], journal[0]["id"]);
    let mode = fs::metadata(rig.scratch.path(INSTANCE_ACTIONS_FILE))
        .expect("the journal")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "the journal is private");
}

#[test]
fn an_adopted_instance_is_arcas_too() {
    let rig = Rig::new("life-adopted");
    let started = rig
        .call(Scope::Doctor, "instance_start", at(PROJECT, "legacy"))
        .expect("an adopted instance starts");
    assert_eq!(started["changed"], json!(true));
    assert_eq!(rig.status(PROJECT, "legacy"), "Running");
}

#[test]
fn an_instance_that_is_not_arcas_is_refused_in_plain_words_and_nothing_is_sent_to_it() {
    let rig = Rig::new("life-refused");
    let cases = [
        (
            PROJECT,
            "stray",
            "InstanceNotArca",
            "it carries no mark of Arca's",
        ),
        (PROJECT, "phone", "InstanceNotArca", "it is droidd's"),
        (
            PROJECT,
            "both",
            "InstanceNotArca",
            "both droidd and Arca mark it",
        ),
        (
            PROJECT,
            "kept",
            "InstanceNotArca",
            "its delete plan was declined",
        ),
        (
            OUTSIDE,
            "far",
            "InstanceNotArca",
            "its project is outside the kernel's project family",
        ),
        (
            PROJECT,
            "ghost",
            "InstanceUnknown",
            "no instance named ghost exists",
        ),
    ];
    for (project, name, code, words) in cases {
        let (got, message) = refusal(rig.call(Scope::Doctor, "instance_start", at(project, name)));
        assert_eq!(got, code, "{name}: {message}");
        assert!(message.contains(words), "{name}: {message}");
        if code == "InstanceNotArca" {
            assert!(
                message.contains(&format!(
                    "the instance {name} in project {project} is not Arca's"
                )) && message.contains("only an instance it owns or has adopted"),
                "{name}: {message}"
            );
            assert_eq!(rig.status(project, name), "Stopped", "{name} is left alone");
        }
        // The same instance cannot even be proposed, so the owner is never shown a card for it.
        for action in ["instance_start", "instance_stop", "instance_restart"] {
            let (got, _) = refusal(rig.call(
                Scope::Viewer,
                "action_propose",
                json!({ "action": action, "args": at(project, name) }),
            ));
            assert_eq!(got, code, "{action} {name}");
        }
    }
    assert_eq!(rig.state_writes(), 0, "no state change was sent");
    assert_eq!(
        rig.call(Scope::Viewer, "plan_list", json!({}))
            .expect("plan_list")["plans"],
        json!([]),
        "no refused proposal was recorded"
    );
    // Each refused call is journalled with its code.
    let ends: Vec<Value> = rig
        .journal()
        .into_iter()
        .filter(|row| row["kind"] == "end")
        .collect();
    assert_eq!(ends.len(), 6);
    assert!(ends.iter().all(|row| row["outcome"] == "refused"));
    assert_eq!(ends[0]["code"], json!("InstanceNotArca"));
    assert_eq!(ends[5]["code"], json!("InstanceUnknown"));

    // A frozen instance of Arca's is neither running nor stopped: it is left as it is.
    let (code, message) = refusal(rig.call(Scope::Doctor, "instance_start", at(PROJECT, "paused")));
    assert_eq!(code, "InstanceStateUnsupported");
    assert!(message.contains("is frozen"), "{message}");
    assert_eq!(rig.state_writes(), 0);
}

#[test]
fn a_viewer_may_not_start_and_a_malformed_call_is_invalid() {
    let rig = Rig::new("life-scope");
    assert!(matches!(
        rig.call(Scope::Viewer, "instance_start", at(PROJECT, "web")),
        Err(CallError::Forbidden { .. })
    ));
    for args in [
        json!({ "project": PROJECT }),
        json!({ "project": PROJECT, "instance": "web", "force": true }),
        json!({ "project": "../x", "instance": "web" }),
        json!({ "project": PROJECT, "instance": "web/state" }),
        // A start takes no approval: the field is not in its schema.
        json!({ "project": PROJECT, "instance": "web", "approval": "x" }),
    ] {
        assert!(
            matches!(
                rig.call(Scope::Doctor, "instance_start", args.clone()),
                Err(CallError::Invalid(_))
            ),
            "{args}"
        );
    }
    assert_eq!(rig.status(PROJECT, "web"), "Stopped");
    assert_eq!(rig.state_writes(), 0);
    assert!(rig.journal().is_empty(), "nothing passed the gate");
}

#[test]
fn a_stop_and_a_restart_run_only_from_an_approved_proposal() {
    let rig = Rig::new("life-gate");
    for name in ["instance_stop", "instance_restart"] {
        // No approval at all is an invalid call; one that no approved proposal armed is refused.
        assert!(matches!(
            rig.call(Scope::Doctor, name, at(PROJECT, "api")),
            Err(CallError::Invalid(_))
        ));
        for scope in [Scope::Doctor, Scope::Operator] {
            let mut args = at(PROJECT, "api");
            args["approval"] = json!("not-a-grant");
            let (code, message) = refusal(rig.call(scope, name, args));
            assert_eq!(code, "NotApproved");
            assert!(
                message.contains("runs only from an approved proposal"),
                "{message}"
            );
        }
    }
    assert_eq!(rig.status(PROJECT, "api"), "Running");
    assert_eq!(rig.state_writes(), 0);
    assert!(
        rig.journal().is_empty(),
        "a call without a grant did nothing"
    );

    // A viewer proposes the stop: the card says what it does, and nothing changes yet.
    let proposal = rig
        .call(
            Scope::Viewer,
            "action_propose",
            json!({ "action": "instance_stop", "args": at(PROJECT, "api") }),
        )
        .expect("a viewer may propose a stop");
    assert_eq!(
        proposal["summary"],
        json!(format!("Stop the instance api in project {PROJECT}"))
    );
    assert_eq!(proposal["args"], at(PROJECT, "api"));
    let labels: Vec<&str> = proposal["details"]
        .as_array()
        .expect("details")
        .iter()
        .map(|row| row["label"].as_str().expect("a label"))
        .collect();
    assert_eq!(labels, ["Project", "Instance", "Effect"]);
    assert_eq!(rig.status(PROJECT, "api"), "Running", "a proposal is inert");

    // The owner approves it, and it runs once.
    let stopped = rig
        .approved("instance_stop", at(PROJECT, "api"))
        .expect("the approved stop runs");
    assert_eq!(
        stopped,
        json!({
            "project": PROJECT,
            "instance": "api",
            "action": "stop",
            "status": "Stopped",
            "changed": true,
            "message": format!("stopped the instance api in project {PROJECT}"),
        })
    );
    assert_eq!(rig.status(PROJECT, "api"), "Stopped");
    let journal = rig.journal();
    assert_eq!(journal[0]["token_id"], json!("owner-approval"));
    assert_eq!(
        journal[0]["proposal"], proposal["id"],
        "the journal names the approved proposal"
    );
    assert_eq!(journal[1]["outcome"], json!("stopped"));

    // A stop of a stopped instance is approved like any other, changes nothing, succeeds and says so.
    let again = rig
        .approved("instance_stop", at(PROJECT, "api"))
        .expect("a stop of a stopped instance succeeds");
    assert_eq!(again["changed"], json!(false));
    assert_eq!(
        again["message"],
        json!(format!(
            "the instance api in project {PROJECT} is already stopped; nothing was stopped"
        ))
    );
    assert_eq!(rig.state_writes(), 1);
    assert_eq!(rig.journal()[3]["outcome"], json!("already_stopped"));
}

#[test]
fn an_approved_grant_runs_its_own_action_on_its_own_instance_once() {
    let rig = Rig::new("life-grant");
    let proposal = rig
        .call(
            Scope::Viewer,
            "action_propose",
            json!({ "action": "instance_stop", "args": at(PROJECT, "api") }),
        )
        .expect("the proposal");
    let id = proposal["id"].as_str().expect("an id");
    let statement = arca::handlers::action_statement(
        HOST,
        id,
        "instance_stop",
        proposal["argsDigest"].as_str().expect("a digest"),
        NOW,
        &"5".repeat(32),
    )
    .expect("the statement");
    let approval = approve_statement(&rig.key, &statement);
    let approved = {
        let mut kernel = rig.kernel.lock().expect("the kernel");
        arca::handlers::approve_action(
            &mut kernel,
            &json!({ "plan": id, "approval": approval }),
            NOW,
        )
        .expect("the owner's approval verifies")
    };
    let with_grant = |project: &str, name: &str| {
        let mut args = at(project, name);
        args["approval"] = json!(approved.grant);
        args
    };
    // The grant is bound to the verb and to the instance the owner saw.
    let (code, _) = refusal(rig.call(
        Scope::Doctor,
        "instance_restart",
        with_grant(PROJECT, "api"),
    ));
    assert_eq!(code, "NotApproved");
    let (code, _) = refusal(rig.call(Scope::Doctor, "instance_stop", with_grant(PROJECT, "web")));
    assert_eq!(code, "NotApproved");
    assert_eq!(rig.status(PROJECT, "api"), "Running");

    let stopped = rig
        .call(Scope::Doctor, "instance_stop", with_grant(PROJECT, "api"))
        .expect("the grant runs the stop it was armed for");
    assert_eq!(stopped["changed"], json!(true));
    let (code, _) = refusal(rig.call(Scope::Doctor, "instance_stop", with_grant(PROJECT, "api")));
    assert_eq!(code, "NotApproved", "the grant is spent");
    // The owner's approval itself is spent too.
    let replay = rig
        .kernel
        .lock()
        .expect("the kernel")
        .approve_action(id, &approval, NOW);
    assert!(matches!(
        replay,
        Err(arca::kernel::ActionApprovalError::NoSuch)
    ));
}

#[test]
fn an_approved_restart_restarts_a_running_instance_and_starts_a_stopped_one() {
    let rig = Rig::new("life-restart");
    let restarted = rig
        .approved("instance_restart", at(PROJECT, "api"))
        .expect("the approved restart runs");
    assert_eq!(
        restarted,
        json!({
            "project": PROJECT,
            "instance": "api",
            "action": "restart",
            "status": "Running",
            "changed": true,
            "message": format!("restarted the instance api in project {PROJECT}"),
        })
    );
    let started = rig
        .approved("instance_restart", at(PROJECT, "web"))
        .expect("a restart of a stopped instance starts it");
    assert_eq!(started["action"], json!("restart"));
    assert_eq!(started["changed"], json!(true));
    assert_eq!(
        started["message"],
        json!(format!(
            "the instance web in project {PROJECT} was stopped, so it was started"
        ))
    );
    assert_eq!(rig.status(PROJECT, "web"), "Running");
    let outcomes: Vec<Value> = rig
        .journal()
        .into_iter()
        .filter(|row| row["kind"] == "end")
        .map(|row| row["outcome"].clone())
        .collect();
    assert_eq!(
        outcomes,
        [json!("restarted"), json!("started_from_stopped")]
    );

    // A start may be proposed and approved too, for a requester that holds no doctor token.
    let proposal_start = rig
        .approved("instance_start", at(PROJECT, "legacy"))
        .expect("an approved start runs");
    assert_eq!(proposal_start["changed"], json!(true));
    assert_eq!(rig.status(PROJECT, "legacy"), "Running");
}

#[test]
fn an_instance_that_will_not_shut_down_stays_running_and_nothing_is_forced() {
    let rig = Rig::new("life-hung");
    // Only a forced stop would end it, and Arca sends none.
    rig.fake.hang_stop("api", false);
    for (action, code, word) in [
        ("instance_stop", "InstanceStopFailed", "was not stopped"),
        (
            "instance_restart",
            "InstanceRestartFailed",
            "was not restarted",
        ),
    ] {
        let (got, message) = refusal(rig.approved(action, at(PROJECT, "api")));
        assert_eq!(got, code, "{message}");
        assert!(message.contains(word), "{message}");
        assert!(message.contains("It is running now."), "{message}");
        assert!(message.contains("forces nothing"), "{message}");
        assert_eq!(rig.status(PROJECT, "api"), "Running");
    }
    assert_eq!(
        rig.state_writes(),
        2,
        "one graceful try each, and no second"
    );
    let ends: Vec<Value> = rig
        .journal()
        .into_iter()
        .filter(|row| row["kind"] == "end")
        .collect();
    assert_eq!(ends[0]["outcome"], json!("failed"));
    assert_eq!(ends[0]["code"], json!("InstanceStopFailed"));
    assert_eq!(ends[1]["code"], json!("InstanceRestartFailed"));
}

#[test]
fn a_restart_whose_start_half_is_refused_once_ends_running_and_says_the_start_was_sent_apart() {
    let rig = Rig::new("life-restart-start");
    // Incus does the stop half and fails the start half: the restart alone would leave the instance stopped.
    rig.fake.refuse_start_once(PROJECT, "api");
    let answer = rig
        .approved("instance_restart", at(PROJECT, "api"))
        .expect("the restart ends with the instance running");
    assert_eq!(answer["status"], json!("Running"), "{answer}");
    assert_eq!(answer["changed"], json!(true));
    let message = answer["message"].as_str().expect("a message");
    assert!(message.contains("was not restarted"), "{message}");
    assert!(message.contains("refused by the test"), "{message}");
    assert!(message.contains("one plain start"), "{message}");
    assert!(message.contains("it is running now"), "{message}");
    assert_eq!(rig.status(PROJECT, "api"), "Running");
    // One graceful restart and one plain start: no stop, so nothing forced.
    assert_eq!(rig.fake.state_actions(PROJECT, "api"), ["restart", "start"]);
    // The journal says the start was sent apart from the restart, before it was sent, and how the action ended.
    let rows = rig.journal();
    let separate: Vec<&Value> = rows
        .iter()
        .filter(|row| row["kind"] == "separate_start")
        .collect();
    assert_eq!(separate.len(), 1, "{rows:?}");
    assert_eq!(separate[0]["status"], json!("Stopped"));
    let end = rows
        .iter()
        .find(|row| row["kind"] == "end")
        .expect("an end row");
    assert_eq!(end["id"], separate[0]["id"]);
    assert_eq!(end["outcome"], json!("started_after_restart"));
    assert_eq!(end["status"], json!("Running"));
}

#[test]
fn a_restart_still_running_after_the_wait_sends_no_second_start_and_says_its_state_is_unknown() {
    let rig = Rig::with_deadline("life-restart-slow", Duration::from_millis(300));
    // The restart's stop half is done and its start half is pending: Incus reports the instance stopped meanwhile, and a
    // start sent now would join the restart.
    let slow = rig.fake.hold_state(PROJECT, "api");
    let (code, message) = refusal(rig.approved("instance_restart", at(PROJECT, "api")));
    // Not a failure: what became of the restart is not known yet.
    assert_eq!(code, "InstanceRestartUnknown", "{message}");
    assert!(message.contains("has not finished restarting"), "{message}");
    assert!(message.contains("Arca sent nothing more"), "{message}");
    assert!(message.contains("not known"), "{message}");
    assert!(!message.contains("one plain start"), "{message}");
    // One restart and nothing else: no start joined the restart.
    assert_eq!(rig.fake.state_actions(PROJECT, "api"), ["restart"]);
    assert_eq!(rig.fake.joined_starts(PROJECT, "api"), 0);
    let rows = rig.journal();
    assert!(
        rows.iter().any(|row| row["kind"] == "restart_unfinished"),
        "{rows:?}"
    );
    assert!(
        !rows.iter().any(|row| row["kind"] == "separate_start"),
        "{rows:?}"
    );
    let end = rows
        .iter()
        .find(|row| row["kind"] == "end")
        .expect("an end row");
    assert_eq!(end["outcome"], json!("unknown"));
    assert_eq!(end["code"], json!("InstanceRestartUnknown"));
    // Incus brings it up by itself when its restart ends.
    rig.fake.release_operation(&slow);
    assert_eq!(rig.status(PROJECT, "api"), "Running");
}

/// Round 9 (Astra #3): Incus takes the restart and closes the connection before its answer's head, so the reply and the
/// operation's id in it are lost, and Incus shows the instance stopped between the restart's halves. The request was
/// sent and its outcome is not known: no separate start is sent, and the state is told as unknown.
#[test]
fn a_restart_whose_reply_is_lost_before_its_operation_id_sends_no_separate_start() {
    let rig = Rig::new("life-restart-lost");
    rig.fake.drop_state_answer(PROJECT, "api", "Stopped");
    let (code, message) = refusal(rig.approved("instance_restart", at(PROJECT, "api")));
    assert_eq!(code, "InstanceRestartUnknown", "{message}");
    assert!(message.contains("Arca sent nothing more"), "{message}");
    assert!(!message.contains("one plain start"), "{message}");
    assert!(
        rig.fake.state_actions(PROJECT, "api").is_empty(),
        "the lost restart is the only state request: no separate start"
    );
    assert_eq!(rig.fake.joined_starts(PROJECT, "api"), 0);
    let rows = rig.journal();
    assert!(
        !rows.iter().any(|row| row["kind"] == "separate_start"),
        "{rows:?}"
    );
}

#[test]
fn a_restart_that_fails_its_start_half_after_the_first_wait_is_followed_by_one_start() {
    let rig = Rig::with_deadline("life-restart-late", Duration::from_secs(2));
    // The restart outlasts the first wait (2 s) and Incus fails its start half within the half deadline after it (1 s).
    // The operation's clock starts when the restart arrives, so the approval's own time does not count.
    rig.fake.hold_state_ending(
        PROJECT,
        "api",
        Duration::from_millis(2500),
        Some("Failed to start the instance"),
    );
    let answer = rig
        .approved("instance_restart", at(PROJECT, "api"))
        .expect("the stopped instance is started");
    assert_eq!(answer["status"], json!("Running"), "{answer}");
    let message = answer["message"].as_str().expect("a message");
    assert!(
        message.contains("took longer than 2 seconds and then failed the restart"),
        "{message}"
    );
    assert!(message.contains("one plain start"), "{message}");
    assert!(message.contains("it is running now"), "{message}");
    assert_eq!(rig.status(PROJECT, "api"), "Running");
    // The start was sent once the restart had ended, so it joined nothing.
    assert_eq!(rig.fake.state_actions(PROJECT, "api"), ["restart", "start"]);
    assert_eq!(rig.fake.joined_starts(PROJECT, "api"), 0);
    let rows = rig.journal();
    assert!(
        rows.iter().any(|row| row["kind"] == "separate_start"),
        "{rows:?}"
    );
}

#[test]
fn a_restart_that_finishes_after_the_first_wait_is_a_restart_and_nothing_else() {
    let rig = Rig::with_deadline("life-restart-done", Duration::from_secs(2));
    rig.fake
        .hold_state_ending(PROJECT, "api", Duration::from_millis(2500), None);
    let answer = rig
        .approved("instance_restart", at(PROJECT, "api"))
        .expect("the restart ends");
    assert_eq!(answer["status"], json!("Running"), "{answer}");
    let message = answer["message"].as_str().expect("a message");
    assert!(
        message.starts_with("restarted the instance api"),
        "{message}"
    );
    assert!(message.contains("took longer than 2 seconds"), "{message}");
    assert_eq!(rig.fake.state_actions(PROJECT, "api"), ["restart"]);
    let end = rig
        .journal()
        .into_iter()
        .find(|row| row["kind"] == "end")
        .expect("an end row");
    assert_eq!(end["outcome"], json!("restarted"));
}

#[test]
fn a_first_wait_that_breaks_off_keeps_the_restart_unfinished_and_starts_nothing() {
    let rig = Rig::with_deadline("life-restart-broken", Duration::from_millis(300));
    // The restart's start half is pending, and the first wait on its operation is answered with an error, not its end.
    let slow = rig.fake.hold_state(PROJECT, "api");
    rig.fake.fail_reads("/1.0/operations/", 1, 500);
    let (code, message) = refusal(rig.approved("instance_restart", at(PROJECT, "api")));
    assert_eq!(code, "InstanceRestartUnknown", "{message}");
    assert!(message.contains("Arca sent nothing more"), "{message}");
    assert_eq!(rig.fake.state_actions(PROJECT, "api"), ["restart"]);
    assert_eq!(rig.fake.joined_starts(PROJECT, "api"), 0);
    rig.fake.release_operation(&slow);
    assert_eq!(rig.status(PROJECT, "api"), "Running");
}

#[test]
fn a_read_that_fails_once_after_a_late_restart_is_read_again_before_the_answer() {
    let rig = Rig::with_deadline("life-restart-flap", Duration::from_secs(2));
    rig.fake
        .hold_state_ending(PROJECT, "api", Duration::from_millis(2500), None);
    let proposal = rig
        .call(
            Scope::Viewer,
            "action_propose",
            json!({ "action": "instance_restart", "args": at(PROJECT, "api") }),
        )
        .expect("proposed");
    // The owner check and the writer's own read pass; the read after the restart ended fails once.
    rig.fake.pass_reads("/1.0/instances/api?", 2);
    rig.fake.fail_reads("/1.0/instances/api?", 1, 500);
    let answer = rig
        .approve_by_card(&proposal)
        .expect("the restart ends running");
    assert_eq!(answer["status"], json!("Running"), "{answer}");
    let message = answer["message"].as_str().expect("a message");
    assert!(
        message.starts_with("restarted the instance api"),
        "{message}"
    );
    assert!(!message.contains("did not stay running"), "{message}");
    assert_eq!(rig.fake.state_actions(PROJECT, "api"), ["restart"]);
}

#[test]
fn a_restart_whose_separate_start_is_refused_too_says_it_is_stopped_and_sends_one_start_only() {
    let rig = Rig::new("life-restart-down");
    rig.fake.refuse_start(PROJECT, "api");
    let (code, message) = refusal(rig.approved("instance_restart", at(PROJECT, "api")));
    assert_eq!(code, "InstanceRestartFailed", "{message}");
    assert!(message.contains("was not restarted"), "{message}");
    assert!(message.contains("one plain start"), "{message}");
    assert!(message.contains("It is stopped now."), "{message}");
    assert!(message.contains("forces nothing"), "{message}");
    assert_eq!(rig.status(PROJECT, "api"), "Stopped");
    assert_eq!(rig.fake.state_actions(PROJECT, "api"), ["restart", "start"]);
    let rows = rig.journal();
    assert!(
        rows.iter().any(|row| row["kind"] == "separate_start"),
        "{rows:?}"
    );
    let end = rows
        .iter()
        .find(|row| row["kind"] == "end")
        .expect("an end row");
    assert_eq!(end["outcome"], json!("failed"));
    assert_eq!(end["code"], json!("InstanceRestartFailed"));
}

#[test]
fn an_instance_recreated_after_it_was_read_is_refused_before_any_write() {
    let rig = Rig::new("life-recreated");
    let changer = arca_incus::StateChanger::new(
        rig.fake.socket().to_path_buf(),
        ProjectFamily::new([PROJECT], ["droid"]).expect("the family is valid"),
    );
    let mut seen = changer.read(PROJECT, "api").expect("the instance reads");
    // The instance the caller checked had another uuid: this one was made under its name since.
    seen.uuid = Some("00000000-0000-4000-8000-00000000dead".to_string());
    let refused = changer.change(&seen, arca_incus::StateAction::Stop);
    assert!(
        matches!(refused, Err(arca_incus::IncusError::Refused(_))),
        "{refused:?}"
    );
    assert_eq!(rig.state_writes(), 0, "nothing was sent");
    assert_eq!(rig.status(PROJECT, "api"), "Running");
}

/// The instance `api` as a replacement made under its name would read: the same name, another uuid.
fn replacement_of_api(status: &str) -> Value {
    let mut replacement = instance(PROJECT, "api", status, json!({ MARK: "app-api" }));
    replacement["config"]["volatile.uuid"] = json!("00000000-0000-4000-8000-0000000beef0");
    replacement
}

/// Astra round 7 #4: a change whose read-back finds another instance under the name (another uuid) is not confirmed by
/// it: the replacement's state says nothing of the instance the change was sent to.
#[test]
fn a_change_read_back_from_a_replacement_is_not_confirmed() {
    let rig = Rig::new("life-replaced-readback");
    let changer = arca_incus::StateChanger::new(
        rig.fake.socket().to_path_buf(),
        ProjectFamily::new([PROJECT], ["droid"]).expect("the family is valid"),
    );
    let seen = changer.read(PROJECT, "api").expect("the instance reads");
    // The writer's own read finds the instance it was given; the read-back after the stop finds a stopped replacement.
    let path = format!("/1.0/instances/api?project={PROJECT}");
    rig.fake.pass_reads(&path, 1);
    rig.fake
        .answer_reads(&path, 1, replacement_of_api("Stopped"));
    let unconfirmed = changer.change(&seen, arca_incus::StateAction::Stop);
    match &unconfirmed {
        Err(arca_incus::IncusError::AppliedUnconfirmed(unconfirmed)) => {
            assert!(
                unconfirmed
                    .reason
                    .contains("not the one the change was sent to"),
                "{unconfirmed:?}"
            );
            assert_eq!(unconfirmed.target.uuid, seen.uuid);
        }
        other => panic!("expected an unconfirmed change, got {other:?}"),
    }
    assert_eq!(rig.fake.state_actions(PROJECT, "api"), ["stop"]);
}

/// Astra round 7 #4: a restart Incus finishes after the first wait is confirmed only by the instance it was sent to. A
/// replacement under the name that reads Running is not reported restarted, its uuid is not the action's, and nothing
/// more is sent.
#[test]
fn a_late_restart_read_back_from_a_replacement_is_not_reported_restarted() {
    let rig = Rig::with_deadline("life-restart-replaced", Duration::from_secs(2));
    rig.fake
        .hold_state_ending(PROJECT, "api", Duration::from_millis(2500), None);
    let proposal = rig
        .call(
            Scope::Viewer,
            "action_propose",
            json!({ "action": "instance_restart", "args": at(PROJECT, "api") }),
        )
        .expect("proposed");
    // The owner check and the writer's own read find the instance; the read after the late restart finds a replacement.
    let path = format!("/1.0/instances/api?project={PROJECT}");
    rig.fake.pass_reads(&path, 2);
    rig.fake
        .answer_reads(&path, 1, replacement_of_api("Running"));
    let (code, message) = refusal(rig.approve_by_card(&proposal));
    assert_eq!(code, "InstanceRestartUnknown", "{message}");
    assert!(message.contains("another one"), "{message}");
    assert!(!message.starts_with("restarted"), "{message}");
    assert_eq!(rig.fake.state_actions(PROJECT, "api"), ["restart"]);
    let rows = rig.journal();
    let end = rows
        .iter()
        .find(|row| row["kind"] == "end")
        .expect("an end row");
    assert_eq!(end["outcome"], json!("unknown"), "{rows:?}");
    assert!(
        !rows
            .iter()
            .any(|row| row.to_string().contains("0000000beef0")),
        "the replacement's uuid is never the action's: {rows:?}"
    );
}

#[test]
fn a_proposal_binds_the_call_without_confirm() {
    let rig = Rig::new("life-confirm");
    let mut args = at(PROJECT, "api");
    args["confirm"] = json!(false);
    assert!(matches!(
        rig.call(
            Scope::Viewer,
            "action_propose",
            json!({ "action": "instance_stop", "args": args }),
        ),
        Err(CallError::Invalid(message)) if message.contains("nothing was proposed")
    ));
    let mut args = at(PROJECT, "api");
    args["confirm"] = json!(true);
    let proposal = rig
        .call(
            Scope::Viewer,
            "action_propose",
            json!({ "action": "instance_stop", "args": args }),
        )
        .expect("confirm: true proposes");
    assert_eq!(proposal["args"], at(PROJECT, "api"), "confirm is not bound");
    // A start is not destructive and takes no confirm.
    let mut args = at(PROJECT, "web");
    args["confirm"] = json!(true);
    assert!(matches!(
        rig.call(
            Scope::Viewer,
            "action_propose",
            json!({ "action": "instance_start", "args": args }),
        ),
        Err(CallError::Invalid(_))
    ));
}

#[test]
fn a_watch_only_node_refuses_all_three_and_their_proposals() {
    let rig = Rig::build("life-watch", false);
    for (name, args) in [
        ("instance_start", at(PROJECT, "web")),
        (
            "instance_stop",
            json!({ "project": PROJECT, "instance": "api", "approval": "x" }),
        ),
        (
            "instance_restart",
            json!({ "project": PROJECT, "instance": "api", "approval": "x" }),
        ),
    ] {
        let (code, message) = refusal(rig.call(Scope::Operator, name, args));
        assert_eq!(code, "InstanceLifecycleDisabled");
        // The refusal keeps its own code and says the node's one sentence.
        assert_eq!(message, arca_mcp::jsonrpc::ONLY_LOOKS_NOTE);
        let (code, _) = refusal(rig.call(
            Scope::Viewer,
            "action_propose",
            json!({ "action": name, "args": at(PROJECT, "web") }),
        ));
        assert_eq!(code, "InstanceLifecycleDisabled");
    }
    assert_eq!(rig.state_writes(), 0);
    assert!(rig.journal().is_empty());
}

#[test]
fn a_journal_that_cannot_be_written_refuses_the_action_before_any_change() {
    let rig = Rig::new("life-journal");
    // A journal another user could read is not written to, and is not replaced.
    let path = rig.scratch.path(INSTANCE_ACTIONS_FILE);
    fs::write(&path, "").expect("a journal");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("mode 0644");
    let (code, message) = refusal(rig.call(Scope::Doctor, "instance_start", at(PROJECT, "web")));
    assert_eq!(code, "InstanceJournalUnavailable");
    assert!(message.contains("nothing was changed"), "{message}");
    assert_eq!(rig.status(PROJECT, "web"), "Stopped");
    assert_eq!(rig.state_writes(), 0);
}

/// The MCP door over the rig's handlers: `arca_mcp::Server` with the real verb table, so every argument is checked against
/// its verb's params schema and every result against its result schema, as in production.
struct Door {
    socket: std::path::PathBuf,
    doctor: String,
    viewer: String,
    _runtime: tokio::runtime::Runtime,
}

impl Door {
    fn over(rig: &Rig) -> Door {
        use arca_mcp::{Server, TokenStore, mint, serve_unix};
        let tokens = rig.scratch.path("door-tokens");
        fs::create_dir(&tokens).expect("the token directory");
        fs::set_permissions(&tokens, fs::Permissions::from_mode(0o700)).expect("0700");
        let mut secrets = Vec::new();
        for (id, scope) in [("doctor", Scope::Doctor), ("phone", Scope::Viewer)] {
            let (secret, hash) = mint(scope);
            let path = tokens.join(format!("{id}.hash"));
            fs::write(&path, hash).expect("the hash file");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).expect("0400");
            secrets.push(secret);
        }
        let mut server = Server::new(
            arca_api::verbs(),
            TokenStore::load(&tokens).expect("the tokens load"),
        );
        for (verb, handler) in &rig.handlers {
            server = server.handle(verb, Arc::clone(handler));
        }
        let socket = rig.scratch.path("door.sock");
        let runtime = tokio::runtime::Runtime::new().expect("a runtime");
        let served = socket.clone();
        let router = server.router();
        runtime.spawn(async move {
            let _ = serve_unix(router, &served).await;
        });
        let until = Instant::now() + Duration::from_secs(5);
        while !socket.exists() {
            assert!(Instant::now() < until, "the door started");
            std::thread::sleep(Duration::from_millis(10));
        }
        Door {
            socket,
            viewer: secrets.pop().expect("the viewer's"),
            doctor: secrets.pop().expect("the doctor's"),
            _runtime: runtime,
        }
    }

    /// One JSON-RPC request through the door: the HTTP status, and the reply when it has a body.
    fn rpc(&self, secret: &str, method: &str, params: Value) -> (u16, Value) {
        use std::io::{Read as _, Write as _};
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params
        }))
        .expect("the call");
        let head = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let mut stream =
            std::os::unix::net::UnixStream::connect(&self.socket).expect("connect to the door");
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .expect("a read timeout");
        stream.write_all(head.as_bytes()).expect("the head");
        stream.write_all(&body).expect("the body");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).expect("the answer");
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("a response head");
        let status = std::str::from_utf8(&raw[..split])
            .expect("a text head")
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("a status");
        (
            status,
            serde_json::from_slice(&raw[split + 4..]).unwrap_or(Value::Null),
        )
    }

    fn call(&self, secret: &str, name: &str, arguments: Value) -> (u16, Value) {
        self.rpc(
            secret,
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        )
    }
}

#[test]
fn through_the_mcp_door_a_doctor_starts_and_a_stop_needs_the_owners_approval() {
    let rig = Rig::new("life-door");
    let door = Door::over(&rig);

    // The tool list carries each verb's hints: a start is a plain write, a stop and a restart are destructive.
    let (_, listed) = door.rpc(&door.doctor, "tools/list", json!({}));
    let tools = listed["result"]["tools"].as_array().expect("tools");
    let tool = |name: &str| {
        tools
            .iter()
            .find(|tool| tool["name"] == name)
            .unwrap_or_else(|| panic!("{name} is listed"))
    };
    assert_eq!(
        tool("instance_start")["annotations"],
        json!({ "readOnlyHint": false, "destructiveHint": false })
    );
    for name in ["instance_stop", "instance_restart"] {
        assert_eq!(
            tool(name)["annotations"],
            json!({ "readOnlyHint": false, "destructiveHint": true })
        );
        let schema = &tool(name)["inputSchema"];
        // The project is named by `project` or, in a tenant, by `tenant`: the handler requires one of the two.
        // Nothing is required by the schema: the handler asks for the instance, and outside a tenant for the approval.
        assert!(schema["required"].as_array().is_none_or(|r| r.is_empty()));
        assert_eq!(schema["properties"]["confirm"]["type"], json!("boolean"));
    }
    assert!(
        tool("instance_start")["inputSchema"]["required"]
            .as_array()
            .is_none_or(|r| r.is_empty())
    );
    // A viewer is not offered any of the three, and a call is forbidden.
    let (_, listed) = door.rpc(&door.viewer, "tools/list", json!({}));
    let viewer_tools = listed["result"]["tools"].as_array().expect("tools");
    assert!(viewer_tools.iter().all(|tool| {
        !matches!(
            tool["name"].as_str().unwrap_or(""),
            "instance_start" | "instance_stop" | "instance_restart"
        )
    }));
    let (status, _) = door.call(&door.viewer, "instance_start", at(PROJECT, "web"));
    assert_eq!(status, 403);
    assert_eq!(rig.status(PROJECT, "web"), "Stopped");

    // A doctor's start runs with no approval, and its result meets the verb's schema at the door.
    let (_, reply) = door.call(&door.doctor, "instance_start", at(PROJECT, "web"));
    assert_eq!(reply["result"]["isError"], json!(false), "{reply}");
    assert_eq!(
        reply["result"]["structuredContent"],
        json!({
            "project": PROJECT,
            "instance": "web",
            "action": "start",
            "status": "Running",
            "changed": true,
            "message": format!("started the instance web in project {PROJECT}"),
        })
    );
    assert_eq!(
        reply["result"]["content"][0]["text"],
        json!(format!("started the instance web in project {PROJECT}"))
    );
    assert_eq!(rig.status(PROJECT, "web"), "Running");
    assert_eq!(rig.journal()[0]["token_id"], json!("doctor"));

    // An instance that is not Arca's is refused in plain words.
    let (_, reply) = door.call(&door.doctor, "instance_start", at(PROJECT, "stray"));
    assert_eq!(
        reply["error"]["data"]["refusal"],
        json!("InstanceNotArca"),
        "{reply}"
    );
    assert!(
        reply["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("is not Arca's")
    );

    // A stop: confirm false is refused before the handler, a call with no grant is not approved, a schema miss is invalid.
    let mut args = at(PROJECT, "web");
    args["approval"] = json!("x.y");
    let mut unconfirmed = args.clone();
    unconfirmed["confirm"] = json!(false);
    let (_, reply) = door.call(&door.doctor, "instance_stop", unconfirmed);
    assert_eq!(
        reply["error"]["message"],
        json!("confirm is false: nothing was stopped and no approval was spent"),
        "{reply}"
    );
    assert_eq!(reply["error"]["data"]["refusal"], json!("NotConfirmed"));
    let mut confirmed = args.clone();
    confirmed["confirm"] = json!(true);
    for sent in [args.clone(), confirmed] {
        let (_, reply) = door.call(&door.doctor, "instance_stop", sent);
        assert_eq!(
            reply["error"]["data"]["refusal"],
            json!("NotApproved"),
            "{reply}"
        );
    }
    let (_, reply) = door.call(&door.doctor, "instance_restart", at(PROJECT, "web"));
    assert_eq!(
        reply["result"]["_meta"]["droidd/error"],
        json!("invalid_arguments"),
        "{reply}"
    );
    assert_eq!(rig.status(PROJECT, "web"), "Running");

    // The viewer proposes the stop through the door; the owner approves it; it runs once.
    let (_, reply) = door.call(
        &door.viewer,
        "action_propose",
        json!({ "action": "instance_stop", "args": at(PROJECT, "web") }),
    );
    assert_eq!(reply["result"]["isError"], json!(false), "{reply}");
    let proposal = &reply["result"]["structuredContent"];
    assert_eq!(proposal["action"], json!("instance_stop"));
    let (_, reply) = door.call(&door.viewer, "plan_list", json!({}));
    assert_eq!(
        reply["result"]["structuredContent"]["plans"][0]["id"],
        proposal["id"]
    );
    let stopped = rig
        .approved("instance_stop", at(PROJECT, "web"))
        .expect("the approved stop runs");
    assert_eq!(stopped["status"], json!("Stopped"));
    assert_eq!(rig.status(PROJECT, "web"), "Stopped");
}

#[test]
fn the_three_verbs_are_proposable_and_gated_as_the_table_says() {
    for (name, destructive) in [
        ("instance_start", false),
        ("instance_stop", true),
        ("instance_restart", true),
    ] {
        let v = verb(name).expect("in the table");
        assert_eq!(v.min_scope, Scope::Doctor, "{name}");
        assert!(v.writes, "{name}");
        assert_eq!(v.destructive, destructive, "{name}");
        assert!(
            arca::action_proposal::ActionKind::from_name(name).is_some(),
            "{name} is proposable"
        );
        assert!(
            arca_approval::ArcaAction::from_name(name).is_some(),
            "{name} can be approved"
        );
    }
}

/// The admin token's terminal approval, through the real kernel: the question states the plan, only the admin scope
/// approves, a stop runs once, and the journal says it was approved in the terminal by that token, never by the owner.
#[test]
fn the_admin_tokens_terminal_approval_runs_a_stop_once_and_the_journal_names_it() {
    use arca::handlers::TerminalApproval;
    use arca_mcp::TerminalApprover;

    let rig = Rig::new("life-terminal");
    let proposal = rig
        .call(
            Scope::Viewer,
            "action_propose",
            json!({ "action": "instance_stop", "args": at(PROJECT, "api") }),
        )
        .expect("a proposal");
    let approver = TerminalApproval {
        kernel: Arc::clone(&rig.kernel),
        clock: Arc::new(|| NOW),
        actions: rig.executor.clone(),
        oauth: None,
    };
    let shown_at = proposal["createdAt"].as_u64().expect("a creation time");
    // Only a waiting action proposal is asked about, and the question has the card's what, where and when.
    assert!(
        approver
            .pending("arca_status", &proposal, &terminal_admin())
            .is_none()
    );
    let plan = approver
        .pending("action_propose", &proposal, &terminal_admin())
        .expect("a waiting proposal");
    assert_eq!(plan.id, proposal["id"].as_str().expect("an id"));
    assert!(
        plan.message.contains("Stop the instance api"),
        "{}",
        plan.message
    );
    assert!(
        plan.message.contains(&format!("Project: {PROJECT}")),
        "{}",
        plan.message
    );
    assert!(
        plan.message.contains("UTC"),
        "the question says when: {}",
        plan.message
    );
    assert!(
        plan.message.contains("not by the owner"),
        "{}",
        plan.message
    );

    let caller = |scope, id: &str| Caller {
        token_id: id.to_string(),
        scope,
        tools: None,
        limits: Default::default(),
    };
    // A token below admin approves nothing here.
    assert!(matches!(
        approver.approve(&plan.id, shown_at, &caller(Scope::Operator, "op-1")),
        Err(CallError::Forbidden { .. })
    ));
    assert_eq!(rig.status(PROJECT, "api"), "Running");

    let done = approver
        .approve(&plan.id, shown_at, &caller(Scope::Admin, "admin-1"))
        .expect("the admin approves");
    assert_eq!(done["action"], "instance_stop");
    assert_eq!(rig.status(PROJECT, "api"), "Stopped", "the plan ran");
    let journal = fs::read_to_string(
        rig.scratch
            .path(arca::action_proposal::ACTION_PROPOSALS_FILE),
    )
    .expect("the proposals journal");
    assert!(
        journal.contains("approved in the terminal by admin token admin-1"),
        "{journal}"
    );
    assert!(!journal.contains("by the owner"), "{journal}");
    // The run's own journals say terminal approval too, never the caller that means the owner approved.
    assert!(
        journal
            .matches("approved in the terminal by admin token admin-1")
            .count()
            >= 2,
        "the approval and its result both say so: {journal}"
    );
    let lines = rig.journal();
    assert!(!lines.is_empty(), "the stop is journalled");
    let named: Vec<&Value> = lines
        .iter()
        .filter(|line| line.get("token_id").is_some())
        .collect();
    assert!(!named.is_empty(), "a line names the caller: {lines:?}");
    for line in named {
        assert_eq!(line["token_id"], "terminal-approval:admin-1", "{line}");
    }
    assert!(
        !fs::read_to_string(rig.scratch.path(INSTANCE_ACTIONS_FILE))
            .expect("journal")
            .contains("owner-approval")
    );
    // Once: the proposal is retired, so a second approval finds none and nothing runs again.
    let writes = rig.state_writes();
    assert!(
        approver
            .approve(&plan.id, shown_at, &caller(Scope::Admin, "admin-1"))
            .is_err()
    );
    assert_eq!(rig.state_writes(), writes);
}

/// The terminal's yes names the proposal it was shown. When the owner decided that proposal on its card first, and the same
/// action was proposed again (the same id, another creation time), the yes approves nothing and runs nothing.
#[test]
fn a_terminal_yes_runs_nothing_when_the_card_decided_the_shown_proposal_first() {
    use arca::handlers::TerminalApproval;
    use arca_mcp::TerminalApprover;
    use std::sync::atomic::Ordering;

    for decided in ["approved", "declined"] {
        let rig = Rig::new(&format!("life-terminal-{decided}"));
        let propose = |rig: &Rig| {
            rig.call(
                Scope::Viewer,
                "action_propose",
                json!({ "action": "instance_stop", "args": at(PROJECT, "api") }),
            )
            .expect("a proposal")
        };
        let shown = propose(&rig);
        let shown_at = shown["createdAt"].as_u64().expect("a creation time");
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
        // The owner decides the card while the terminal's question is open.
        if decided == "approved" {
            rig.approve_by_card(&shown).expect("the card approves");
            // The stop ran; start it again so a second run would show.
            rig.call(Scope::Doctor, "instance_start", at(PROJECT, "api"))
                .expect("started");
        } else {
            assert!(
                rig.kernel
                    .lock()
                    .expect("lock")
                    .decline_action(shown["id"].as_str().expect("id"))
                    .expect("declined")
            );
        }
        // The same action is proposed again: the same id, a later creation time.
        rig.now.store(NOW + 5_000, Ordering::SeqCst);
        let again = propose(&rig);
        assert_eq!(again["id"], shown["id"], "content-addressed: the same id");
        assert_ne!(again["createdAt"], shown["createdAt"]);
        let writes = rig.state_writes();
        let result = approver.approve(shown["id"].as_str().expect("id"), shown_at, &admin);
        assert!(
            result.is_err(),
            "{decided}: the yes for the shown record is refused: {result:?}"
        );
        assert_eq!(rig.state_writes(), writes, "{decided}: nothing ran");
        assert_eq!(rig.status(PROJECT, "api"), "Running", "{decided}");
        // The new proposal still waits on its card, untouched.
        let waiting = rig
            .call(Scope::Viewer, "plan_list", json!({}))
            .expect("the list");
        assert!(
            waiting["plans"]
                .as_array()
                .expect("plans")
                .iter()
                .any(|plan| plan["id"] == again["id"]),
            "{decided}: the new proposal still waits"
        );
    }
}

/// The node's admin token, as the terminal approval sees it.
fn terminal_admin() -> Caller {
    Caller {
        token_id: "admin-1".to_string(),
        scope: Scope::Admin,
        tools: None,
        limits: Default::default(),
    }
}
