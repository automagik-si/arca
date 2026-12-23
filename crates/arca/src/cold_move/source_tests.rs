use super::fit::tests::{caps, machine};
use super::world::*;
use super::*;
use crate::desired_store::EntryChange;
use crate::instance_move::{Moves, fold, handlers as move_handlers};
use arca_mcp::ToolHandler;
use std::sync::atomic::Ordering;

const SHARED: &str = "aaaaaaaa";

/// Both nodes, with `count` running machines of one tenant on the first.
struct Pair {
    world: Arc<World>,
    kernels: [Arc<Mutex<Kernel>>; 2],
    line: Arc<Line>,
    moves: Arc<Moves>,
    ids: Vec<String>,
}

fn put(kernel: &Mutex<Kernel>, changes: Vec<EntryChange>) {
    let ids: Vec<String> = changes
        .iter()
        .map(|change| match change {
            EntryChange::Put(entry) => entry.id.0.clone(),
            EntryChange::Remove(id) => id.0.clone(),
        })
        .collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let outcomes = kernel.lock().unwrap().propose(changes, 6).unwrap();
    assert!(
        !service_wiring::failed_for(&outcomes, &ids),
        "{:?}",
        service_wiring::failure_reason(&outcomes, &ids)
    );
}

fn home(n: u32) -> ServiceConfig {
    let mut record = machine(n, SHARED, "10.0.0.18", 2, 20, caps(8, 32, 64, 300)).record;
    record.ipv4 = format!("10.1.0.{}", 17 + n);
    record.gateway = "10.1.0.1".into();
    record.instance = crate::service::instance_name(Some(SHARED), &record.name);
    record.tenant.as_mut().unwrap().block = "10.1.0.16/29".into();
    record
}

impl Pair {
    fn new(count: u32) -> Self {
        let world = World::new();
        let kernels = [kernel(&world, 0), kernel(&world, 1)];
        let (cidr, _) = tenants::network(&config(&world, 0)).unwrap();
        let tenant = json!({"id": SHARED, "label": "Shared", "bridge": "", "cidr": cidr,
            "project": arca_kernel::ownership::tenant_project(SHARED, false), "pool": "",
            "block": "10.1.0.16/29", "caps": caps(8, 32, 64, 300), "created": 1});
        let entry = arca_kernel::ownership::tenant_entry(SHARED);
        let mut changes = vec![EntryChange::Put(service_entry(
            &entry,
            "arca.tenant",
            tenant,
        ))];
        let records: Vec<ServiceConfig> = (1..=count).map(home).collect();
        let ids: Vec<String> = records.iter().map(|one| one.id.clone().unwrap()).collect();
        for (record, id) in records.iter().zip(&ids) {
            changes.push(service_wiring::change(record).unwrap());
            let up = Some(world.now());
            world.change(0, id, |copy| (copy.disk, copy.up_since) = (true, up));
        }
        put(&kernels[0], changes);
        let key = arca_link::State::new(&world.dirs[1]).unwrap();
        let key = key.secret().unwrap().public().to_string();
        let line = Arc::new(Line {
            world: world.clone(),
            kernel: kernels[1].clone(),
            target: Mutex::new(target_on(&world, &kernels[1])),
            key,
            down: false.into(),
        });
        let moves = moves(&world, &kernels[0], &line);
        Self {
            world,
            kernels,
            line,
            moves,
            ids,
        }
    }

    fn call(&self, verb: &str, args: Value) -> Result<Value, String> {
        call(&self.moves, verb, args)
    }

    fn plan_of(&self, instances: Value) -> Value {
        let args = json!({"instances": instances, "target": NODES[1]});
        self.call("instance_move_plan", args).unwrap()
    }

    fn refs(&self) -> Value {
        json!(
            (1..=self.ids.len())
                .map(|n| reference(n as u32))
                .collect::<Vec<_>>()
        )
    }

    /// Propose through `action_propose` and approve the card as the owner does. Answers its rows and the call's
    /// arguments with the grant.
    fn card(&self, action: ActionKind, args: &Value) -> Result<(Value, Value), String> {
        let now = self.world.now();
        let fact = crate::instance_move::check_proposal(&config(&self.world, 0), action, args, now)
            .map_err(|why| format!("{why:?}"))?;
        let rows = serde_json::from_str::<Value>(&fact).unwrap()["rows"].clone();
        let clock = self.world.clone();
        let door = crate::handlers::ActionPropose {
            kernel: self.kernels[0].clone(),
            clock: Arc::new(move || clock.now()),
            postgres_image: None,
            rate: Arc::default(),
            gpu: None,
            storage: None,
            node: Some(config(&self.world, 0)),
            lifecycle: None,
            versions: Arc::new(crate::image_version::VersionLookup::ghcr()),
            os_update: None,
            os_update_flight: Default::default(),
        };
        let asked = json!({"action": action.as_str(), "args": args});
        let shown = door
            .call(asked, &doctor())
            .map_err(|why| format!("{why:?}"))?;
        let mut kernel = self.kernels[0].lock().unwrap();
        let proposal = (kernel.action_proposals().iter())
            .find(|proposal| shown["id"] == proposal.id)
            .unwrap()
            .clone();
        let approval = approve(&self.world, action, &proposal.id, &proposal.args);
        let approved = kernel
            .approve_action(&proposal.id, &approval, now)
            .map_err(|why| format!("{why:?}"))?;
        let mut args = proposal.args.clone();
        args["approval"] = json!(approved.grant);
        Ok((rows, args))
    }

    /// Plan, approve and start. Answers the move's ID.
    fn begin(&self, instances: Value) -> String {
        let answer = self.plan_of(instances);
        assert_eq!(answer["go"], true, "{answer}");
        let plan = &answer["plan"];
        let args = json!({"plan": plan["digest"], "target": NODES[1],
            "instances": Moves::refs_of(plan)});
        let (_, args) = self.card(ActionKind::InstanceMove, &args).unwrap();
        let started = self.call("instance_move", args).unwrap();
        started["move"].as_str().unwrap().to_string()
    }

    fn status(&self, id: &str) -> Value {
        self.moves.status(Some(id)).remove(0)
    }

    fn wait(&self, id: &str) -> Value {
        wait_for(|| {
            let status = self.status(id);
            (!status["endedAt"].is_null()).then_some(status)
        })
    }

    fn restart(&mut self) {
        self.moves = moves(&self.world, &self.kernels[0], &self.line);
        self.moves.link.get().unwrap().recover(&self.moves);
    }

    fn runs(&self, side: usize, n: usize) -> bool {
        self.world.copy(side, &self.ids[n]).up_since.is_some()
    }

    fn guest_there(&self, n: usize, guest: Guest) {
        self.world
            .change(1, &self.ids[n], |copy| copy.guest = Some(guest));
    }

    fn records(&self, side: usize) -> Vec<ServiceConfig> {
        let kernel = self.kernels[side].lock().unwrap();
        service_entries(kernel.entries())
            .into_iter()
            .map(|(_, record)| record)
            .collect()
    }
}

fn reference(n: u32) -> Value {
    json!({"project": arca_kernel::ownership::tenant_project(SHARED, false), "name": format!("vm{n}")})
}

fn moves(world: &Arc<World>, kernel: &Arc<Mutex<Kernel>>, line: &Arc<Line>) -> Arc<Moves> {
    let clock = world.clone();
    let moves = Moves::new(
        config(world, 0),
        kernel.clone(),
        Arc::new(move || clock.now()),
    );
    let source = source::Source {
        host: Arc::new(Side {
            world: world.clone(),
            side: 0,
        }),
        wire: line.clone(),
    };
    assert!(moves.link.set(Arc::new(source)).is_ok());
    Arc::new(moves)
}

fn doctor() -> Caller {
    Caller {
        token_id: "doctor-1".into(),
        scope: Scope::Doctor,
        tools: None,
        limits: Default::default(),
    }
}

fn call(moves: &Arc<Moves>, verb: &str, args: Value) -> Result<Value, String> {
    let handler: Arc<dyn ToolHandler> = move_handlers(moves.clone())
        .into_iter()
        .find(|(name, _)| *name == verb)
        .unwrap()
        .1;
    handler.call(args, &doctor()).map_err(|why| {
        why.refusal()
            .map_or(format!("{why:?}"), |(_, why)| why.into())
    })
}

fn text(value: &Value) -> String {
    value.to_string()
}

#[test]
fn a_machine_moves_and_its_source_goes_only_when_the_owner_finishes() {
    let pair = Pair::new(1);
    let id = pair.begin(pair.refs());
    let status = pair.wait(&id);
    let one = &status["instances"][0];
    assert_eq!(
        (&status["phase"], &one["result"]),
        (&json!("moved"), &json!("moved"))
    );
    assert_eq!(one["stop"], "guest_powered_off");
    assert_eq!(
        (&one["oldAddress"], &one["newAddress"]),
        (&json!("10.1.0.18"), &json!("10.0.0.240"))
    );
    assert!(one["downtimeMs"].as_u64().unwrap() >= 60_000);
    assert_eq!(one["roundsDone"], 3);
    assert!(pair.runs(1, 0) && !pair.runs(0, 0));
    assert!(pair.world.copy(0, &pair.ids[0]).disk);
    assert_eq!(pair.world.calls(0, "intend false"), 1);
    assert_eq!(status["finish"]["available"], true);

    let args = json!({"move": id});
    let (rows, args) = pair.card(ActionKind::InstanceMoveFinish, &args).unwrap();
    assert!(text(&rows).contains("vm1"), "{rows}");
    let done = pair.call("instance_move_finish", args).unwrap();
    assert_eq!(
        (done["deleted"].as_array().unwrap().len(), &done["kept"]),
        (1, &json!([]))
    );
    assert!(!pair.world.copy(0, &pair.ids[0]).disk && pair.runs(1, 0));
    assert_eq!(pair.status(&id)["phase"], "finished");
    assert_eq!(pair.status(&id)["finish"]["available"], false);
}

#[test]
fn a_finish_keeps_a_source_whose_copy_is_not_read_back() {
    let pair = Pair::new(1);
    let id = pair.begin(pair.refs());
    pair.wait(&id);
    let args = json!({"move": id});
    // The target does not answer.
    pair.line.down.store(true, Ordering::SeqCst);
    let (_, call) = pair.card(ActionKind::InstanceMoveFinish, &args).unwrap();
    let done = pair.call("instance_move_finish", call).unwrap();
    assert_eq!(done["deleted"], json!([]));
    assert!(pair.world.copy(0, &pair.ids[0]).disk);
    // It answers again, and the owner can finish then.
    pair.line.down.store(false, Ordering::SeqCst);
    let (_, call) = pair.card(ActionKind::InstanceMoveFinish, &args).unwrap();
    assert_eq!(
        pair.call("instance_move_finish", call).unwrap()["kept"],
        json!([])
    );
}

#[test]
fn one_plan_answer_has_every_reason_of_every_machine() {
    let pair = Pair::new(3);
    let mut one = home(1);
    one.links = serde_json::from_value(json!([{"to": "db", "port": 5432}])).unwrap();
    one.follow = Some("none".into());
    let folder = pair.world.dirs[0].join("secrets").join(one.entry_id());
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("TOKEN"), "x").unwrap();
    put(
        &pair.kernels[0],
        vec![service_wiring::change(&one).unwrap()],
    );
    pair.world
        .change(0, &pair.ids[1], |copy| copy.mark = Some(Mark::Activated));
    let mut asked = pair.refs();
    asked.as_array_mut().unwrap().push(reference(9));
    let answer = pair.plan_of(asked.clone());
    assert_eq!(
        (&answer["go"], &answer["plan"]),
        (&json!(false), &Value::Null)
    );
    let blocked = &answer["blocked"];
    assert_eq!(blocked.as_array().unwrap().len(), 3, "{blocked}");
    let first = text(&blocked[0]["reasons"]);
    for word in [
        "linked to db",
        "follows a release",
        "secrets in Arca (TOKEN)",
    ] {
        assert_eq!(first.matches(word).count(), 1, "{word}: {first}");
    }
    assert!(text(&blocked[1]).contains("not settled"));
    assert!(text(&blocked[2]).contains("no such service"));

    // What cannot be read is said to be unknown, and the machines' own reasons are still there.
    pair.line.down.store(true, Ordering::SeqCst);
    pair.world.state().fail = Some(("status", 1));
    let answer = pair.plan_of(asked);
    assert!(text(&answer["reasons"]).contains("not known"), "{answer}");
    let first = text(&answer["blocked"][0]);
    assert!(
        first.contains("linked to db") && first.contains("disk is not known"),
        "{first}"
    );
}

#[test]
fn a_guest_that_answers_only_while_it_starts_is_held_as_the_card_said() {
    let pair = Pair::new(1);
    // The kernel answers on the new address until the guest sets the old one.
    let fixed = Guest {
        answers: Answers {
            arp: true,
            ssh: false,
        },
        silent_ms: 6_000,
        ..GOOD
    };
    pair.guest_there(0, fixed);
    let answer = pair.plan_of(pair.refs());
    let rows = text(&json!(source::card_rows(&answer["plan"]).unwrap()));
    assert!(
        rows.contains("stays stopped on both nodes until you choose"),
        "{rows}"
    );
    let id = pair.begin(pair.refs());
    assert_eq!(pair.wait(&id)["instances"][0]["result"], "held");
    assert!(!pair.runs(0, 0) && !pair.runs(1, 0));
}

#[test]
fn a_silent_guest_runs_here_again_and_the_rest_stays_as_it_was() {
    let pair = Pair::new(2);
    let silent = Guest {
        answers: Answers::default(),
        ..GOOD
    };
    pair.guest_there(0, silent);
    let id = pair.begin(pair.refs());
    let status = pair.wait(&id);
    let rows = &status["instances"];
    assert_eq!(
        (&rows[0]["result"], &rows[1]["result"]),
        (&json!("rolled_back"), &json!("rolled_back"))
    );
    assert!(text(&rows[0]["reason"]).contains("fixed inside"), "{rows}");
    assert!(
        text(&rows[1]["reason"]).contains("not started because vm1"),
        "{rows}"
    );
    assert!(pair.runs(0, 0) && pair.runs(0, 1));
    assert_eq!(
        (
            pair.world.copy(0, &pair.ids[0]).boots,
            pair.world.copy(0, &pair.ids[1]).boots
        ),
        (1, 0)
    );
    // The target forgot both, so the same move can be planned again.
    assert_eq!(pair.records(1).len(), 0);
    assert_eq!(pair.plan_of(pair.refs())["go"], true);
}

fn held_pair() -> (Pair, String) {
    let pair = Pair::new(1);
    let falls_silent = Guest {
        silent_ms: 20_000,
        ..GOOD
    };
    pair.guest_there(0, falls_silent);
    let id = pair.begin(pair.refs());
    assert_eq!(pair.wait(&id)["phase"], "needs_owner");
    (pair, id)
}

#[test]
fn a_held_machine_waits_for_the_owner_and_the_chosen_copy_runs() {
    for (keep, result, side) in [("source", "rolled_back", 0), ("target", "moved", 1)] {
        let (pair, id) = held_pair();
        let one = pair.status(&id)["instances"][0].clone();
        assert_eq!(one["choices"].as_array().unwrap().len(), 2);
        assert!(!pair.runs(0, 0) && !pair.runs(1, 0));
        assert!((0..2).all(|side| pair.world.copy(side, &pair.ids[0]).disk));
        // It can neither be finished nor moved again while it is held.
        assert!(
            pair.card(ActionKind::InstanceMoveFinish, &json!({"move": id}))
                .is_err()
        );
        assert_eq!(pair.plan_of(pair.refs())["go"], false);

        let args = json!({"move": id, "keep": keep});
        let (rows, args) = pair.card(ActionKind::InstanceMoveFinish, &args).unwrap();
        assert!(text(&rows).contains("Lost"), "{rows}");
        pair.call("instance_move_finish", args).unwrap();
        let status = pair.wait(&id);
        assert_eq!(status["instances"][0]["result"], result, "{status}");
        assert!(pair.runs(side, 0) && !pair.runs(1 - side, 0));
    }
}

#[test]
fn a_copy_that_is_cut_goes_on_and_one_that_gets_nowhere_stops_nothing() {
    let pair = Pair::new(1);
    pair.world.state().fail = Some(("send", 4));
    let id = pair.begin(pair.refs());
    assert_eq!(pair.wait(&id)["phase"], "moved");

    let pair = Pair::new(1);
    let answer = pair.plan_of(pair.refs());
    let plan = &answer["plan"];
    let args =
        json!({"plan": plan["digest"], "target": NODES[1], "instances": Moves::refs_of(plan)});
    let (_, args) = pair.card(ActionKind::InstanceMove, &args).unwrap();
    let id = pair.call("instance_move", args).unwrap()["move"].clone();
    let id = id.as_str().unwrap();
    wait_for(|| fold(&pair.moves.journal().lines())[id].opened.then_some(()));
    pair.line.down.store(true, Ordering::SeqCst);
    let status = pair.wait(id);
    if status["instances"][0]["result"] == "rolled_back" {
        assert!(pair.runs(0, 0));
        assert_eq!(
            pair.world.calls(0, "stop"),
            pair.world.copy(0, &pair.ids[0]).boots as usize
        );
    }
}

#[test]
fn a_machine_that_was_handed_over_waits_for_the_target_however_long_it_is_away() {
    let pair = Pair::new(1);
    let id = pair.begin(pair.refs());
    wait_for(|| (pair.world.copy(0, &pair.ids[0]).mark == Some(Mark::Activated)).then_some(()));
    pair.line.down.store(true, Ordering::SeqCst);
    let until = pair.world.now() + 3_600_000;
    wait_for(|| (pair.world.now() > until).then_some(()));
    if pair.world.copy(0, &pair.ids[0]).mark == Some(Mark::Activated) {
        assert!(pair.status(&id)["endedAt"].is_null());
        assert!(!pair.runs(0, 0));
    }
    pair.line.down.store(false, Ordering::SeqCst);
    assert_eq!(pair.wait(&id)["phase"], "moved");
}

#[test]
fn a_stopped_machine_is_no_failure_and_is_stopped_again() {
    let pair = Pair::new(2);
    pair.world
        .change(0, &pair.ids[0], |copy| copy.up_since = None);
    let answer = pair.plan_of(json!([reference(1)]));
    assert_eq!(answer["go"], true, "{answer}");
    // The other machine came from the same image, and the card says so.
    let rows = text(&json!(source::card_rows(&answer["plan"]).unwrap()));
    assert!(
        rows.contains("vm1 is started") && rows.contains("same image as vm2"),
        "{rows}"
    );
    let id = pair.begin(json!([reference(1)]));
    let status = pair.wait(&id);
    let one = &status["instances"][0];
    assert_eq!(
        (&one["result"], &one["stop"]),
        (&json!("moved"), &json!("was_stopped"))
    );
    assert_eq!(one["downtimeMs"], Value::Null);
    assert!(!pair.runs(0, 0) && !pair.runs(1, 0) && pair.runs(0, 1));
}

#[test]
fn what_changed_since_the_plan_stops_the_start_and_leaves_the_approval() {
    let pair = Pair::new(1);
    let answer = pair.plan_of(pair.refs());
    let plan = &answer["plan"];
    let args =
        json!({"plan": plan["digest"], "target": NODES[1], "instances": Moves::refs_of(plan)});
    let (_, args) = pair.card(ActionKind::InstanceMove, &args).unwrap();
    let mut other = home(1);
    other.autostart = !other.autostart;
    put(
        &pair.kernels[0],
        vec![service_wiring::change(&other).unwrap()],
    );
    let why = pair.call("instance_move", args.clone()).unwrap_err();
    assert!(why.contains("changed since the plan"), "{why}");
    put(
        &pair.kernels[0],
        vec![service_wiring::change(&home(1)).unwrap()],
    );
    let id = pair.call("instance_move", args).unwrap()["move"].clone();
    assert_eq!(pair.wait(id.as_str().unwrap())["phase"], "moved");
}

#[test]
fn one_machine_leaves_a_shared_tenant_and_comes_home() {
    let pair = Pair::new(3);
    let mut one = reference(2);
    one["tenant"] = json!({"label": "Own"});
    let answer = pair.plan_of(json!([one]));
    let rows = text(&json!(source::card_rows(&answer["plan"]).unwrap()));
    for word in [
        "vm2 leaves its tenant",
        "only machine of the new tenant Own",
        "Access rights",
        "default limits",
    ] {
        assert!(rows.contains(word), "{word}: {rows}");
    }
    let id = pair.begin(json!([one]));
    assert_eq!(pair.wait(&id)["phase"], "moved");
    // It is alone there, under its own ID and disk, and the others never stopped.
    let there = pair.records(1);
    assert_eq!(there.len(), 1);
    assert_eq!(there[0].id.as_deref(), Some(&*pair.ids[1]));
    let own = there[0].tenant.clone().unwrap().id;
    assert_ne!(own, SHARED);
    assert_eq!(there[0].instance, format!("vm2-{own}"));
    assert!(pair.runs(0, 0) && pair.runs(0, 2));
    assert_eq!(pair.world.calls(0, "stop"), 1);
    // The way back leads to the tenant that it left.
    let left = target::origin(&pair.world.dirs[1], &pair.ids[1], PEER);
    assert_eq!(left.as_deref(), Some(SHARED));
}

#[test]
fn a_source_is_not_deleted_for_a_copy_that_is_gone() {
    let pair = Pair::new(1);
    let id = pair.begin(pair.refs());
    pair.wait(&id);
    // Somebody deleted the machine on the target after it had moved.
    pair.world
        .change(1, &pair.ids[0], |copy| *copy = Copy::default());
    let (_, call) = pair
        .card(ActionKind::InstanceMoveFinish, &json!({"move": id}))
        .unwrap();
    let done = pair.call("instance_move_finish", call).unwrap();
    assert_eq!(done["deleted"], json!([]), "{done}");
    assert!(text(&done["kept"]).contains("not read back"), "{done}");
    assert!(pair.world.copy(0, &pair.ids[0]).disk);
}

#[test]
fn a_machine_goes_home_to_the_tenant_that_it_left() {
    const LEFT: &str = "bbbbbbbb";
    let pair = Pair::new(2);
    // This node got the first machine from the other one, out of a tenant there.
    let mut plan = pair.plan_of(json!([reference(1)]))["plan"].clone();
    plan["vms"][0]["tenant"]["id"] = json!(LEFT);
    plan["vms"][0]["into"] = json!({"id": SHARED, "label": "Shared", "expect": "new"});
    let digest = plan["digest"].as_str().unwrap().to_string();
    let batch = json!({"digest": digest, "peer": pair.line.key, "openedAt": 5, "plan": plan,
        "machines": {&pair.ids[0]: {"saw": null, "running": true, "tried": true, "answered": true,
            "choice": null, "end": "runs", "reason": null, "checks": null, "replaced": null,
            "dropped": false}}});
    let dir = pair.world.dirs[0].join("vm-moves");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(format!("{digest}.json")), batch.to_string()).unwrap();
    // That tenant is gone there, so the owner has to name one.
    let answer = pair.plan_of(pair.refs());
    assert_eq!(answer["blocked"].as_array().unwrap().len(), 1, "{answer}");
    assert!(
        text(&answer["blocked"][0]).contains("no longer has tenant bbbbbbbb"),
        "{answer}"
    );
    let mut named = reference(1);
    named["tenant"] = json!({"id": LEFT, "label": "Again"});
    assert_eq!(pair.plan_of(json!([named]))["go"], true);

    let (cidr, _) = tenants::network(&config(&pair.world, 1)).unwrap();
    let tenant = json!({"id": LEFT, "label": "Left", "bridge": "", "cidr": cidr,
        "project": arca_kernel::ownership::tenant_project(LEFT, false), "pool": "",
        "block": "10.0.0.16/29", "caps": caps(8, 32, 64, 300), "created": 1});
    let entry = arca_kernel::ownership::tenant_entry(LEFT);
    put(
        &pair.kernels[1],
        vec![EntryChange::Put(service_entry(
            &entry,
            "arca.tenant",
            tenant,
        ))],
    );
    let answer = pair.plan_of(json!([reference(1)]));
    let rows = text(&json!(source::card_rows(&answer["plan"]).unwrap()));
    assert!(
        rows.contains("goes into tenant Left") && rows.contains("did not make it"),
        "{rows}"
    );
    let id = pair.begin(json!([reference(1)]));
    assert_eq!(pair.wait(&id)["phase"], "moved");
    assert_eq!(pair.records(1)[0].tenant.as_ref().unwrap().id, LEFT);
}

/// Move one machine whose guest is `there` on the target, and end the process that does step `at`.
/// Answers how the move ended, or nothing if it never began.
fn cut(at: u64, after: bool, there: Guest) -> Option<String> {
    let mut pair = Pair::new(1);
    pair.guest_there(0, there);
    let answer = pair.plan_of(pair.refs());
    let plan = &answer["plan"];
    let args = json!({"plan": plan["digest"], "target": NODES[1],
        "instances": Moves::refs_of(plan)});
    let (_, args) = pair.card(ActionKind::InstanceMove, &args).unwrap();
    let calls = pair.world.state().calls.len() as u64;
    pair.world.state().crash = Some((calls + at, after));
    let started = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        pair.call("instance_move", args)
    }));
    let id = Moves::move_id(plan["digest"].as_str().unwrap());
    if !fold(&pair.moves.journal().lines()).contains_key(&id) {
        assert!(!matches!(started, Ok(Ok(_))), "step {at}");
        assert!(pair.runs(0, 0) && !pair.runs(1, 0));
        return None;
    }
    // Either it ends, or its thread is gone and it stays unfinished.
    let died = wait_for(|| {
        let over = !pair.status(&id)["endedAt"].is_null();
        let gone = Arc::strong_count(&pair.moves) == 1;
        (over || gone).then_some(!over)
    });
    pair.world.state().crash = None;
    if died {
        pair.restart();
    }
    let status = pair.wait(&id);
    let result = status["instances"][0]["result"].as_str().unwrap();
    let right = match result {
        "moved" => (false, true),
        "rolled_back" => (true, false),
        "held" => (false, false),
        other => panic!("{other}"),
    };
    let running = (pair.runs(0, 0), pair.runs(1, 0));
    assert_eq!(running, right, "step {at}, after: {after}: {status}");
    Some(result.into())
}

/// How a move ends when either node restarts, at each step in turn.
fn cut_everywhere(there: Guest) -> BTreeMap<String, u32> {
    let calls = {
        let pair = Pair::new(1);
        pair.guest_there(0, there);
        pair.plan_of(pair.refs());
        let before = pair.world.state().calls.len();
        let id = pair.begin(pair.refs());
        pair.wait(&id);
        let calls = pair.world.state().calls.clone();
        // `begin` plans once more.
        calls[before + (before / 2).max(1)..].to_vec()
    };
    // The looks at a guest repeat, and a cut in one is a cut in all of them.
    let steps: Vec<u64> = (0..calls.len())
        .filter(|i| *i < 4 || calls[*i] != calls[*i - 2] || calls[*i] != calls[*i - 4])
        .map(|i| i as u64 + 1)
        .collect();
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(|what| {
        if !what.payload().is::<Crash>() {
            eprintln!("{what}");
        }
    }));
    let ends = Mutex::new(BTreeMap::new());
    thread::scope(|scope| {
        for part in 0..8 {
            let (steps, ends) = (&steps, &ends);
            scope.spawn(move || {
                for at in steps.iter().skip(part).step_by(8) {
                    for after in [false, true] {
                        if let Some(end) = cut(*at, after, there) {
                            *ends.lock().unwrap().entry(end).or_insert(0) += 1;
                        }
                    }
                }
            });
        }
    });
    std::panic::set_hook(before);
    ends.into_inner().unwrap()
}

#[test]
fn a_restart_of_either_node_at_any_step_leaves_one_running_copy() {
    let ends = cut_everywhere(GOOD);
    assert!(ends["moved"] > 20 && ends["rolled_back"] > 5, "{ends:?}");
    assert!(!ends.contains_key("held"), "{ends:?}");
}

#[test]
fn a_restart_with_a_silent_guest_never_starts_a_second_copy() {
    let silent = Guest {
        answers: Answers::default(),
        ..GOOD
    };
    let ends = cut_everywhere(silent);
    // The target remembers no silence across a restart, so then the owner chooses.
    assert!(ends["rolled_back"] > 20, "{ends:?}");
    assert!(!ends.contains_key("moved"), "{ends:?}");
}

#[test]
fn a_machine_that_was_changed_during_the_copy_is_not_stopped() {
    let pair = Pair::new(1);
    // The copy is cut again and again until its settings have changed.
    pair.world.state().fail = Some(("send", u32::MAX));
    let id = pair.begin(pair.refs());
    let mut record = pair.records(0).remove(0);
    let Some(crate::service::ServiceBackend::Imported { mem_mib, .. }) = &mut record.backend else {
        panic!("an imported machine")
    };
    *mem_mib += 1024;
    put(
        &pair.kernels[0],
        vec![service_wiring::change(&record).unwrap()],
    );
    pair.world.state().fail = None;
    let status = pair.wait(&id);
    let one = &status["instances"][0];
    assert_eq!(one["result"], "rolled_back");
    assert!(text(one).contains("its settings changed"), "{one}");
    assert!(pair.runs(0, 0) && !pair.world.copy(1, &pair.ids[0]).disk);
    let calls = pair.world.state().calls.clone();
    assert!(!calls.iter().any(|call| call.contains("stop")), "{calls:?}");
}

#[test]
fn a_handover_whose_answer_is_lost_is_still_a_handover() {
    let pair = Pair::new(1);
    pair.world.state().lost = Some("send last");
    let id = pair.begin(pair.refs());
    let status = pair.wait(&id);
    let one = &status["instances"][0];
    assert_eq!(one["result"], "moved", "{one}");
    // It asks the target at once and does not send the last round again.
    assert_eq!(pair.world.calls(0, "send last"), 1);
    assert_eq!(pair.world.calls(0, "start"), 0);
    assert!(pair.runs(1, 0) && !pair.runs(0, 0));
}

#[test]
fn a_handover_that_shows_only_after_a_long_cut_is_still_a_handover() {
    let pair = Pair::new(1);
    {
        let mut state = pair.world.state();
        // Neither the copy nor the records answer until the last round gives up.
        (state.lost, state.lost_with) = (Some("send last"), Some(("s", 200)));
    }
    let id = pair.begin(pair.refs());
    let status = pair.wait(&id);
    let one = &status["instances"][0];
    assert_eq!(one["result"], "moved", "{one}");
    assert!(pair.world.calls(0, "send last") > 3);
    assert_eq!(pair.world.calls(0, "start"), 0);
    assert!(pair.runs(1, 0) && !pair.runs(0, 0));
}

#[test]
fn a_stopped_machine_that_does_not_come_up_there_stays_stopped_here() {
    let pair = Pair::new(1);
    pair.world
        .change(0, &pair.ids[0], |copy| copy.up_since = None);
    pair.guest_there(
        0,
        Guest {
            starts: false,
            ..GOOD
        },
    );
    let id = pair.begin(pair.refs());
    let status = pair.wait(&id);
    let one = &status["instances"][0];
    assert_eq!(one["result"], "rolled_back");
    assert!(text(one).contains("stopped here, as it was"), "{one}");
    assert_eq!(pair.world.calls(0, "start"), 0);
    let here = pair.world.copy(0, &pair.ids[0]);
    assert!(here.disk && here.mark.is_none() && here.up_since.is_none());
}

#[test]
fn a_machine_in_a_move_that_has_not_ended_starts_no_second_one() {
    let pair = Pair::new(1);
    let plan = pair.plan_of(pair.refs())["plan"].clone();
    let args =
        json!({"plan": plan["digest"], "target": NODES[1], "instances": Moves::refs_of(&plan)});
    let (_, args) = pair.card(ActionKind::InstanceMove, &args).unwrap();
    // Another approved plan with the same machine came first.
    let one = json!({"project": SHARED, "name": "vm1", "uuid": pair.ids[0]});
    assert!(pair.moves.note(
        json!({"event": "begin", "at": pair.world.now(), "move": "mv-first", "plan": "first",
            "mode": super::MODE, "target": NODES[1], "instances": [one]})
    ));
    let why = pair.call("instance_move", args.clone()).unwrap_err();
    assert!(why.contains("mv-first, which has not ended"), "{why}");
    assert_eq!(pair.world.calls(0, "stop"), 0);

    // The refusal did not spend the approval.
    assert!(
        pair.moves
            .note(json!({"event": "end", "at": pair.world.now(), "move": "mv-first"}))
    );
    let id = pair.call("instance_move", args).unwrap()["move"].clone();
    assert_eq!(pair.wait(id.as_str().unwrap())["phase"], "moved");
}

#[test]
fn a_choice_that_the_target_cannot_hear_changes_nothing() {
    let (pair, id) = held_pair();
    let args = json!({"move": id, "keep": "source"});
    let (_, args) = pair.card(ActionKind::InstanceMoveFinish, &args).unwrap();
    pair.line.down.store(true, Ordering::SeqCst);
    let why = pair.call("instance_move_finish", args.clone()).unwrap_err();
    assert!(why.contains("nothing changed"), "{why}");
    assert_eq!(pair.status(&id)["phase"], "needs_owner");
    assert!(!pair.runs(0, 0) && !pair.runs(1, 0));

    // The refusal did not spend the approval.
    pair.line.down.store(false, Ordering::SeqCst);
    pair.call("instance_move_finish", args).unwrap();
    assert_eq!(pair.wait(&id)["instances"][0]["result"], "rolled_back");
}

#[test]
fn a_trial_that_does_not_get_on_says_why_until_it_does() {
    let pair = Pair::new(1);
    pair.world.state().fail = Some(("begin", u32::MAX));
    let id = pair.begin(pair.refs());
    let one = wait_for(|| {
        let one = pair.status(&id)["instances"][0].clone();
        (one["reason"].is_string() && one["phase"] == "checking_on_target").then_some(one)
    });
    assert!(text(&one["reason"]).contains("begin  failed"), "{one}");
    pair.world.state().fail = None;
    let one = pair.wait(&id)["instances"][0].clone();
    assert_eq!(
        (&one["result"], &one["reason"]),
        (&json!("moved"), &Value::Null)
    );
}

#[test]
fn a_record_that_is_busy_for_a_moment_does_not_end_the_move() {
    let pair = Pair::new(1);
    let id = pair.begin(pair.refs());
    pair.wait(&id);
    let calls = pair.world.state().calls.clone();
    let looks = (calls.iter().take_while(|call| !call.starts_with("0 send")))
        .filter(|call| call.starts_with("0 status"))
        .count() as u32;
    // The first look at the machine, and the one just before the stop.
    for before in [looks - 1, looks] {
        let pair = Pair::new(1);
        pair.world.state().busy_after = Some(before);
        let id = pair.begin(pair.refs());
        assert_eq!(pair.wait(&id)["phase"], "moved", "{before} of {calls:?}");
        assert_eq!(pair.world.state().fail, Some(("status", 0)));
    }
}
