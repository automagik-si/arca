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
        Self::between(&world, &kernels, 0, ids)
    }

    /// Both nodes again, with the moves in the other direction.
    fn back(&self) -> Self {
        Self::between(&self.world, &self.kernels, self.line.to, self.ids.clone())
    }

    /// The target of these moves, whose owner works there.
    fn there(&self) -> Self {
        let there = self.back();
        let target = self.line.target.lock().unwrap().clone();
        assert!(there.moves.arrivals.set(target).is_ok());
        there
    }

    fn between(
        world: &Arc<World>,
        kernels: &[Arc<Mutex<Kernel>>; 2],
        from: usize,
        ids: Vec<String>,
    ) -> Self {
        let (world, kernels, to) = (world.clone(), kernels.clone(), 1 - from);
        let line = Arc::new(Line {
            world: world.clone(),
            from,
            to,
            own: link_key(&world, from),
            target: Mutex::new(target_on(&world, to)),
            key: link_key(&world, to),
            down: false.into(),
        });
        let moves = moves(&world, &kernels[from], &line);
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
        let args = json!({"instances": instances, "target": NODES[self.line.to]});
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
        let (now, side) = (self.world.now(), self.line.from);
        let cfg = config(&self.world, side);
        let fact = crate::instance_move::check_proposal(&cfg, action, args, now)
            .map_err(|why| format!("{why:?}"))?;
        let rows = serde_json::from_str::<Value>(&fact).unwrap()["rows"].clone();
        Ok((rows, self.approved(side, action, args)?))
    }

    /// The arguments of an action that one node proposed and the owner approved.
    fn approved(&self, side: usize, action: ActionKind, args: &Value) -> Result<Value, String> {
        let (now, clock) = (self.world.now(), self.world.clone());
        let door = crate::handlers::ActionPropose {
            kernel: self.kernels[side].clone(),
            clock: Arc::new(move || clock.now()),
            postgres_image: None,
            rate: Arc::default(),
            gpu: None,
            storage: None,
            node: Some(config(&self.world, side)),
            lifecycle: None,
            versions: Arc::new(crate::image_version::VersionLookup::ghcr()),
            os_update: None,
            os_update_flight: Default::default(),
        };
        let asked = json!({"action": action.as_str(), "args": args});
        let shown = door
            .call(asked, &doctor())
            .map_err(|why| format!("{why:?}"))?;
        let mut kernel = self.kernels[side].lock().unwrap();
        let proposal = (kernel.action_proposals().iter())
            .find(|proposal| shown["id"] == proposal.id)
            .unwrap()
            .clone();
        let approval = approve(&self.world, side, action, &proposal.id, &proposal.args);
        let approved = kernel
            .approve_action(&proposal.id, &approval, now)
            .map_err(|why| format!("{why:?}"))?;
        let mut args = proposal.args.clone();
        args["approval"] = json!(approved.grant);
        Ok(args)
    }

    /// Finish a move as the owner does.
    fn finish(&self, id: &str) -> Value {
        let (_, args) = self
            .card(ActionKind::InstanceMoveFinish, &json!({"move": id}))
            .unwrap();
        self.call("instance_move_finish", args).unwrap()
    }

    /// Ask one node to remove the machine, or its tenant, and answer why it did not.
    fn removal(&self, side: usize, verb: &str) -> String {
        let (kernel, cfg) = (self.kernels[side].clone(), config(&self.world, side));
        let clock = self.world.clone();
        let clock: Clock = Arc::new(move || clock.now());
        let (handlers, args) = if verb == "tenant_remove" {
            let args = json!({"id": SHARED});
            let args = self
                .approved(side, ActionKind::TenantRemove, &args)
                .unwrap();
            (tenants::tenant_handlers(kernel, clock, cfg), args)
        } else {
            let made = crate::handlers::service_handlers(kernel, clock, cfg);
            let args = json!({"name": "vm1", "tenant": SHARED, "approval": "none"});
            (made.into_iter().collect(), args)
        };
        let (_, handler) = handlers.iter().find(|(name, _)| *name == verb).unwrap();
        let why = handler.call(args, &doctor()).unwrap_err();
        format!("{why:?}")
    }

    /// Plan, approve and start. Answers the move's ID.
    fn begin(&self, instances: Value) -> String {
        let answer = self.plan_of(instances);
        assert_eq!(answer["go"], true, "{answer}");
        let plan = &answer["plan"];
        let args = json!({"plan": plan["digest"], "target": NODES[self.line.to],
            "instances": Moves::refs_of(plan)});
        let (_, args) = self.card(ActionKind::InstanceMove, &args).unwrap();
        let started = self.call("instance_move", args).unwrap();
        started["move"].as_str().unwrap().to_string()
    }

    fn status(&self, id: &str) -> Value {
        self.moves.status(Some(id)).unwrap().remove(0)
    }

    fn wait(&self, id: &str) -> Value {
        wait_for(|| {
            let status = self.status(id);
            (!status["endedAt"].is_null()).then_some(status)
        })
    }

    fn restart(&mut self) {
        self.moves = moves(&self.world, &self.kernels[self.line.from], &self.line);
        self.moves.link.get().unwrap().recover(&self.moves);
    }

    fn runs(&self, side: usize, n: usize) -> bool {
        self.world.copy(side, &self.ids[n]).up_since.is_some()
    }

    fn guest_there(&self, n: usize, guest: Guest) {
        self.world
            .change(self.line.to, &self.ids[n], |copy| copy.guest = Some(guest));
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
        config(world, line.from),
        kernel.clone(),
        Arc::new(move || clock.now()),
    );
    let host = Side {
        world: world.clone(),
        side: line.from,
    };
    let source = source::Source::new(Arc::new(host), line.clone());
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
    wait_for(|| {
        fold(&pair.moves.journal().try_lines().unwrap())[id]
            .opened
            .then_some(())
    });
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
    let left = target::origin(&pair.world.dirs[1], &pair.ids[1], &pair.line.own).unwrap();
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
    let batch = json!({"digest": digest, "peer": pair.line.key, "openedAt": 5, "plan": plan, "made": true,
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
    if !fold(&pair.moves.journal().try_lines().unwrap()).contains_key(&id) {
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
    // Nothing of it changed, and still the owner can move it again with a new card.
    pair.guest_there(0, GOOD);
    let again = pair.begin(pair.refs());
    assert_ne!(again, id);
    assert_eq!(pair.wait(&again)["phase"], "moved");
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

/// The record that a node has of the only machine, taken away as nothing in Arca does it.
fn lose_record(pair: &Pair, side: usize) {
    let gone = EntryId(pair.records(side).remove(0).entry_id());
    put(&pair.kernels[side], vec![EntryChange::Remove(gone)]);
}

#[test]
fn a_node_does_not_remove_a_machine_that_a_move_uses() {
    let refused = |pair: &Pair, id: &str| {
        for side in [0, 1] {
            for verb in ["service_remove", "tenant_remove"] {
                let why = pair.removal(side, verb);
                assert!(
                    why.contains(&format!("vm1 is in move {id}")),
                    "{side} {verb}: {why}"
                );
                assert_eq!(pair.records(side).len(), 1);
            }
        }
    };
    // While it is copied, and while its two copies wait for the owner.
    let pair = Pair::new(1);
    pair.world.state().hold = Some("send");
    let id = pair.begin(pair.refs());
    wait_for(|| pair.world.state().waits.then_some(()));
    refused(&pair, &id);
    pair.world.state().hold = None;
    assert_eq!(pair.wait(&id)["phase"], "moved");
    let (held, held_id) = held_pair();
    refused(&held, &held_id);
    // A machine that moved is nobody's but the owner's again, on both nodes.
    for side in [0, 1] {
        let why = pair.removal(side, "service_remove");
        assert!(!why.contains("is in move"), "{why}");
    }
}

#[test]
fn a_finish_leaves_a_machine_that_comes_home_alone() {
    let pair = Pair::new(1);
    let first = pair.begin(pair.refs());
    assert_eq!(pair.wait(&first)["phase"], "moved");
    // The owner approved the finish, and then the machine goes home.
    let ask = json!({"move": first});
    let (_, approved) = pair.card(ActionKind::InstanceMoveFinish, &ask).unwrap();
    let back = pair.back();
    pair.world.state().hold = Some("send");
    let home = back.begin(back.refs());
    let made = wait_for(|| pair.records(0).pop().filter(|record| record.created != 1));
    let done = pair.call("instance_move_finish", approved).unwrap();
    assert_eq!(done["deleted"], json!([]), "{done}");
    let why = format!("is in move {home}, which has not ended");
    assert!(text(&done["kept"]).contains(&why), "{done}");
    let card = pair.card(ActionKind::InstanceMoveFinish, &ask).unwrap_err();
    assert!(card.contains(&why), "{card}");
    let offer = pair.status(&first)["finish"].clone();
    assert_eq!(
        (&offer["available"], &offer["deletes"]),
        (&json!(false), &json!([]))
    );
    assert!(text(&offer).contains(&why), "{offer}");
    assert_eq!(pair.records(0)[0].created, made.created);
    assert!(pair.world.copy(0, &pair.ids[0]).disk);

    pair.world.state().hold = None;
    assert_eq!(back.wait(&home)["phase"], "moved");
    assert!(pair.runs(0, 0) && !pair.runs(1, 0));
    // Nothing of the first move is left here, so nothing of it is offered any more.
    let status = pair.status(&first);
    assert_eq!(status["finish"]["available"], false, "{status}");
    assert!(text(&status["finish"]).contains("came back"), "{status}");
    assert!(pair.card(ActionKind::InstanceMoveFinish, &ask).is_err());
    // The way home is finished like every other move.
    assert_eq!(back.finish(&home)["deleted"].as_array().unwrap().len(), 1);
    assert_eq!((pair.records(0).len(), pair.records(1).len()), (1, 0));
    assert!(pair.runs(0, 0) && !pair.world.copy(1, &pair.ids[0]).disk);
}

#[test]
fn a_finish_deletes_the_rest_of_a_batch_while_one_machine_goes_home() {
    let pair = Pair::new(2);
    let first = pair.begin(pair.refs());
    assert_eq!(pair.wait(&first)["phase"], "moved");
    let back = pair.back();
    pair.world.state().hold = Some("send");
    let home = back.begin(json!([reference(1)]));
    wait_for(|| pair.world.state().waits.then_some(()));
    let ask = json!({"move": first});
    let (rows, approved) = pair.card(ActionKind::InstanceMoveFinish, &ask).unwrap();
    let rows = text(&rows);
    assert!(rows.contains("vm2 on this host") && !rows.contains("vm1 on this host"));
    let why = format!("vm1 is in move {home}, which has not ended");
    assert!(rows.contains(&why), "{rows}");
    let done = pair.call("instance_move_finish", approved).unwrap();
    assert!(text(&done["deleted"]).contains("vm2"), "{done}");
    assert_eq!(done["kept"].as_array().unwrap().len(), 1, "{done}");
    assert_eq!(pair.records(0).len(), 1);
    pair.world.state().hold = None;
    assert_eq!(back.wait(&home)["phase"], "moved");
    assert!(pair.runs(0, 0) && pair.runs(1, 1));
    let status = pair.status(&first);
    assert_eq!(
        (&status["phase"], &status["finish"]["available"]),
        (&json!("finished"), &json!(false)),
        "{status}"
    );
}

#[test]
fn a_finish_that_was_approved_before_the_way_home_deletes_nothing_after_it() {
    let pair = Pair::new(1);
    let first = pair.begin(pair.refs());
    assert_eq!(pair.wait(&first)["phase"], "moved");
    let ask = json!({"move": first});
    let (_, approved) = pair.card(ActionKind::InstanceMoveFinish, &ask).unwrap();
    let back = pair.back();
    let home = back.begin(back.refs());
    assert_eq!(back.wait(&home)["phase"], "moved");
    let done = pair.call("instance_move_finish", approved).unwrap();
    assert_eq!((&done["deleted"], &done["kept"]), (&json!([]), &json!([])));
    assert!(pair.runs(0, 0) && pair.world.copy(0, &pair.ids[0]).disk);
    assert_eq!(pair.records(0).len(), 1);
}

#[test]
fn a_finish_removes_only_the_record_of_its_own_move() {
    let pair = Pair::new(1);
    let mut vm = machine(1, SHARED, "10.0.0.18", 2, 20, caps(8, 32, 64, 300));
    vm.record = pair.records(0).remove(0);
    let mut later = vm.record.clone();
    later.created += 1;
    put(
        &pair.kernels[0],
        vec![service_wiring::change(&later).unwrap()],
    );
    let source = pair.moves.link.get().unwrap();
    source.forget(&pair.moves, &vm).unwrap();
    assert_eq!(pair.records(0).len(), 1);
    assert_eq!(pair.world.calls(0, "remove"), 0);
}

#[test]
fn a_target_without_the_record_never_gets_the_guest_stopped() {
    // Lost during the copy, and just before the stop.
    for (lost, step) in [("record", "send"), ("admission", "answers")] {
        let pair = Pair::new(1);
        pair.world.state().hold = Some(step);
        let id = pair.begin(pair.refs());
        wait_for(|| pair.world.state().waits.then_some(()));
        if lost == "record" {
            lose_record(&pair, 1);
        } else {
            pair.world
                .change(1, &pair.ids[0], |copy| copy.admitted = false);
        }
        pair.world.state().hold = None;
        let status = pair.wait(&id);
        assert_eq!(status["phase"], "rolled_back", "{lost}: {status}");
        assert!(
            text(&status).contains("no longer has the record"),
            "{status}"
        );
        assert!(pair.runs(0, 0));
        assert_eq!(pair.world.calls(0, "stop"), 0, "{lost}");
    }
}

/// A machine that moved, and whose way home failed: its new copy did not come up there.
fn failed_way_home() -> (Pair, String, Pair) {
    let pair = Pair::new(1);
    let first = pair.begin(pair.refs());
    assert_eq!(pair.wait(&first)["phase"], "moved");
    let back = pair.back();
    back.guest_there(
        0,
        Guest {
            starts: false,
            ..GOOD
        },
    );
    let home = back.begin(back.refs());
    assert_eq!(back.wait(&home)["phase"], "rolled_back");
    assert!(pair.runs(1, 0) && !pair.runs(0, 0));
    back.guest_there(0, GOOD);
    (pair, first, back)
}

#[test]
fn after_a_failed_way_home_a_machine_can_go_home_again() {
    let (pair, first, back) = failed_way_home();
    // Its old disk made room for the copy that did not come up, so nothing here needs a record either.
    assert_eq!(pair.records(0).len(), 0);
    let home = back.begin(back.refs());
    assert_eq!(back.wait(&home)["phase"], "moved");
    assert!(pair.runs(0, 0) && !pair.runs(1, 0));
    assert_eq!(pair.records(0).len(), 1);
    assert_eq!(pair.status(&first)["finish"]["available"], false);
}

#[test]
fn after_a_failed_way_home_the_first_move_can_be_finished() {
    let (pair, first, _) = failed_way_home();
    let done = pair.finish(&first);
    assert_eq!(done["deleted"].as_array().unwrap().len(), 1, "{done}");
    assert_eq!(done["kept"], json!([]));
    assert!(text(&pair.status(&first)["finish"]).contains("the move was finished"));
    assert!(pair.runs(1, 0));
}

#[test]
fn a_finish_that_was_cut_is_done_by_the_next_one() {
    // The steps of a finish, each cut before it acts, and after.
    for (step, lost) in ["finish", "remove", "unrecord"]
        .into_iter()
        .flat_map(|step| [(step, false), (step, true)])
        .chain([("status", false)])
    {
        let mut pair = Pair::new(1);
        let id = pair.begin(pair.refs());
        pair.wait(&id);
        if lost {
            let name = if step == "finish" { "finish " } else { step };
            pair.world.state().lost = Some(name);
        } else {
            pair.world.state().fail = Some((step, 1));
        }
        let done = pair.finish(&id);
        assert_eq!(done["deleted"], json!([]), "{step}: {done}");
        pair.restart();
        let status = pair.status(&id);
        assert_eq!(status["finish"]["available"], true, "{step}: {status}");
        let done = pair.finish(&id);
        assert_eq!(
            done["deleted"].as_array().unwrap().len(),
            1,
            "{step} {lost}: {done}"
        );
        assert_eq!((pair.records(0).len(), pair.records(1).len()), (0, 1));
        assert!(!pair.world.copy(0, &pair.ids[0]).disk && pair.runs(1, 0));
        assert_eq!(pair.status(&id)["finish"]["available"], false);
    }
    // The helper itself was cut after it had deleted the disk: its mark is still there.
    let pair = Pair::new(1);
    let id = pair.begin(pair.refs());
    pair.wait(&id);
    pair.world.change(0, &pair.ids[0], |copy| copy.disk = false);
    let done = pair.finish(&id);
    assert_eq!(done["deleted"].as_array().unwrap().len(), 1, "{done}");
    assert_eq!(pair.records(0).len(), 0);
    assert_eq!(pair.world.copy(0, &pair.ids[0]).mark, None);
}

#[test]
fn a_machine_comes_home_also_after_a_finish_that_was_cut() {
    let pair = Pair::new(1);
    let first = pair.begin(pair.refs());
    pair.wait(&first);
    pair.world.state().fail = Some(("remove", 1));
    pair.finish(&first);
    // Its disk is gone here and its record is not.
    let here = pair.world.copy(0, &pair.ids[0]);
    assert!(!here.disk && here.mark.is_none());
    assert_eq!(pair.records(0)[0].created, 1);
    let back = pair.back();
    let home = back.begin(back.refs());
    assert_eq!(back.wait(&home)["phase"], "moved");
    assert!(pair.runs(0, 0) && !pair.runs(1, 0));
    assert_eq!(pair.records(0).len(), 1);
    assert_ne!(pair.records(0)[0].created, 1);
    assert_eq!(pair.status(&first)["finish"]["available"], false);
}

#[test]
fn a_machine_that_was_home_again_can_move_away_and_be_finished() {
    let pair = Pair::new(1);
    let first = pair.begin(pair.refs());
    pair.wait(&first);
    let back = pair.back();
    let home = back.begin(back.refs());
    assert_eq!(back.wait(&home)["phase"], "moved");
    let second = pair.begin(pair.refs());
    assert_eq!(pair.wait(&second)["phase"], "moved");
    // The machine came home after the first move, and not after the second one.
    let offered = |id: &str| pair.status(id)["finish"]["available"].clone();
    assert_eq!(
        (offered(&first), offered(&second)),
        (json!(false), json!(true))
    );
    let done = pair.finish(&second);
    assert_eq!(done["deleted"].as_array().unwrap().len(), 1, "{done}");
    assert_eq!((pair.records(0).len(), pair.records(1).len()), (0, 1));
    assert!(pair.runs(1, 0));
    assert!(!back.status(&home)["finish"]["available"].as_bool().unwrap());
}

/// A move that ended before the stop, while the target could not be told to forget the machine.
fn left_there(by: &str) -> (Pair, String) {
    let pair = Pair::new(1);
    pair.world.state().hold = Some("send");
    let id = pair.begin(pair.refs());
    wait_for(|| pair.world.state().waits.then_some(()));
    if by == "line" {
        pair.line.down.store(true, Ordering::SeqCst);
        pair.world.state().fail = Some(("send", u32::MAX));
    } else {
        // Its settings change, so it is not stopped, and the target's helper is busy when it has to forget it.
        let mut record = pair.records(0).remove(0);
        let Some(crate::service::ServiceBackend::Imported { mem_mib, .. }) = &mut record.backend
        else {
            panic!("an imported machine")
        };
        *mem_mib += 1024;
        put(
            &pair.kernels[0],
            vec![service_wiring::change(&record).unwrap()],
        );
        pair.world.state().fail = Some(("discard", u32::MAX));
    }
    pair.world.state().hold = None;
    let status = pair.wait(&id);
    assert_eq!(status["phase"], "rolled_back", "{status}");
    pair.world.hold_time(true);
    assert!(pair.runs(0, 0));
    assert_eq!(pair.world.calls(0, "stop"), 0);
    (pair, id)
}

/// The two nodes reach each other again, and their helpers work.
fn mend(pair: &Pair) {
    pair.world.state().fail = None;
    pair.line.down.store(false, Ordering::SeqCst);
    pair.world.hold_time(false);
}

/// The source starts again, and nothing that ran there before reaches the target any more.
fn restart_source(pair: &mut Pair) {
    let old = pair.line.clone();
    let line = Line {
        world: old.world.clone(),
        from: old.from,
        to: old.to,
        own: old.own.clone(),
        target: Mutex::new(old.target.lock().unwrap().clone()),
        key: old.key.clone(),
        down: true.into(),
    };
    old.down.store(true, Ordering::SeqCst);
    pair.line = Arc::new(line);
    pair.restart();
}

fn restart_target(pair: &Pair) {
    let target = target_on(&pair.world, 1);
    *pair.line.target.lock().unwrap() = target.clone();
    target.resume();
}

#[test]
fn what_a_failed_move_left_on_the_target_goes_by_itself() {
    for by in ["line", "helper"] {
        for restarted in ["none", "source", "target"] {
            let (mut pair, id) = left_there(by);
            let case = format!("{by}, restart: {restarted}");
            // Nothing can start the machine there, and still the move may go on for all that the target knows.
            for verb in ["service_remove", "tenant_remove"] {
                let why = pair.removal(1, verb);
                assert!(
                    why.contains(&format!("vm1 is in move {id}")),
                    "{case}: {why}"
                );
            }
            // The machine leaves its old node for good. Nobody will ever plan its move to the target again.
            lose_record(&pair, 0);
            match restarted {
                "source" => restart_source(&mut pair),
                "target" => restart_target(&pair),
                _ => {}
            }
            mend(&pair);
            wait_for(|| pair.records(1).is_empty().then_some(()));
            let there = pair.world.copy(1, &pair.ids[0]);
            assert!(!there.staged && !there.admitted && !there.disk, "{case}");
            // The tenant that the move made is gone too, so its ID and limits are free again.
            wait_for(|| {
                let kernel = pair.kernels[1].lock().unwrap();
                kernel.entries().is_empty().then_some(())
            });
        }
    }
}

#[test]
fn a_new_plan_holds_although_the_guest_wrote_since() {
    let (pair, first) = left_there("line");
    mend(&pair);
    let answer = wait_for(|| {
        let answer = pair.plan_of(pair.refs());
        (answer["go"] == true).then_some(answer)
    });
    let plan = &answer["plan"];
    // With the same bytes in use this is the plan that ran, so it names that move.
    assert_eq!(plan["after"], first.as_str());
    pair.world
        .change(0, &pair.ids[0], |copy| copy.used = Some(USED + 4096));
    let args =
        json!({"plan": plan["digest"], "target": NODES[1], "instances": Moves::refs_of(plan)});
    let (_, args) = pair.card(ActionKind::InstanceMove, &args).unwrap();
    let started = pair.call("instance_move", args).unwrap();
    let id = started["move"].as_str().unwrap();
    assert_eq!(pair.wait(id)["phase"], "moved");
}

/// The files of the target's batches. There is no folder before the first one.
fn batch_files(pair: &Pair) -> Vec<PathBuf> {
    (std::fs::read_dir(pair.world.dirs[1].join("vm-moves")).into_iter())
        .flatten()
        .flatten()
        .map(|file| file.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
        .collect()
}

#[test]
fn a_batch_that_this_release_cannot_read_still_holds_its_machines() {
    let (pair, _) = left_there("line");
    let path = batch_files(&pair).remove(0);
    let whole = std::fs::read(&path).unwrap();
    let mut later: Value = serde_json::from_slice(&whole).unwrap();
    later["fieldOfALaterRelease"] = json!(1);
    let held = || {
        for verb in ["service_remove", "tenant_remove"] {
            let why = pair.removal(1, verb);
            assert!(why.contains("does not read"), "{verb}: {why}");
        }
    };
    // A file that the disk does not give back is no missing file. A folder in its place stands for that.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    held();
    std::fs::remove_dir(&path).unwrap();
    std::fs::write(&path, later.to_string()).unwrap();
    held();
    assert_eq!(pair.records(1).len(), 1);
    // A service that no move can bring is not held up by it.
    let mut other = pair.records(1).remove(0);
    other.backend = None;
    assert!(refuse_moving(&config(&pair.world, 1).state_dir, &other).is_ok());
    // Nor does it take the machine from anyone, or tell the source that nothing is left.
    let source = pair.moves.link.get().unwrap();
    let vms = pair.moves.journal().try_lines().unwrap();
    let vms = vms.iter().find(|line| line["event"] == "plan").unwrap()["plan"]["vms"].clone();
    pair.line.down.store(false, Ordering::SeqCst);
    let ask = |ask: Value| {
        let peer = source.wire.peer(NODES[1]).unwrap();
        format!("{:?}", source.wire.ask(&peer, &ask))
    };
    let fit = ask(json!({"op": "fit", "vms": vms, "lower": false, "passkeys": []}));
    assert!(fit.contains("does not read"), "{fit}");
    let digest = later["digest"].clone();
    let dropped = ask(json!({"op": "drop", "digest": digest, "id": pair.ids[0]}));
    assert!(dropped.contains("does not read"), "{dropped}");

    // The release that wrote it is back.
    std::fs::write(&path, whole).unwrap();
    mend(&pair);
    wait_for(|| pair.records(1).is_empty().then_some(()));
}

#[test]
fn an_unreadable_move_folder_still_holds_its_machines() {
    use std::os::unix::fs::PermissionsExt as _;

    let (pair, _) = left_there("line");
    let folder = pair.world.dirs[1].join("vm-moves");
    let saved_copy = pair.world.dirs[1].join("vm-moves.saved");
    let path = batch_files(&pair).remove(0);
    let batch: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let digest = batch["digest"].clone();

    let target = pair.line.target.lock().unwrap().clone();
    let vms = pair.moves.journal().try_lines().unwrap();
    let vms = vms.iter().find(|line| line["event"] == "plan").unwrap()["plan"]["vms"].clone();
    let target_dir = pair.world.dirs[1].to_string_lossy().into_owned();
    let ask = |ask: Value| match target.answer(&pair.line.own, &ask) {
        Ok(value) => format!("Ok({value})"),
        Err(why) => said(why),
    };
    let assert_refused = || {
        // Keep the simulated link down throughout filesystem swaps so background drop
        // tasks cannot race; invoke the target handler directly for fit/drop checks.
        assert!(pair.line.down.load(Ordering::SeqCst));
        for verb in ["service_remove", "tenant_remove"] {
            let why = pair.removal(1, verb);
            assert!(why.contains("does not read"), "{verb}: {why}");
            assert!(!why.contains(&target_dir), "path leaked in {verb}: {why}");
        }
        let fit = ask(json!({"op": "fit", "vms": vms, "lower": false, "passkeys": []}));
        assert!(fit.contains("does not read"), "{fit}");
        assert!(!fit.contains(&target_dir), "path leaked in fit: {fit}");
        let dropped = ask(json!({"op": "drop", "digest": digest, "id": pair.ids[0]}));
        assert!(dropped.contains("does not read"), "{dropped}");
        assert!(
            !dropped.contains(&target_dir),
            "path leaked in drop: {dropped}"
        );
    };

    // Non-directory in place of vm-moves fails read_dir with ENOTDIR even when running as root.
    std::fs::rename(&folder, &saved_copy).unwrap();
    std::fs::write(&folder, b"not a directory").unwrap();
    assert_refused();
    std::fs::remove_file(&folder).unwrap();
    std::fs::rename(&saved_copy, &folder).unwrap();

    // Directory retaining write/search (0o300) without read permission fails read_dir with EACCES.
    struct RestoreMode(PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        }
    }
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o300)).unwrap();
    let restore = RestoreMode(folder.clone());
    if std::fs::read_dir(&folder).is_err() {
        assert_refused();
    }
    drop(restore);

    // Only a missing vm-moves directory counts as empty.
    let fresh = Pair::new(1);
    assert!(
        target::batches(&config(&fresh.world, 1).state_dir)
            .unwrap()
            .is_empty()
    );

    // Once readable again, normal cleanup succeeds.
    mend(&pair);
    wait_for(|| pair.records(1).is_empty().then_some(()));
}

#[test]
fn an_unreadable_move_folder_refuses_finish_and_origin() {
    let pair = Pair::new(1);
    let id = pair.begin(pair.refs());
    assert_eq!(pair.wait(&id)["phase"], "moved");
    let (_, approved_finish) = pair
        .card(ActionKind::InstanceMoveFinish, &json!({"move": id}))
        .unwrap();

    // On source node 0, place a regular file at vm-moves (ENOTDIR even as root).
    let folder0 = pair.world.dirs[0].join("vm-moves");
    std::fs::write(&folder0, b"not a directory").unwrap();
    let status = pair.moves.status(Some(&id)).unwrap();
    assert_eq!(status[0]["finish"]["available"], json!(false), "{status:?}");
    assert_eq!(status[0]["finish"]["deletes"], json!([]), "{status:?}");
    assert!(
        status[0]["finish"]["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("does not read"),
        "{status:?}"
    );
    let why = pair
        .card(ActionKind::InstanceMoveFinish, &json!({"move": id}))
        .unwrap_err();
    assert!(why.contains("does not read"), "proposal: {why}");
    assert!(
        !why.contains(pair.world.dirs[0].to_string_lossy().as_ref()),
        "path leaked in proposal: {why}"
    );
    // An already-approved finish call refuses BEFORE consuming the grant or deleting the disk.
    let finish_why = pair
        .call("instance_move_finish", approved_finish.clone())
        .unwrap_err();
    assert!(finish_why.contains("does not read"), "finish: {finish_why}");
    assert!(
        !finish_why.contains(pair.world.dirs[0].to_string_lossy().as_ref()),
        "path leaked in finish: {finish_why}"
    );
    assert!(pair.world.copy(0, &pair.ids[0]).disk);
    std::fs::remove_file(&folder0).unwrap();
    // Once readable again, the unspent approval grant still finishes cleanly.
    let finished = pair.call("instance_move_finish", approved_finish).unwrap();
    assert_eq!(finished["deleted"], json!(["arcak-t-aaaaaaaa/vm1"]));

    // On target node 1, replace vm-moves with a regular file: target::origin must refuse
    // instead of silently returning None and changing tenant selection.
    let folder1 = pair.world.dirs[1].join("vm-moves");
    let saved1 = pair.world.dirs[1].join("vm-moves.saved");
    std::fs::rename(&folder1, &saved1).unwrap();
    std::fs::write(&folder1, b"not a directory").unwrap();
    let origin_err = target::origin(&pair.world.dirs[1], &pair.ids[0], &pair.line.own).unwrap_err();
    let origin_msg = said(origin_err);
    assert!(origin_msg.contains("does not read"), "{origin_msg}");
    assert!(
        !origin_msg.contains(pair.world.dirs[1].to_string_lossy().as_ref()),
        "path leaked in origin: {origin_msg}"
    );
    std::fs::remove_file(&folder1).unwrap();
    std::fs::rename(&saved1, &folder1).unwrap();
}

#[test]
fn an_unreadable_move_journal_still_holds_its_machines() {
    let pair = Pair::new(1);
    let id = pair.begin(pair.refs());
    assert_eq!(pair.wait(&id)["phase"], "moved");
    let (_, approved_finish) = pair
        .card(ActionKind::InstanceMoveFinish, &json!({"move": id}))
        .unwrap();

    // Also stage an approved target-side finish on a second pair whose source is unreachable.
    let (held_pair, held_id) = left_there("line");
    let there = held_pair.there();
    let (_, target_finish) = there
        .card(
            ActionKind::InstanceMoveFinish,
            &json!({"move": held_id, "keep": "source"}),
        )
        .unwrap();

    let journal = pair.world.dirs[0].join("instance-moves.jsonl");
    let saved = pair.world.dirs[0].join("instance-moves.jsonl.saved");
    std::fs::rename(&journal, &saved).unwrap();
    std::fs::create_dir(&journal).unwrap();
    let dir0 = pair.world.dirs[0].to_string_lossy().into_owned();
    for verb in ["service_remove", "tenant_remove"] {
        let why = pair.removal(0, verb);
        assert!(why.contains("does not read"), "{verb}: {why}");
        assert!(!why.contains(&dir0), "path leaked in {verb}: {why}");
    }
    let status_named = pair
        .call("instance_move_status", json!({"move": id}))
        .unwrap_err();
    assert!(
        status_named.contains("does not read"),
        "status(id): {status_named}"
    );
    assert!(
        !status_named.contains(&dir0),
        "path leaked in status(id): {status_named}"
    );
    let status_all = pair.call("instance_move_status", json!({})).unwrap_err();
    assert!(
        status_all.contains("does not read"),
        "status(all): {status_all}"
    );
    assert!(
        !status_all.contains(&dir0),
        "path leaked in status(all): {status_all}"
    );
    let plan_why = pair
        .call(
            "instance_move_plan",
            json!({"target": NODES[1], "instances": pair.refs()}),
        )
        .unwrap_err();
    assert!(plan_why.contains("does not read"), "plan: {plan_why}");
    assert!(!plan_why.contains(&dir0), "path leaked in plan: {plan_why}");
    let why = pair
        .card(ActionKind::InstanceMoveFinish, &json!({"move": id}))
        .unwrap_err();
    assert!(why.contains("does not read"), "proposal: {why}");
    assert!(!why.contains(&dir0), "path leaked in proposal: {why}");
    let finish_why = pair
        .call("instance_move_finish", approved_finish.clone())
        .unwrap_err();
    assert!(finish_why.contains("does not read"), "finish: {finish_why}");
    assert!(
        !finish_why.contains(&dir0),
        "path leaked in finish: {finish_why}"
    );
    assert!(pair.world.copy(0, &pair.ids[0]).disk);
    std::fs::remove_dir(&journal).unwrap();
    std::fs::rename(&saved, &journal).unwrap();
    // Grant was not consumed while the journal was unreadable.
    let finished = pair.call("instance_move_finish", approved_finish).unwrap();
    assert_eq!(finished["deleted"], json!(["arcak-t-aaaaaaaa/vm1"]));

    // Target-side approved finish must also refuse without consuming its grant or deleting staged
    // resources when the target node's own move journal is unreadable.
    let target_journal = held_pair.world.dirs[1].join("instance-moves.jsonl");
    std::fs::create_dir(&target_journal).unwrap();
    let dir1 = held_pair.world.dirs[1].to_string_lossy().into_owned();
    let target_why = there
        .call("instance_move_finish", target_finish.clone())
        .unwrap_err();
    assert!(
        target_why.contains("does not read"),
        "target finish: {target_why}"
    );
    assert!(
        !target_why.contains(&dir1),
        "path leaked in target finish: {target_why}"
    );
    assert_eq!(held_pair.records(1).len(), 1);
    std::fs::remove_dir(&target_journal).unwrap();
    // Unspent grant still succeeds once the journal path is clear.
    there.call("instance_move_finish", target_finish).unwrap();
    assert!(held_pair.records(1).is_empty());
    // Restore the simulated link and clock so the source cleanup thread finishes instead of staying suspended.
    mend(&held_pair);
    wait_for(|| {
        held_pair
            .moves
            .journal()
            .try_lines()
            .unwrap()
            .iter()
            .any(|line| line["event"] == "dropped")
            .then_some(())
    });

    // Approved `instance_move` (begin) must also refuse without consuming its grant when the
    // journal is unreadable.
    let fresh = Pair::new(1);
    let planned = fresh
        .call(
            "instance_move_plan",
            json!({"target": NODES[1], "instances": fresh.refs()}),
        )
        .unwrap();
    let plan = &planned["plan"];
    let (_, approved_move) = fresh
        .card(
            ActionKind::InstanceMove,
            &json!({"plan": plan["digest"], "target": NODES[1], "instances": Moves::refs_of(plan)}),
        )
        .unwrap();
    let fresh_journal = fresh.world.dirs[0].join("instance-moves.jsonl");
    std::fs::create_dir(&fresh_journal).unwrap();
    let dir_fresh = fresh.world.dirs[0].to_string_lossy().into_owned();
    let begin_why = fresh
        .call("instance_move", approved_move.clone())
        .unwrap_err();
    assert!(begin_why.contains("does not read"), "begin: {begin_why}");
    assert!(
        !begin_why.contains(&dir_fresh),
        "path leaked in begin: {begin_why}"
    );
    std::fs::remove_dir(&fresh_journal).unwrap();
    // Grant was preserved and starts cleanly once the journal path is clear.
    let started = fresh.call("instance_move", approved_move).unwrap();
    assert_eq!(
        fresh.wait(started["move"].as_str().unwrap())["phase"],
        "moved"
    );
}

/// End a move on its target, as the owner does who takes the source for gone.
fn end_there(there: &Pair, id: &str) -> Result<Value, String> {
    let args = json!({"move": id, "keep": "source"});
    let (_, args) = there.card(ActionKind::InstanceMoveFinish, &args)?;
    there.call("instance_move_finish", args)
}

#[test]
fn the_owner_ends_a_move_whose_source_is_gone_for_good() {
    let (pair, id) = left_there("line");
    let there = pair.there();
    // The refusal says where the move is listed and what to do, and the target itself says so too.
    let why = pair.removal(1, "service_remove");
    assert!(
        why.contains(NODES[0]) && why.contains("keep source"),
        "{why}"
    );
    let why = there.call("instance_move_status", json!({"move": id}));
    assert!(why.as_ref().unwrap_err().contains(NODES[0]), "{why:?}");
    for args in [json!({"move": id}), json!({"move": id, "keep": "target"})] {
        let why = there
            .card(ActionKind::InstanceMoveFinish, &args)
            .unwrap_err();
        assert!(why.contains("keep source"), "{why}");
    }
    let other = json!([reference(2)]);
    let args = json!({"move": id, "keep": "source", "instances": other});
    assert!(there.card(ActionKind::InstanceMoveFinish, &args).is_err());

    let args = json!({"move": id, "keep": "source", "instances": pair.refs()});
    assert!(ActionKind::InstanceMoveFinish.needs_passkey(&args));
    let (rows, args) = there.card(ActionKind::InstanceMoveFinish, &args).unwrap();
    assert!(
        text(&rows).contains("vm1") && text(&rows).contains(NODES[0]),
        "{rows}"
    );
    let mut unsigned = args.clone();
    unsigned["approval"] = json!("0".repeat(64));
    assert!(there.call("instance_move_finish", unsigned).is_err());
    assert_eq!(pair.records(1).len(), 1);
    // The last round came in after the card was made. That refuses it, and the approval is not spent on it.
    let arrival = |arrival| {
        pair.world
            .change(1, &pair.ids[0], |copy| copy.arrival = arrival);
    };
    arrival(Some(Arrival::Trying));
    let why = there
        .call("instance_move_finish", args.clone())
        .unwrap_err();
    assert!(why.contains("was handed over"), "{why}");
    arrival(None);
    let done = there.call("instance_move_finish", args).unwrap();
    assert_eq!(
        (done["deleted"].as_array().unwrap().len(), &done["kept"]),
        (1, &json!([])),
        "{done}"
    );
    assert!(pair.kernels[1].lock().unwrap().entries().is_empty());
    let left = pair.world.copy(1, &pair.ids[0]);
    assert!(!left.staged && !left.admitted);
    assert!(
        end_there(&there, &id)
            .unwrap_err()
            .contains("no such machine")
    );

    // The source was not gone after all: it hears that nothing is left there, and the machine can move again.
    assert!(pair.runs(0, 0));
    mend(&pair);
    wait_for(|| {
        let lines = pair.moves.journal().try_lines().unwrap();
        lines
            .iter()
            .any(|line| line["event"] == "dropped")
            .then_some(())
    });
    let again = pair.begin(pair.refs());
    assert_eq!(pair.wait(&again)["phase"], "moved");
}

#[test]
fn a_machine_that_was_handed_over_is_not_forgotten_on_the_target() {
    let (pair, id) = held_pair();
    let there = pair.there();
    for instances in [None, Some(pair.refs())] {
        let mut args = json!({"move": id, "keep": "source"});
        if let Some(named) = instances {
            args["instances"] = named;
        }
        let why = there
            .card(ActionKind::InstanceMoveFinish, &args)
            .unwrap_err();
        assert!(
            why.contains("was handed over") && why.contains(NODES[0]),
            "{why}"
        );
    }
    let why = pair.removal(1, "service_remove");
    assert!(
        why.contains("which sent it") && !why.contains("keep source"),
        "{why}"
    );
    assert!(pair.world.copy(1, &pair.ids[0]).disk);
}

#[test]
fn a_move_that_the_target_ends_at_any_step_leaves_one_running_copy() {
    let mut ends = BTreeMap::<bool, u32>::new();
    for step in 1.. {
        let pair = Pair::new(1);
        pair.world.state().pause = Some(step);
        let id = pair.begin(pair.refs());
        let paused = wait_for(|| {
            let waits = pair.world.state().waits;
            (waits || !pair.status(&id)["endedAt"].is_null()).then_some(waits)
        });
        if !paused {
            assert_eq!(pair.wait(&id)["phase"], "moved");
            break;
        }
        // Once the target heard that the stop comes, it cannot keep the source from it any more.
        let told = (batch_files(&pair).iter()).any(|path| {
            let batch: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            !batch["machines"][&pair.ids[0]]["saw"].is_null()
        });
        // The source goes on, and the owner of the target takes it for gone.
        let ended = end_there(&pair.there(), &id);
        pair.world.state().pause = None;
        let status = pair.wait(&id);
        let forgotten = ended.is_ok_and(|done| done["kept"] == json!([]));
        *ends.entry(forgotten).or_default() += 1;
        let phase = if forgotten { "rolled_back" } else { "moved" };
        assert_eq!(status["phase"], phase, "{step}: {status}");
        let side = usize::from(!forgotten);
        assert!(pair.runs(side, 0) && !pair.runs(1 - side, 0), "{step}");
        if forgotten {
            assert!(told || pair.world.calls(0, "stop") == 0, "{step}");
            assert!(
                pair.kernels[1].lock().unwrap().entries().is_empty(),
                "{step}"
            );
            assert!(!pair.world.copy(1, &pair.ids[0]).staged, "{step}");
        }
    }
    println!("ended there, or refused: {ends:?}");
    assert!(ends[&true] >= 5 && ends[&false] >= 5, "{ends:?}");
}

#[test]
fn a_machine_that_an_older_release_was_asked_to_remove_comes_back_whole() {
    for running in [true, false] {
        let pair = Pair::new(1);
        if !running {
            pair.world
                .change(0, &pair.ids[0], |copy| copy.up_since = None);
        }
        // It answered there and died, so it is held, also if it was stopped here.
        let dies = Guest {
            dies_ms: 20_000,
            ..GOOD
        };
        pair.guest_there(0, dies);
        let id = pair.begin(pair.refs());
        assert_eq!(pair.wait(&id)["phase"], "needs_owner");
        // What 0.163.0 writes before its helper refuses to remove the fenced disk.
        let before = pair.records(0).remove(0);
        let mut asked = before.clone();
        (asked.start, asked.removing) = (false, true);
        put(
            &pair.kernels[0],
            vec![service_wiring::change(&asked).unwrap()],
        );

        let args = json!({"move": id, "keep": "source"});
        let (_, args) = pair.card(ActionKind::InstanceMoveFinish, &args).unwrap();
        pair.call("instance_move_finish", args).unwrap();
        let status = pair.wait(&id);
        assert_eq!(status["instances"][0]["result"], "rolled_back", "{status}");
        assert_eq!(pair.runs(0, 0), running);
        assert_eq!(json!(pair.records(0)[0]), json!(before));
        pair.guest_there(0, GOOD);
        let again = pair.begin(pair.refs());
        assert_eq!(pair.wait(&again)["phase"], "moved");
    }
}

#[test]
fn a_move_card_names_the_actual_imported_stop_timeout() {
    let pair = Pair::new(1);
    let answer = pair.plan_of(pair.refs());
    assert_eq!(answer["go"], true, "{answer}");
    let plan = &answer["plan"];
    let args = json!({"plan": plan["digest"], "target": NODES[pair.line.to],
        "instances": Moves::refs_of(plan)});
    let (rows, _) = pair.card(ActionKind::InstanceMove, &args).unwrap();
    let stop = rows
        .as_array()
        .unwrap()
        .iter()
        .find_map(|row| (row[0] == "Stop").then(|| row[1].as_str().unwrap()))
        .expect("Stop row on instance_move card");
    let expected = format!("after {} s", arca_microvm::stop::IMPORTED_STOP_SECONDS);
    assert!(stop.contains(&expected), "Stop row drifted: {stop}");
    assert!(!stop.contains("35 s"), "stale 35 s in Stop row: {stop}");
}
