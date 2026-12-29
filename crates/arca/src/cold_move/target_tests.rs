use super::fit::tests::{caps, limits, machine};
use super::world::*;
use super::*;
use fit::Fit;
use target::Target;

const TENANT: &str = "aaaaaaaa";

struct Bench {
    world: Arc<World>,
    target: Arc<Target>,
    kernel: Arc<Mutex<Kernel>>,
    ids: Vec<String>,
    plan: Value,
    args: Value,
}

impl Bench {
    /// A target that was asked about `count` machines of one tenant.
    fn new(count: u32) -> Self {
        let world = World::new();
        let kernel = kernel(&world, 1);
        let target = target_on(&world, 1);
        let own = arca_link::State::new(&world.dirs[1]).unwrap();
        let own = own.secret().unwrap().public().to_string();
        let limits = caps(8, 32, 64, 300);
        let vms: Vec<_> = (1..=count)
            .map(|n| {
                let address = format!("10.0.0.{}", 17 + n);
                machine(n, TENANT, &address, 2, 20, limits.clone())
            })
            .collect();
        let ids: Vec<String> = vms
            .iter()
            .map(|one| one.record.id.clone().unwrap())
            .collect();
        for id in &ids {
            world.change(0, id, |copy| copy.disk = true);
        }
        let ask = json!({"op": "fit", "vms": vms, "lower": false,
            "passkeys": [owner().fingerprint()]});
        let fit = target.answer(PEER, &ask).unwrap();
        let mut plan = json!({
            "mode": MODE, "vms": vms, "fit": fit, "lowerLimits": false,
            "source": {"node": NODES[0], "linkKey": PEER},
            "target": {"name": NODES[1], "linkKey": own},
        });
        plan["digest"] = json!(crate::instance_move::plan_digest(&plan));
        let args = json!({"plan": plan["digest"], "target": NODES[1], "instances": []});
        Self {
            world,
            target,
            kernel,
            ids,
            plan,
            args,
        }
    }

    /// Ask again, now that the target changed.
    fn plan_again(&mut self) {
        let ask = json!({"op": "fit", "vms": self.plan["vms"], "lower": false,
            "passkeys": [owner().fingerprint()]});
        self.plan["fit"] = self.target.answer(PEER, &ask).unwrap();
        assert_eq!(self.refusals(), Vec::<String>::new());
        self.plan["digest"] = json!(crate::instance_move::plan_digest(&self.plan));
        self.args["plan"] = self.plan["digest"].clone();
    }

    fn refusals(&self) -> Vec<String> {
        let fit: Fit = serde_json::from_value(self.plan["fit"].clone()).unwrap();
        fit.refusals.into_values().flatten().collect()
    }

    fn open_request(&self) -> Value {
        let approval = approve(
            &self.world,
            0,
            ActionKind::InstanceMove,
            "card-1",
            &self.args,
        );
        json!({"op": "open", "plan": self.plan, "args": self.args, "proposal": "card-1",
            "approval": approval})
    }

    fn ask(&self, op: &str, more: Value) -> Result<Value, String> {
        let mut request = json!({"op": op, "digest": self.plan["digest"], "id": self.ids[0]});
        let fields = request.as_object_mut().unwrap();
        fields.extend(more.as_object().unwrap().clone());
        self.target.answer(PEER, &request).map_err(said)
    }

    fn records(&self) -> Vec<ServiceConfig> {
        let kernel = self.kernel.lock().unwrap();
        service_entries(kernel.entries())
            .into_iter()
            .map(|(_, record)| record)
            .collect()
    }

    /// Open the batch, and let the first machine arrive after it answered `saw` on its source.
    fn arrive(&self, saw: Answers, running: bool) {
        self.target.answer(PEER, &self.open_request()).unwrap();
        self.ask("stopping", json!({"answers": saw, "running": running}))
            .unwrap();
        self.world
            .change(0, &self.ids[0], |copy| copy.mark = Some(Mark::Activated));
        self.world.change(1, &self.ids[0], |copy| {
            (copy.staged, copy.arrival) = (true, Some(Arrival::Trying));
        });
    }

    /// Ask as the source does until the trial is over.
    fn trial(&self) -> (String, String) {
        wait_for(|| {
            let answer = self.ask("trial", json!({})).ok()?;
            let state = answer["state"].as_str().unwrap().to_string();
            (state != "trying").then(|| {
                let reason = answer["reason"].as_str().unwrap_or_default().to_string();
                (state, reason)
            })
        })
    }

    fn restart(&mut self) {
        self.world.state().crash = None;
        self.target = target_on(&self.world, 1);
        self.target.resume();
    }

    fn here(&self) -> Copy {
        self.world.copy(1, &self.ids[0])
    }
}

#[test]
fn an_approved_batch_gets_its_tenant_and_stopped_records_once() {
    let bench = Bench::new(2);
    assert_eq!(bench.refusals(), Vec::<String>::new());
    let request = bench.open_request();
    bench.target.answer(PEER, &request).unwrap();
    let records = bench.records();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].ipv4, "10.0.0.18");
    assert_eq!(records[0].created, bench.world.now());
    let kernel = bench.kernel.lock().unwrap();
    let scope = tenants::scope_of(&config(&bench.world, 1), TENANT, kernel.entries()).unwrap();
    assert_eq!(scope.config.caps, limits(caps(8, 32, 64, 300)));
    drop(kernel);
    assert!(bench.here().admitted && bench.here().up_since.is_none());
    // Again: the approval is spent, and nothing more is needed.
    bench.target.answer(PEER, &request).unwrap();
    assert_eq!(bench.records().len(), 2);
    // Another node cannot speak for this batch.
    let other = json!({"op": "trial", "digest": bench.plan["digest"], "id": bench.ids[0]});
    assert!(bench.target.answer("another-key", &other).is_err());
    assert_eq!(bench.trial().0, "waiting");
}

#[test]
fn a_batch_that_was_not_approved_as_it_is_changes_nothing() {
    let bench = Bench::new(1);
    let refuse = |bench: &Bench, request: &Value, word: &str| {
        let why = said(bench.target.answer(PEER, request).unwrap_err());
        assert!(why.contains(word), "{why}");
        assert_eq!((bench.records().len(), bench.here().admitted), (0, false));
    };
    // The owner signed for another card.
    let mut request = bench.open_request();
    request["proposal"] = json!("card-2");
    refuse(&bench, &request, "approval");
    // The plan is not the approved one.
    let mut request = bench.open_request();
    request["plan"]["fit"]["addresses"][&bench.ids[0]] = json!("10.0.0.99");
    refuse(&bench, &request, "approved");
    // The target changed since the plan.
    bench
        .world
        .change(1, &bench.ids[0], |copy| copy.disk = true);
    refuse(&bench, &bench.open_request(), "already has a disk");
    bench
        .world
        .change(1, &bench.ids[0], |copy| copy.disk = false);
    bench.target.answer(PEER, &bench.open_request()).unwrap();
}

#[test]
fn without_a_common_passkey_the_answer_is_no() {
    let bench = Bench::new(1);
    let ask = json!({"op": "fit", "vms": bench.plan["vms"], "lower": false, "passkeys": ["ab"]});
    let fit = bench.target.answer(PEER, &ask).unwrap();
    assert!(fit["refusals"][""][0].as_str().unwrap().contains("passkey"));
}

#[test]
fn a_guest_that_answers_as_before_runs_here() {
    let bench = Bench::new(1);
    bench.arrive(GOOD.answers, true);
    assert_eq!(bench.trial(), ("runs".into(), String::new()));
    let here = bench.here();
    assert!(
        here.up_since
            .is_some_and(|since| bench.world.now() - since >= 60_000)
    );
    assert_eq!((here.outcome, here.boots), (Some(true), 1));
    // It is here now, and no request takes it away.
    assert!(
        bench
            .ask("drop", json!({}))
            .unwrap_err()
            .contains("handed over")
    );
    assert_eq!(bench.records().len(), 1);
}

#[test]
fn what_a_guest_must_show_is_what_it_showed_on_its_source() {
    let arp = Answers {
        arp: true,
        ssh: false,
    };
    // SSH answered there and not here: held, although it answers.
    let bench = Bench::new(1);
    let guest = Guest {
        answers: arp,
        ..GOOD
    };
    bench
        .world
        .change(1, &bench.ids[0], |copy| copy.guest = Some(guest));
    bench.arrive(GOOD.answers, true);
    assert_eq!(bench.trial().0, "held");
    let here = bench.here();
    assert!(here.disk && here.up_since.is_none());
    assert_eq!(bench.world.calls(1, "intend false"), 2);

    // Silent there as well: it runs, but nobody says that it is well inside.
    let bench = Bench::new(1);
    let guest = Guest {
        answers: Answers::default(),
        ..GOOD
    };
    bench
        .world
        .change(1, &bench.ids[0], |copy| copy.guest = Some(guest));
    bench.arrive(Answers::default(), true);
    let (state, reason) = bench.trial();
    assert_eq!(state, "runs");
    assert!(reason.contains("not verified inside"), "{reason}");
}

#[test]
fn a_guest_goes_back_only_if_nobody_can_have_reached_it() {
    let run = |guest: Guest| {
        let bench = Bench::new(1);
        bench
            .world
            .change(1, &bench.ids[0], |copy| copy.guest = Some(guest));
        bench.arrive(GOOD.answers, true);
        (bench.trial().0, bench)
    };
    let silent = Answers::default();
    // Firecracker never came up, or the guest never gave the answer that it gave on its source.
    for guest in [
        Guest {
            starts: false,
            ..GOOD
        },
        Guest {
            answers: silent,
            ..GOOD
        },
        Guest {
            answers: silent,
            dies_ms: 20_000,
            ..GOOD
        },
    ] {
        let (state, bench) = run(guest);
        assert_eq!(state, "given-back");
        assert!(!bench.here().disk);
        bench.ask("drop", json!({})).unwrap();
        assert_eq!(bench.records().len(), 0);
        assert_eq!(bench.kernel.lock().unwrap().entries().len(), 0);
    }
    // It answered and fell silent, it answered and died, or it may have run for a while before anybody looked.
    for guest in [
        Guest {
            start_ms: 30_000,
            silent_ms: 20_000,
            ..GOOD
        },
        Guest {
            starts: false,
            start_ms: 30_000,
            ..GOOD
        },
        Guest {
            silent_ms: 20_000,
            ..GOOD
        },
        Guest {
            dies_ms: 20_000,
            ..GOOD
        },
    ] {
        let (state, bench) = run(guest);
        assert_eq!(state, "held");
        let here = bench.here();
        assert!(here.disk && here.up_since.is_none());
        assert!(bench.world.copy(0, &bench.ids[0]).disk);
        assert!(bench.ask("drop", json!({})).is_err());
    }
}

#[test]
fn a_step_that_failed_before_the_start_is_no_trial() {
    let bench = Bench::new(1);
    let never_starts = Guest {
        starts: false,
        ..GOOD
    };
    bench
        .world
        .change(1, &bench.ids[0], |copy| copy.guest = Some(never_starts));
    bench.arrive(GOOD.answers, true);
    bench.world.state().fail = Some(("begin", 2));
    assert_eq!(bench.trial().0, "given-back");
    assert_eq!(bench.world.calls(1, "begin"), 3);
}

#[test]
fn one_slow_step_leaves_time_in_which_nobody_looked() {
    for (what, before) in [("status", 6), ("answers", 6), ("lock", 0), ("kill", 0)] {
        for (ms, end) in [(2_000, "given-back"), (8_000, "held")] {
            let bench = Bench::new(1);
            let silent = Guest {
                answers: Answers::default(),
                ..GOOD
            };
            bench
                .world
                .change(1, &bench.ids[0], |copy| copy.guest = Some(silent));
            bench.arrive(GOOD.answers, true);
            bench.world.state().slow = Some((what, before, ms));
            assert_eq!(bench.trial().0, end, "{what} took {ms} ms");
            assert!(bench.world.state().slow.is_none());
            // It goes at once and gets no time to come up. A copy that stays is stopped in order.
            let at_once = usize::from(end == "given-back" || what == "kill");
            assert_eq!(bench.world.calls(1, "kill"), at_once);
        }
    }
}

#[test]
fn silence_proves_nothing_of_a_guest_that_was_silent_on_its_source() {
    let bench = Bench::new(1);
    let guest = Guest {
        answers: Answers::default(),
        dies_ms: 20_000,
        ..GOOD
    };
    bench
        .world
        .change(1, &bench.ids[0], |copy| copy.guest = Some(guest));
    bench.arrive(Answers::default(), true);
    assert_eq!(bench.trial().0, "held");
}

#[test]
fn a_question_or_an_end_that_failed_is_no_proof_of_silence() {
    for (what, dies_ms) in [("answers", 20_000), ("kill", u64::MAX)] {
        let bench = Bench::new(1);
        let guest = Guest {
            answers: Answers::default(),
            dies_ms,
            ..GOOD
        };
        bench
            .world
            .change(1, &bench.ids[0], |copy| copy.guest = Some(guest));
        bench.arrive(GOOD.answers, true);
        bench.world.state().fail = Some((what, 1));
        assert_eq!(bench.trial().0, "held", "{what}");
    }
}

#[test]
fn after_a_restart_a_guest_that_died_is_held_and_not_given_back() {
    let mut bench = Bench::new(1);
    let guest = Guest {
        answers: Answers::default(),
        dies_ms: 20_000,
        ..GOOD
    };
    bench
        .world
        .change(1, &bench.ids[0], |copy| copy.guest = Some(guest));
    bench.arrive(GOOD.answers, true);
    // The node stops right after the guest started.
    let count = |bench: &Bench| bench.world.calls(1, "");
    let before = count(&bench) as u64;
    // status, status, lock, begin, status, start.
    bench.world.state().crash = Some((before + 6, true));
    bench.ask("trial", json!({})).unwrap();
    wait_for(|| (bench.here().boots == 1).then_some(()));
    bench.restart();
    assert_eq!(bench.trial().0, "held");
}

#[test]
fn a_restart_anywhere_in_a_trial_ends_the_same() {
    let ended = |bench: &Bench| {
        let digest = bench.plan["digest"].as_str().unwrap();
        let file = bench.world.dirs[1].join(format!("vm-moves/{digest}.json"));
        let saved: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        !saved["machines"][&bench.ids[0]]["end"].is_null()
    };
    let steps = |bench: &Bench| bench.world.calls(1, "") as u64;
    let whole = {
        let bench = Bench::new(1);
        bench.arrive(GOOD.answers, true);
        let before = steps(&bench);
        bench.ask("trial", json!({})).unwrap();
        wait_for(|| ended(&bench).then_some(()));
        steps(&bench) - before
    };
    // All looks at the running guest are the same step, so one of them is enough.
    for at in (1..13).chain(whole - 8..=whole) {
        for after in [false, true] {
            let mut bench = Bench::new(1);
            bench.arrive(GOOD.answers, true);
            let before = steps(&bench);
            bench.world.state().crash = Some((before + at, after));
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                bench.ask("trial", json!({}))
            }));
            wait_for(|| bench.world.state().crash.is_none().then_some(()));
            bench.restart();
            assert_eq!(bench.trial().0, "runs", "step {at}, after: {after}");
            let here = bench.here();
            assert!(here.disk && here.up_since.is_some() && here.boots == 1);
        }
    }
}

#[test]
fn a_restart_right_after_a_guest_was_given_back_does_not_claim_it_again() {
    let arrived = || {
        let bench = Bench::new(1);
        let silent = Guest {
            answers: Answers::default(),
            ..GOOD
        };
        bench
            .world
            .change(1, &bench.ids[0], |copy| copy.guest = Some(silent));
        bench.arrive(GOOD.answers, true);
        bench
    };
    // One question starts the trial. More of them would be steps as well.
    let bench = arrived();
    bench.ask("trial", json!({})).unwrap();
    let given = wait_for(|| {
        let state = bench.world.state();
        let mut calls = state.calls.iter();
        calls.position(|call| call.starts_with("1 decide never-served"))
    }) as u64;
    // The helper gave it back, and the node stopped before it wrote that down.
    let mut bench = arrived();
    bench.world.state().crash = Some((given + 1, true));
    let _ = bench.ask("trial", json!({}));
    wait_for(|| bench.world.state().crash.is_none().then_some(()));
    bench.restart();
    assert_eq!(bench.trial().0, "given-back");
    assert!(!bench.here().disk);
}

#[test]
fn a_machine_that_was_stopped_is_checked_and_stopped_again() {
    let bench = Bench::new(1);
    bench.arrive(Answers::default(), false);
    assert_eq!(bench.trial().0, "runs");
    let here = bench.here();
    assert_eq!((here.boots, here.up_since), (1, None));
    let calls = bench.world.state().calls.clone();
    let last = calls.iter().rfind(|call| call.contains("intend")).unwrap();
    assert!(last.contains("intend false"));
}

fn held() -> (Bench, Value) {
    let bench = Bench::new(1);
    let guest = Guest {
        silent_ms: 20_000,
        ..GOOD
    };
    bench
        .world
        .change(1, &bench.ids[0], |copy| copy.guest = Some(guest));
    bench.arrive(GOOD.answers, true);
    assert_eq!(bench.trial().0, "held");
    let digest = bench.plan["digest"].as_str().unwrap();
    let id = crate::instance_move::Moves::move_id(digest);
    (bench, json!({"move": id}))
}

#[test]
fn the_owner_chooses_which_copy_of_a_held_machine_stays() {
    for (keep, state) in [("target", "runs"), ("source", "given-back")] {
        let (bench, mut args) = held();
        args["keep"] = json!(keep);
        let approval = approve(
            &bench.world,
            0,
            ActionKind::InstanceMoveFinish,
            "card-2",
            &args,
        );
        let mut ask = json!({"args": args, "proposal": "card-2", "approval": approval});
        // Without the owner's approval of just this, nothing happens.
        ask["proposal"] = json!("card-3");
        assert!(bench.ask("keep", ask.clone()).is_err());
        assert_eq!(bench.trial().0, "held");
        ask["proposal"] = json!("card-2");
        bench.ask("keep", ask.clone()).unwrap();
        assert_eq!(bench.trial().0, state);
        let here = bench.here();
        assert_eq!(
            (here.disk, here.up_since.is_some()),
            (keep == "target", keep == "target")
        );
        // The source asks again when it did not hear the answer.
        bench.ask("keep", ask).unwrap();
        assert_eq!(bench.trial().0, state);
    }
}

#[test]
fn a_machine_that_comes_home_takes_its_old_record_and_leaves_it_if_it_goes_back() {
    let bench = Bench::new(1);
    let mut old = machine(1, TENANT, "10.0.0.18", 2, 20, caps(8, 32, 64, 300)).record;
    old.created = 5;
    let (cidr, _) = tenants::network(&config(&bench.world, 1)).unwrap();
    let tenant = json!({"id": TENANT, "project": old.project, "bridge": "",
        "cidr": cidr, "block": "10.0.0.16/29", "pool": "", "caps": caps(8, 32, 64, 300),
        "created": 1});
    let entry = arca_kernel::ownership::tenant_entry(TENANT);
    let changes = vec![
        crate::desired_store::EntryChange::Put(service_entry(&entry, "arca.tenant", tenant)),
        service_wiring::change(&old).unwrap(),
    ];
    let outcomes = bench.kernel.lock().unwrap().propose(changes, 6).unwrap();
    assert!(!service_wiring::failed_for(
        &outcomes,
        &[&entry, &old.entry_id()]
    ));
    bench.world.change(1, &bench.ids[0], |copy| {
        (copy.disk, copy.mark) = (true, Some(Mark::Retired));
    });
    // Plan it again, now that the target has the old record.
    let mut bench = bench;
    bench.plan_again();

    bench.target.answer(PEER, &bench.open_request()).unwrap();
    assert_eq!(bench.records()[0].created, bench.world.now());
    bench.ask("drop", json!({})).unwrap();
    assert_eq!(bench.records()[0].created, 5);
    assert_eq!(bench.kernel.lock().unwrap().entries().len(), 2);
}

#[test]
fn a_batch_counts_what_another_open_batch_will_still_take() {
    let bench = Bench::new(2);
    bench.target.answer(PEER, &bench.open_request()).unwrap();
    // The host has 64 GiB of memory, and the open batch will take 4 of them.
    bench
        .world
        .change(0, &format!("svc_{:032x}", 9), |copy| copy.disk = true);
    let more = |memory| {
        let vm = machine(9, "bbbbbbbb", "10.0.0.34", memory, 20, caps(8, 32, 64, 300));
        let ask = json!({"op": "fit", "vms": [vm], "lower": false,
            "passkeys": [owner().fingerprint()]});
        let fit: Fit = serde_json::from_value(bench.target.answer(PEER, &ask).unwrap()).unwrap();
        fit.refusals.contains_key("")
    };
    assert_eq!((more(60), more(61)), (false, true));
}

#[test]
fn a_repeated_open_brings_back_nothing_that_the_owner_changed() {
    // The answer of the first one was lost, and the source asks again later.
    let bench = Bench::new(1);
    let request = bench.open_request();
    bench.target.answer(PEER, &request).unwrap();
    bench.ask("drop", json!({})).unwrap();
    assert_eq!(bench.kernel.lock().unwrap().entries().len(), 0);
    bench.target.answer(PEER, &request).unwrap();
    assert_eq!(bench.kernel.lock().unwrap().entries().len(), 0);
    assert!(!bench.here().admitted);

    // Limits that the move raised, and that the owner has put back since.
    let mut bench = Bench::new(1);
    let limits_now = |bench: &Bench, set: Option<Value>| {
        let id = arca_kernel::ownership::tenant_entry(TENANT);
        let mut kernel = bench.kernel.lock().unwrap();
        let mut held = (kernel.entries().iter())
            .find(|held| held.id.0 == id)
            .unwrap()
            .clone();
        if let Some(caps) = set {
            held.config["caps"] = caps;
            let change = crate::desired_store::EntryChange::Put(held.clone());
            kernel.propose(vec![change], 6).unwrap();
        }
        held.config["caps"].clone()
    };
    let (cidr, _) = tenants::network(&config(&bench.world, 1)).unwrap();
    let small = json!(limits(caps(1, 1, 1, 10)));
    let project = arca_kernel::ownership::tenant_project(TENANT, false);
    let tenant = json!({"id": TENANT, "project": project, "bridge": "", "cidr": cidr,
        "block": "10.0.0.16/29", "pool": "", "caps": small, "created": 1});
    let entry = arca_kernel::ownership::tenant_entry(TENANT);
    let change =
        crate::desired_store::EntryChange::Put(service_entry(&entry, "arca.tenant", tenant));
    bench
        .kernel
        .lock()
        .unwrap()
        .propose(vec![change], 6)
        .unwrap();
    bench.plan_again();
    let request = bench.open_request();
    bench.target.answer(PEER, &request).unwrap();
    assert_ne!(limits_now(&bench, None), small);
    limits_now(&bench, Some(small.clone()));
    bench.target.answer(PEER, &request).unwrap();
    assert_eq!(limits_now(&bench, None), small);
}

#[test]
fn a_repeated_open_makes_ready_what_the_first_one_did_not() {
    let bench = Bench::new(2);
    bench.world.state().fail = Some(("prepare", 2));
    let request = bench.open_request();
    assert!(bench.target.answer(PEER, &request).is_err());
    let ready = |n: usize| bench.world.copy(1, &bench.ids[n]).admitted;
    assert!(!ready(0) && !ready(1));
    // While it is open, no other batch gets the machine, even if the helper knows nothing of it yet.
    let ask = json!({"op": "fit", "vms": bench.plan["vms"], "lower": false,
        "passkeys": [owner().fingerprint()]});
    let fit = bench.target.answer(PEER, &ask).unwrap();
    assert!(
        fit["refusals"][&bench.ids[0]]
            .to_string()
            .contains("not over"),
        "{fit}"
    );
    bench.world.state().fail = None;
    bench.target.answer(PEER, &request).unwrap();
    assert!(ready(0) && ready(1));
}

#[test]
fn a_machine_that_never_started_here_goes_back_when_its_record_is_lost() {
    let lose = |bench: &Bench| {
        let gone = EntryId(bench.records()[0].entry_id());
        let change = crate::desired_store::EntryChange::Remove(gone);
        bench
            .kernel
            .lock()
            .unwrap()
            .propose(vec![change], 7)
            .unwrap();
        assert_eq!(bench.records().len(), 0);
    };
    let bench = Bench::new(1);
    bench.arrive(GOOD.answers, true);
    lose(&bench);
    let told = wait_for(|| {
        let told = bench.ask("trial", json!({})).ok()?;
        (told["state"] == "given-back").then_some(told)
    });
    assert!(
        told["reason"]
            .as_str()
            .unwrap()
            .contains("no longer has the record"),
        "{told}"
    );
    assert_eq!((bench.here().boots, bench.here().outcome), (0, Some(false)));
    bench.ask("drop", json!({})).unwrap();
    let here = bench.here();
    assert!(!here.disk && !here.staged && !here.admitted);
    assert_eq!(bench.kernel.lock().unwrap().entries().len(), 0);

    // One that did start here may have done work, so its source does not get it back by itself.
    let bench = Bench::new(1);
    let answers = Answers::default();
    bench.world.change(1, &bench.ids[0], |copy| {
        copy.guest = Some(Guest { answers, ..GOOD });
    });
    bench.world.state().fail = Some(("stop", u32::MAX));
    bench.arrive(GOOD.answers, true);
    let reason = |word: &str| {
        wait_for(|| {
            let told = bench.ask("trial", json!({})).unwrap();
            assert_eq!(told["state"], "trying");
            told["reason"].as_str()?.contains(word).then_some(())
        });
    };
    reason("stop failed");
    lose(&bench);
    bench.world.state().fail = None;
    reason("no record");
    assert_eq!((bench.here().boots, bench.here().outcome), (1, None));
}

/// The first machine was given back, its source could not tell this node to forget it, and a new batch takes it.
fn given_back_and_taken_again() -> (Bench, Value) {
    let mut bench = Bench::new(1);
    bench.world.change(1, &bench.ids[0], |copy| {
        copy.guest = Some(Guest {
            starts: false,
            ..GOOD
        });
    });
    bench.arrive(GOOD.answers, true);
    assert_eq!(bench.trial().0, "given-back");
    let first = bench.plan["digest"].clone();
    bench
        .world
        .change(0, &bench.ids[0], |copy| copy.mark = None);
    bench.world.change(1, &bench.ids[0], |copy| {
        (copy.guest, copy.outcome) = (Some(GOOD), None);
    });
    let host = Side {
        world: bench.world.clone(),
        side: 1,
    };
    host.sleep(Duration::from_secs(1));
    bench.plan_again();
    (bench, first)
}

#[test]
fn a_drop_that_comes_late_leaves_the_next_move_of_the_machine_alone() {
    for arrived in [false, true] {
        let (bench, first) = given_back_and_taken_again();
        if arrived {
            bench.arrive(GOOD.answers, true);
            assert_eq!(bench.trial().0, "runs");
        } else {
            bench.target.answer(PEER, &bench.open_request()).unwrap();
        }
        let entries = bench.kernel.lock().unwrap().entries().to_vec();
        assert_eq!(entries.len(), 2);
        bench.ask("drop", json!({"digest": first})).unwrap();
        assert_eq!(bench.kernel.lock().unwrap().entries(), entries);
        let here = bench.here();
        assert_eq!(
            (here.admitted, here.up_since.is_some()),
            (!arrived, arrived)
        );
        if !arrived {
            // The machine is still expected, and this move is dropped like any other.
            bench
                .ask(
                    "stopping",
                    json!({"answers": GOOD.answers, "running": true}),
                )
                .unwrap();
            bench.ask("drop", json!({})).unwrap();
            // The tenant was there when the second move was planned, so it is not that move's to remove.
            let left = bench.kernel.lock().unwrap().entries().to_vec();
            let tenant = arca_kernel::ownership::tenant_entry(TENANT);
            assert_eq!(
                left.iter().map(|one| &one.id.0).collect::<Vec<_>>(),
                [&tenant]
            );
        }
    }
}

#[test]
fn a_target_host_shutdown_during_trial_neither_gives_back_nor_holds_the_machine() {
    use std::sync::atomic::Ordering;

    const SIGTERM_START: &str = "the root helper's workspace failed (signal: 15 (SIGTERM)): ";

    let wait_saved = |bench: &Bench, prev_reason: Option<&str>| -> Value {
        let digest = bench.plan["digest"].as_str().unwrap();
        let path = bench.world.dirs[1]
            .join("vm-moves")
            .join(format!("{digest}.json"));
        wait_for(|| {
            let bytes = std::fs::read(&path).ok()?;
            let saved: Value = serde_json::from_slice(&bytes).ok()?;
            let machine = saved["machines"][&bench.ids[0]].clone();
            let reason = machine["reason"].as_str();
            if !machine["end"].is_null() || (reason.is_some() && reason != prev_reason) {
                Some(machine)
            } else {
                None
            }
        })
    };

    // Case 1: pre-ColdBegin guard (host already stopping before the trial starts).
    let mut bench = Bench::new(1);
    bench
        .kernel
        .lock()
        .unwrap()
        .host_stops
        .store(true, Ordering::SeqCst);
    bench.arrive(GOOD.answers, true);
    let told = bench.ask("trial", json!({})).unwrap();
    assert_eq!(told["state"], "trying", "{told}");
    let saved = wait_saved(&bench, None);
    assert!(saved["end"].is_null(), "{saved}");
    assert!(
        saved["reason"]
            .as_str()
            .is_some_and(|why| why.contains("shutting down")),
        "{saved}"
    );
    assert_eq!(bench.world.calls(1, "begin"), 0);
    assert_eq!(bench.world.calls(1, "start"), 0);
    assert_eq!(bench.here().outcome, None);
    bench
        .kernel
        .lock()
        .unwrap()
        .host_stops
        .store(false, Ordering::SeqCst);
    bench.restart();
    assert_eq!(bench.trial().0, "runs");

    // Case 2: post-host.start guard (host_stops flips while start is in flight, first == true).
    let mut bench = Bench::new(1);
    bench.world.change(1, &bench.ids[0], |copy| {
        copy.guest = Some(Guest {
            starts: false,
            ..GOOD
        });
    });
    bench.world.state().hold = Some("start");
    bench.arrive(GOOD.answers, true);
    let told = bench.ask("trial", json!({})).unwrap();
    assert_eq!(told["state"], "trying", "{told}");
    wait_for(|| bench.world.state().waits.then_some(()));
    assert_eq!(bench.world.calls(1, "begin"), 1);
    bench
        .kernel
        .lock()
        .unwrap()
        .host_stops
        .store(true, Ordering::SeqCst);
    bench.world.state().hold = None;
    let saved = wait_saved(&bench, None);
    assert!(saved["end"].is_null(), "{saved}");
    assert!(
        saved["reason"]
            .as_str()
            .is_some_and(|why| why.contains("shutting down")),
        "{saved}"
    );
    assert_eq!(bench.world.calls(1, "start"), 1);
    assert_eq!(bench.here().outcome, None);
    bench
        .kernel
        .lock()
        .unwrap()
        .host_stops
        .store(false, Ordering::SeqCst);
    bench
        .world
        .change(1, &bench.ids[0], |copy| copy.guest = Some(GOOD));
    bench.restart();
    assert_eq!(bench.trial().0, "runs");

    // Case 3a: systemd SIGTERM kills start helper before host_stops flips (first == true -> not given back).
    let mut bench = Bench::new(1);
    bench.world.state().start_error = Some(SIGTERM_START);
    bench.world.change(1, &bench.ids[0], |copy| {
        copy.guest = Some(Guest {
            starts: false,
            ..GOOD
        });
    });
    bench.arrive(GOOD.answers, true);
    let told = bench.ask("trial", json!({})).unwrap();
    assert_eq!(told["state"], "trying", "{told}");
    let saved = wait_saved(&bench, None);
    assert!(saved["end"].is_null(), "{saved}");
    assert!(
        saved["reason"]
            .as_str()
            .is_some_and(|why| why.contains("stopping")),
        "{saved}"
    );
    assert_eq!(bench.world.calls(1, "start"), 1);
    assert_eq!(bench.here().outcome, None);
    assert_eq!(bench.here().arrival, Some(Arrival::Trying));
    bench.world.state().start_error = None;
    bench
        .world
        .change(1, &bench.ids[0], |copy| copy.guest = Some(GOOD));
    bench.restart();
    assert_eq!(bench.trial().0, "runs");

    // Case 3b: systemd SIGTERM kills start helper during retry after Keep::Target (first == false -> not held again).
    let (mut bench, mut args) = held();
    let prev_reason = bench.ask("trial", json!({})).unwrap()["reason"]
        .as_str()
        .unwrap()
        .to_string();
    args["keep"] = json!("target");
    let approval = approve(
        &bench.world,
        0,
        ActionKind::InstanceMoveFinish,
        "card-2",
        &args,
    );
    bench.world.state().start_error = Some(SIGTERM_START);
    bench.world.change(1, &bench.ids[0], |copy| {
        copy.guest = Some(Guest {
            starts: false,
            ..GOOD
        });
    });
    let starts_before = bench.world.calls(1, "start");
    let ask = json!({"args": args, "proposal": "card-2", "approval": approval});
    bench.ask("keep", ask).unwrap();
    let saved = wait_saved(&bench, Some(&prev_reason));
    assert!(saved["end"].is_null(), "{saved}");
    assert!(
        saved["reason"]
            .as_str()
            .is_some_and(|why| why.contains("stopping")),
        "{saved}"
    );
    assert_eq!(bench.world.calls(1, "start"), starts_before + 1);
    assert_eq!(bench.here().arrival, Some(Arrival::Trying));
    bench.world.state().start_error = None;
    bench
        .world
        .change(1, &bench.ids[0], |copy| copy.guest = Some(GOOD));
    bench.restart();
    assert_eq!(bench.trial().0, "runs");

    // Case 4: mid-trial host shutdown on retry after Keep::Target (first == false) -> stays trying, not held again.
    let (mut bench, mut args) = held();
    let prev_reason = bench.ask("trial", json!({})).unwrap()["reason"]
        .as_str()
        .unwrap()
        .to_string();
    args["keep"] = json!("target");
    let approval = approve(
        &bench.world,
        0,
        ActionKind::InstanceMoveFinish,
        "card-2",
        &args,
    );
    bench.world.change(1, &bench.ids[0], |copy| {
        copy.guest = Some(Guest {
            dies_ms: 20_000,
            ..GOOD
        });
    });
    bench.world.state().hold = Some("answers");
    let ask = json!({"args": args, "proposal": "card-2", "approval": approval});
    bench.ask("keep", ask).unwrap();
    wait_for(|| bench.here().up_since.is_some().then_some(()));
    bench
        .kernel
        .lock()
        .unwrap()
        .host_stops
        .store(true, Ordering::SeqCst);
    bench.world.state().hold = None;
    let saved = wait_saved(&bench, Some(&prev_reason));
    assert!(saved["end"].is_null(), "{saved}");
    assert!(
        saved["reason"]
            .as_str()
            .is_some_and(|why| why.contains("shutting down")),
        "{saved}"
    );
    bench
        .kernel
        .lock()
        .unwrap()
        .host_stops
        .store(false, Ordering::SeqCst);
    bench
        .world
        .change(1, &bench.ids[0], |copy| copy.guest = Some(GOOD));
    bench.restart();
    assert_eq!(bench.trial().0, "runs");
}
