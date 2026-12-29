//! Accounting cadence, journal recovery and ambiguous starts.
use super::*;
use std::sync::mpsc;

fn receipts(dir: &Scratch) -> Vec<Value> {
    fs::read_to_string(dir.0.join("journal"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn itemized(receipts: &[Value]) -> u64 {
    receipts
        .iter()
        .map(|r| r["compute_micros"].as_u64().unwrap() + r["storage_micros"].as_u64().unwrap())
        .sum()
}

fn running(endpoint: &str, id: &str) -> Value {
    // One micro per second.
    json!({"provider":"mock","mockRunning":true,"instanceId":id,"endpoint":endpoint,"dphUsd":0.0036})
}

#[tokio::test]
async fn spend_is_exact_each_second_but_persists_on_the_reconcile_cadence() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let policy = json!({"dailyBudgetUsd":1,"idleStopS":7200});
    let slots = (running(&floor, "first"), running(&floor, "second"));
    let f = fabric(
        &dir,
        &floor,
        slots.0.clone(),
        policy.clone(),
        Some(slots.1.clone()),
    )
    .await;
    for minute in 1..=3 {
        for second in 1..=60 {
            elapsed(1).await;
            f.tick(0, false).await.unwrap();
            let spent = f.status()["budget"]["daily_spent_micros"].clone();
            assert_eq!(spent, ((minute - 1) * 60 + second) * 2);
        }
        f.tick(0, true).await.unwrap();
        f.tick(1, true).await.unwrap();
    }
    elapsed(5).await;
    let status = f.status();
    assert_eq!(events(&status, "lease_started").len(), 2);
    assert_eq!(events(&status, "spend_tick").len(), 2);
    f.flush();
    drop(f);
    wait_journal_closed(&dir.0.join("journal"));
    let written = receipts(&dir);
    let ticks = written.iter().filter(|r| r["event"] == "spend_tick");
    assert_eq!(ticks.count(), 8); // Three cadences and one shutdown, for two slots.
    assert_eq!(itemized(&written), 370);
    let f = fabric(&dir, &floor, slots.0, policy, Some(slots.1)).await;
    assert_eq!(f.status()["budget"]["daily_spent_micros"], 370);
    assert_eq!(f.status()["budget"]["run_spent_micros"], 370);
}

#[tokio::test]
async fn crash_recovery_bills_the_interval_since_the_last_receipt() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let path = dir.0.join("journal");
    let at = (chrono::Utc::now() - chrono::TimeDelta::seconds(50)).to_rfc3339();
    let receipt = json!({"event":"spend_tick","provider":"mock","slot_id":"first","timestamp_utc":at,
        "lease_started_utc":at,"stopped_since_utc":null,"accounted_utc":at,"compute_micros":4,
        "daily_total_micros":100,"weekly_total_micros":100,"run_total_micros":100});
    fs::write(&path, format!("{receipt}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let policy = json!({"dailyBudgetUsd":1});
    let f = fabric(&dir, &floor, running(&floor, "first"), policy, None).await;
    let spent = f.status()["budget"]["run_spent_micros"].as_u64().unwrap();
    assert!((149..=153).contains(&spent), "{spent}");
    assert_eq!(f.status()["tier1"]["lease_started_utc"], at);
}

#[tokio::test]
async fn lifecycle_receipts_follow_an_itemized_snapshot() {
    let floor = ok_server().await;
    for (policy, boundary) in [
        (
            json!({"dailyBudgetUsd":1,"leaseTtlS":30}),
            "lease_expired_destroyed",
        ),
        (
            json!({"dailyBudgetUsd":0.00002}),
            "budget_exhausted_destroyed",
        ),
    ] {
        let dir = Scratch::new();
        let f = fabric(&dir, &floor, running(&floor, "first"), policy, None).await;
        for _ in 0..33 {
            elapsed(1).await;
            f.tick(0, false).await.unwrap();
        }
        assert_eq!(events(&f.status(), boundary).len(), 1);
        let spent = f.status()["budget"]["run_spent_micros"].as_u64().unwrap();
        drop(f);
        wait_journal_closed(&dir.0.join("journal"));
        let written = receipts(&dir);
        assert!(written.len() < 10, "{}", written.len());
        // Each receipt's total equals the charges itemized up to that point.
        for end in 1..=written.len() {
            let total = written[end - 1]["run_total_micros"].as_u64().unwrap();
            assert_eq!(total, itemized(&written[..end]));
        }
        assert_eq!(written.last().unwrap()["event"], boundary);
        assert_eq!(itemized(&written), spent);
        let warned = written
            .iter()
            .find(|r| r["event"] == "budget_warning_80pct");
        assert_eq!(
            warned.map(|r| r["run_total_micros"].clone()),
            (boundary == "budget_exhausted_destroyed").then(|| json!(16))
        );
    }
}

#[tokio::test]
async fn receipts_that_change_no_clock_still_itemize_pending_spend() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let mut slot = running(&floor, "first");
    slot["pinned"] = json!(true);
    slot["pinReason"] = json!("keep warm");
    let policy = json!({"dailyBudgetUsd":0.00001});
    let f = fabric(&dir, &floor, slot, policy, None).await;
    for _ in 0..15 {
        elapsed(1).await;
        f.tick(0, false).await.unwrap();
    }
    drop(f.admit(true));
    drop(f);
    wait_journal_closed(&dir.0.join("journal"));
    let written = receipts(&dir);
    for (event, spent) in [
        ("budget_exhausted_pinned_alert", 10),
        ("budget_blocked", 15),
    ] {
        let at = written.iter().position(|r| r["event"] == event).unwrap();
        assert_eq!(written[at]["run_total_micros"], spent, "{event}");
        assert_eq!(itemized(&written[..at]), spent, "{event}");
    }
}

#[tokio::test]
async fn journal_stall_blocks_wakes_then_recovers_with_a_fresh_snapshot() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let policy = json!({"dailyBudgetUsd":1});
    let f = fabric(&dir, &floor, running(&floor, "first"), policy, None).await;
    let path = dir.0.join("stalled");
    let file = fs::File::options()
        .append(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    let (release, hold) = mpsc::channel::<()>();
    let mut held = true;
    f.lock().journal = Journal::with_write(file, 0, move |file, line| {
        use std::io::Write;
        if std::mem::take(&mut held) {
            hold.recv().unwrap();
        }
        file.write_all(line)?;
        file.sync_data()
    });
    {
        let mut s = f.lock();
        for _ in 0..70 {
            s.event(0, "fixture", None);
        }
        assert!(s.blocked(0));
    }
    let status = f.status();
    assert_eq!(status["journal"]["state"], "degraded");
    assert_eq!(status["budget"]["blocked"], true);
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while f.lock().blocked(0) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let status = f.status();
    assert_eq!(status["journal"]["state"], "ready");
    assert!(status["journal"]["dropped_receipts"].as_u64().unwrap() >= 5);
    f.tick(0, false).await.unwrap();
    f.tick(0, false).await.unwrap();
    drop(f);
    wait_journal_closed(&dir.0.join("journal"));
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let written = fs::read_to_string(&path).unwrap();
            let ticks: Vec<Value> = written
                .lines()
                .filter_map(|line| serde_json::from_str(line).ok())
                .filter(|r: &Value| r["event"] == "spend_tick")
                .collect();
            if let [tick] = &ticks[..] {
                assert!(tick["lease_started_utc"].is_string());
                break;
            }
            assert!(ticks.is_empty());
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unreadable_rental_clock_fails_preflight_and_blocks_paid_wakes() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let path = dir.0.join("journal");
    let receipt = json!({"provider":"mock","slot_id":"rental","lease_started_utc":"unreadable"});
    fs::write(&path, format!("{receipt}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let cfg: Config = serde_json::from_value(json!({"listen":"127.0.0.1:0","receiptsPath":path,
        "tier0":{"provider":"owned","endpoint":floor},"tier1":mock(&floor),
        "policy":{"dailyBudgetUsd":1}}))
    .unwrap();
    assert!(cfg.validate().is_err());
    let f = Fabric::new(cfg).unwrap();
    f.initialize().await;
    assert!(f.admit(true).burst.is_none());
    assert_eq!(f.status()["generation"], 0);
    assert_eq!(f.status()["journal"]["state"], "degraded");
    assert_eq!(fs::read_to_string(&path).unwrap(), format!("{receipt}\n"));
}

struct StartFixture {
    reply: Mutex<Option<StatusCode>>,
    record: Mutex<Value>,
    starts: AtomicUsize,
    deletes: AtomicUsize,
}

async fn ambiguous_vast(reply: Option<StatusCode>) -> (String, Arc<StartFixture>) {
    let fixture = Arc::new(StartFixture {
        reply: Mutex::new(reply),
        record: Mutex::new(json!({"actual_status":"stopped","cur_state":"stopped"})),
        starts: AtomicUsize::new(0),
        deletes: AtomicUsize::new(0),
    });
    let (read, start, delete) = (fixture.clone(), fixture.clone(), fixture.clone());
    let api = server(
        Router::new().route(
            "/instances/42/",
            get(move || {
                let record = read.record.lock().unwrap().clone();
                async move { Json(record) }
            })
            .put(move || {
                start.starts.fetch_add(1, SeqCst);
                let reply = *start.reply.lock().unwrap();
                async move {
                    match reply {
                        Some(status) => status,
                        None => std::future::pending().await,
                    }
                }
            })
            .delete(move || {
                delete.deletes.fetch_add(1, SeqCst);
                async { StatusCode::ACCEPTED }
            }),
        ),
    )
    .await;
    (api, fixture)
}

#[tokio::test]
async fn ambiguous_vast_start_is_leased_and_capped_while_status_is_unknown() {
    let floor = ok_server().await;
    for (reply, policy) in [
        (None, json!({"dailyBudgetUsd":1,"leaseTtlS":20})),
        (
            Some(StatusCode::REQUEST_TIMEOUT),
            json!({"dailyBudgetUsd":1,"leaseTtlS":20}),
        ),
        (
            Some(StatusCode::BAD_GATEWAY),
            json!({"dailyBudgetUsd":0.00001}),
        ),
    ] {
        let dir = Scratch::new();
        let (api, fixture) = ambiguous_vast(reply).await;
        let slot = json!({"provider":"vast","dphUsd":0.0036,"endpoint":floor,"instanceId":"42",
            "apiBase":api,"tokenFile":dir.credential()});
        let f = fabric(&dir, &floor, slot, policy, None).await;
        drop(f.admit(true));
        step(&f, false).await;
        let start = f.status()["tier1"]["lease_started_utc"].clone();
        assert!(start.is_string(), "{reply:?}");
        assert!(f.status()["tier1"]["stopped_since_utc"].is_null());
        // One stopped read lags the accepted start. The status is ambiguous from then on.
        step(&f, false).await;
        assert_eq!(f.status()["tier1"]["lease_started_utc"], start);
        *fixture.record.lock().unwrap() = json!({"actual_status":"exited","cur_state":"running"});
        for _ in 0..22 {
            step(&f, false).await;
        }
        assert!(fixture.deletes.load(SeqCst) >= 1, "{reply:?}");
        assert!(f.status()["budget"]["run_spent_micros"].as_u64().unwrap() >= 10);
    }
}

#[tokio::test]
async fn ambiguous_vast_lease_ends_only_after_repeated_stopped_reads() {
    let floor = ok_server().await;
    let dir = Scratch::new();
    let (api, fixture) = ambiguous_vast(Some(StatusCode::INTERNAL_SERVER_ERROR)).await;
    let slot = json!({"provider":"vast","dphUsd":0.0036,"endpoint":floor,"instanceId":"42",
        "apiBase":api,"tokenFile":dir.credential()});
    let policy = json!({"dailyBudgetUsd":1,"createReconcileS":10});
    let f = fabric(&dir, &floor, slot, policy, None).await;
    drop(f.admit(true));
    step(&f, false).await;
    // Hold off the retries to observe one reconcile window.
    f.lock().rentals[0].wake_retry = Some(Instant::now() + Duration::from_secs(600));
    for _ in 0..9 {
        step(&f, false).await;
        assert!(f.status()["tier1"]["lease_started_utc"].is_string());
    }
    for _ in 0..2 {
        step(&f, false).await;
    }
    assert!(f.status()["tier1"]["lease_started_utc"].is_null());
    assert!(f.status()["tier1"]["stopped_since_utc"].is_string());
    assert_eq!(fixture.starts.load(SeqCst), 1);
    assert_eq!(fixture.deletes.load(SeqCst), 0);
    drop(f);
    wait_journal_closed(&dir.0.join("journal"));
    // The closing receipt also carries the settled start, so nothing follows it.
    let written = receipts(&dir);
    let last = written.last().unwrap();
    assert_eq!(last["event"], "rental_stopped");
    assert_eq!(last["unconfirmed_start"], false);
}

#[tokio::test]
async fn refused_vast_start_never_opens_a_lease() {
    let floor = ok_server().await;
    let dir = Scratch::new();
    let (api, _) = ambiguous_vast(Some(StatusCode::BAD_REQUEST)).await;
    let slot = json!({"provider":"vast","dphUsd":0.0036,"endpoint":floor,"instanceId":"42",
        "apiBase":api,"tokenFile":dir.credential()});
    let f = fabric(&dir, &floor, slot, json!({"dailyBudgetUsd":1}), None).await;
    drop(f.admit(true));
    step(&f, false).await;
    assert!(f.status()["tier1"]["lease_started_utc"].is_null());
    assert!(events(&f.status(), "lease_started").is_empty());
}

#[test]
fn cloud_run_requires_a_billable_rate() {
    let valid = |slot: Value| {
        serde_json::from_value::<Config>(json!({"listen":"127.0.0.1:0","receiptsPath":"receipts",
            "tier0":{"provider":"owned","endpoint":"http://127.0.0.1"},"tier1":slot}))
        .unwrap()
        .validate_service()
        .is_ok()
    };
    let slot = |rate: Value| {
        json!({"provider":"cloudRun","instanceId":"service","endpoint":"http://127.0.0.1",
            "storageDphUsd":0.1,"dphUsd":rate})
    };
    let mut missing = slot(json!(1));
    missing.as_object_mut().unwrap().remove("dphUsd");
    assert!(!valid(missing));
    for rate in [0.0, -1.0, 1e-9, 1e30] {
        assert!(!valid(slot(json!(rate))), "{rate}");
    }
    assert!(valid(slot(json!(0.5))));
}

#[tokio::test]
async fn unknown_status_defers_every_stop_except_lease_and_budget_deletes() {
    let floor = ok_server().await;
    for (reason, deletes) in [
        (Stop::StoppedDisk, 0),
        (Stop::Idle, 0),
        (Stop::Zombie, 0),
        (Stop::Unschedulable, 0),
        (Stop::SleepRecovery, 0),
        (Stop::LeaseExpired, 1),
        (Stop::BudgetExhausted, 1),
    ] {
        let dir = Scratch::new();
        let (slot, api) = paid_vast(&dir, &floor, true).await;
        let f = fabric(&dir, &floor, slot, json!({"dailyBudgetUsd":1}), None).await;
        *api.response.lock().unwrap() =
            Some(json!({"actual_status":"exited","cur_state":"running"}));
        elapsed(1).await;
        let Ok(InspectOutcome::Observed(info)) =
            f.providers[0].inspect(f.slot(0), &f.created(0)).await
        else {
            panic!("inspection deferred");
        };
        assert_eq!(info.status, ProviderStatus::Unknown);
        let phase = Phase::Stopping(reason);
        let (generation, activity) = {
            let mut s = f.lock();
            s.rentals[0].phase = phase;
            (s.generation, s.rentals[0].activity)
        };
        f.stopping(0, reason, &info, phase, generation, activity)
            .await
            .unwrap();
        assert_eq!(api.deletes.load(SeqCst), deletes);
        assert_eq!(f.lock().rentals[0].stop_sent.is_some(), deletes == 1);
    }
}

#[tokio::test]
async fn ambiguous_vast_start_survives_a_restart_and_a_stale_stopped_read() {
    let floor = ok_server().await;
    let dir = Scratch::new();
    let (api, fixture) = ambiguous_vast(Some(StatusCode::BAD_GATEWAY)).await;
    let slot = json!({"provider":"vast","dphUsd":0.0036,"endpoint":floor,"instanceId":"42",
        "apiBase":api,"tokenFile":dir.credential()});
    let policy = json!({"dailyBudgetUsd":1,"leaseTtlS":20});
    let f = fabric(&dir, &floor, slot.clone(), policy.clone(), None).await;
    drop(f.admit(true));
    step(&f, false).await;
    assert_eq!(events(&f.status(), "lease_started").len(), 1);
    drop(f);
    wait_journal_closed(&dir.0.join("journal"));
    assert_eq!(receipts(&dir).last().unwrap()["unconfirmed_start"], true);

    // The first read after the restart still reports the state before the start.
    let f = fabric(&dir, &floor, slot, policy, None).await;
    assert!(f.status()["tier1"]["lease_started_utc"].is_string());
    assert_eq!(f.status()["tier1"]["billable"], true);
    *fixture.record.lock().unwrap() = json!({"actual_status":"exited","cur_state":"running"});
    step(&f, true).await;
    assert_eq!(fixture.deletes.load(SeqCst), 0);
    for _ in 0..22 {
        step(&f, false).await;
    }
    assert!(fixture.deletes.load(SeqCst) >= 1);
    // A stale stopped read during the deletion does not close the lease either.
    *fixture.record.lock().unwrap() = json!({"actual_status":"stopped","cur_state":"stopped"});
    step(&f, false).await;
    assert!(f.status()["tier1"]["lease_started_utc"].is_string());
    // Only the reading before the start closed a clock.
    assert_eq!(events(&f.status(), "rental_stopped").len(), 1);
}

#[tokio::test]
async fn a_confirmed_vast_start_is_no_longer_protected_after_a_restart() {
    let floor = ok_server().await;
    let dir = Scratch::new();
    let (api, fixture) = ambiguous_vast(Some(StatusCode::BAD_GATEWAY)).await;
    let slot = json!({"provider":"vast","dphUsd":0.0036,"endpoint":floor,"instanceId":"42",
        "apiBase":api,"tokenFile":dir.credential()});
    let policy = json!({"dailyBudgetUsd":1});
    let f = fabric(&dir, &floor, slot.clone(), policy.clone(), None).await;
    drop(f.admit(true));
    step(&f, false).await;
    *fixture.record.lock().unwrap() = json!({"actual_status":"running","cur_state":"running"});
    step(&f, false).await;
    f.flush();
    drop(f);
    wait_journal_closed(&dir.0.join("journal"));
    assert_eq!(receipts(&dir).last().unwrap()["unconfirmed_start"], false);
    *fixture.record.lock().unwrap() = json!({"actual_status":"stopped","cur_state":"stopped"});
    let f = fabric(&dir, &floor, slot, policy, None).await;
    assert!(f.status()["tier1"]["lease_started_utc"].is_null());
    assert_eq!(f.status()["tier1"]["billable"], false);
}

#[tokio::test]
async fn a_confirmed_start_is_recorded_once_and_before_any_flush() {
    let floor = ok_server().await;
    for confirmation in ["running read", "acknowledged retry", "read after restart"] {
        let dir = Scratch::new();
        let (api, fixture) = ambiguous_vast(Some(StatusCode::BAD_GATEWAY)).await;
        // A tenth of a micro per second, so every charge in this test rounds to zero.
        let slot = json!({"provider":"vast","dphUsd":0.00036,"endpoint":floor,"instanceId":"42",
            "apiBase":api,"tokenFile":dir.credential(),"pinned":true,"pinReason":"kept"});
        let policy = json!({"dailyBudgetUsd":1,"leaseTtlS":20});
        let restart = || fabric(&dir, &floor, slot.clone(), policy.clone(), None);
        let mut f = restart().await;
        drop(f.admit(true));
        step(&f, false).await;
        assert!(f.lock().rentals[0].meter.unconfirmed_start);
        if confirmation == "acknowledged retry" {
            *fixture.reply.lock().unwrap() = Some(StatusCode::OK);
            while fixture.starts.load(SeqCst) < 2 {
                step(&f, false).await;
            }
            assert!(!f.lock().rentals[0].recorded_unconfirmed);
        }
        *fixture.record.lock().unwrap() = json!({"actual_status":"running","cur_state":"running"});
        if confirmation == "read after restart" {
            drop(f);
            wait_journal_closed(&dir.0.join("journal"));
            f = restart().await;
            assert!(!f.lock().rentals[0].recorded_unconfirmed);
        }
        // Later running reads, with or without the periodic flush, add nothing.
        for watchdog in [false, true, true, true] {
            step(&f, watchdog).await;
            assert!(!f.lock().rentals[0].recorded_unconfirmed);
        }
        assert_eq!(f.status()["budget"]["run_spent_micros"], 0);
        drop(f);
        wait_journal_closed(&dir.0.join("journal"));
        let written = receipts(&dir);
        let transitions: Vec<_> = written
            .iter()
            .map(|r| (r["event"].as_str().unwrap(), r["unconfirmed_start"] == true))
            .collect();
        assert_eq!(
            transitions,
            [
                ("rental_stopped", false),
                ("lease_started", true),
                ("spend_tick", false)
            ],
            "{confirmation}"
        );

        // The pinned rental was then stopped on purpose. Its old lease must not delete it.
        *fixture.record.lock().unwrap() = json!({"actual_status":"stopped","cur_state":"stopped"});
        let f = restart().await;
        assert!(f.status()["tier1"]["lease_started_utc"].is_null());
        elapsed(20).await;
        for _ in 0..3 {
            step(&f, true).await;
        }
        assert_eq!(fixture.deletes.load(SeqCst), 0, "{confirmation}");
    }
}

#[tokio::test]
async fn an_unknown_read_restarts_the_whole_stopped_confirmation_window() {
    let floor = ok_server().await;
    let dir = Scratch::new();
    let (api, fixture) = ambiguous_vast(Some(StatusCode::BAD_GATEWAY)).await;
    let slot = json!({"provider":"vast","dphUsd":0.0036,"endpoint":floor,"instanceId":"42",
        "apiBase":api,"tokenFile":dir.credential()});
    let policy = json!({"dailyBudgetUsd":1,"createReconcileS":60});
    let f = fabric(&dir, &floor, slot, policy, None).await;
    drop(f.admit(true));
    step(&f, false).await;
    f.lock().rentals[0].wake_retry = Some(Instant::now() + Duration::from_secs(600));
    let leased = || f.status()["tier1"]["lease_started_utc"].is_string();
    for _ in 0..58 {
        step(&f, false).await;
    }
    *fixture.record.lock().unwrap() = json!({"actual_status":"exited","cur_state":"running"});
    step(&f, false).await;
    *fixture.record.lock().unwrap() = json!({"actual_status":"stopped","cur_state":"stopped"});
    // The first three reads span two seconds. The window ends 60 seconds after the first.
    for second in 0..58 {
        step(&f, false).await;
        assert!(leased(), "{second}");
    }
    for _ in 0..4 {
        step(&f, false).await;
    }
    assert!(!leased());
    assert_eq!(fixture.starts.load(SeqCst), 1);
    assert_eq!(fixture.deletes.load(SeqCst), 0);
}

#[tokio::test]
async fn a_crash_after_any_line_of_a_two_slot_flush_bills_each_second_once() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let path = dir.0.join("journal");
    let start = "2026-01-07T12:00:00Z".parse::<Time>().unwrap();
    let anchors: String = ["first", "second"]
        .map(|id| {
            let anchor = json!({"event":"lease_started","provider":"mock","slot_id":id,
                "timestamp_utc":start.to_rfc3339(),"lease_started_utc":start.to_rfc3339(),
                "compute_micros":0,"storage_micros":0,"run_total_micros":0});
            format!("{anchor}\n")
        })
        .concat();
    let cfg = json!({"listen":"127.0.0.1:0","receiptsPath":path,
        "tier0":{"provider":"owned","endpoint":floor},
        "tier1":running(&floor, "first"),"fallback":running(&floor, "second"),
        "policy":{"dailyBudgetUsd":1,"perRunBudgetUsd":0.00016}});
    // Replay the journal as if it were opened 60 seconds after the last known clocks.
    let replay = |journal: &str| {
        fs::write(&path, journal).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let cfg: Config = serde_json::from_value(cfg.clone()).unwrap();
        let f = Fabric::new(cfg).unwrap();
        {
            let mut s = f.lock();
            s.started = Instant::now();
            s.started_utc = start + chrono::TimeDelta::seconds(60);
            s.budget.now = s.started_utc;
        }
        f.flush();
        let budget = f.status()["budget"].clone();
        drop(f);
        wait_journal_closed(&path);
        assert_eq!(budget["run_spent_micros"], 120);
        assert_eq!(budget["blocked"], false);
        fs::read_to_string(&path).unwrap()
    };
    let full = replay(&anchors);
    let lines: Vec<_> = full.split_inclusive('\n').collect();
    assert_eq!(lines.len(), 4);
    for kept in 2..=lines.len() {
        let recovered = replay(&lines[..kept].concat());
        assert_eq!(recovered.lines().count(), 4, "{kept}");
        let written = receipts(&dir);
        assert_eq!(itemized(&written), 120, "{kept}");
        for end in 1..=written.len() {
            assert_eq!(
                written[end - 1]["run_total_micros"],
                itemized(&written[..end])
            );
        }
    }
}

// Health answers only once released, so a check stays in flight until then.
async fn hung_backend() -> (String, Arc<Notify>, tokio::sync::watch::Sender<bool>) {
    let entered = Arc::new(Notify::new());
    let (release, held) = watch::channel(false);
    let seen = entered.clone();
    let wait = move || {
        seen.notify_one();
        let mut held = held.clone();
        async move {
            let _ = held.wait_for(|open| *open).await;
            StatusCode::OK
        }
    };
    let url = server(
        Router::new()
            .route("/v1/models", models())
            .route("/health", get(wait.clone()))
            .route("/sleep", post(wait)),
    )
    .await;
    (url, entered, release)
}

#[tokio::test]
async fn accounting_and_caps_continue_while_a_health_check_hangs() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let (burst, entered, release) = hung_backend().await;
    let policy = json!({"dailyBudgetUsd":0.000002});
    let f = fabric(&dir, &floor, running(&burst, "first"), policy, None).await;
    let service = tokio::spawn({
        let f = f.clone();
        async move { f.run().await }
    });
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    assert_eq!(f.status()["budget"]["blocked"], false);
    elapsed(2).await;
    // The health request times out after five seconds, so it is still in flight here.
    tokio::time::timeout(Duration::from_secs(1), async {
        while f.lock().rentals[0].phase != Phase::Stopping(Stop::BudgetExhausted) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let status = f.status();
    assert_eq!(status["budget"]["blocked"], true);
    assert!(status["budget"]["daily_spent_micros"].as_u64().unwrap() >= 2);
    assert_eq!(events(&status, "budget_warning_80pct").len(), 1);
    assert!(events(&status, "budget_exhausted_destroyed").is_empty());
    release.send_replace(true);
    tokio::time::timeout(Duration::from_secs(2), async {
        while events(&f.status(), "budget_exhausted_destroyed").is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    service.abort();
}

#[tokio::test]
async fn a_late_network_reply_never_revives_a_rental_claimed_by_a_cap() {
    let floor = ok_server().await;
    for phase in [
        Phase::Waking,
        Phase::RecoveringSleep {
            asleep_observed: true,
        },
        Phase::Sleeping,
    ] {
        let dir = Scratch::new();
        let (burst, entered, release) = hung_backend().await;
        let mut slot = running(&burst, "first");
        slot["devSleepUrl"] = json!(burst);
        let policy = json!({"dailyBudgetUsd":0.000002});
        let f = fabric(&dir, &floor, slot, policy, None).await;
        {
            let r = &mut f.lock().rentals[0];
            r.phase = phase;
            r.started = true;
        }
        let late = tokio::spawn({
            let f = f.clone();
            async move { f.tick(0, false).await }
        });
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .unwrap();
        elapsed(2).await;
        f.enforce_limits(false);
        assert_eq!(f.status()["tier1"]["state"], "stopping");
        release.send_replace(true);
        late.await.unwrap().unwrap();
        assert!(f.lock().rentals[0].phase == Phase::Stopping(Stop::BudgetExhausted));
    }
}

#[tokio::test]
async fn demand_wakes_only_a_rental_that_serves_the_model() {
    let floor = ok_server().await;
    // Requested model, then whether tier1 and the fallback wake for it.
    for (model, woken) in [
        (Some("spare"), [false, true]),
        (Some("large"), [true, false]),
        (Some("floor"), [false, false]),
        (Some("unheard-of"), [false, false]),
        (None, [true, false]),
    ] {
        let dir = Scratch::new();
        let (mut primary, mut fallback) = (mock(&floor), mock(&floor));
        primary["model"] = json!("large");
        fallback["model"] = json!("spare");
        fallback["instanceId"] = json!("alternative");
        let policy = json!({"dailyBudgetUsd":10});
        let f = fabric(&dir, &floor, primary, policy, Some(fallback)).await;
        let lease = f.route(model, true).unwrap();
        assert!(lease.floor());
        assert_eq!(lease.burst_eligible, woken.contains(&true), "{model:?}");
        // The same request then waits too long for the floor.
        f.press(model);
        for idx in [0, 1] {
            f.tick(idx, false).await.unwrap();
        }
        let leased: Vec<_> = f.status()["slots"].as_array().unwrap()[1..]
            .iter()
            .map(|slot| slot["lease_expires_utc"].is_string())
            .collect();
        assert_eq!(leased, woken, "{model:?}");
        assert_eq!(f.status()["generation"], u64::from(woken.contains(&true)));
    }
}

#[tokio::test]
async fn a_ready_fallback_serves_its_own_model_beside_the_primary() {
    let dir = Scratch::new();
    let floor = ok_server().await;
    let spare = server(
        Router::new()
            .route("/health", get(|| async { StatusCode::OK }))
            .route(
                "/v1/models",
                get(|| async { Json(json!({"data":[{"id":"spare"}]})) }),
            ),
    )
    .await;
    let (mut primary, mut fallback) = (mock(&floor), mock(&spare));
    primary["model"] = json!("large");
    fallback["model"] = json!("spare");
    fallback["instanceId"] = json!("alternative");
    let policy = json!({"dailyBudgetUsd":10});
    let f = fabric(&dir, &floor, primary, policy, Some(fallback)).await;
    drop(f.route(Some("spare"), false));
    for _ in 0..2 {
        f.tick(0, false).await.unwrap();
        f.tick(1, false).await.unwrap();
    }
    assert_eq!(f.route(Some("spare"), false).unwrap().burst, Some(1));
    assert!(f.route(Some("floor"), true).unwrap().floor());
    assert!(f.models().contains("spare"));
    assert!(f.lock().rentals[0].phase == Phase::Stopped);
}

#[tokio::test]
async fn waking_the_fallback_never_strands_a_pending_primary_create() {
    let floor = ok_server().await;
    let serving = |model: &'static str| {
        server(
            Router::new()
                .route("/health", get(|| async { StatusCode::OK }))
                .route(
                    "/v1/models",
                    get(move || async move { Json(json!({"data":[{"id":model}]})) }),
                ),
        )
    };
    let (large, spare) = (serving("large").await, serving("spare").await);
    // The fallback wakes while the create is in flight, or after its reply was lost.
    for in_flight in [true, false] {
        let dir = Scratch::new();
        let markers = Arc::new(Mutex::new(Vec::<String>::new()));
        let visible = Arc::new(AtomicBool::new(false));
        let (submitted, reply) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let (read, shown, write) = (markers.clone(), visible.clone(), markers.clone());
        let (arrived, release) = (submitted.clone(), reply.clone());
        let api = server(
            Router::new().route(
                "/instances",
                get(move || {
                    let records = if shown.load(SeqCst) {
                        json!([{"id":"00000000-0000-4000-8000-000000000002","is_spot":true,
                            "description":read.lock().unwrap()[0],"status":"running"}])
                    } else {
                        json!([])
                    };
                    async move { Json(records) }
                })
                .post(move |Json(body): Json<Value>| {
                    let marker = body["description"].as_str().unwrap().to_owned();
                    write.lock().unwrap().push(marker);
                    let (arrived, release) = (arrived.clone(), release.clone());
                    async move {
                        arrived.notify_one();
                        release.notified().await;
                        StatusCode::BAD_GATEWAY
                    }
                }),
            ),
        )
        .await;
        // One thousand micros per second each.
        let primary = json!({"provider":"verda","instanceId":"00000000-0000-4000-8000-000000000001",
            "endpoint":large,"model":"large","dphUsd":3.6,"leaseTtlS":600,
            "tokenFile":dir.credential(),"apiBase":api,"deployment":{"image":"an-image","osVolume":{"name":"os","size":50},"spot":true,
            "instanceType":"gpu","locationCode":"zone","hostname":"burst"}});
        let fallback = json!({"provider":"mock","instanceId":"alternative","endpoint":spare,
            "model":"spare","dphUsd":3.6,"leaseTtlS":60});
        let policy = json!({"dailyBudgetUsd":0.3,"createReconcileS":15});
        let f = fabric(&dir, &floor, primary, policy, Some(fallback)).await;
        let wake_fallback = || {
            drop(f.route(Some("spare"), true));
            assert_eq!(f.status()["generation"], 2);
        };
        drop(f.route(Some("large"), true));
        elapsed(1).await;
        let (ticked, ()) = tokio::join!(f.tick(0, false), async {
            submitted.notified().await;
            if in_flight {
                wake_fallback();
            }
            reply.notify_one();
        });
        ticked.unwrap();
        if !in_flight {
            wake_fallback();
        }
        // The create stays invisible for two reads, then shows its original marker.
        for _ in 0..2 {
            step(&f, false).await;
            f.tick(1, false).await.unwrap();
            let created = f.created(0);
            let create = created.create.as_ref().unwrap();
            assert_eq!((create.generation, &create.id), (1, &None));
        }
        visible.store(true, SeqCst);
        for _ in 0..2 {
            step(&f, false).await;
        }
        let marker = format!("fabric-{}-1", f.slot(0).instance_id);
        assert_eq!(*markers.lock().unwrap(), [marker]);
        assert_eq!(f.status()["generation"], 2);
        // The fallback serves. The primary waits for an operator, and stays charged.
        assert!(f.lock().rentals[1].phase == Phase::Ready);
        assert_eq!(f.route(Some("spare"), false).unwrap().burst, Some(1));
        assert!(f.lock().rentals[0].phase == Phase::Unready);
        assert_eq!(f.lock().rentals[0].alert, Some(verda::UNRESOLVED));
        // Only the fallback reaches its own, shorter lease limit.
        elapsed(60).await;
        f.enforce_limits(false);
        assert!(f.lock().rentals[1].phase == Phase::Stopping(Stop::LeaseExpired));
        // Both rentals exhaust the budget that they share. The gateway has no ID to delete.
        elapsed(120).await;
        f.enforce_limits(false);
        assert!(f.lock().budget.blocked());
        assert!(f.lock().rentals[0].phase == Phase::Unready);
    }
}

#[tokio::test]
async fn an_unschedulable_primary_hands_over_only_demand_the_fallback_serves() {
    let floor = ok_server().await;
    for (model, woken) in [(Some("large"), false), (None, true)] {
        let dir = Scratch::new();
        let (mut primary, mut fallback) = (mock(&floor), mock(&floor));
        primary["model"] = json!("large");
        fallback["model"] = json!("spare");
        fallback["instanceId"] = json!("alternative");
        let policy = json!({"dailyBudgetUsd":10});
        let f = fabric(&dir, &floor, primary, policy, Some(fallback)).await;
        drop(f.route(model, true));
        f.lock().rentals[0].phase = Phase::Stopping(Stop::Unschedulable);
        f.tick(0, false).await.unwrap();
        let s = f.lock();
        assert_eq!(s.selected, 1);
        assert_eq!(s.rentals[1].phase == Phase::Waking, woken, "{model:?}");
    }
}

#[tokio::test]
async fn only_an_unterminated_tail_is_repaired() {
    let floor = ok_server().await;
    for (contents, repaired) in [
        ("{}\n{\"bad\"}\n", None),
        ("{}\nbad-json\n{\"event\":", None),
        ("{}\n[]\n", None),
        ("{}\n{\"event\":\"torn", Some("{}\n")),
        ("{}\n{\"event\":\"torn\"}", Some("{}\n")),
    ] {
        let dir = Scratch::new();
        let path = dir.0.join("journal");
        fs::write(&path, contents).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let cfg: Config = serde_json::from_value(json!({"listen":"127.0.0.1:0",
            "receiptsPath":path,"tier0":{"provider":"owned","endpoint":floor},
            "tier1":mock(&floor),"policy":{"dailyBudgetUsd":1}}))
        .unwrap();
        assert_eq!(cfg.validate().is_ok(), repaired.is_some(), "{contents:?}");
        let f = Fabric::new(cfg).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            repaired.unwrap_or(contents)
        );
        f.initialize().await;
        assert_eq!(f.lock().journal.unavailable(), repaired.is_none());
        drop(f.admit(true));
        assert_eq!(f.status()["generation"], u64::from(repaired.is_some()));
        drop(f);
        if repaired.is_none() {
            assert_eq!(fs::read_to_string(&path).unwrap(), contents);
        }
    }
}
