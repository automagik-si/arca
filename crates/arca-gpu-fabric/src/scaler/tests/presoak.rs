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
    reply: Option<StatusCode>,
    record: Mutex<Value>,
    starts: AtomicUsize,
    deletes: AtomicUsize,
}

async fn ambiguous_vast(reply: Option<StatusCode>) -> (String, Arc<StartFixture>) {
    let fixture = Arc::new(StartFixture {
        reply,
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
                let reply = start.reply;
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
            f.providers[0].inspect(f.slot(0), None, None).await
        else {
            panic!("inspection deferred");
        };
        assert_eq!(info.status, ProviderStatus::Unknown);
        let phase = Phase::Stopping(reason);
        let (generation, activity) = {
            let mut s = f.lock();
            s.rentals[0].phase = phase;
            (s.generation, s.activity)
        };
        f.stopping(0, reason, &info, phase, generation, activity)
            .await
            .unwrap();
        assert_eq!(api.deletes.load(SeqCst), deletes);
        assert_eq!(f.lock().rentals[0].stop_sent.is_some(), deletes == 1);
    }
}
