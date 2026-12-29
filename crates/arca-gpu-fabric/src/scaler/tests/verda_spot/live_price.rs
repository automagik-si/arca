//! A Verda slot is metered at the live price of its machines, plus their disk.
use super::*;
use crate::budget::Time;

/// The hourly rates in micros: the configured one, and live prices with 0.03 for the disk.
const FALLBACK: u64 = 1_700_000;
const LOW: u64 = 1_314_000;
const HIGH: u64 = 3_241_000;

/// A gateway whose slot costs this `dphUsd`, and 0.03 for the disk of a machine.
async fn metered(dir: &Scratch, url: &str, dph: f64, policy: Value) -> Arc<Fabric> {
    let slot = priced_slot(dir, &backend("burst").await, url, dph);
    fabric(dir, &backend("floor").await, slot, policy, None).await
}

fn priced_slot(dir: &Scratch, endpoint: &str, url: &str, dph: f64) -> Value {
    let mut slot = spot(dir, endpoint, url);
    slot["dphUsd"] = json!(dph);
    slot["storageDphUsd"] = json!(0.03);
    slot
}

fn patient() -> Value {
    json!({"dailyBudgetUsd":50,"idleStopS":7000,"createReconcileS":3})
}

/// Set or remove the price of a listed machine.
fn price(api: &Api, at: usize, price: Option<Value>) {
    let mut api = api.lock().unwrap();
    let machine = api.machines[at].as_object_mut().unwrap();
    match price {
        Some(price) => machine.insert("price_per_hour".into(), price),
        None => machine.remove("price_per_hour"),
    };
}

/// Rent a machine, and serve with it once its price is listed.
async fn rent(f: &Arc<Fabric>, api: &Api, listed: Value) {
    drop(f.route(Some("burst"), false));
    step(f, false).await;
    price(api, 0, Some(listed));
    until(f, "ready", 5).await;
}

fn rate(f: &Fabric) -> u64 {
    f.lock().rentals[0].compute
}

fn assert_charge(charged: u64, rate: u64, seconds: u64) {
    let exact = rate * seconds / 3600;
    assert!(charged.abs_diff(exact) <= 1, "{charged} is not {exact}");
}

/// The spend until now, and the second until which it is charged.
fn accounted(f: &Fabric) -> (u64, Time) {
    let mut s = f.lock();
    s.account();
    let through = s.rentals[0].meter.through.unwrap();
    (s.budget.totals.run.spent, through)
}

/// The time between two accounts must cost exactly this rate. The clock of the test also
/// runs in real time, so that time can be longer than the test asked for.
fn assert_between(from: (u64, Time), to: (u64, Time), rate: u64, least: u64) {
    let seconds = (to.1 - from.1).num_seconds() as u64;
    assert!(seconds >= least, "{seconds}");
    assert_charge(to.0 - from.0, rate, seconds);
}

/// Let this time pass without a reading. It must cost exactly this rate.
async fn assert_metered(f: &Fabric, rate: u64, seconds: u64) {
    let before = accounted(f);
    elapsed(seconds).await;
    assert_between(before, accounted(f), rate, seconds);
}

fn time(v: &Value) -> Time {
    v.as_str().unwrap().parse().unwrap()
}

/// The account in the receipt of the latest change of the rate.
fn updated(f: &Fabric) -> (u64, Time) {
    let status = f.status();
    let last = *events(&status, "rate_updated").last().unwrap();
    let total = last["run_total_micros"].as_u64().unwrap();
    (total, time(&last["accounted_utc"]))
}

/// The status shows this rate for one machine.
fn assert_shown(f: &Fabric, dph: f64) {
    let status = f.status();
    assert_eq!(status["tier1"]["dph_usd"], dph);
    assert_eq!(status["estimated_dph_usd"], dph);
    assert_eq!(status["slots"][1]["estimated_dph_usd"], dph);
}

/// The receipts of this event in a closed journal.
fn named<'a>(receipts: &'a [Value], event: &str) -> Vec<&'a Value> {
    receipts.iter().filter(|r| r["event"] == event).collect()
}

#[tokio::test]
async fn a_cheaper_machine_is_metered_below_the_configured_rate() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let policy = json!({"dailyBudgetUsd":50,"idleStopS":300,"drainGraceS":0});
    let f = metered(&dir, &url, 1.70, policy).await;
    rent(&f, &api, json!(1.284)).await;
    assert_shown(&f, 1.314);
    assert_metered(&f, LOW, 200).await;
    elapsed(120).await;
    until(&f, "stopped", 5).await;
    assert_not_billing(&f);
    assert_eq!(
        events(&f.status(), "tier1_auto_stopped")[0]["saved_dph_usd"],
        1.314
    );
    api.lock().unwrap().assert_safe();
}

#[tokio::test]
async fn a_dearer_machine_exhausts_the_budget_at_its_real_price() {
    // In 60 seconds the configured rate would spend 0.022 USD. The live one spends 0.042.
    for budget in [
        json!({"dailyBudgetUsd":0.03}),
        json!({"dailyBudgetUsd":50,"perRunBudgetUsd":0.03}),
    ] {
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        let mut policy = budget.clone();
        policy["drainGraceS"] = json!(0);
        let f = metered(&dir, &url, 1.30, policy).await;
        rent(&f, &api, json!(2.50)).await;
        assert_shown(&f, 2.53);
        assert_metered(&f, 2_530_000, 30).await;
        assert_eq!(f.status()["budget"]["blocked"], false, "{budget}");
        assert_metered(&f, 2_530_000, 20).await;
        assert_eq!(f.status()["budget"]["blocked"], true, "{budget}");
        until(&f, "stopped", 5).await;
        let status = f.status();
        let destroyed = events(&status, "budget_exhausted_destroyed");
        assert_eq!(destroyed[0]["saved_dph_usd"], 2.53, "{budget}");
    }
}

#[tokio::test]
async fn an_unusable_price_falls_back_to_the_configured_rate() {
    for listed in [
        None,
        Some(Value::Null),
        Some(json!(0.0)),
        Some(json!(-1.0)),
        Some(json!(1e-9)),
        Some(json!("not-a-number")),
        Some(json!("NaN")),
        Some(json!("inf")),
        Some(json!("")),
        Some(json!({})),
        Some(json!([1.284])),
        Some(json!(true)),
    ] {
        let case = format!("{listed:?}");
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        let f = metered(&dir, &url, 1.70, patient()).await;
        rent(&f, &api, json!(1.284)).await;
        // A usable price in a string counts too.
        price(&api, 0, Some(json!("3.211")));
        step(&f, true).await;
        assert_eq!(rate(&f), HIGH, "{case}");
        price(&api, 0, listed);
        for _ in 0..3 {
            step(&f, true).await;
            assert_eq!(state(&f), "ready", "{case}");
        }
        // The configured rate already includes the disk.
        assert_shown(&f, 1.70);
        assert_metered(&f, FALLBACK, 100).await;
        assert_eq!(alert(&f), Value::Null, "{case}");
        assert_eq!(events_of(&f, "verda_alarm"), 0, "{case}");
    }
}

#[tokio::test]
async fn a_price_out_of_range_exhausts_the_budget() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let policy = json!({"dailyBudgetUsd":50,"drainGraceS":0});
    let f = metered(&dir, &url, 1.70, policy).await;
    rent(&f, &api, json!(1e30)).await;
    assert_eq!(rate(&f), u64::MAX);
    elapsed(1).await;
    f.lock().account();
    let status = f.status();
    assert_eq!(status["budget"]["blocked"], true);
    // JSON has no infinity: it would show up as null.
    for shown in [&status["tier1"]["dph_usd"], &status["estimated_dph_usd"]] {
        assert!(shown.as_f64().unwrap() > 1e12, "{shown}");
    }
    until(&f, "stopped", 5).await;
    let status = f.status();
    let destroyed = events(&status, "budget_exhausted_destroyed");
    assert!(destroyed[0]["saved_dph_usd"].as_f64().unwrap() > 1e12);
    // The journal with this rate still loads.
    drop(close(f, &dir));
    let f = metered(&dir, &url, 1.70, patient()).await;
    assert_ne!(f.status()["journal"]["state"], "degraded");
}

#[tokio::test]
async fn a_new_price_applies_only_from_the_reading_that_shows_it() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let f = metered(&dir, &url, 1.70, patient()).await;
    drop(f.route(Some("burst"), false));
    step(&f, false).await;
    // Before the first reading of the machine, nobody knows its price.
    assert_shown(&f, 1.70);
    price(&api, 0, Some(json!(1.284)));
    let first = accounted(&f);
    elapsed(100).await;
    step(&f, true).await;
    let second = updated(&f);
    assert_between(first, second, FALLBACK, 101);
    assert_shown(&f, 1.314);

    price(&api, 0, Some(json!(3.211)));
    elapsed(100).await;
    step(&f, true).await;
    let third = updated(&f);
    assert_between(second, third, LOW, 101);
    assert_shown(&f, 3.241);
    assert_metered(&f, HIGH, 100).await;

    // Every receipt names the rate that produced its charge, and none is lost.
    let total = spent(&f);
    let receipts = close(f, &dir);
    assert_eq!(itemized(&receipts), total);
    let at = |rate: Value| {
        let same = receipts.iter().filter(|r| r["rate_micros"] == rate);
        itemized(&same.cloned().collect::<Vec<_>>())
    };
    assert_eq!(at(Value::Null), second.0);
    assert_eq!(at(json!(LOW)), third.0 - second.0);
    assert_eq!(at(json!(HIGH)), total - third.0);
    let updated = named(&receipts, "rate_updated");
    let rates: Vec<_> = updated.iter().map(|r| r["rate_micros"].clone()).collect();
    assert_eq!(rates, [json!(LOW), json!(HIGH)]);
}

#[tokio::test]
async fn a_restart_charges_the_outage_at_the_recorded_rate() {
    for (listed, recorded) in [(1.284, LOW), (3.211, HIGH)] {
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        let started = tokio::time::Instant::now();
        let f = metered(&dir, &url, 1.70, patient()).await;
        rent(&f, &api, json!(listed)).await;
        let total = spent(&f);
        // A crash right after the reading: nothing but its own receipt holds the rate.
        drop(f);
        wait_journal_closed(&dir.0.join("journal"));
        rewind(&dir, started.elapsed().as_secs() as i64 + 600);

        // Meanwhile Verda stopped listing a price. That applies only from now on.
        price(&api, 0, None);
        let f = metered(&dir, &url, 1.70, patient()).await;
        let outage = spent(&f) - total;
        let range = recorded * 598 / 3600..=recorded * 605 / 3600;
        assert!(range.contains(&outage), "{listed} {outage}");
        assert_shown(&f, 1.70);
        assert_metered(&f, FALLBACK, 100).await;
    }
}

/// A journal with an active machine, whose last receipt is 600 seconds old.
fn write_lease(dir: &Scratch, rate: Option<Value>) {
    let mut receipt = json!({"event":"lease_started","provider":"verda","slot_id":FIRST,
        "generation":1,"timestamp_utc":at(600),"lease_started_utc":at(600),
        "stopped_since_utc":null,"machines":1,"creates":1,"machine":{"generation":1,
        "started_utc":at(600),"demanded_utc":at(600),"id":CREATED}});
    if let Some(rate) = rate {
        receipt["rate_micros"] = rate;
    }
    write_journal(dir, &receipt);
}

#[tokio::test]
async fn journals_without_a_rate_still_load_and_corrupt_rates_do_not() {
    for (saved, expected) in [
        (None, FALLBACK),
        (Some(Value::Null), FALLBACK),
        (Some(json!(LOW)), LOW),
    ] {
        let dir = Scratch::new();
        write_lease(&dir, saved);
        let mut own = machine(CREATED, "running");
        own["price_per_hour"] = json!(3.211);
        let (url, _api) = verda(vec![own]).await;
        let f = metered(&dir, &url, 1.70, patient()).await;
        assert_ne!(f.status()["journal"]["state"], "degraded");
        let range = expected * 598 / 3600..=expected * 605 / 3600;
        assert!(range.contains(&spent(&f)), "{expected} {}", spent(&f));
        assert_shown(&f, 3.241);
    }
    for bad in [json!(0), json!(-5), json!("bad"), json!({}), json!(true)] {
        let dir = Scratch::new();
        write_lease(&dir, Some(bad.clone()));
        let slot = priced_slot(&dir, "http://127.0.0.1:8080", "http://127.0.0.1:9", 1.70);
        let mut journal = fs::File::open(dir.0.join("journal")).unwrap();
        let checked = crate::journal::check(&config(&dir, slot), &mut journal);
        assert_eq!(checked, Err("cannot recover receipt journal"), "{bad}");
    }
}

/// However a machine ends, the next one starts at the configured rate.
#[tokio::test]
async fn the_rate_ends_with_its_machine() {
    for ending in ["deleted", "discontinued", "missing"] {
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        let policy = json!({"dailyBudgetUsd":50,"idleStopS":300,"drainGraceS":0,
            "createReconcileS":3});
        let f = metered(&dir, &url, 1.70, policy).await;
        rent(&f, &api, json!(1.284)).await;
        match ending {
            "deleted" => elapsed(301).await,
            "missing" => api.lock().unwrap().evict(None),
            status => api.lock().unwrap().evict(Some(status)),
        }
        for _ in 0..8 {
            step(&f, true).await;
        }
        assert_eq!(state(&f), "stopped", "{ending}");
        assert_not_billing(&f);
        assert_eq!(rate(&f), FALLBACK, "{ending}");

        // Its price is unknown until the list shows it.
        drop(f.route(Some("burst"), false));
        step(&f, false).await;
        assert_eq!(api.lock().unwrap().posts.len(), 2, "{ending}");
        assert_shown(&f, 1.70);
        assert_metered(&f, FALLBACK, 60).await;
        let receipts = close(f, &dir);
        let ended = named(&receipts, "rental_deleted");
        assert_eq!(ended[0]["rate_micros"], Value::Null, "{ending}");
        assert_eq!(receipts.last().unwrap()["rate_micros"], Value::Null);
        let stops = named(&receipts, "tier1_auto_stopped");
        assert_eq!(stops.len(), usize::from(ending == "deleted"));
        assert!(stops.iter().all(|r| r["saved_dph_usd"] == 1.314));
    }
}

#[tokio::test]
async fn several_machines_are_metered_at_the_highest_price_among_them() {
    for (own, other, both, alone) in [
        (1.284, Some(json!(3.211)), HIGH, HIGH),
        (3.211, Some(json!(1.284)), HIGH, HIGH),
        (1.284, None, FALLBACK, FALLBACK),
        // While the other machine is not listed, it costs at least the configured rate.
        (1.284, Some(json!(1.0)), LOW, FALLBACK),
    ] {
        let case = format!("{own} {other:?}");
        let dir = Scratch::new();
        let (url, api) = verda(vec![]).await;
        let f = metered(&dir, &url, 1.70, patient()).await;
        rent(&f, &api, json!(own)).await;
        {
            // Even an on-demand machine counts if it carries the name of the slot.
            let mut api = api.lock().unwrap();
            api.add(FOREIGN, &marker(7));
            api.machines[1]["is_spot"] = json!(false);
            api.machines[1]["contract"] = json!("ON_DEMAND");
        }
        price(&api, 1, other);
        step(&f, true).await;
        assert_eq!(alert(&f), verda::AMBIGUOUS, "{case}");
        assert_eq!(rate(&f), both, "{case}");
        assert_metered(&f, 2 * both, 60).await;

        // One reading without the other machine proves nothing.
        api.lock().unwrap().hidden = usize::MAX;
        step(&f, true).await;
        assert_eq!(rate(&f), alone, "{case}");
        assert_metered(&f, 2 * alone, 60).await;
        for _ in 0..4 {
            step(&f, true).await;
        }
        let own = (own * 1e6) as u64 + 30_000;
        assert_eq!(rate(&f), own, "{case}");
        assert_metered(&f, own, 60).await;
    }
}

#[tokio::test]
async fn a_machine_that_returns_is_charged_at_its_price_for_all_of_its_time() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let f = metered(&dir, &url, 1.70, patient()).await;
    rent(&f, &api, json!(1.284)).await;
    let before = accounted(&f);
    let machine = api.lock().unwrap().machines.pop().unwrap();
    for _ in 0..10 {
        step(&f, true).await;
    }
    assert_eq!(events_of(&f, "machine_missing"), 1);
    assert_eq!(rate(&f), FALLBACK);
    api.lock().unwrap().machines.push(machine);
    step(&f, true).await;
    assert_eq!(events_of(&f, "machine_returned"), 1);
    assert_eq!(rate(&f), LOW);
    assert_between(before, accounted(&f), LOW, 11);
    let total = spent(&f);
    assert_eq!(itemized(&close(f, &dir)), total);
}

/// The price as Verda sends it, before any parser has touched it.
#[tokio::test]
async fn a_raw_price_never_hides_the_list() {
    for (raw, expected) in [
        // Too large for a 64-bit float, or for the micros.
        ("1e999", u64::MAX),
        (r#""1e999""#, u64::MAX),
        ("1e30", u64::MAX),
        ("1.284", LOW),
        (r#""1.284""#, LOW),
        ("0.0000005", 30_001),
        ("0.000000499999", FALLBACK),
        ("1e-999", FALLBACK),
        ("0e999", FALLBACK),
        ("-1e999", FALLBACK),
        (r#""-1e999""#, FALLBACK),
        (r#""Infinity""#, FALLBACK),
        (r#""inf""#, FALLBACK),
        (r#""NaN""#, FALLBACK),
        (r#""1e""#, FALLBACK),
        (r#""\ud800""#, FALLBACK),
        (r#""\"1.284\"""#, FALLBACK),
        (r#"{"metadata": 1e999}"#, FALLBACK),
        ("[1e999]", FALLBACK),
        ("true", FALLBACK),
        ("null", FALLBACK),
    ] {
        const HOLE: &str = "raw price";
        let dir = Scratch::new();
        let (_, api) = verda(vec![]).await;
        let answer = move |api: Shared<Api>, headers: HeaderMap| async move {
            let body = list(api, headers).await.into_body();
            let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            let body = String::from_utf8(body.to_vec()).unwrap();
            let body = body.replace(&format!("\"{HOLE}\""), raw);
            ([(header::CONTENT_TYPE, "application/json")], body)
        };
        let routes = get(answer).post(create).put(act);
        let router = Router::new().route("/v1/instances", routes);
        let url = format!("{}/v1", server(router.with_state(api.clone())).await);
        let f = metered(&dir, &url, 1.70, patient()).await;
        rent(&f, &api, json!(3.211)).await;
        assert_eq!(rate(&f), HIGH, "{raw}");
        price(&api, 0, Some(json!(HOLE)));
        step(&f, true).await;
        assert_eq!(rate(&f), expected, "{raw}");
        assert_eq!(alert(&f), Value::Null, "{raw}");
        assert_eq!(events_of(&f, "verda_alarm"), 0, "{raw}");
        assert_eq!(f.lock().rentals[0].meter.machines, 1, "{raw}");
    }
}

/// Restart from this part of a journal, with all of its times moved back by `shift` seconds.
/// Returns the last receipt, the spend of the run, and the second until which it is charged.
async fn replay(dir: &Scratch, url: &str, kept: &[Value], shift: i64) -> (Value, u64, Time) {
    let path = dir.0.join("journal");
    let lines: String = kept.iter().map(|r| format!("{r}\n")).collect();
    fs::write(&path, lines).unwrap();
    rewind(dir, shift);
    let journal = fs::read_to_string(&path).unwrap();
    let last: Value = serde_json::from_str(journal.lines().last().unwrap()).unwrap();
    let policy = json!({"dailyBudgetUsd":500,"idleStopS":7000,"createReconcileS":3});
    let f = metered(dir, url, 1.70, policy).await;
    let (total, now) = accounted(&f);
    drop(f);
    wait_journal_closed(&path);
    (last, total, now)
}

// Times in a journal have fractions of a second, which each charge leaves out.
fn assert_near(charged: u64, exact: u64, case: &str) {
    let slack = 3 * 2 * HIGH / 3600;
    assert!(charged.abs_diff(exact) <= slack, "{charged} {exact} {case}");
}

/// A crash after any receipt leaves a journal that prices the outage for every machine.
#[tokio::test]
async fn a_crash_while_a_machine_returns_beside_a_stranger_loses_no_charge() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let started = tokio::time::Instant::now();
    let f = metered(&dir, &url, 1.70, patient()).await;
    rent(&f, &api, json!(1.284)).await;
    let own = {
        let mut api = api.lock().unwrap();
        api.add(FOREIGN, &marker(7));
        api.machines.remove(0)
    };
    price(&api, 0, Some(json!(1.284)));
    for _ in 0..10 {
        step(&f, true).await;
    }
    assert_eq!(events_of(&f, "machine_missing"), 1);
    assert_eq!((rate(&f), f.lock().rentals[0].meter.machines), (LOW, 1));
    api.lock().unwrap().machines.push(own);
    price(&api, 1, Some(json!(3.211)));
    step(&f, true).await;
    assert_eq!(events_of(&f, "machine_returned"), 1);
    assert_eq!((rate(&f), f.lock().rentals[0].meter.machines), (HIGH, 2));
    let receipts = close(f, &dir);

    let missing = receipts
        .iter()
        .position(|r| r["event"] == "machine_missing");
    let new = |r: &Value| r["rate_micros"] == HIGH;
    let first = receipts.iter().position(new).unwrap();
    // The charge for the gap comes with everything that the next outage needs.
    let backfill = &receipts[first];
    assert_eq!(backfill["event"], "spend_tick");
    assert!(backfill["compute_micros"].as_u64() > Some(0));
    assert_eq!(backfill["machines"], 2);
    assert!(backfill["lease_started_utc"].is_string());
    assert_eq!(backfill["machine"]["unseen_since_utc"], Value::Null);
    assert_eq!(backfill["run_total_micros"], itemized(&receipts[..=first]));
    // Everything before it still has the old count, the old rate and the gap.
    let before = &receipts[first - 1];
    assert_eq!(
        (&before["machines"], &before["rate_micros"]),
        (&json!(1), &json!(LOW))
    );
    assert!(before["machine"]["unseen_since_utc"].is_string());

    let shift = started.elapsed().as_secs() as i64 + 600;
    for cut in missing.unwrap()..receipts.len() {
        let (last, total, now) = replay(&dir, &url, &receipts[..=cut], shift).await;
        let outage = (now - time(&last["accounted_utc"])).num_seconds() as u64;
        assert!(outage >= 600, "{outage}");
        let case = format!("{cut} {last}");
        let old = last["run_total_micros"].as_u64().unwrap();
        let exact = if cut >= first {
            2 * HIGH * outage / 3600
        } else {
            // The machine is back in the first reading, which charges its whole gap.
            let gap = time(&last["accounted_utc"]) - time(&last["machine"]["unseen_since_utc"]);
            let gap = outage + gap.num_seconds() as u64;
            (last["rate_micros"].as_u64().unwrap() * outage + HIGH * gap) / 3600
        };
        assert_near(total - old, exact, &case);
    }
}

/// An earlier machine returns while the slot has no lease. A crash after any receipt keeps
/// its whole charge in the run, even if the gap spans a day.
#[tokio::test]
async fn a_crash_while_an_earlier_machine_returns_keeps_the_run() {
    for gap in [600, 26 * 3600] {
        let dir = Scratch::new();
        let gone = at(gap);
        write_journal(
            &dir,
            &json!({"event":"create_settled","provider":"verda","slot_id":FIRST,"generation":4,
                "timestamp_utc":gone,"lease_started_utc":null,"machine":null,
                "pending_create":null,"former_machines":[
                {"id":CREATED,"unseen_since_utc":gone,"unbilled_since_utc":gone}]}),
        );
        let mut former = machine(CREATED, "running");
        former["price_per_hour"] = json!(3.211);
        let (url, api) = verda(vec![former]).await;
        let policy = json!({"dailyBudgetUsd":500});
        let f = metered(&dir, &url, 1.70, policy).await;
        assert_eq!(events_of(&f, "former_returned"), 1);
        assert_eq!(events_of(&f, "lease_started"), 1);
        let receipts = close(f, &dir);

        // The last part of the charge comes with the lease and the count.
        let counted = receipts.iter().position(|r| r["machines"] == 1).unwrap();
        let backfill = &receipts[counted];
        assert_eq!(backfill["event"], "spend_tick");
        assert!(backfill["lease_started_utc"].is_string());
        assert_eq!(backfill["rate_micros"], HIGH);
        let former = &backfill["former_machines"][0];
        assert_eq!(former["unbilled_since_utc"], Value::Null);
        assert_eq!(backfill["run_total_micros"], itemized(&receipts));
        assert_near(itemized(&receipts), HIGH * gap as u64 / 3600, "full charge");
        // A gap of more than a day is charged in parts.
        assert!(gap == 600 || counted > 1);

        for cut in 0..receipts.len() {
            let (last, total, now) = replay(&dir, &url, &receipts[..=cut], 600).await;
            let seconds = (now - time(&json!(gone))).num_seconds() as u64 + 600;
            assert_near(total, HIGH * seconds / 3600, &format!("{gap} {cut} {last}"));
        }
        assert!(api.lock().unwrap().puts.is_empty());
    }
}

#[tokio::test]
async fn an_empty_list_charges_several_machines_at_least_the_configured_rate() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let f = metered(&dir, &url, 1.70, patient()).await;
    rent(&f, &api, json!(1.284)).await;
    api.lock().unwrap().add(FOREIGN, &marker(7));
    price(&api, 1, Some(json!(1.0)));
    step(&f, true).await;
    assert_eq!((rate(&f), f.lock().rentals[0].meter.machines), (LOW, 2));

    api.lock().unwrap().machines.clear();
    step(&f, true).await;
    assert_eq!(
        (rate(&f), f.lock().rentals[0].meter.machines),
        (FALLBACK, 2)
    );
    assert_eq!(f.status()["slots"][1]["estimated_dph_usd"], 3.4);
    assert_metered(&f, 2 * FALLBACK, 60).await;
    let receipts = close(f, &dir);
    let updated = named(&receipts, "rate_updated");
    let rates: Vec<_> = updated.iter().map(|r| r["rate_micros"].clone()).collect();
    assert_eq!(rates, [json!(LOW), json!(FALLBACK)]);
}

/// One machine that a reading misses keeps its last price.
#[tokio::test]
async fn an_empty_list_keeps_the_rate_of_a_single_machine() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let f = metered(&dir, &url, 1.70, patient()).await;
    rent(&f, &api, json!(1.284)).await;
    api.lock().unwrap().hidden = 1;
    step(&f, true).await;
    assert_eq!(api.lock().unwrap().hidden, 0);
    assert_metered(&f, LOW, 60).await;
    assert_eq!(events_of(&f, "rate_updated"), 1);
}

#[tokio::test]
async fn a_live_price_equal_to_the_configured_rate_survives_a_new_configuration() {
    let dir = Scratch::new();
    let (url, api) = verda(vec![]).await;
    let started = tokio::time::Instant::now();
    let f = metered(&dir, &url, 1.70, patient()).await;
    drop(f.route(Some("burst"), false));
    step(&f, false).await;
    price(&api, 0, Some(json!(1.67)));
    step(&f, true).await;
    let (total, _) = updated(&f);
    assert_eq!(events_of(&f, "rate_updated"), 1);
    assert_eq!(f.lock().rentals[0].meter.rate_micros, Some(FALLBACK));
    drop(f);
    wait_journal_closed(&dir.0.join("journal"));
    rewind(&dir, started.elapsed().as_secs() as i64 + 600);

    let f = metered(&dir, &url, 1.0, patient()).await;
    let outage = spent(&f) - total;
    let range = FALLBACK * 598 / 3600..=FALLBACK * 605 / 3600;
    assert!(range.contains(&outage), "{outage}");
}
