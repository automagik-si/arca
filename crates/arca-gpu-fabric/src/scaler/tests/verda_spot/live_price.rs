//! A Verda slot is metered at the live price of its machines, plus their disk.
use super::*;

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

/// Let this time pass without a reading. It must cost exactly this rate.
async fn assert_metered(f: &Fabric, rate: u64, seconds: u64) {
    let before = spent(f);
    elapsed(seconds).await;
    f.lock().account();
    assert_charge(spent(f) - before, rate, seconds);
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
    // A replay of the journal reads the rate and stays blocked.
    drop(close(f, &dir));
    let f = metered(&dir, &url, 1.70, patient()).await;
    assert_eq!(f.status()["journal"]["state"], "ready");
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
    let first = spent(&f);
    elapsed(100).await;
    step(&f, true).await;
    assert_charge(spent(&f) - first, FALLBACK, 101);
    assert_shown(&f, 1.314);

    price(&api, 0, Some(json!(3.211)));
    let second = spent(&f);
    elapsed(100).await;
    step(&f, true).await;
    assert_charge(spent(&f) - second, LOW, 101);
    assert_shown(&f, 3.241);
    let third = spent(&f);
    assert_metered(&f, HIGH, 100).await;

    // Every receipt names the rate that produced its charge, and none is lost.
    let total = spent(&f);
    let receipts = close(f, &dir);
    assert_eq!(itemized(&receipts), total);
    let at = |rate: Value| {
        let same = receipts.iter().filter(|r| r["rate_micros"] == rate);
        itemized(&same.cloned().collect::<Vec<_>>())
    };
    assert_eq!(at(Value::Null), second);
    assert_eq!(at(json!(LOW)), third - second);
    assert_eq!(at(json!(HIGH)), total - third);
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
        assert_eq!(f.status()["journal"]["state"], "ready");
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
    let before = spent(&f);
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
    assert_charge(spent(&f) - before, LOW, 11);
    let total = spent(&f);
    assert_eq!(itemized(&close(f, &dir)), total);
}
