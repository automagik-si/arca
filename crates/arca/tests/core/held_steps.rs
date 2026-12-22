//! When the store's migrations run on Arca OS 2: in the running program, once, on the first tick after the confirmation. No
//! migration exists yet, so a stand-in for the store counts the calls.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use arca::handlers::{AlertsPublished, Published, Ticker};
use arca_alerts::eval::Rules;
use arca_alerts::{AlertEvent, Engine, Point, RollupReport, StoreError, TickStore};
use arca_incus::UnixIncus;
use arca_metrics::{Sampler, SamplerConfig};

use crate::common::*;

#[derive(Clone, Default)]
struct Calls {
    ticks: Arc<AtomicU32>,
    steps: Arc<AtomicU32>,
}

struct Counted(Calls);

impl TickStore for Counted {
    fn commit_tick(
        &mut self,
        _: u64,
        _: &[Point],
        events: &[AlertEvent],
    ) -> Result<Vec<u64>, StoreError> {
        self.0.ticks.fetch_add(1, Ordering::SeqCst);
        Ok((1..).take(events.len()).collect())
    }

    fn firing(&self) -> Result<Vec<AlertEvent>, StoreError> {
        Ok(Vec::new())
    }

    fn rollup(&mut self, _: u64) -> Result<RollupReport, StoreError> {
        Ok(RollupReport::default())
    }

    fn run_held_steps(&mut self) -> Result<(), StoreError> {
        self.0.steps.fetch_add(1, Ordering::SeqCst);
        Err(StoreError::Io("no space left on device".to_string()))
    }
}

#[test]
fn held_migrations_run_once_after_the_confirmation_and_a_failure_stops_nothing() {
    let scratch = Scratch::new("held-steps");
    let sampler = Sampler::new(
        SamplerConfig {
            proc_root: scratch.path("proc"),
            sys_root: scratch.path("sys"),
            pools: Vec::new(),
            interval_ms: 5_000,
            history_minutes: 60,
            incus_local: true,
            mode_retry: None,
        },
        UnixIncus::new(scratch.path("incus.sock")),
    );
    let calls = Calls::default();
    let engine = Engine::start(Counted(calls.clone()), Rules::default(), false, NOW).unwrap();
    let confirmed = Arc::new(AtomicBool::new(false));
    let mut ticker = Ticker::new(
        sampler,
        engine,
        Published::default(),
        AlertsPublished::default(),
    )
    .with_held_steps(Arc::clone(&confirmed));
    let mut tick = |at| {
        ticker.tick(NOW + at);
        (
            calls.ticks.load(Ordering::SeqCst),
            calls.steps.load(Ordering::SeqCst),
        )
    };
    assert_eq!(tick(5_000), (1, 0));
    assert_eq!(tick(10_000), (2, 0));
    confirmed.store(true, Ordering::SeqCst);
    assert_eq!(tick(15_000), (3, 1));
    assert_eq!(tick(20_000), (4, 1));
}
