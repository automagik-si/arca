//! Drain router traffic and destroy instances with journaled, retryable cleanup.

use std::thread;
use std::time::{Duration, Instant};

use crate::LaunchError;
use crate::journal::{InstanceState, Journal, JournalRecord, JournalStore};
use crate::pool::PoolAdmission;

pub const SERVICE_DRAIN_TIMEOUT: Duration = Duration::from_secs(120);
const STREAM_POLL_INTERVAL: Duration = Duration::from_millis(20);

pub trait DrainRouter {
    fn set_weight(&self, record: &JournalRecord, weight: u32) -> Result<(), LaunchError>;
    fn active_streams(&self, record: &JournalRecord) -> Result<u64, LaunchError>;
}

/// Drain one instance. With no configured timeout, give service streams 120 seconds.
pub fn drain_instance(
    journal: &mut Journal<impl JournalStore>,
    generation: u64,
    router: Option<&dyn DrainRouter>,
    timeout: Option<Duration>,
    destroy: impl FnMut(&JournalRecord) -> Result<(), LaunchError>,
) -> Result<(), LaunchError> {
    drain(
        journal,
        [generation],
        router,
        timeout.unwrap_or(SERVICE_DRAIN_TIMEOUT),
        false,
        destroy,
    )
}

/// Stop admission and drain all instances. Starting instances are destroyed
/// immediately, and serving instances share one stream deadline. Every cleanup
/// is attempted even after another fails. Cleanup itself runs to completion.
pub fn drain_host(
    journal: &mut Journal<impl JournalStore>,
    router: Option<&dyn DrainRouter>,
    timeout: Duration,
    destroy: impl FnMut(&JournalRecord) -> Result<(), LaunchError>,
) -> Result<(), LaunchError> {
    journal.stop_admitting();
    let generations: Vec<_> = journal
        .active_records()
        .map(|record| record.generation)
        .collect();
    drain(journal, generations, router, timeout, true, destroy)
}

pub fn drain_expired(
    journal: &mut Journal<impl JournalStore>,
    pool: &PoolAdmission,
    now_s: u64,
    router: Option<&dyn DrainRouter>,
    timeout: Duration,
    destroy: impl FnMut(&JournalRecord) -> Result<(), LaunchError>,
) -> Result<(), LaunchError> {
    let expired = pool.expired(journal, now_s);
    drain(journal, expired, router, timeout, false, destroy)
}

fn drain(
    journal: &mut Journal<impl JournalStore>,
    generations: impl IntoIterator<Item = u64>,
    router: Option<&dyn DrainRouter>,
    timeout: Duration,
    destroy_starting: bool,
    mut destroy: impl FnMut(&JournalRecord) -> Result<(), LaunchError>,
) -> Result<(), LaunchError> {
    let started = Instant::now();
    let mut waiting = Vec::new();
    let mut failures = Vec::new();
    for generation in generations {
        if journal.is_gone(generation) {
            continue;
        }
        let Some(record) = journal.get(generation) else {
            failures.push(format!("unknown instance generation {generation}"));
            continue;
        };
        let stop_routing =
            |record: &JournalRecord| router.map_or(Ok(()), |router| router.set_weight(record, 0));
        let result = match record.state {
            InstanceState::Running => {
                journal.advance(generation, InstanceState::Draining, stop_routing)
            }
            InstanceState::Draining => stop_routing(record),
            state if state == InstanceState::Destroying || destroy_starting => {
                if let Err(error) = journal.destroy(generation, &mut destroy) {
                    failures.push(error.0);
                }
                continue;
            }
            _ => Err(LaunchError(format!(
                "instance generation {generation} has not finished starting"
            ))),
        };
        match result {
            Ok(()) => waiting.push(generation),
            Err(error) => {
                journal.finish_step(generation);
                failures.push(error.0);
            }
        }
    }
    while !waiting.is_empty() {
        let timed_out = started.elapsed() >= timeout;
        waiting.retain(|&generation| {
            if let Some(router) = router
                && !timed_out
            {
                let record = journal.get(generation).expect("instance being drained");
                match router.active_streams(record) {
                    Ok(0) => {}
                    Ok(_) => return true,
                    Err(error) => {
                        journal.finish_step(generation);
                        failures.push(error.0);
                        return false;
                    }
                }
            }
            if let Err(error) = journal.destroy(generation, &mut destroy) {
                failures.push(error.0);
            }
            false
        });
        if !waiting.is_empty() {
            thread::sleep(STREAM_POLL_INTERVAL.min(timeout.saturating_sub(started.elapsed())));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(LaunchError(failures.join("\n")))
    }
}
