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
        destroy,
    )
}

/// Stop admission and drain all running instances against one shared stream
/// deadline. Every cleanup is attempted even after another fails. The deadline
/// bounds the stream wait. Cleanup itself runs to completion or returns its error.
pub fn drain_host(
    journal: &mut Journal<impl JournalStore>,
    router: Option<&dyn DrainRouter>,
    timeout: Duration,
    destroy: impl FnMut(&JournalRecord) -> Result<(), LaunchError>,
) -> Result<(), LaunchError> {
    journal.stop_admitting();
    let running: Vec<_> = journal
        .active_records()
        .filter(|record| {
            matches!(
                record.state,
                InstanceState::Running | InstanceState::Draining | InstanceState::Destroying
            )
        })
        .map(|record| record.generation)
        .collect();
    drain(journal, running, router, timeout, destroy)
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
    drain(journal, expired, router, timeout, destroy)
}

fn drain(
    journal: &mut Journal<impl JournalStore>,
    generations: impl IntoIterator<Item = u64>,
    router: Option<&dyn DrainRouter>,
    timeout: Duration,
    mut destroy: impl FnMut(&JournalRecord) -> Result<(), LaunchError>,
) -> Result<(), LaunchError> {
    let started = Instant::now();
    let mut waiting = Vec::new();
    let mut failures = Vec::new();
    for generation in generations {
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
            InstanceState::Destroying => {
                if let Err(error) = journal.destroy(generation, &mut destroy) {
                    failures.push(error.0);
                }
                continue;
            }
            InstanceState::Gone => continue,
            _ => Err(LaunchError(format!(
                "instance generation {generation} has not finished starting"
            ))),
        };
        match result {
            Ok(()) => waiting.push(generation),
            Err(error) => failures.push(error.0),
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
