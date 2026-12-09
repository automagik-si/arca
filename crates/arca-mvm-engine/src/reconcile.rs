//! Recover a journal-managed pool at startup and between lifecycle steps.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use crate::LaunchError;
use crate::helper::{Command, Helper};
use crate::journal::{InstanceState, Journal, JournalStore};
use crate::pool::PoolAdmission;

pub const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub ended_generations: usize,
    pub ended_orphans: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReconcileMode {
    Startup,
    Periodic,
}

/// Sweep a pool at startup. The launcher inventory is
/// scoped to the same pool. The helper's durable inventory also sees half-made jails
/// and survives a launcher restart. End removes the jail and its tap idempotently.
/// Only after End succeeds does Gone release its slot, volume claim and pool budget.
pub fn reconcile(
    journal: &mut Journal<impl JournalStore>,
    existing_jails: &[String],
    helper: &dyn Helper,
    budget: &PoolAdmission,
) -> Result<ReconcileReport, LaunchError> {
    reconcile_in_mode(
        journal,
        existing_jails,
        helper,
        budget,
        ReconcileMode::Startup,
    )
}

fn reconcile_in_mode(
    journal: &mut Journal<impl JournalStore>,
    existing_jails: &[String],
    helper: &dyn Helper,
    budget: &PoolAdmission,
    mode: ReconcileMode,
) -> Result<ReconcileReport, LaunchError> {
    let pool = budget.pool();
    let listed = helper.run(&Command::List { pool: pool.into() })?;
    let helper_jails: BTreeSet<String> = serde_json::from_str(&listed)
        .map_err(|error| LaunchError(format!("the root helper's jail list: {error}")))?;
    let launcher_jails: BTreeSet<_> = existing_jails.iter().cloned().collect();
    let end = |name: &str| {
        helper
            .run(&Command::End {
                pool: pool.into(),
                name: name.into(),
            })
            .map(|_| ())
    };
    let mut claimed = BTreeSet::new();
    let mut cleanup = Vec::new();
    for record in budget.records(journal) {
        claimed.insert(record.jail.clone());
        if mode == ReconcileMode::Periodic && journal.is_in_flight(record.generation) {
            continue;
        }
        if record.state != InstanceState::Running
            || !journal.is_current(record)
            || !helper_jails.contains(&record.jail)
        {
            cleanup.push(record.generation);
        }
    }

    let mut report = ReconcileReport::default();
    let mut failures = Vec::new();
    for generation in cleanup {
        match journal.destroy(generation, |record| end(&record.jail)) {
            Ok(()) => report.ended_generations += 1,
            Err(error) => failures.push(error.0),
        }
    }
    for orphan in helper_jails
        .union(&launcher_jails)
        .filter(|jail| !claimed.contains(*jail))
    {
        match end(orphan) {
            Ok(()) => report.ended_orphans += 1,
            Err(error) => failures.push(error.0),
        }
    }
    if failures.is_empty() {
        Ok(report)
    } else {
        Err(LaunchError(failures.join("\n")))
    }
}

/// Drive this from the controller loop.
#[derive(Default)]
pub struct ReconcileSchedule {
    last_success: Option<Instant>,
}

impl ReconcileSchedule {
    /// Sweep on the first tick and every 30 seconds after a successful sweep.
    /// Failures remain due. Every sweep preserves in-flight work, and a freshly
    /// opened journal has no in-flight work to skip during crash recovery.
    pub fn tick(
        &mut self,
        now: Instant,
        journal: &mut Journal<impl JournalStore>,
        existing: impl FnOnce() -> Result<Vec<String>, LaunchError>,
        helper: &dyn Helper,
        budget: &PoolAdmission,
    ) -> Result<Option<ReconcileReport>, LaunchError> {
        if self
            .last_success
            .is_some_and(|last| now.saturating_duration_since(last) < RECONCILE_INTERVAL)
        {
            return Ok(None);
        }
        let report = reconcile_in_mode(
            journal,
            &existing()?,
            helper,
            budget,
            ReconcileMode::Periodic,
        )?;
        self.last_success = Some(now);
        Ok(Some(report))
    }
}
