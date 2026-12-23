//! Arca's node alerts. The [`Engine`] runs on the sampler's tick: it evaluates the rules over the tick's [`eval::Inputs`],
//! hands the tick's points to the store's in-memory ring, commits its alert events in one transaction, and returns the
//! [`AlertSnapshot`] the tick publishes, whether the commit worked or not. Alerts have no write path: nothing here writes to Incus or to the desired
//! state.
//!
//! A failed commit keeps its events in a queue, at most [`QUEUE_LIMIT`] long. The next commit that works writes the queue and
//! the tick's events together, oldest first, so a resolve is always committed with the firing it closes. The in-memory
//! `store-write-failed` alert reports the failures, because the store cannot hold it.
//!
//! A commit that works but takes over [`SLOW_COMMIT`] is no failure: it is on disk and nothing is queued. It is counted on its
//! own and reported by the in-memory warning `store-commit-slow`, so a slow disk is called slow and a write that failed is
//! called failed.

pub mod checks;
pub mod eval;
pub mod export;
pub mod health;
pub mod inputs;
pub mod rules;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

pub use arca_store::{AlertEvent, Point, RollupReport, Store, StoreError};

use arca_store::EventState;

use crate::eval::{Evaluator, Inputs, Labels, Rules};

/// The most events a failed commit keeps waiting. Past it the oldest are dropped.
pub const QUEUE_LIMIT: usize = 1_000;
/// A commit that succeeds but takes longer than this is committed, and it counts as a slow commit: not as a failure.
pub const SLOW_COMMIT: Duration = Duration::from_secs(1);
/// How long commits must keep succeeding, in milliseconds, before `store-write-failed` clears.
pub const WRITE_FAILED_CLEAR_MS: u64 = 120_000;
/// How long commits must keep succeeding in time, in milliseconds, before `store-commit-slow` clears.
pub const COMMIT_SLOW_CLEAR_MS: u64 = 120_000;
/// The rule of the in-memory alert that reports the store's failed writes. It is critical.
pub const STORE_WRITE_FAILED: &str = "store-write-failed";
/// The rule of the in-memory alert that reports commits that worked and took over [`SLOW_COMMIT`]. It is a warning.
pub const STORE_COMMIT_SLOW: &str = "store-commit-slow";

/// The store calls a tick makes. `arca_store::Store` is the store; a test may give its own.
pub trait TickStore {
    fn commit_tick(
        &mut self,
        at: u64,
        points: &[Point],
        events: &[AlertEvent],
    ) -> Result<Vec<u64>, StoreError>;

    /// Commits a tick and reports the elapsed monotonic time, including on failure.
    /// Test stores can supply a deterministic duration.
    fn timed_commit_tick(
        &mut self,
        at: u64,
        points: &[Point],
        events: &[AlertEvent],
    ) -> (Result<Vec<u64>, StoreError>, Duration) {
        let started = Instant::now();
        let result = self.commit_tick(at, points, events);
        (result, started.elapsed())
    }

    fn firing(&self) -> Result<Vec<AlertEvent>, StoreError>;
    fn rollup(&mut self, now_ms: u64) -> Result<RollupReport, StoreError>;

    /// Changes the stored form as [`Store::run_held_steps`] does.
    fn run_held_steps(&mut self) -> Result<(), StoreError>;
}

impl TickStore for Store {
    fn commit_tick(
        &mut self,
        at: u64,
        points: &[Point],
        events: &[AlertEvent],
    ) -> Result<Vec<u64>, StoreError> {
        Store::commit_tick(self, at, points, events)
    }

    fn firing(&self) -> Result<Vec<AlertEvent>, StoreError> {
        Store::firing(self)
    }

    fn rollup(&mut self, now_ms: u64) -> Result<RollupReport, StoreError> {
        Store::rollup(self, now_ms)
    }

    fn run_held_steps(&mut self) -> Result<(), StoreError> {
        Store::run_held_steps(self)
    }
}

/// The state of an alert's rule and label set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertState {
    Ok,
    Pending,
    Firing,
}

impl AlertState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Pending => "pending",
            Self::Firing => "firing",
        }
    }
}

/// Why a reading is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownReason {
    Missing,
    Stale,
    /// The node can never provide this reading, as a remote metrics source cannot provide its own PSI or CPU temperature.
    Unavailable,
}

impl UnknownReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Stale => "stale",
            Self::Unavailable => "unavailable",
        }
    }
}

/// A firing alert, and whether its newest reading is unknown.
#[derive(Debug, Clone, PartialEq)]
pub struct FiringAlert {
    pub event: AlertEvent,
    pub unknown: bool,
}

/// An alert whose newest reading is unknown.
#[derive(Debug, Clone, PartialEq)]
pub struct UnknownAlert {
    pub rule: String,
    pub labels: BTreeMap<String, String>,
    pub state: AlertState,
    pub reason: UnknownReason,
}

/// A failed store call: when, and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreErrorMark {
    pub at: u64,
    pub message: String,
}

/// What one tick published: the points it read, the alerts, and the store's health.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AlertSnapshot {
    pub at: u64,
    /// When the host sample the tick read was taken.
    pub sample_at: Option<u64>,
    /// When the newest watch sweep the tick read was taken, or `None` when no sweep has succeeded.
    pub watch_at: Option<u64>,
    pub points: Vec<Point>,
    pub firing: Vec<FiringAlert>,
    pub unknown: Vec<UnknownAlert>,
    pub disabled: Vec<String>,
    pub store_error: Option<StoreErrorMark>,
    pub store_reset: bool,
    /// The writes that failed since the engine started: a commit or a rollup the store refused.
    pub store_write_failures: u64,
    /// The commits since the engine started that worked and took over [`SLOW_COMMIT`].
    pub store_slow_commits: u64,
    /// How long the tick's commit took, in milliseconds.
    pub commit_ms: Option<u64>,
}

/// An in-memory alert about the store, `store-write-failed` or `store-commit-slow`: when it started firing, and since when
/// the commits have been as they should, while it fires.
struct StoreAlert {
    started_at: u64,
    ok_since: Option<u64>,
}

/// The evaluator and the store, on the sampler's tick.
pub struct Engine<S: TickStore> {
    store: S,
    rules: Rules,
    eval: Evaluator,
    store_reset: bool,
    store_write_failures: u64,
    store_slow_commits: u64,
    /// The epoch minute the rollup last ran in.
    rolled_minute: u64,
    /// Events whose commit failed, oldest first. They are committed with the next batch that works.
    queue: VecDeque<AlertEvent>,
    /// Events dropped since start: the oldest past [`QUEUE_LIMIT`], and any resolve whose firing was dropped.
    dropped: u64,
    write_failed: Option<StoreAlert>,
    commit_slow: Option<StoreAlert>,
}

impl<S: TickStore> Engine<S> {
    /// Loads the stored firing alerts, runs the rollup's catch-up, and resolves the stored firing alerts of disabled rules with
    /// `rule-disabled`. A failed commit of those resolves queues them for the first tick. Two stored firings of one rule and label
    /// set resolve the older once with `cleared` (see [`Evaluator::load`]).
    pub fn start(
        mut store: S,
        rules: Rules,
        store_reset: bool,
        now_ms: u64,
    ) -> Result<Engine<S>, StoreError> {
        let firing = store.firing()?;
        store.rollup(now_ms)?;
        let (eval, disabled) = Evaluator::load(&rules, firing, now_ms);
        let mut engine = Engine {
            store,
            rules,
            eval,
            store_reset,
            store_write_failures: 0,
            store_slow_commits: 0,
            rolled_minute: now_ms / 60_000,
            queue: VecDeque::new(),
            dropped: 0,
            write_failed: None,
            commit_slow: None,
        };
        if !disabled.is_empty() {
            engine.commit(now_ms, &[], disabled);
        }
        Ok(engine)
    }

    /// Runs the migrations that a start on trial held back. The store stays usable when they fail.
    pub fn run_held_steps(&mut self) -> Result<(), StoreError> {
        self.store.run_held_steps()
    }

    /// Evaluates the rules, hands `points` to the store's ring and commits the tick's events in one transaction, runs the
    /// rollup on the first tick of each minute, and returns the snapshot to publish. The rollup is the minute's write of the
    /// points, so its commit time is added to the tick's, and one over [`SLOW_COMMIT`] counts as a slow commit. A failed
    /// commit still returns a snapshot, marked with the error.
    pub fn tick(&mut self, inputs: &Inputs, points: Vec<Point>, now_ms: u64) -> AlertSnapshot {
        let events = self.eval.step(&self.rules, inputs, now_ms);
        let (mut failed, mut commit_ms) = self.commit(now_ms, &points, events);
        if now_ms / 60_000 != self.rolled_minute {
            self.rolled_minute = now_ms / 60_000;
            match self.store.rollup(now_ms) {
                Ok(report) => {
                    commit_ms = commit_ms.saturating_add(report.commit_ms);
                    if Duration::from_millis(report.commit_ms) > SLOW_COMMIT {
                        self.record_slow(now_ms);
                    }
                }
                Err(error) => {
                    self.record_failure(now_ms);
                    failed.get_or_insert(error);
                }
            }
        }
        let store_error = failed.map(|error| self.store_error_mark(&error, now_ms));
        AlertSnapshot {
            at: now_ms,
            sample_at: None,
            watch_at: None,
            points,
            firing: self.firing(),
            unknown: self.eval.unknown(),
            disabled: self.rules.disabled(),
            store_error,
            store_reset: self.store_reset,
            store_write_failures: self.store_write_failures,
            store_slow_commits: self.store_slow_commits,
            commit_ms: Some(commit_ms),
        }
    }

    /// Commits `points` and `events` with the queued events, oldest first, in one transaction. A failed commit queues the whole
    /// batch. A commit that succeeds but takes over [`SLOW_COMMIT`] keeps its events, which are never queued again, and counts
    /// as a slow commit: it is a write that worked. Returns the error of a failed commit, and the commit's time in milliseconds.
    fn commit(
        &mut self,
        now_ms: u64,
        points: &[Point],
        events: Vec<AlertEvent>,
    ) -> (Option<StoreError>, u64) {
        let mut batch: Vec<AlertEvent> = self.queue.drain(..).collect();
        batch.extend(events);
        self.dropped += prune_orphans(&mut batch);
        let (result, elapsed) = self.store.timed_commit_tick(now_ms, points, &batch);
        let commit_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        match result {
            Ok(seqs) => {
                self.eval.committed(&batch, &seqs);
                self.record_success(now_ms);
                if elapsed > SLOW_COMMIT {
                    self.record_slow(now_ms);
                } else {
                    self.record_in_time(now_ms);
                }
                (None, commit_ms)
            }
            Err(error) => {
                let excess = batch.len().saturating_sub(QUEUE_LIMIT);
                batch.drain(..excess);
                self.dropped += u64::try_from(excess).unwrap_or(u64::MAX);
                self.dropped += prune_orphans(&mut batch);
                self.queue = batch.into();
                self.record_failure(now_ms);
                // A commit that failed was not in time either: `store-commit-slow`, where it fires, starts its wait again.
                if let Some(slow) = self.commit_slow.as_mut() {
                    slow.ok_since = None;
                }
                (Some(error), commit_ms)
            }
        }
    }

    /// A commit worked, slow or not. After [`WRITE_FAILED_CLEAR_MS`] of such commits, `store-write-failed` clears.
    fn record_success(&mut self, now_ms: u64) {
        let Some(failed) = self.write_failed.as_mut() else {
            return;
        };
        let since = *failed.ok_since.get_or_insert(now_ms);
        if now_ms.saturating_sub(since) >= WRITE_FAILED_CLEAR_MS {
            self.write_failed = None;
        }
    }

    /// A write failed: the store refused a commit or a rollup. `store-write-failed` fires at once, and its clock starts again.
    fn record_failure(&mut self, now_ms: u64) {
        self.store_write_failures += 1;
        let failed = self.write_failed.get_or_insert(StoreAlert {
            started_at: now_ms,
            ok_since: None,
        });
        failed.ok_since = None;
    }

    /// A commit worked and took over [`SLOW_COMMIT`]. `store-commit-slow` fires at once, and its clock starts again.
    fn record_slow(&mut self, now_ms: u64) {
        self.store_slow_commits += 1;
        let slow = self.commit_slow.get_or_insert(StoreAlert {
            started_at: now_ms,
            ok_since: None,
        });
        slow.ok_since = None;
    }

    /// A commit worked in time. After [`COMMIT_SLOW_CLEAR_MS`] of such commits, `store-commit-slow` clears.
    fn record_in_time(&mut self, now_ms: u64) {
        let Some(slow) = self.commit_slow.as_mut() else {
            return;
        };
        let since = *slow.ok_since.get_or_insert(now_ms);
        if now_ms.saturating_sub(since) >= COMMIT_SLOW_CLEAR_MS {
            self.commit_slow = None;
        }
    }

    fn store_error_mark(&self, error: &StoreError, now_ms: u64) -> StoreErrorMark {
        let message = if self.dropped == 0 {
            error.to_string()
        } else {
            format!("{error}; {} alert events dropped", self.dropped)
        };
        StoreErrorMark {
            at: now_ms,
            message,
        }
    }

    /// The firing alerts of the evaluator, and the two in-memory alerts about the store while they fire: `store-write-failed`,
    /// critical, and `store-commit-slow`, a warning.
    fn firing(&self) -> Vec<FiringAlert> {
        let mut firing = self.eval.firing();
        let store_alerts = [
            (&self.write_failed, STORE_WRITE_FAILED, "critical"),
            (&self.commit_slow, STORE_COMMIT_SLOW, "warning"),
        ];
        let mut added = false;
        for (alert, rule, severity) in store_alerts {
            let Some(alert) = alert else {
                continue;
            };
            added = true;
            firing.push(FiringAlert {
                event: AlertEvent {
                    seq: None,
                    alert_id: None,
                    rule: rule.to_string(),
                    severity: severity.to_string(),
                    state: EventState::Firing,
                    labels: BTreeMap::new(),
                    value: None,
                    threshold: None,
                    started_at: alert.started_at,
                    resolved_at: None,
                    reason: None,
                    at: alert.started_at,
                },
                unknown: false,
            });
        }
        if added {
            firing.sort_by_key(|alert| alert.event.started_at);
        }
        firing
    }
}

/// Drops each resolve that no firing in `batch` can link to, and returns how many it dropped. A resolve with an `alert_id` links
/// to a committed firing. One without takes the newest firing of its rule and labels earlier in the batch. A firing dropped from
/// the queue leaves its resolve with nothing to link to, and the store would refuse the whole batch for it.
fn prune_orphans(batch: &mut Vec<AlertEvent>) -> u64 {
    let mut open: BTreeSet<(String, Labels)> = BTreeSet::new();
    let before = batch.len();
    batch.retain(|event| match (event.state, event.alert_id) {
        (_, Some(_)) => true,
        (EventState::Firing, None) => {
            open.insert((event.rule.clone(), event.labels.clone()));
            true
        }
        (EventState::Resolved, None) => open.remove(&(event.rule.clone(), event.labels.clone())),
    });
    u64::try_from(before - batch.len()).unwrap_or(u64::MAX)
}
