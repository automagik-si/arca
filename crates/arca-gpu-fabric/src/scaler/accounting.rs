use super::*;
use crate::budget::{Charge, Time};
use chrono::{Datelike, TimeDelta};

// When the current week and the current day began.
fn boundaries(now: Time) -> [Time; 2] {
    let midnight = now.date_naive().and_time(chrono::NaiveTime::MIN).and_utc();
    let monday = midnight - TimeDelta::days(now.weekday().num_days_from_monday().into());
    [monday, midnight]
}

impl State {
    fn record(
        &mut self,
        idx: usize,
        event: &str,
        at: Time,
        charge: Charge,
        window: Option<&str>,
        saved: Option<f64>,
    ) -> Option<u64> {
        let r = &self.rentals[idx];
        let m = &r.meter;
        let t = &self.budget.totals;
        // Count only spend whose rental clock is already on record. A crash between
        // two slots' receipts then replays the second charge once, not twice.
        let unitemized = self
            .rentals
            .iter()
            .fold(0_u64, |sum, r| sum.saturating_add(r.pending.total()));
        let itemized = |spent: u64| match spent {
            u64::MAX => spent,
            _ => spent.saturating_sub(unitemized),
        };
        // Accounting belongs to the stable configured slot even across redeploys.
        let id = if saved.is_some() {
            &r.receipt_id
        } else {
            &r.slot_id
        };
        let mut receipt = json!({
            "event": event,
            "provider": r.kind.name(),
            "instance_id": id,
            "slot_id": r.slot_id,
            "saved_dph_usd": saved.unwrap_or_default(),
            "consecutive_failures": r.failures,
            "generation": self.generation,
            "billable": r.billable,
            "timestamp_utc": at.to_rfc3339(),
            "lease_started_utc": m.lease.map(|t| t.to_rfc3339()),
            "stopped_since_utc": m.stopped.map(|t| t.to_rfc3339()),
            "accounted_utc": m.through.map(|t| t.to_rfc3339()),
            "unconfirmed_start": m.unconfirmed_start,
            "compute_remainder": m.compute_remainder,
            "storage_remainder": m.storage_remainder,
            "compute_micros": charge.compute,
            "storage_micros": charge.storage,
            "transfer_micros": charge.transfer,
            "daily_total_micros": itemized(t.daily.spent),
            "weekly_total_micros": itemized(t.weekly.spent),
            "run_total_micros": itemized(t.run.spent)
        });
        if r.kind == Kind::Verda {
            m.created.describe(&mut receipt);
            receipt["machines"] = json!(m.machines);
            receipt["rate_micros"] = json!(m.rate_micros);
            receipt["creates"] = json!(m.creates);
            receipt["alert"] = json!(r.alert);
        }
        if let Some(name) = window {
            receipt["window"] = json!(name);
        }
        let place = self.publish(receipt);
        let r = &mut self.rentals[idx];
        r.recorded_unconfirmed = r.meter.unconfirmed_start;
        if let Some(create) = r.meter.created.create.as_mut().filter(|c| c.id.is_some()) {
            create.saved = create.saved.or(place);
        }
        place
    }

    pub(super) fn publish(&mut self, receipt: Value) -> Option<u64> {
        let place = self.journal.enqueue(&receipt);
        self.recent.push(receipt);
        place
    }

    /// Record a lifecycle event. Returns its place in the journal queue.
    pub(super) fn event(&mut self, idx: usize, event: &str, saved: Option<f64>) -> Option<u64> {
        self.flush(self.budget.now);
        self.record(idx, event, self.budget.now, Charge::default(), None, saved)
    }

    // Itemize the spend accrued since the previous receipt. Accounting stays exact
    // between flushes: a restart resumes billing from the last persisted anchor.
    pub(super) fn flush(&mut self, at: Time) {
        for idx in 0..self.rentals.len() {
            let pending = std::mem::take(&mut self.rentals[idx].pending);
            if pending.total() > 0 {
                self.record(idx, "spend_tick", at, pending, None, None);
            }
        }
    }

    // Persist a confirmed start at once, even if its charge still rounds to zero.
    // A restart would otherwise distrust stopped reads and delete a stopped rental.
    pub(super) fn record_confirmation(&mut self, idx: usize) {
        let r = &mut self.rentals[idx];
        if r.recorded_unconfirmed && !r.meter.unconfirmed_start {
            let pending = std::mem::take(&mut r.pending);
            self.record(idx, "spend_tick", self.budget.now, pending, None, None);
        }
    }

    // Receipts dropped during a stall may have held the only copy of a rental clock.
    pub(super) fn resync(&mut self) {
        if !self.journal.recovered_from_loss() {
            return;
        }
        for idx in 0..self.rentals.len() {
            if self.rentals[idx].paid {
                let pending = std::mem::take(&mut self.rentals[idx].pending);
                self.record(idx, "spend_tick", self.budget.now, pending, None, None);
            }
        }
    }

    pub(super) fn clock(&self) -> Time {
        self.started_utc + TimeDelta::seconds(self.started.elapsed().as_secs() as i64)
    }

    // A monotonic clock drives both elapsed billing and TTLs. UTC anchors are
    // persisted so downtime counts, even when the service restarts mid-lease.
    pub(super) fn account(&mut self) {
        let now = self.clock();
        self.budget.advance(now);
        let [monday, midnight] = boundaries(now);
        // Only the current day, week and run need separate subtotals. This
        // bounds replay work even after a long outage.
        for until in [monday, midnight, now] {
            let boundary = until == midnight || until == monday;
            let at = if boundary {
                until - TimeDelta::seconds(1)
            } else {
                until
            };
            let mut crossed = false;
            for idx in 0..self.rentals.len() {
                let r = &mut self.rentals[idx];
                if r.paid && r.meter.through.is_some_and(|through| through < until) {
                    crossed = true;
                    let charge = r.meter.accrue(until, r.compute, r.storage);
                    r.pending.add(charge);
                    self.budget.add(at, charge);
                }
                if boundary || !self.rentals[idx].paid {
                    continue;
                }
                for window in self.budget.warnings() {
                    self.flush(now);
                    self.record(
                        idx,
                        "budget_warning_80pct",
                        now,
                        Charge::default(),
                        Some(window),
                        None,
                    );
                }
            }
            if boundary && crossed {
                self.flush(at);
            }
        }
        self.resync();
    }

    /// Charge machines that were missing and came back for the time without them. The lease may
    /// have charged other machines during that time, so this leaves their accounting alone.
    /// From now on the lease counts `machines`. Without a lease, one opens at `start`.
    pub(super) fn backfill(
        &mut self,
        idx: usize,
        returned: &[Option<usize>],
        machines: u64,
        start: Time,
    ) {
        let now = self.budget.now;
        // Itemize earlier spend while the record still shows the machines as missing.
        self.flush(now);
        let r = &mut self.rentals[idx];
        if r.meter.lease.is_none() {
            // Without a lease, a restart would start a new run and drop this charge from it.
            r.meter.lease = Some(start);
            r.meter.machines = 0;
            r.reported = None;
        }
        // Whatever the lease counts is charged until now.
        r.meter.through = Some(now);
        let second = TimeDelta::seconds(1);
        let ends = boundaries(now).map(|end| (end, end - second));
        for (until, at) in ends.into_iter().chain([(now, now)]) {
            let r = &mut self.rentals[idx];
            let mut charge = Charge::default();
            for &machine in returned {
                let Some(unbilled) = r.meter.created.unbilled(machine) else {
                    continue;
                };
                let Some(since) = unbilled.filter(|since| *since < until || until == now) else {
                    continue;
                };
                // Every receipt holds a charge together with the time that is still to charge,
                // so a restart in between neither repeats nor loses any of it.
                *unbilled = (until < now).then_some(until);
                charge.add(r.meter.backfill(since, until, r.compute));
            }
            if until == now {
                // The lease counts a machine only once its record no longer shows a gap.
                r.meter.machines = machines;
            }
            r.pending.add(charge);
            self.budget.add(at, charge);
            if until < now {
                self.flush(at);
            }
        }
    }

    pub(super) fn observe(&mut self, idx: usize, status: ProviderStatus) {
        let r = &self.rentals[idx];
        if !r.paid {
            return;
        }
        let now = self.budget.now;
        let m = &r.meter;
        let (event, lease, stopped) = match status {
            // Preserve either clock on ambiguity. Without one, assume paid compute.
            ProviderStatus::Unknown if m.lease.is_some() || m.stopped.is_some() => return,
            ProviderStatus::Deleted => {
                if m.lease.is_none() && m.stopped.is_none() {
                    return;
                }
                ("rental_deleted", None, None)
            }
            ProviderStatus::Stopped | ProviderStatus::Exited if r.kind != Kind::Verda => {
                if m.stopped.is_some() || (r.kind == Kind::CloudRun && m.lease.is_none()) {
                    return;
                }
                let stopped = (r.kind != Kind::CloudRun).then_some(now);
                ("rental_stopped", None, stopped)
            }
            _ => {
                if m.lease.is_some() {
                    return;
                }
                ("lease_started", Some(now), None)
            }
        };
        // Itemize earlier spend under the clocks that produced it.
        self.flush(now);
        let r = &mut self.rentals[idx];
        r.meter.lease = lease;
        r.meter.stopped = stopped;
        r.meter.through = Some(now);
        r.reported = None;
        self.event(idx, event, None);
    }

    pub(super) fn blocked(&self, idx: usize) -> bool {
        self.rentals[idx].paid && (self.budget.blocked() || self.journal.unavailable())
    }

    pub(super) fn block_wake(&mut self, idx: usize) -> bool {
        if !self.blocked(idx) {
            self.rentals[idx].blocked_at = None;
            return false;
        }
        let now = self.budget.now;
        if self.rentals[idx]
            .blocked_at
            .is_none_or(|t| (now - t).num_seconds() >= 60)
        {
            self.rentals[idx].blocked_at = Some(now);
            self.event(idx, "budget_blocked", None);
        }
        true
    }

    pub(super) fn enforce(&mut self, idx: usize, slot: &Slot, p: &crate::config::Policy) {
        let r = &self.rentals[idx];
        if !r.paid || matches!(r.phase,Phase::Stopping(reason) if reason.destroy()) {
            return;
        }
        // Without an exact ID on record, a Verda slot may delete nothing.
        if r.kind == Kind::Verda && r.meter.created.id().is_none() {
            return;
        }
        let expired = |start: Time, ttl: u64| {
            u64::try_from((self.budget.now - start).num_seconds()).is_ok_and(|age| age >= ttl)
        };
        let reason = if let Phase::Terminating(reason, _) = r.phase {
            // A window rollover cannot cancel a drain already in progress.
            reason
        } else if let Some(start) = r.meter.lease {
            if expired(start, slot.lease_ttl(p)) {
                Stop::LeaseExpired
            } else if self.budget.blocked() {
                Stop::BudgetExhausted
            } else {
                self.rentals[idx].reported = None;
                return;
            }
        } else if !slot.pinned
            && r.meter
                .stopped
                .is_some_and(|t| expired(t, slot.disk_ttl(p)))
        {
            Stop::StoppedDisk
        } else {
            return;
        };
        let alert = match reason {
            Stop::BudgetExhausted if slot.pinned => Some("budget_exhausted_pinned_alert"),
            Stop::BudgetExhausted if p.dry_run => Some("budget_exhausted_dry_run"),
            Stop::LeaseExpired if p.dry_run => Some("lease_expired_dry_run"),
            Stop::StoppedDisk if p.dry_run => Some("stopped_disk_destroy_dry_run"),
            _ => None,
        };
        if let Some(event) = alert {
            if r.reported != Some(reason) {
                self.rentals[idx].reported = Some(reason);
                self.event(idx, event, None);
            }
            return;
        }
        if !matches!(self.rentals[idx].phase, Phase::Terminating(..)) {
            self.flush(self.budget.now);
        }
        let r = &mut self.rentals[idx];
        // Forced drains cannot be cancelled by new demand. Give existing
        // streams at most the configured grace period before hard deletion.
        let since = match r.phase {
            Phase::Terminating(_, since) => since,
            _ => Instant::now(),
        };
        r.phase =
            if r.active_streams == 0 || since.elapsed() >= Duration::from_secs(p.drain_grace_s) {
                Phase::Stopping(reason)
            } else {
                Phase::Terminating(reason, since)
            };
    }
}
