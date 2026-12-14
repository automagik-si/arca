use super::*;
use crate::budget::{Charge, Time};
use chrono::{Datelike, TimeDelta};

impl State {
    fn record(
        &mut self,
        idx: usize,
        event: &str,
        at: Time,
        charge: Charge,
        window: Option<&str>,
        saved: Option<f64>,
    ) {
        let r = &self.rentals[idx];
        let m = &r.meter;
        let t = &self.budget.totals;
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
            "compute_remainder": m.compute_remainder,
            "storage_remainder": m.storage_remainder,
            "compute_micros": charge.compute,
            "storage_micros": charge.storage,
            "transfer_micros": charge.transfer,
            "daily_total_micros": t.daily.spent,
            "weekly_total_micros": t.weekly.spent,
            "run_total_micros": t.run.spent
        });
        if let Some(name) = window {
            receipt["window"] = json!(name);
        }
        self.journal.enqueue(receipt.clone());
        if self.recent.len() == crate::journal::RECENT_LIMIT {
            self.recent.pop_front();
        }
        self.recent.push_back(receipt);
    }

    pub(super) fn event(&mut self, idx: usize, event: &str, saved: Option<f64>) {
        self.record(idx, event, self.budget.now, Charge::default(), None, saved);
    }

    // A monotonic clock drives both elapsed billing and TTLs. UTC anchors are
    // persisted so downtime counts, even when the service restarts mid-lease.
    pub(super) fn account(&mut self) {
        let now = self.started_utc + TimeDelta::seconds(self.started.elapsed().as_secs() as i64);
        self.budget.advance(now);
        let midnight = now.date_naive().and_time(chrono::NaiveTime::MIN).and_utc();
        let monday = midnight - TimeDelta::days(now.weekday().num_days_from_monday().into());
        for idx in 0..self.rentals.len() {
            // Only the current day, week and run need separate subtotals. This
            // bounds replay work even after a long outage.
            for until in [monday, midnight, now] {
                let r = &mut self.rentals[idx];
                if !r.paid || r.meter.through.is_none_or(|at| at >= until) {
                    continue;
                }
                let charge = r.meter.accrue(until, r.compute, r.storage);
                if charge.total() == 0 {
                    continue;
                }
                let at = if until == midnight || until == monday {
                    until - TimeDelta::seconds(1)
                } else {
                    until
                };
                self.budget.add(at, charge);
                self.record(idx, "spend_tick", at, charge, None, None);
            }
            if self.rentals[idx].paid {
                for window in self.budget.warnings() {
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
        }
    }

    pub(super) fn observe(&mut self, idx: usize, status: ProviderStatus) {
        let r = &mut self.rentals[idx];
        if !r.paid {
            return;
        }
        let now = self.budget.now;
        let m = &mut r.meter;
        let event = match status {
            // Preserve either clock on ambiguity. Without one, assume paid compute.
            ProviderStatus::Unknown if m.lease.is_some() || m.stopped.is_some() => return,
            ProviderStatus::Deleted => {
                if m.lease.is_none() && m.stopped.is_none() {
                    return;
                }
                m.lease = None;
                m.stopped = None;
                "rental_deleted"
            }
            ProviderStatus::Stopped | ProviderStatus::Exited if r.kind != Kind::Verda => {
                if m.stopped.is_some() || (r.kind == Kind::CloudRun && m.lease.is_none()) {
                    return;
                }
                m.lease = None;
                m.stopped = (r.kind != Kind::CloudRun).then_some(now);
                "rental_stopped"
            }
            _ => {
                if m.lease.is_some() {
                    return;
                }
                m.lease = Some(now);
                m.stopped = None;
                "lease_started"
            }
        };
        m.through = Some(now);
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
