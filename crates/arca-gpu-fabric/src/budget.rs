//! Integer USD micros. Keep sub-micro remainders across ticks and restarts.
use crate::{Result, config::Policy};
use chrono::{DateTime, Datelike, Utc};
use serde_json::{Value, json};

pub(crate) type Time = DateTime<Utc>;

pub(crate) fn timestamp(value: &Value) -> Option<Time> {
    Some(DateTime::parse_from_rfc3339(value.as_str()?).ok()?.to_utc())
}

#[derive(Default)]
pub(crate) struct Meter {
    pub lease: Option<Time>,
    pub stopped: Option<Time>,
    pub through: Option<Time>,
    pub compute_remainder: u64,
    pub storage_remainder: u64,
}

impl Meter {
    pub fn restore(&mut self, v: &Value) {
        if v.get("lease_started_utc").is_some() || v.get("stopped_since_utc").is_some() {
            self.lease = timestamp(&v["lease_started_utc"]);
            self.stopped = timestamp(&v["stopped_since_utc"]);
            self.through =
                timestamp(&v["accounted_utc"]).or_else(|| timestamp(&v["timestamp_utc"]));
            self.compute_remainder = v["compute_remainder"].as_u64().unwrap_or_default();
            self.storage_remainder = v["storage_remainder"].as_u64().unwrap_or_default();
        }
    }

    pub fn accrue(&mut self, until: Time, compute: u64, storage: u64) -> Charge {
        let Some(from) = self.through else {
            return Charge::default();
        };
        let seconds = (until - from).num_seconds();
        if seconds <= 0 {
            return Charge::default();
        }
        self.through = Some(until);
        let prorate = |rate: u64, carry: &mut u64| {
            // u64 * positive i64 + u64 always fits u128.
            let numerator = u128::from(rate) * seconds as u128 + u128::from(*carry);
            *carry = (numerator % 3600) as u64;
            u64::try_from(numerator / 3600).unwrap_or(u64::MAX)
        };
        Charge {
            compute: if self.lease.is_some() {
                prorate(compute, &mut self.compute_remainder)
            } else {
                0
            },
            storage: if self.stopped.is_some() {
                prorate(storage, &mut self.storage_remainder)
            } else {
                0
            },
            transfer: 0,
        }
    }
}

#[derive(Default, Clone, Copy)]
pub(crate) struct Charge {
    pub compute: u64,
    pub storage: u64,
    pub transfer: u64,
}

impl Charge {
    pub fn total(self) -> u64 {
        self.compute
            .saturating_add(self.storage)
            .saturating_add(self.transfer)
    }
}

#[derive(Default)]
pub(crate) struct Window {
    pub spent: u64,
    warned: bool,
}

impl Window {
    fn add(&mut self, amount: u64) {
        // Overflow is exhaustion, never wrap back into available credit.
        self.spent = self.spent.saturating_add(amount);
    }
    fn warn(&mut self, cap: u64) -> bool {
        if !self.warned && cap > 0 && u128::from(self.spent) * 5 >= u128::from(cap) * 4 {
            self.warned = true;
            true
        } else {
            false
        }
    }
}

#[derive(Default)]
pub(crate) struct Totals {
    pub daily: Window,
    pub weekly: Window,
    pub run: Window,
}

impl Totals {
    pub fn restore(&mut self, v: &Value, now: Time) {
        let Some(at) = timestamp(&v["timestamp_utc"]) else {
            return;
        };
        let amount = |field: &str| v.get(field).map_or(0, |n| n.as_u64().unwrap_or(u64::MAX));
        let charge = Charge {
            compute: amount("compute_micros"),
            storage: amount("storage_micros"),
            transfer: amount("transfer_micros"),
        };
        let warning = v["event"] == "budget_warning_80pct";
        let restore = |w: &mut Window, name: &str, field: &str| {
            w.add(charge.total());
            w.spent = w.spent.max(amount(field));
            w.warned |= warning && v["window"] == name;
        };
        if at.date_naive() == now.date_naive() {
            restore(&mut self.daily, "daily", "daily_total_micros");
        }
        if at.iso_week() == now.iso_week() {
            restore(&mut self.weekly, "weekly", "weekly_total_micros");
        }
        if let Some(total) = v["run_total_micros"].as_u64() {
            if total < self.run.spent {
                self.run.warned = false;
            }
            self.run.spent = total;
        } else {
            self.run.add(charge.total());
        }
        self.run.warned |= warning && v["window"] == "run";
    }
}

pub(crate) struct Budget {
    pub totals: Totals,
    pub now: Time,
    daily: u64,
    weekly: u64,
    run: Option<u64>,
}

impl Budget {
    pub fn new(p: &Policy, totals: Totals, now: Time) -> Result<Self> {
        Ok(Self {
            totals,
            now,
            daily: p.daily_budget_micros()?,
            weekly: p.weekly_budget_micros()?,
            run: p.per_run_budget_micros()?,
        })
    }

    pub fn advance(&mut self, now: Time) {
        if now.date_naive() != self.now.date_naive() {
            self.totals.daily = Window::default();
        }
        if now.iso_week() != self.now.iso_week() {
            self.totals.weekly = Window::default();
        }
        self.now = now;
    }

    pub fn add(&mut self, at: Time, charge: Charge) {
        if at.date_naive() == self.now.date_naive() {
            self.totals.daily.add(charge.total());
        }
        if at.iso_week() == self.now.iso_week() {
            self.totals.weekly.add(charge.total());
        }
        self.totals.run.add(charge.total());
    }

    pub fn warnings(&mut self) -> impl Iterator<Item = &'static str> + use<> {
        [
            self.totals.daily.warn(self.daily).then_some("daily"),
            self.totals.weekly.warn(self.weekly).then_some("weekly"),
            self.run
                .is_some_and(|cap| self.totals.run.warn(cap))
                .then_some("run"),
        ]
        .into_iter()
        .flatten()
    }

    pub fn blocked(&self) -> bool {
        self.totals.daily.spent >= self.daily
            || self.totals.weekly.spent >= self.weekly
            || self.run.is_some_and(|cap| self.totals.run.spent >= cap)
    }

    pub fn status(&self, unavailable: bool) -> Value {
        json!({"daily_budget_micros":self.daily,"daily_spent_micros":self.totals.daily.spent,
            "weekly_budget_micros":self.weekly,"weekly_spent_micros":self.totals.weekly.spent,
            "per_run_budget_micros":self.run,"run_spent_micros":self.totals.run.spent,
            "blocked":unavailable || self.blocked()})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fractional_ticks_carry_and_overflow_exhausts_credit() {
        let start = Utc::now();
        let mut meter = Meter {
            lease: Some(start),
            through: Some(start),
            ..Default::default()
        };
        let mut total = 0;
        for s in 1..=3600 {
            total += meter
                .accrue(start + chrono::TimeDelta::seconds(s), 17, 0)
                .compute;
        }
        assert_eq!(total, 17);
        let mut budget = Budget::new(
            &Policy {
                daily_budget_usd: 1.0,
                ..Default::default()
            },
            Totals::default(),
            start,
        )
        .unwrap();
        budget.add(
            start,
            Charge {
                compute: u64::MAX,
                storage: 1,
                transfer: 1,
            },
        );
        budget.add(
            start,
            Charge {
                compute: 1,
                ..Default::default()
            },
        );
        assert_eq!(budget.totals.daily.spent, u64::MAX);
        assert!(budget.blocked());
    }
}
