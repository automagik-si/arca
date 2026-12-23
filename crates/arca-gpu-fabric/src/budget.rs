//! Integer USD micros. Keep sub-micro remainders across ticks and restarts.
use crate::{
    Result,
    config::{Kind, Policy, instance_id_valid},
};
use chrono::{DateTime, Datelike, Utc};
use serde_json::{Value, json};
use tokio::time::Instant;

pub(crate) type Time = DateTime<Utc>;

// A wall clock that stepped backwards must not make a persisted age negative.
fn timestamp(v: &Value, field: &str, now: Time) -> Result<Option<Time>> {
    match &v[field] {
        Value::Null => Ok(None),
        value => value
            .as_str()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|at| Some(at.to_utc().min(now)))
            .ok_or("invalid journal timestamp"),
    }
}

// Only the gateway writes this rate. A wrong one would misprice the time of an outage.
fn journal_rate(v: &Value) -> Result<Option<u64>> {
    match &v["rate_micros"] {
        Value::Null => Ok(None),
        rate => rate
            .as_u64()
            .filter(|rate| *rate > 0)
            .map(Some)
            .ok_or("invalid journal rate"),
    }
}

/// The one create that a Verda slot has on record, and the exact machine that it made. It
/// is on record before Verda receives it, so that nothing can rent a second machine for it.
#[derive(Clone)]
pub(crate) struct Create {
    /// Never zero, and never used twice. The description of the machine repeats it.
    pub generation: u64,
    pub started: Time,
    /// The demand behind it.
    pub demanded: Time,
    /// The machine that Verda named in its answer to this create. None without an answer.
    pub id: Option<String>,
    /// Where the journal queue holds the first receipt with that ID.
    pub saved: Option<u64>,
    /// A machine that an earlier version recorded without proof that the slot created it.
    /// It counts as spend. The gateway neither uses nor deletes it.
    pub doubtful: Option<String>,
    /// Since when Verda no longer lists the machine, without any proof that it ended.
    pub unseen: Option<Time>,
}

// Receipts of earlier versions can hold a placeholder instead of an ID.
fn machine_id(v: &Value) -> Option<String> {
    let id = v.as_str()?;
    instance_id_valid(Kind::Verda, id).then(|| id.to_owned())
}

impl Create {
    fn restore(v: &Value, receipt: &Value, now: Time) -> Result<Option<Self>> {
        if v.is_null() {
            return Ok(None);
        }
        // Deleting a machine that kept its disk would lose that disk.
        if v["disk_mode"] == "keep" {
            return Err("a Verda machine in the journal kept its disk");
        }
        let invalid = "invalid Verda create in journal";
        let mut started = timestamp(v, "started_utc", now)?;
        let mut generation = v["generation"].as_u64();
        let (mut id, mut doubtful) = (machine_id(&v["id"]), machine_id(&v["doubtful"]));
        // Earlier versions wrote these fields. They could take a machine over by its
        // description, and they recorded less about it.
        if ["disk_mode", "before"].iter().any(|f| v.get(f).is_some()) {
            doubtful = id.take();
            started = started
                .or(timestamp(receipt, "lease_started_utc", now)?)
                .or(timestamp(receipt, "timestamp_utc", now)?);
            generation = generation.or(receipt["generation"].as_u64());
            generation = Some(generation.unwrap_or_default().max(1));
        }
        let started = started.ok_or(invalid)?;
        Ok(Some(Self {
            generation: generation.filter(|g| *g > 0).ok_or(invalid)?,
            started,
            demanded: timestamp(v, "demanded_utc", now)?.unwrap_or(started),
            saved: id.is_some().then_some(0),
            id,
            doubtful,
            unseen: timestamp(v, "unseen_since_utc", now)?,
        }))
    }

    fn describe(&self) -> Value {
        json!({"generation":self.generation,"started_utc":self.started.to_rfc3339(),
            "demanded_utc":self.demanded.to_rfc3339(),"id":self.id,"doubtful":self.doubtful,
            "unseen_since_utc":self.unseen.map(|t| t.to_rfc3339())})
    }
}

/// How many earlier machines a slot remembers.
pub(crate) const FORMERS: usize = 4;

/// An earlier machine that Verda named in its answer to a create of this slot. It left the
/// list without proof that it ended, so it may return.
#[derive(Clone)]
pub(crate) struct Former {
    pub id: String,
    /// Since when it is certainly missing: several readings in a row did not list it. Only
    /// then may it give up its place.
    pub unseen: Option<Time>,
    /// Since when nothing charges it. An acknowledged deletion ends the charge before the
    /// machine is certainly missing. If it returns, the charge resumes from here.
    pub unbilled: Option<Time>,
    /// The readings without it so far, and when they began.
    pub absent: Option<(Instant, u32)>,
    pub delete_sent: Option<Instant>,
    /// Whether Verda acknowledged that deletion.
    pub delete_acked: bool,
}

impl Former {
    fn new(id: String, unseen: Option<Time>, unbilled: Option<Time>) -> Self {
        Self {
            id,
            unseen,
            unbilled,
            absent: None,
            delete_sent: None,
            delete_acked: false,
        }
    }
    // Earlier drafts did not record when the charge ended. `idle` is the time of the receipt
    // if it charged no earlier machine.
    fn restore(v: &Value, idle: Option<Time>, now: Time) -> Result<Self> {
        let id = machine_id(&v["id"]).ok_or("invalid earlier Verda machine in journal")?;
        let unseen = timestamp(v, "unseen_since_utc", now)?;
        let unbilled = match v.get("unbilled_since_utc") {
            Some(_) => timestamp(v, "unbilled_since_utc", now)?,
            None => unseen.or(idle),
        };
        Ok(Self::new(id, unseen, unbilled))
    }
}

/// The machines that a Verda slot created. It deletes only their exact IDs.
#[derive(Clone, Default)]
pub(crate) struct Created {
    pub create: Option<Create>,
    /// Earlier machines, the oldest first.
    pub formers: Vec<Former>,
    /// An earlier machine from a journal that does not prove that the slot created it. It
    /// counts as spend while Verda lists it. The gateway neither uses nor deletes it.
    pub quarantined: Option<String>,
}

impl Created {
    /// The exact ID of the machine on record.
    pub fn id(&self) -> Option<&str> {
        self.create.as_ref()?.id.as_deref()
    }
    fn restore(v: &Value, now: Time) -> Result<Self> {
        let pending = Create::restore(&v["pending_create"], v, now)?;
        let machine = Create::restore(&v["machine"], v, now)?;
        let create = machine.or(pending);
        let own = u64::from(create.as_ref().is_some_and(|c| c.unseen.is_none()));
        let charged = !v["lease_started_utc"].is_null()
            && v["machines"].as_u64().unwrap_or_default().max(1) > own;
        let idle = if charged {
            None
        } else {
            timestamp(v, "timestamp_utc", now)?
        };
        let formers = match &v["former_machines"] {
            Value::Null => vec![],
            list => {
                let list = list.as_array().ok_or("invalid journal record")?;
                let formers = list.iter().map(|f| Former::restore(f, idle, now));
                formers.collect::<Result<_>>()?
            }
        };
        // Earlier drafts wrote `former_machine`, and could fill it from a description.
        let quarantined = ["quarantined_machine", "former_machine"]
            .iter()
            .find_map(|field| machine_id(&v[field]));
        Ok(Self {
            create,
            formers,
            quarantined,
        })
    }
    /// Since when nothing charges the current or this earlier machine.
    pub fn unbilled(&mut self, former: Option<usize>) -> Option<&mut Option<Time>> {
        match former {
            Some(n) => self.formers.get_mut(n).map(|f| &mut f.unbilled),
            None => self.create.as_mut().map(|c| &mut c.unseen),
        }
    }
    pub fn former(&mut self, id: &str) -> Option<&mut Former> {
        self.formers.iter_mut().find(|f| f.id == id)
    }
    /// Remember a machine that may return. Its charge ended when it was certainly missing,
    /// or ends now.
    pub fn remember(&mut self, id: String, unseen: Option<Time>, now: Time) {
        self.formers.retain(|f| f.id != id);
        self.formers
            .push(Former::new(id, unseen, unseen.or(Some(now))));
    }
    /// The earlier machines that may still run, so that each counts and blocks the slot.
    pub fn held(&self) -> u64 {
        let held = self.formers.iter().filter(|f| f.unbilled.is_none());
        held.count() as u64
    }
    /// Whether there are machines on record, but nothing charges any of them.
    fn all_missing(&self) -> bool {
        let own = self.create.iter().map(|c| c.unseen);
        let mut since = own
            .chain(self.formers.iter().map(|f| f.unbilled))
            .peekable();
        since.peek().is_some() && since.all(|t| t.is_some())
    }
    /// Keep a place for the next machine. Only a machine that is certainly missing gives
    /// up its own. See `crowded`.
    pub fn make_room(&mut self) {
        while self.formers.len() >= FORMERS
            && let Some(oldest) = self.formers.iter().position(|f| f.unseen.is_some())
        {
            self.formers.remove(oldest);
        }
    }
    /// Whether the slot runs no machine and could not remember the next one.
    pub fn crowded(&self) -> bool {
        let open = self.formers.iter().filter(|f| f.unseen.is_none()).count();
        self.create.as_ref().is_none_or(|c| c.unseen.is_some())
            && open + usize::from(self.create.is_some()) >= FORMERS
    }
    pub fn describe(&self, receipt: &mut Value) {
        let confirmed = self.id().is_some();
        let create = self.create.as_ref().map(Create::describe);
        receipt["pending_create"] = json!(create.as_ref().filter(|_| !confirmed));
        receipt["machine"] = json!(create.as_ref().filter(|_| confirmed));
        let formers = self.formers.iter().map(|f| {
            json!({"id":f.id,"unseen_since_utc":f.unseen.map(|t| t.to_rfc3339()),
                "unbilled_since_utc":f.unbilled.map(|t| t.to_rfc3339())})
        });
        receipt["former_machines"] = formers.collect();
        receipt["quarantined_machine"] = json!(self.quarantined);
    }
}

#[derive(Default)]
pub(crate) struct Meter {
    pub lease: Option<Time>,
    pub stopped: Option<Time>,
    pub through: Option<Time>,
    pub compute_remainder: u64,
    pub storage_remainder: u64,
    // The provider may have accepted a start that opened this lease without
    // acknowledging it. Persisted so that a restart keeps distrusting stopped reads.
    pub unconfirmed_start: bool,
    /// Paid machines behind this lease. Zero counts as one, once `through` is set.
    pub machines: u64,
    /// The hourly rate of each of these machines at Verda, once a reading listed one. None
    /// means the configured rate.
    pub rate_micros: Option<u64>,
    /// The generation of the latest Verda create, or of a later one that Verda lists.
    pub creates: u64,
    pub created: Created,
}

// Whole micros for this time, with the rest carried over.
fn prorate(rate: u64, seconds: i64, carry: &mut u64) -> u64 {
    let seconds = u64::try_from(seconds).unwrap_or_default();
    // u64 * u64 + u64 always fits u128.
    let numerator = u128::from(rate) * u128::from(seconds) + u128::from(*carry);
    *carry = (numerator % 3600) as u64;
    u64::try_from(numerator / 3600).unwrap_or(u64::MAX)
}

impl Meter {
    pub fn restore(&mut self, v: &Value, now: Time) -> Result<()> {
        let rate = journal_rate(v)?;
        if v.get("lease_started_utc").is_some() || v.get("stopped_since_utc").is_some() {
            self.lease = timestamp(v, "lease_started_utc", now)?;
            self.stopped = timestamp(v, "stopped_since_utc", now)?;
            // Bill from the rental's own start if the receipt lacks a later anchor.
            self.through = timestamp(v, "accounted_utc", now)?
                .or(timestamp(v, "timestamp_utc", now)?)
                .or(self.lease)
                .or(self.stopped);
            self.compute_remainder = v["compute_remainder"].as_u64().unwrap_or_default();
            self.storage_remainder = v["storage_remainder"].as_u64().unwrap_or_default();
            self.unconfirmed_start = v["unconfirmed_start"] == true;
            self.machines = v["machines"].as_u64().unwrap_or_default();
            self.rate_micros = rate;
            self.created = Created::restore(v, now)?;
            if self.lease.is_some() && v["machines"] == 0 && self.created.all_missing() {
                // The last run stopped while it charged a machine that had come back. The
                // record of that machine holds the rest, so the lease charges nothing yet.
                self.through = None;
            }
        }
        // A later create must not reuse the marker of an earlier machine.
        let latest = self.created.create.as_ref().map(|c| c.generation);
        let recorded = ["generation", "creates"].map(|field| v[field].as_u64());
        let seen = recorded.into_iter().chain([latest]).flatten();
        self.creates = seen.fold(self.creates, u64::max);
        Ok(())
    }

    // The service may have stopped between sending a create and opening its lease.
    pub fn lease_pending_create(&mut self) {
        if let Some(create) = &self.created.create
            && create.unseen.is_none()
            && self.lease.is_none()
        {
            self.lease = Some(create.started);
            self.through = Some(create.started);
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
        Charge {
            compute: if self.lease.is_some() {
                let rate = compute.saturating_mul(self.machines.max(1));
                prorate(rate, seconds, &mut self.compute_remainder)
            } else {
                0
            },
            storage: if self.stopped.is_some() {
                prorate(storage, seconds, &mut self.storage_remainder)
            } else {
                0
            },
            transfer: 0,
        }
    }

    /// The charge for one machine over a time in which the lease did not count it.
    pub fn backfill(&mut self, from: Time, until: Time, compute: u64) -> Charge {
        let seconds = (until - from).num_seconds();
        Charge {
            compute: prorate(compute, seconds, &mut self.compute_remainder),
            ..Charge::default()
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
    pub fn add(&mut self, other: Self) {
        self.compute = self.compute.saturating_add(other.compute);
        self.storage = self.storage.saturating_add(other.storage);
        self.transfer = self.transfer.saturating_add(other.transfer);
    }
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
    pub fn restore(&mut self, v: &Value, now: Time) -> Result<()> {
        let Some(at) = timestamp(v, "timestamp_utc", now)? else {
            return Ok(());
        };
        let amount = |field: &str| v.get(field).map(|n| n.as_u64().unwrap_or(u64::MAX));
        let charge = Charge {
            compute: amount("compute_micros").unwrap_or(0),
            storage: amount("storage_micros").unwrap_or(0),
            transfer: amount("transfer_micros").unwrap_or(0),
        };
        let warning = v["event"] == "budget_warning_80pct";
        // A recorded total already includes its own charge and may include charges
        // another slot has yet to itemize, so adding both would count spend twice.
        let restore = |w: &mut Window, name: &str, field: &str| {
            match amount(field) {
                Some(total) => w.spent = w.spent.max(total),
                None => w.add(charge.total()),
            }
            w.warned |= warning && v["window"] == name;
        };
        if at.date_naive() == now.date_naive() {
            restore(&mut self.daily, "daily", "daily_total_micros");
        }
        if at.iso_week() == now.iso_week() {
            restore(&mut self.weekly, "weekly", "weekly_total_micros");
        }
        if let Some(total) = amount("run_total_micros") {
            if total < self.run.spent {
                self.run.warned = false;
            }
            self.run.spent = total;
        } else {
            self.run.add(charge.total());
        }
        self.run.warned |= warning && v["window"] == "run";
        Ok(())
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

    #[test]
    fn restore_clamps_future_clocks_and_rejects_unreadable_ones() {
        let now = Utc::now();
        let ahead = (now + chrono::TimeDelta::days(9)).to_rfc3339();
        let mut meter = Meter::default();
        let receipt = json!({"timestamp_utc":ahead,"lease_started_utc":ahead,
            "stopped_since_utc":null,"accounted_utc":ahead});
        meter.restore(&receipt, now).unwrap();
        assert_eq!((meter.lease, meter.through), (Some(now), Some(now)));
        assert_eq!(meter.stopped, None);
        // Spend dated after a clock step still counts against the current windows.
        let mut totals = Totals::default();
        totals
            .restore(&json!({"timestamp_utc":ahead,"compute_micros":7}), now)
            .unwrap();
        assert_eq!((totals.daily.spent, totals.weekly.spent), (7, 7));

        let valid = now.to_rfc3339();
        for field in [
            "timestamp_utc",
            "lease_started_utc",
            "stopped_since_utc",
            "accounted_utc",
        ] {
            for bad in [json!("yesterday"), json!(""), json!(17), json!({})] {
                let mut receipt = json!({"lease_started_utc":valid,"stopped_since_utc":valid});
                receipt[field] = bad;
                assert!(Meter::default().restore(&receipt, now).is_err(), "{field}");
            }
        }
        assert!(
            Totals::default()
                .restore(&json!({"timestamp_utc":"yesterday"}), now)
                .is_err()
        );
        // A lease without an accounting anchor is billed from its start.
        let hour = chrono::TimeDelta::hours(1);
        let mut meter = Meter::default();
        meter
            .restore(&json!({"lease_started_utc":(now - hour).to_rfc3339()}), now)
            .unwrap();
        assert_eq!(meter.accrue(now, 3600, 0).compute, 3600);
    }

    #[test]
    fn a_recorded_rate_is_a_positive_integer_or_absent() {
        let now = Utc::now();
        let restore = |rate: Option<Value>| {
            let mut receipt = json!({"lease_started_utc":now.to_rfc3339()});
            if let Some(rate) = rate {
                receipt["rate_micros"] = rate;
            }
            // The last receipt decides, so an earlier rate never outlives it.
            let mut meter = Meter {
                rate_micros: Some(7),
                ..Default::default()
            };
            meter.restore(&receipt, now).map(|()| meter.rate_micros)
        };
        assert_eq!(restore(None), Ok(None));
        assert_eq!(restore(Some(Value::Null)), Ok(None));
        for rate in [1, 1_314_000, u64::MAX] {
            assert_eq!(restore(Some(json!(rate))), Ok(Some(rate)));
        }
        for bad in [
            json!(0),
            json!(-1),
            json!(1.5),
            json!("bad"),
            json!({}),
            json!([1]),
            json!(true),
        ] {
            assert_eq!(restore(Some(bad)), Err("invalid journal rate"));
        }
    }

    #[test]
    fn recorded_totals_are_authoritative_and_saturate() {
        let now = Utc::now();
        let at = now.to_rfc3339();
        let restore = |receipts: &[Value]| {
            let mut totals = Totals::default();
            for r in receipts {
                totals.restore(r, now).unwrap();
            }
            (totals.daily.spent, totals.weekly.spent, totals.run.spent)
        };
        let tick = |charge: u64, total: Value| {
            json!({"timestamp_utc":at,"compute_micros":charge,"daily_total_micros":total,
                "weekly_total_micros":total,"run_total_micros":total})
        };
        // The first slot's receipt already totals the second slot's unitemized charge.
        assert_eq!(restore(&[tick(5, json!(9)), tick(4, json!(9))]), (9, 9, 9));
        for bad in [json!(-1), json!(1.5), json!("9"), Value::Null] {
            assert_eq!(restore(&[tick(5, bad)]), (u64::MAX, u64::MAX, u64::MAX));
        }
    }
}
