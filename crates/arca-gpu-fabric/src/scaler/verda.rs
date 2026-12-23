//! The life of a Verda spot machine: one create per demand, deleted by its exact ID.
//!
//! The slot creates a machine only while Verda lists none that carries its name. It uses
//! and deletes only the machine that Verda named in its answer to that create, once the
//! journal holds this ID on disk. Any other machine with its name blocks the slot and
//! counts as spend, and the gateway leaves it alone.
use super::*;
use crate::{
    budget::{Create, Former},
    provider::Fleet,
};

pub(crate) const UNRECORDED: &str =
    "unexpected unrecorded Verda machine; refusing adoption and create";
pub(crate) const AMBIGUOUS: &str = "ambiguous Verda compute identity";
pub(crate) const UNRESOLVED: &str =
    "a Verda create has no usable answer; refusing another until an operator resolves it";
pub(crate) const UNSAVED: &str =
    "cannot record the ID of the Verda machine; refusing to use or delete it";
pub(crate) const CROWDED: &str =
    "too many earlier Verda machines may still run; refusing another create";

/// Consecutive readings without a machine, and when they began.
pub(super) type Absence = Option<(Instant, u32)>;

// One reading can miss a machine. Believe only several of them across the window.
pub(super) fn absent(readings: &mut Absence, window: Duration) -> bool {
    let (since, count) = readings.get_or_insert((Instant::now(), 0));
    *count = count.saturating_add(1);
    *count >= 3 && since.elapsed() >= window
}

/// Consecutive readings that found fewer machines, and the most that any of them found.
#[derive(Default)]
pub(super) struct Decrease {
    readings: Absence,
    most: u64,
}

impl Rental {
    /// Continue from the journal. A create on record keeps the deadline of its demand.
    pub(super) fn restore_verda(&mut self, now: Time, boot_grace: Duration) {
        // See `Meter::restore` for a lease that charges nothing yet.
        let charged = self.meter.lease.and(self.meter.through);
        let machines = charged.map_or(0, |_| self.meter.machines.max(1));
        let create = self.meter.created.create.as_ref();
        let own = u64::from(create.is_some_and(|c| c.unseen.is_none()));
        let held = self.meter.created.held();
        self.others = machines.saturating_sub(own + held);
        self.strangers = held + self.others;
        if held > 0 && machines < own + held {
            // The last receipt came between the return of a machine and its lease.
            self.meter.machines = own + held;
            let since = self.meter.through.unwrap_or(now);
            self.meter.lease.get_or_insert(since);
            self.meter.through = Some(since);
        }
        if let Some(create) = create.filter(|c| c.id.is_some() && c.unseen.is_none())
            && let Ok(age) = (now - create.demanded).to_std()
            && let Some(demanded) = Instant::now().checked_sub(age).filter(|_| age < boot_grace)
        {
            self.phase = Phase::Waking;
            self.started = true;
            self.demand = Some(demanded);
            self.boot = demanded;
        }
        // Without a lease nothing runs, so the next machine starts at the configured rate.
        if self.meter.lease.is_none() {
            self.meter.rate_micros = None;
        } else if let Some(rate) = self.meter.rate_micros {
            self.set_rate(rate);
        }
    }

    fn set_rate(&mut self, micros: u64) {
        self.compute = micros;
        self.rate = micros as f64 / 1_000_000.0;
    }

    /// Whether Verda must be read at every step until the outcome is known.
    pub(super) fn unsettled(&self) -> bool {
        let created = &self.meter.created;
        let create = created.create.as_ref();
        let missed = |f: &Former| f.unbilled.is_none() && f.absent.is_some();
        self.absent.is_some()
            || self.fewer.readings.is_some()
            || created.formers.iter().any(missed)
            || (self.strangers == 0 && self.meter.created.crowded())
            || create.is_some_and(|c| c.id.is_none() && c.unseen.is_none())
    }

    // Count the other machines in a reading. Several readings in a row must find fewer, and
    // then the count falls only to the most that any of them found.
    fn recount(&mut self, listed: u64, window: Duration) {
        if listed >= self.others {
            self.others = listed;
            self.fewer = Decrease::default();
            return;
        }
        self.fewer.most = self.fewer.most.max(listed);
        if absent(&mut self.fewer.readings, window) {
            self.others = std::mem::take(&mut self.fewer).most;
            // An even lower count needs readings of its own, from this one on.
            self.recount(listed, window);
        }
    }

    /// Why this slot must neither use nor create a machine. `saved` tells whether the
    /// journal holds the ID of its machine.
    fn obstacle(&self, saved: bool) -> Option<&'static str> {
        let created = &self.meter.created;
        let create = created.create.as_ref();
        if create.is_some_and(|c| c.id.is_none()) {
            Some(UNRESOLVED)
        } else if create.is_some() && !saved {
            Some(UNSAVED)
        } else if self.strangers > 0 && (create.is_some() || created.held() > 0) {
            Some(AMBIGUOUS)
        } else if self.strangers > 0 {
            Some(UNRECORDED)
        } else {
            created.crowded().then_some(CROWDED)
        }
    }

    // Route nothing here until a reading confirms the machine and it passes readiness.
    fn distrust(&mut self) {
        self.trusted = false;
        self.before_drain = Phase::Unready;
        if matches!(
            self.phase,
            Phase::Ready | Phase::SoftSleeping | Phase::RecoveringSleep { .. }
        ) {
            self.phase = Phase::Unready;
            self.wake_from_sleep = false;
        }
    }

    // Drop the demand of a slot that must not use or create a machine.
    fn suspend(&mut self) {
        if !matches!(self.phase, Phase::Draining(_) | Phase::Terminating(..)) {
            self.phase = Phase::Unready;
        }
        self.started = false;
        self.wake_from_sleep = false;
        self.demand = None;
    }
}

impl State {
    /// The exact ID of the machine on record, once it is on disk. The slot uses and deletes
    /// no other machine.
    pub(super) fn saved_id(&self, idx: usize) -> Option<&str> {
        let create = self.rentals[idx].meter.created.create.as_ref()?;
        create
            .id
            .as_deref()
            .filter(|_| self.journal.reached(create.saved))
    }

    /// Whether demand must not create a machine, whatever the next reading shows.
    pub(super) fn barred(&self, idx: usize) -> bool {
        let r = &self.rentals[idx];
        let created = &r.meter.created;
        r.strangers > 0
            || created.crowded()
            || (created.create.is_some() && self.saved_id(idx).is_none())
    }

    /// Match a reading to the machine on record. Returns whether the slot may act on it:
    /// use or stop its machine, close a finished stop, or create for the current demand.
    pub(super) fn settle(&mut self, idx: usize, info: &Inspection, window: Duration) -> bool {
        let boot_grace = self.boot_grace;
        // Until this reading, charge the machines that the last one counted.
        self.account();
        let now = self.budget.now;
        let fleet = &info.fleet;
        let found = info.status != ProviderStatus::Deleted;
        let saved = self.saved_id(idx).is_some();
        let r = &mut self.rentals[idx];
        r.unread = false;
        r.meter.creates = r.meter.creates.max(fleet.generation);

        // The machine of this slot.
        let mut returned = false;
        let mut notes = vec![];
        if found || fleet.claimed {
            r.absent = None;
        }
        if let Some(create) = &mut r.meter.created.create {
            if found || fleet.claimed {
                returned = create.unseen.is_some();
                r.gone_rate = None;
            } else if fleet.ended || (r.stop_acked && create.id.is_some()) {
                r.absent = None;
                r.gone_rate.get_or_insert(r.rate);
                let gone = r.meter.created.create.take();
                // A deletion can take a while. Delete the machine again if it returns.
                if let Some(gone) = gone.filter(|_| !fleet.ended)
                    && let Some(id) = gone.id
                {
                    r.meter.created.remember(id, gone.unseen, now);
                }
                notes.push("create_settled");
            } else if create.unseen.is_none() && absent(&mut r.absent, window) {
                r.absent = None;
                r.gone_rate = Some(r.rate);
                create.unseen = Some(now);
                notes.push("machine_missing");
            }
        }

        // Each earlier machine needs readings of its own, whatever happened to the others.
        let mut back = vec![];
        for (n, former) in r.meter.created.formers.iter_mut().enumerate() {
            if fleet.formers.contains(&former.id) {
                former.absent = None;
                former.unseen = None;
                if former.unbilled.is_some() {
                    former.delete_acked = false;
                    back.push(Some(n));
                }
                continue;
            }
            // An acknowledged deletion ends the charge at once. The place of the machine
            // stays taken until it is certainly missing.
            if std::mem::take(&mut former.delete_acked) {
                former.unbilled.get_or_insert(now);
            }
            if former.unseen.is_none() && absent(&mut former.absent, window) {
                former.absent = None;
                former.unseen = Some(now);
                former.unbilled.get_or_insert(now);
                notes.push("former_missing");
            }
        }

        // Any other machine that carries its name.
        let listed = fleet.strangers.saturating_sub(fleet.formers.len() as u64);
        r.recount(listed, window);

        // Every machine that may be running, with those that this reading brought back.
        r.strangers = r.meter.created.held() + back.len() as u64 + r.others;
        let create = r.meter.created.create.as_ref();
        let own = create.is_some_and(|c| returned || c.unseen.is_none()) && !fleet.claimed;
        let own = u64::from(own);
        let machines = own + r.strangers;
        // The time without a machine that came back is charged at the new rate too.
        let repriced = self.reprice(idx, machines, fleet);

        // A machine that comes back may have run all along, so charge the time without it.
        notes.extend(returned.then_some("machine_returned"));
        notes.extend(back.iter().map(|_| "former_returned"));
        if returned {
            back.push(None);
        }
        if !back.is_empty() {
            let meter = &self.rentals[idx].meter;
            let create = meter.created.create.as_ref().filter(|_| returned);
            let start = create.map_or(now, |c| c.started);
            let (opens, counted) = (meter.lease.is_none(), meter.machines);
            self.backfill(idx, &back, machines, start);
            if opens {
                self.event(idx, "lease_started", None);
            } else if counted != machines {
                self.event(idx, "machines_counted", None);
            }
        }

        self.expose(idx, machines);
        // Put the new rate on disk at once. A restart charges the time until then with it.
        if repriced && machines > 0 {
            notes.push("rate_updated");
        }
        for note in notes {
            self.event(idx, note, None);
        }

        let r = &mut self.rentals[idx];
        let not_spot = (found && !info.spot).then_some(NOT_SPOT);
        let alert = r.obstacle(saved).or(not_spot);
        r.billable = machines > 0;
        let clean = found && alert.is_none();
        if !clean {
            r.distrust();
        }
        r.trusted = clean;
        let act = if matches!(r.phase, Phase::Stopping(_)) {
            // Wait while the machine is only missing.
            found || own == 0
        } else if r.strangers > 0 || (own > 0 && alert.is_some()) {
            r.suspend();
            false
        } else if found && returned && r.demand_expired(boot_grace) {
            // Nobody waits for this machine any more, so never use it.
            r.phase = Phase::Stopping(Stop::Idle);
            false
        } else if found {
            true
        } else if own > 0 {
            r.expire_wake(boot_grace);
            false
        } else if r.phase == Phase::Waking && !r.started && !r.wake_from_sleep && alert.is_none() {
            true
        } else {
            // Its machine ended. Only fresh demand creates another.
            let booting = r.phase == Phase::Waking;
            if !matches!(r.phase, Phase::Terminating(..)) {
                r.phase = Phase::Stopped;
            }
            r.wake_from_sleep = false;
            r.demand = None;
            r.reset_failures();
            if booting {
                r.wake_refused();
            }
            r.started = false;
            false
        };
        self.alarm(idx, alert);
        act
    }

    /// Charge each machine at the highest rate in this reading from now on. The time until
    /// now is charged already. Returns whether the rate or its record changed.
    fn reprice(&mut self, idx: usize, machines: u64, fleet: &Fleet) -> bool {
        let r = &self.rentals[idx];
        let (rate, recorded) = match fleet.live_compute_micros {
            _ if machines == 0 => (r.base_compute, None),
            // This reading does not show the price of every machine that still counts.
            live if machines > 1 && machines > fleet.listed_counted => {
                let least = r.compute.max(r.base_compute);
                let rate = live.map_or(least, |live| live.max(least));
                (rate, Some(rate))
            }
            Some(live) => (live, Some(live)),
            None => (r.compute, r.meter.rate_micros),
        };
        // The record matters even if it equals the configured rate, which can change later.
        let changed = (rate, recorded) != (r.compute, r.meter.rate_micros);
        if changed {
            // Itemize earlier spend under the rate that produced it.
            self.flush(self.budget.now);
            let r = &mut self.rentals[idx];
            r.set_rate(rate);
            r.meter.rate_micros = recorded;
        }
        changed
    }

    /// Show why the slot is blocked as soon as the journal is read. Its first reading can
    /// come much later.
    pub(super) fn restore_alarm(&mut self, idx: usize) {
        let saved = self.saved_id(idx).is_some();
        if self.rentals[idx].kind == Kind::Verda {
            self.alarm(idx, self.rentals[idx].obstacle(saved));
        }
    }

    fn alarm(&mut self, idx: usize, alert: Option<&'static str>) {
        if std::mem::replace(&mut self.rentals[idx].alert, alert) != alert && alert.is_some() {
            self.event(idx, "verda_alarm", None);
        }
    }

    // Open, resize or close the lease that charges the machines of this slot.
    pub(super) fn expose(&mut self, idx: usize, machines: u64) {
        if machines == 0 {
            self.observe(idx, ProviderStatus::Deleted);
            self.rentals[idx].meter.machines = 0;
        } else if self.rentals[idx].meter.machines != machines {
            // Itemize earlier spend under the count that produced it.
            self.flush(self.budget.now);
            self.rentals[idx].meter.machines = machines;
            if self.rentals[idx].meter.lease.is_some() {
                self.event(idx, "machines_counted", None);
            }
        }
        if machines > 0 {
            // See `Meter::restore` for a lease that charges nothing yet.
            let now = self.budget.now;
            self.rentals[idx].meter.through.get_or_insert(now);
            self.observe(idx, ProviderStatus::Loading);
        }
    }

    /// Handle a failed reading. The slot routes nothing until it can read again.
    pub(super) fn unreadable(&mut self, idx: usize, message: &'static str) {
        let boot_grace = self.boot_grace;
        let r = &mut self.rentals[idx];
        if r.kind != Kind::Verda {
            r.alert = Some(message);
            return;
        }
        // Only consecutive readings prove an absence.
        r.absent = None;
        r.fewer = Decrease::default();
        for former in &mut r.meter.created.formers {
            former.absent = None;
        }
        r.unread = true;
        r.distrust();
        let tracked = r.meter.lease.is_some();
        r.expire_wake(boot_grace);
        r.billable = tracked || r.phase != Phase::Stopped;
        r.watchdog_due = tracked;
        // Only an operator resolves a create without an answer, so keep asking for one.
        let create = r.meter.created.create.as_ref();
        let unanswered = create.is_some_and(|c| c.id.is_none());
        self.alarm(idx, Some(if unanswered { UNRESOLVED } else { message }));
    }
}

impl Fabric {
    /// Create one machine for the current demand. The caller has just read a list without
    /// any machine of this slot.
    pub(super) async fn create(&self, idx: usize) {
        let slot = self.slot(idx);
        let (generation, synced, demand) = {
            let mut s = self.lock();
            let (started, barred) = (s.budget.now, s.barred(idx));
            let r = &mut s.rentals[idx];
            let (Some(demand), false) = (r.demand, barred) else {
                return;
            };
            let Some(generation) = r.meter.creates.checked_add(1) else {
                return;
            };
            r.meter.creates = generation;
            let age = chrono::TimeDelta::from_std(demand.elapsed()).unwrap_or_default();
            let earlier = r.meter.created.create.replace(Create {
                generation,
                started,
                demanded: started - age,
                id: None,
                saved: None,
                doubtful: None,
                unseen: None,
            });
            // An earlier machine may only be missing. Remember it, to delete it if it returns.
            if let Some((id, unseen)) = earlier.and_then(|c| Some((c.id?, c.unseen))) {
                r.meter.created.remember(id, unseen, started);
            }
            r.meter.created.make_room();
            r.stop_acked = false;
            r.gone_rate = None;
            r.billable = true;
            let place = s.event(idx, "create_requested", None);
            (generation, s.journal.synced(place), demand)
        };
        // Preparing the request can outlast the demand, the budget or this wake.
        let admit = || {
            let mut s = self.lock();
            s.account();
            let r = &s.rentals[idx];
            r.phase == Phase::Waking
                && r.demand == Some(demand)
                && demand.elapsed() < s.boot_grace
                && !s.blocked(idx)
        };
        let outcome = if synced.await {
            self.providers[idx].create(slot, generation, &admit).await
        } else {
            Err("cannot record the create")
        };
        let synced = {
            let mut s = self.lock();
            let r = &mut s.rentals[idx];
            let id = match outcome {
                Ok(CreateOutcome::Created(id)) => id,
                Ok(CreateOutcome::Unresolved) => {
                    // It may run, so it counts. No description can prove which machine it is.
                    s.account();
                    s.rentals[idx].suspend();
                    s.expose(idx, 1);
                    s.alarm(idx, Some(UNRESOLVED));
                    return;
                }
                Ok(CreateOutcome::Refused | CreateOutcome::Expired) | Err(_) => {
                    // Verda created nothing, so the same demand may try again later.
                    if outcome == Ok(CreateOutcome::Refused) {
                        r.refused = Some(Instant::now());
                    }
                    r.meter.created.create = None;
                    r.billable = r.meter.lease.is_some();
                    r.wake_refused();
                    let event = if outcome == Ok(CreateOutcome::Expired) {
                        "create_unauthorized"
                    } else {
                        "create_refused"
                    };
                    s.event(idx, event, None);
                    return;
                }
            };
            s.account();
            let r = &mut s.rentals[idx];
            r.started = true;
            if let Some(create) = &mut r.meter.created.create {
                create.id = Some(id);
            }
            s.expose(idx, 1);
            let place = s.event(idx, "machine_confirmed", None);
            s.journal.synced(place)
        };
        // Until the exact ID is on disk, the slot neither uses nor deletes the machine.
        if !synced.await {
            self.lock().alarm(idx, Some(UNSAVED));
        }
    }

    /// Delete the machine on record while Verda cannot be read.
    pub(super) async fn delete_unread(&self, idx: usize) {
        let id = {
            let mut s = self.lock();
            let id = s.saved_id(idx).map(str::to_owned);
            let r = &mut s.rentals[idx];
            let (Phase::Stopping(reason), Some(id)) = (r.phase, id) else {
                return;
            };
            let recent = |at: Instant| at.elapsed() < STOP_RESEND;
            let sent = r.stop_acked || r.stop_sent.is_some_and(recent);
            if sent || (!reason.destroy() && r.active_streams > 0) {
                return;
            }
            r.stop_sent = Some(Instant::now());
            id
        };
        let acknowledged = self.delete(idx, &id).await;
        self.lock().rentals[idx].stop_acked |= acknowledged;
    }

    /// Delete the earlier machines of this slot that Verda lists again.
    pub(super) async fn delete_formers(&self, idx: usize, listed: &[String]) {
        let recent = |at: Instant| at.elapsed() < STOP_RESEND;
        for id in listed {
            {
                let r = &mut self.lock().rentals[idx];
                let Some(former) = r.meter.created.former(id) else {
                    continue;
                };
                if former.delete_sent.is_some_and(recent) {
                    continue;
                }
                former.delete_sent = Some(Instant::now());
                r.watchdog_due = true;
            }
            let acknowledged = self.delete(idx, id).await;
            if let Some(former) = self.lock().rentals[idx].meter.created.former(id) {
                former.delete_acked |= acknowledged;
            }
        }
    }

    async fn delete(&self, idx: usize, id: &str) -> bool {
        let (slot, provider) = (self.slot(idx), &self.providers[idx]);
        match provider.prepare_stop(slot, id).await {
            Ok(request) => provider.submit_stop(request).await,
            Err(_) => false,
        }
    }
}
