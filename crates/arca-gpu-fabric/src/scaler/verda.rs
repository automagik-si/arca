//! The life of a Verda spot machine: one create per demand, deleted by its exact ID.
//!
//! The slot creates a machine only while Verda lists none that carries its name. It uses
//! and deletes only the machine that its journal records. Any other machine with its name
//! blocks the slot and counts as spend, and the gateway leaves it alone.
use super::*;
use crate::budget::Create;

pub(crate) const UNRECORDED: &str =
    "unexpected unrecorded Verda machine; refusing adoption and create";
pub(crate) const AMBIGUOUS: &str = "ambiguous Verda compute identity";
pub(crate) const UNRESOLVED: &str =
    "Verda never answered a create; refusing another until its outcome is known";

/// Consecutive readings without a machine, and when they began.
pub(super) type Absence = Option<(Instant, u32)>;

// One reading can miss a machine. Believe only several of them across the window.
pub(super) fn absent(readings: &mut Absence, window: Duration) -> bool {
    let (since, count) = readings.get_or_insert((Instant::now(), 0));
    *count = count.saturating_add(1);
    *count >= 3 && since.elapsed() >= window
}

impl Rental {
    /// Continue from the journal. A create on record keeps the deadline of its demand.
    pub(super) fn restore_verda(&mut self, now: Time, boot_grace: Duration) {
        let machines = self.meter.lease.map_or(0, |_| self.meter.machines.max(1));
        let create = self.meter.created.create.as_ref();
        let own = u64::from(create.is_some_and(|c| c.unseen.is_none()));
        self.strangers = machines.saturating_sub(own);
        if let Some(create) = create.filter(|c| c.unseen.is_none())
            && let Ok(age) = (now - create.demanded).to_std()
            && let Some(demanded) = Instant::now().checked_sub(age).filter(|_| age < boot_grace)
        {
            self.phase = Phase::Waking;
            self.started = true;
            self.demand = Some(demanded);
            self.boot = demanded;
        }
    }

    /// Whether demand must not create a machine, whatever the next reading shows.
    pub(super) fn barred(&self) -> bool {
        self.strangers > 0 || self.meter.created.unresolved()
    }

    /// Whether Verda must be read at every step until the outcome is known.
    pub(super) fn unsettled(&self) -> bool {
        let create = self.meter.created.create.as_ref();
        self.absent.is_some()
            || self.fewer.is_some()
            || create.is_some_and(|c| c.id.is_none() && c.unseen.is_none())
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
}

impl State {
    /// Match a reading to the machine on record. Returns whether the slot may act on it:
    /// use or stop its machine, close a finished stop, or create for the current demand.
    pub(super) fn settle(&mut self, idx: usize, info: &Inspection, window: Duration) -> bool {
        let boot_grace = self.boot_grace;
        let now = self.budget.now;
        let fleet = &info.fleet;
        let found = info.status != ProviderStatus::Deleted;
        let r = &mut self.rentals[idx];
        r.unread = false;
        r.meter.creates = r.meter.creates.max(fleet.generation);

        // The machine of this slot.
        let (mut note, mut confirmed, mut returned) = (None, false, false);
        if found {
            r.absent = None;
        }
        if let Some(create) = &mut r.meter.created.create {
            if found {
                create.hidden |= info.receipt_id != info.id;
                if create.id.is_none() {
                    create.id = Some(info.id.clone());
                    confirmed = true;
                    note = Some("machine_confirmed");
                }
                // It ran all along, so charge the time without it too.
                if let Some(since) = create.unseen.take() {
                    returned = true;
                    note = Some("machine_confirmed");
                    if r.meter.lease.is_none() {
                        r.meter.lease = Some(create.started);
                        r.meter.through = Some(since);
                    }
                }
            } else if fleet.ended || (r.stop_acked && create.id.is_some()) {
                r.absent = None;
                let gone = r.meter.created.create.take();
                // A deletion can take a while. Delete the machine again if it returns.
                if let Some(gone) = gone.filter(|c| !fleet.ended && !c.hidden) {
                    r.meter.created.former = gone.id;
                    r.former_acked = false;
                    r.former_sent = None;
                }
                note = Some("create_settled");
            } else if fleet.unconfirmed {
                r.absent = None;
            } else if create.unseen.is_none() && absent(&mut r.absent, window) {
                r.absent = None;
                create.unseen = Some(now);
                note = Some("machine_missing");
            }
        }
        if let Some(create) = &mut r.meter.created.create
            && fleet.contested
            && !create.contested
        {
            create.contested = true;
            note = Some("create_contested");
        }

        // Any other machine that carries its name.
        let former_gone = r.former_acked && !fleet.former;
        if former_gone {
            r.former_acked = false;
        }
        let fewer = fleet.strangers < r.strangers && !confirmed && !former_gone;
        if !fewer || absent(&mut r.fewer, window) {
            r.strangers = fleet.strangers;
            r.fewer = None;
        }

        // Charge every machine that may be running.
        let own = match &r.meter.created.create {
            Some(c) if c.id.is_none() && fleet.unconfirmed => 0,
            Some(c) => u64::from(c.unseen.is_none()),
            None => 0,
        };
        let machines = own + r.strangers;
        self.account();
        self.expose(idx, machines);
        if let Some(note) = note {
            self.event(idx, note, None);
        }

        let r = &mut self.rentals[idx];
        let known = fleet.former || r.meter.created.create.is_some();
        let alert = if r.strangers > 0 && known {
            Some(AMBIGUOUS)
        } else if r.strangers > 0 {
            Some(UNRECORDED)
        } else if found && !info.spot {
            Some(NOT_SPOT)
        } else {
            r.meter.created.unresolved().then_some(UNRESOLVED)
        };
        r.billable = machines > 0;
        let clean = found && alert.is_none();
        if !clean {
            r.distrust();
        }
        r.trusted = clean;
        let act = if matches!(r.phase, Phase::Stopping(_)) {
            // Wait while the machine is only missing.
            found || own == 0
        } else if r.strangers > 0 || (found && !clean) {
            if !matches!(r.phase, Phase::Draining(_) | Phase::Terminating(..)) {
                r.phase = Phase::Unready;
            }
            r.started = false;
            r.wake_from_sleep = false;
            r.demand = None;
            false
        } else if found && (confirmed || returned) && r.demand_expired(boot_grace) {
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
            self.observe(idx, ProviderStatus::Loading);
        }
    }

    /// Handle a failed reading. The slot routes nothing until it can read again.
    pub(super) fn unreadable(&mut self, idx: usize, message: &'static str) {
        let boot_grace = self.boot_grace;
        let r = &mut self.rentals[idx];
        r.alert = Some(message);
        if r.kind != Kind::Verda {
            return;
        }
        // Only consecutive readings prove an absence.
        r.absent = None;
        r.fewer = None;
        r.unread = true;
        r.distrust();
        let tracked = r.meter.lease.is_some();
        r.expire_wake(boot_grace);
        r.billable = tracked || r.phase != Phase::Stopped;
        r.watchdog_due = tracked;
    }
}

impl Fabric {
    /// Create one machine for the current demand. The caller has just read a list without
    /// any machine of this slot.
    pub(super) async fn create(&self, idx: usize, info: &Inspection) {
        let slot = self.slot(idx);
        let (generation, synced, demand) = {
            let mut s = self.lock();
            let started = s.budget.now;
            let r = &mut s.rentals[idx];
            let (Some(demand), false) = (r.demand, r.barred()) else {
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
                before: info.fleet.before.clone(),
                id: None,
                hidden: false,
                contested: false,
                unseen: None,
            });
            // An earlier machine may only be missing. Remember it, to delete it if it returns.
            if let Some(earlier) = earlier.filter(|c| !c.hidden) {
                r.meter.created.former = earlier.id;
                r.former_acked = false;
                r.former_sent = None;
            }
            r.stop_acked = false;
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
        let mut s = self.lock();
        let r = &mut s.rentals[idx];
        let Ok(reply) = outcome else {
            // Verda created nothing, so the same demand may try again later.
            r.meter.created.create = None;
            r.billable = r.meter.lease.is_some();
            r.wake_refused();
            s.event(idx, "create_refused", None);
            return;
        };
        r.started = true;
        if let Some(create) = &mut r.meter.created.create
            && let Some((id, hidden)) = reply
            && !create.before.contains(&id)
        {
            create.id = Some(id);
            create.hidden = hidden;
        }
        s.account();
        s.expose(idx, 1);
    }

    /// Delete the machine on record while Verda cannot be read.
    pub(super) async fn delete_unread(&self, idx: usize) {
        let id = {
            let mut s = self.lock();
            let r = &mut s.rentals[idx];
            let (Phase::Stopping(reason), Some(id)) = (r.phase, r.meter.created.id()) else {
                return;
            };
            let id = id.to_owned();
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

    /// Delete an earlier machine of this slot that came back.
    pub(super) async fn delete_former(&self, idx: usize) {
        let id = {
            let mut s = self.lock();
            let r = &mut s.rentals[idx];
            let recent = |at: Instant| at.elapsed() < STOP_RESEND;
            let Some(id) = r.meter.created.former.clone() else {
                return;
            };
            if r.former_sent.is_some_and(recent) {
                return;
            }
            r.former_sent = Some(Instant::now());
            r.watchdog_due = true;
            id
        };
        let acknowledged = self.delete(idx, &id).await;
        self.lock().rentals[idx].former_acked |= acknowledged;
    }

    async fn delete(&self, idx: usize, id: &str) -> bool {
        let (slot, provider) = (self.slot(idx), &self.providers[idx]);
        match provider.prepare_stop(slot, id).await {
            Ok(request) => provider.submit_stop(slot, request).await,
            Err(_) => false,
        }
    }
}
