mod accounting;
mod breaker;
mod canary;
mod registry;

use crate::{
    Config, Result,
    budget::{Budget, Charge, Machine, Meter, PendingCreate, Time},
    config::{Kind, Slot, micros as usd_to_micros},
    journal::{Journal, Recent},
    provider::{
        InspectError, InspectOutcome, Inspection, NOT_SPOT, Provider, ProviderStatus, StartOutcome,
    },
};
use arca_provider::compute_profile::{BackendTier, ComputeProfile, evaluate_placement};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::{
    sync::{Notify, Semaphore},
    time::Instant,
};

pub(crate) use breaker::BackendId;
use breaker::Breaker;
use canary::Canary;
pub(crate) use registry::{Registration, RegistryError};
use registry::{Registry, Route};

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
// Repeat a deletion that shows no effect after this time.
const STOP_RESEND: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stop {
    Idle,
    Zombie,
    Unschedulable,
    SleepRecovery,
    BudgetExhausted,
    LeaseExpired,
    StoppedDisk,
}

impl Stop {
    fn destroy(self) -> bool {
        matches!(
            self,
            Self::LeaseExpired | Self::BudgetExhausted | Self::StoppedDisk
        )
    }
    /// Whether the slot cannot be woken again after this stop.
    fn retires(self, provider: Kind) -> bool {
        self == Self::Unschedulable || (self.destroy() && provider == Kind::Vast)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Stopped,
    Unready,
    Waking,
    RecoveringSleep {
        asleep_observed: bool,
    },
    CreatePending {
        // The generation in the submitted create marker. Demand for another rental
        // may advance the shared counter before this create becomes visible.
        generation: u64,
    },
    Ready,
    Draining(Instant),
    Terminating(Stop, Instant),
    Sleeping,
    SoftSleeping,
    Stopping(Stop),
}

impl Phase {
    fn label(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Unready => "unready",
            Self::Waking | Self::RecoveringSleep { .. } | Self::CreatePending { .. } => "waking",
            Self::Ready => "ready",
            Self::Draining(_) | Self::Terminating(..) => "draining",
            Self::Sleeping => "draining",
            Self::SoftSleeping => "soft_sleeping",
            Self::Stopping(_) => "stopping",
        }
    }
}

fn burst_tier(idx: usize) -> BackendTier {
    if idx == 0 {
        BackendTier::Tier1
    } else {
        BackendTier::Fallback
    }
}

struct Rental {
    kind: Kind,
    slot_id: String,
    paid: bool,
    compute: u64,
    storage: u64,
    meter: Meter,
    // Counted in the totals but not yet itemized in a receipt.
    pending: Charge,
    canary: Canary,
    // Consecutive reads without the machine, and when they began.
    stopped_reads: Option<(Instant, u32)>,
    // The generation of a create that never showed a machine. It may still end one.
    unlisted: Option<u64>,
    // Whether the last receipt still describes the start as unconfirmed.
    recorded_unconfirmed: bool,
    reported: Option<Stop>,
    blocked_at: Option<Time>,
    phase: Phase,
    billable: bool,
    rate: f64,
    receipt_id: String,
    watchdog_due: bool,
    boot: Instant,
    failed_since: Option<Instant>,
    failures: u64,
    scheduling_since: Option<Instant>,
    started: bool,
    wake_from_sleep: bool,
    stop_sent: Option<Instant>,
    stop_target: Option<String>,
    // Whether the provider acknowledged the deletion of every machine of this slot.
    stop_acked: bool,
    active_streams: usize,
    // Legacy streams on the floor that this rental could have served.
    floor_streams: usize,
    activity: Instant,
    before_drain: Phase,
    wake_retry: Option<Instant>,
    wake_failures: u32,
    // When demand arrived that has to wait for a stop or sleep to settle.
    wake_pending: Option<Instant>,
    // The fallback can serve demand behind this boot, so it may wake instead.
    spills: bool,
    retired: bool,
    dry_reported: bool,
    // Why the slot cannot use a machine that it found, for the status.
    alert: Option<&'static str>,
}

impl Rental {
    fn new(slot: &Slot, meter: Meter, now: Time, boot_grace: Duration) -> Result<Self> {
        // A create on record may still show a machine. Its demand keeps its old deadline.
        let (mut phase, mut boot) = (Phase::Unready, Instant::now());
        if let Some(create) = &meter.create
            && let Ok(age) = (now - create.demanded).to_std()
            && let Some(demanded) = boot.checked_sub(age).filter(|_| age < boot_grace)
        {
            boot = demanded;
            phase = Phase::CreatePending {
                generation: create.generation,
            };
        }
        Ok(Self {
            kind: slot.provider,
            slot_id: slot.instance_id.clone(),
            paid: slot.paid(),
            compute: slot.compute_micros()?,
            storage: slot.storage_micros()?,
            recorded_unconfirmed: meter.unconfirmed_start,
            meter,
            pending: Charge::default(),
            canary: Canary::default(),
            stopped_reads: None,
            unlisted: None,
            reported: None,
            blocked_at: None,
            phase,
            billable: true,
            rate: slot.dph_usd,
            receipt_id: slot.instance_id.clone(),
            watchdog_due: false,
            boot,
            failed_since: None,
            failures: 0,
            scheduling_since: None,
            started: false,
            wake_from_sleep: false,
            stop_sent: None,
            stop_target: None,
            stop_acked: false,
            active_streams: 0,
            floor_streams: 0,
            activity: Instant::now(),
            before_drain: Phase::Unready,
            wake_retry: None,
            wake_failures: 0,
            wake_pending: None,
            spills: false,
            retired: false,
            dry_reported: false,
            alert: None,
        })
    }
    // Adopt an in-progress provider wake after restart without issuing another start.
    fn adopt_scheduling(&mut self) {
        self.phase = Phase::Waking;
        self.started = true;
        self.scheduling_since = Some(Instant::now());
        self.reset_failures();
    }
    // A stopped read can lag a start the provider accepted without acknowledging.
    // Keep the lease until consecutive reads across the reconcile window agree, or
    // until a forced deletion is confirmed.
    fn start_unsettled(&mut self, status: ProviderStatus, window: Duration) -> bool {
        if !self.meter.unconfirmed_start {
            return false;
        }
        let halted = matches!(self.phase, Phase::Stopping(reason) if !reason.destroy());
        match status {
            ProviderStatus::Stopped | ProviderStatus::Exited if !halted => {
                if !self.reads_agree(window) {
                    return true;
                }
            }
            ProviderStatus::Unknown => {
                self.stopped_reads = None;
                return false;
            }
            _ => {}
        }
        self.unconfirmed(false);
        false
    }
    // Count one more read without the machine. One such read can lag a start.
    fn reads_agree(&mut self, window: Duration) -> bool {
        let (since, reads) = self.stopped_reads.get_or_insert((Instant::now(), 0));
        *reads = reads.saturating_add(1);
        *reads >= 3 && since.elapsed() >= window
    }
    fn unconfirmed(&mut self, start: bool) {
        self.meter.unconfirmed_start = start;
        self.stopped_reads = None;
    }
    fn reset_failures(&mut self) {
        self.failed_since = None;
        self.failures = 0;
        self.dry_reported = false;
    }
    fn update_vast_rates(&mut self, slot: &Slot, info: &Inspection) {
        if self.kind != Kind::Vast {
            return;
        }
        // An out-of-range quote must exhaust credit rather than drop the charge.
        let update = |rate: &mut u64, configured: f64, live: f64| {
            if live.is_finite() && live > 0.0 {
                *rate = usd_to_micros(configured.max(live)).unwrap_or(u64::MAX);
            }
        };
        update(&mut self.compute, slot.dph_usd, info.rate);
        if let Some(storage) = info.storage_cost {
            update(&mut self.storage, slot.storage_dph_usd, storage);
        }
    }
    fn record_identity(&mut self, info: &Inspection) {
        if self.receipt_id != "burst-slot" {
            self.receipt_id.clone_from(&info.receipt_id);
        }
    }
    fn drain(&mut self) {
        self.before_drain = self.phase;
        self.phase = Phase::Draining(Instant::now());
    }
    // The provider rents nothing for this wake yet. Try again later.
    fn wake_refused(&mut self) {
        self.started = false;
        self.wake_failures = self.wake_failures.saturating_add(1);
        self.wake_retry =
            Some(Instant::now() + Duration::from_secs(1 << self.wake_failures.min(6)));
    }
    // End a wake at the deadline of its demand, whether or not it can be inspected. What
    // it may have started stays metered and tracked. Only new demand wakes it again.
    fn expire_wake(&mut self, boot_grace: Duration) -> bool {
        let creating = matches!(self.phase, Phase::CreatePending { .. });
        if !(creating || self.phase == Phase::Waking) || self.boot.elapsed() < boot_grace {
            return false;
        }
        self.wake_retry = None;
        self.wake_failures = 0;
        let tracked = self.meter.lease.is_some() || self.meter.create.is_some();
        self.billable = self.started || creating || tracked;
        if self.billable {
            self.phase = Phase::Unready;
            self.watchdog_due = true;
        } else {
            self.phase = Phase::Stopped;
        }
        true
    }
    /// Seconds until a wake in progress should be ready, or None without one. A wake
    /// past its boot time promises nothing.
    fn ready_in(&self, boot_grace: Duration) -> Option<u64> {
        let demanded = match self.phase {
            _ if self.retired => return None,
            Phase::Waking | Phase::CreatePending { .. } | Phase::RecoveringSleep { .. } => {
                self.boot
            }
            // The next boot starts only after this stop or sleep settles.
            Phase::Sleeping | Phase::SoftSleeping => self.wake_pending?,
            Phase::Stopping(reason) if !reason.retires(self.kind) => self.wake_pending?,
            _ => return None,
        };
        let left = boot_grace.saturating_sub(demanded.elapsed());
        let seconds = left.as_secs() + u64::from(left.subsec_nanos() > 0);
        (seconds > 0).then_some(seconds)
    }
    fn wake(&mut self, demanded: Instant) {
        self.wake_from_sleep = self.phase == Phase::SoftSleeping;
        self.phase = Phase::Waking;
        self.boot = demanded;
        self.scheduling_since = None;
        self.started = false;
        self.wake_retry = None;
        self.wake_failures = 0;
        self.wake_pending = None;
        // Readiness verifies the new boot before any request reaches it.
        self.canary.restart();
        self.reset_failures();
    }
}

struct State {
    budget: Budget,
    started: Instant,
    started_utc: Time,
    rentals: Vec<Rental>,
    selected: usize,
    generation: u64,
    boot_grace: Duration,
    floor_streams: usize,
    // Streams of the legacy listener on the floor, for any model.
    legacy_floor_streams: usize,
    burst_streams: usize,
    floor_healthy: bool,
    floor_canary: Canary,
    registry: Registry,
    breakers: HashMap<BackendId, Breaker>,
    recent: Recent,
    journal: Journal,
}

impl State {
    fn allows_static(
        &self,
        profile: Option<&ComputeProfile>,
        slot: &Slot,
        tier: BackendTier,
    ) -> bool {
        profile.is_none_or(|p| {
            evaluate_placement(p, &slot.posture(tier)).is_ok()
                && self.tripped_until(&BackendId::Static(tier)).is_none()
        })
    }
    fn floor_available(&self) -> bool {
        self.floor_healthy && !self.floor_canary.evicted()
    }
    fn burst_available(&self, idx: usize) -> bool {
        let r = &self.rentals[idx];
        r.phase == Phase::Ready && !r.canary.evicted() && !self.blocked(idx)
    }
    fn rental_idle(&self, idx: usize) -> Duration {
        let r = &self.rentals[idx];
        if r.active_streams > 0 || r.floor_streams > 0 {
            Duration::ZERO
        } else {
            r.activity.elapsed()
        }
    }
    fn idle(&self) -> Duration {
        if self.legacy_floor_streams + self.burst_streams > 0 {
            return Duration::ZERO;
        }
        self.rentals
            .iter()
            .enumerate()
            .filter(|(idx, r)| *idx == self.selected || r.phase != Phase::Stopped)
            .map(|(idx, _)| self.rental_idle(idx))
            .min()
            .expect("selected rental")
    }
    // Wake one rental for demand that it can serve. `spills` marks demand that the
    // fallback could serve too.
    fn demand(&mut self, idx: usize, spills: bool) {
        self.demand_since(idx, spills, Instant::now());
    }
    // The boot time runs from `demanded`, even if the wake can only start later.
    fn demand_since(&mut self, idx: usize, spills: bool, demanded: Instant) {
        let boot_grace = self.boot_grace;
        self.account();
        if self.block_wake(idx) {
            return;
        }
        let r = &mut self.rentals[idx];
        let expired = |at: Instant| at.elapsed() >= boot_grace;
        let new_boot = r.wake_pending.is_none_or(expired)
            && match r.phase {
                Phase::Stopped => true,
                Phase::Stopping(reason) => reason != Stop::Unschedulable,
                _ => false,
            };
        r.spills = spills || (r.spills && !new_boot);
        match r.phase {
            Phase::Stopped if !r.retired => {
                self.generation = self.generation.saturating_add(1);
                r.wake(demanded);
            }
            Phase::Unready if r.wake_from_sleep => {
                r.phase = Phase::SoftSleeping;
                r.wake(demanded);
            }
            Phase::SoftSleeping => r.wake(demanded),
            // More demand does not extend a wait that is still within its boot time.
            Phase::Stopping(_) | Phase::Sleeping => {
                if r.wake_pending.is_none_or(expired) {
                    r.wake_pending = Some(demanded);
                }
            }
            // Demand cannot save a machine that the slot must not use.
            Phase::Draining(_) if r.alert == Some(NOT_SPOT) => return,
            Phase::Draining(_) if r.wake_from_sleep => {
                r.phase = Phase::SoftSleeping;
                r.wake(demanded);
            }
            Phase::Draining(_) => r.phase = r.before_drain,
            Phase::Waking | Phase::CreatePending { .. } | Phase::RecoveringSleep { .. } => {}
            _ => return,
        }
        r.activity = Instant::now();
    }
    // Resume demand that waited for a stop or sleep, unless its boot time ran out.
    fn resume_demand(&mut self, idx: usize, spills: bool, demanded: Option<Instant>) {
        if let Some(at) = demanded.filter(|at| at.elapsed() < self.boot_grace) {
            self.demand_since(idx, spills, at);
        }
    }

    /// Match one reading of a Verda slot to its create and machine on record. False
    /// means that the machine is missing, but nothing proves yet that it is gone.
    fn settle(&mut self, idx: usize, slot: &Slot, info: &Inspection, window: Duration) -> bool {
        let r = &mut self.rentals[idx];
        let Some(deployment) = slot.deployment.as_ref().filter(|_| r.kind == Kind::Verda) else {
            return true;
        };
        if info.status != ProviderStatus::Deleted {
            r.stopped_reads = None;
            // Receipts must never repeat an ID that holds a secret.
            let machine = (info.receipt_id == info.id).then(|| Machine {
                id: info.id.clone(),
                disk_mode: deployment.disk_mode(),
            });
            if r.meter.create.take().is_some() || r.meter.machine != machine {
                r.meter.machine = machine;
                self.event(idx, "machine_confirmed", None);
            }
            return true;
        }
        if r.meter.lease.is_some() || r.meter.create.is_some() {
            let known = r.meter.machine.as_ref().map(|m| &m.id);
            let proven = info.create_ended
                || [known, r.stop_target.as_ref()]
                    .into_iter()
                    .flatten()
                    .any(|id| info.ended.contains(id));
            let deleted = r.stop_acked && r.meter.create.is_none();
            if !proven && !deleted {
                if !r.reads_agree(window) {
                    return false;
                }
                if let Some(create) = &r.meter.create {
                    r.unlisted = Some(create.generation);
                }
            }
        }
        r.stopped_reads = None;
        let create = r.meter.create.take();
        let machine = r.meter.machine.take();
        // Otherwise the receipt that closes the lease records this too.
        if (create.is_some() || machine.is_some()) && r.meter.lease.is_none() {
            self.event(idx, "create_settled", None);
        }
        true
    }

    /// Handle a reading that failed. Several machines of one slot are still metered.
    fn unreadable(&mut self, idx: usize, slot: &Slot, err: &InspectError) {
        self.rentals[idx].alert = Some(err.message);
        if slot.provider != Kind::Verda {
            return;
        }
        // Only consecutive empty readings prove an absence.
        self.rentals[idx].stopped_reads = None;
        if !err.owned.is_empty() {
            self.account();
            self.observe(idx, ProviderStatus::Unknown);
        }
    }
}

pub(crate) struct Fabric {
    pub cfg: Config,
    pub upstream: Client,
    control: Client,
    probe: Client,
    providers: Vec<Provider>,
    state: Mutex<State>,
    pub slots: Arc<Semaphore>,
    notify: Notify,
    registered: Notify,
}

pub(crate) struct Lease {
    pub fabric: Arc<Fabric>,
    pub burst: Option<usize>,
    // A registered slot holds its own stream count. Its traffic never keeps a rental warm.
    pub dynamic: Option<Route>,
    // Whether the rental could serve this request, so queueing may wake it.
    pub burst_eligible: bool,
    // Seconds until a waking rental can serve this request, when the floor cannot.
    pub starting: Option<u64>,
    profile_listener: bool,
    // The rental that this legacy floor stream keeps warm, chosen at admission.
    warms: Option<usize>,
    pub permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl Lease {
    pub fn endpoint(&self) -> &str {
        match (&self.dynamic, self.burst) {
            (Some(route), _) => &route.endpoint,
            (None, Some(idx)) => &self.fabric.slot(idx).endpoint,
            (None, None) => &self.fabric.cfg.tier0.endpoint,
        }
    }
    pub fn floor(&self) -> bool {
        self.dynamic.is_none() && self.burst.is_none()
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        // A cold start reaches no backend, so it holds no stream.
        if self.dynamic.is_some() || self.starting.is_some() {
            return;
        }
        let mut s = self.fabric.lock();
        let warmed = if let Some(idx) = self.burst {
            s.rentals[idx].active_streams -= 1;
            s.burst_streams -= 1;
            Some(idx)
        } else {
            s.floor_streams -= 1;
            if !self.profile_listener {
                s.legacy_floor_streams -= 1;
            }
            if let Some(idx) = self.warms {
                s.rentals[idx].floor_streams -= 1;
            }
            self.warms
        };
        if let Some(idx) = warmed {
            s.rentals[idx].activity = Instant::now();
        }
    }
}

#[derive(PartialEq, Eq)]
enum Readiness {
    Ready,
    Sleeping,
    Unready,
}

fn valid_completion(v: &Value) -> bool {
    let text = |v: &Value| v.as_str().is_some_and(|s| !s.trim().is_empty());
    v["error"].is_null()
        && v["choices"].as_array().is_some_and(|choices| {
            choices.iter().any(|choice| {
                let content = &choice["message"]["content"];
                text(&choice["text"])
                    || text(content)
                    // Reasoning models can spend the whole probe before answering.
                    || text(&choice["message"]["reasoning_content"])
                    || text(&choice["message"]["reasoning"])
                    || content.as_array().is_some_and(|parts| {
                        parts
                            .iter()
                            .any(|part| part["type"] == "text" && text(&part["text"]))
                    })
            })
        })
}

impl Fabric {
    pub fn new(cfg: Config) -> Result<Arc<Self>> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = |connect| {
            Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .http1_only()
                .connect_timeout(connect)
        };
        // Limit only the connection. Streams have their own inactivity timeout.
        let upstream = client(UPSTREAM_CONNECT_TIMEOUT)
            .build()
            .map_err(|_| "cannot build proxy client")?;
        let probe = client(UPSTREAM_CONNECT_TIMEOUT)
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| "cannot build probe client")?;
        let control = client(Duration::from_secs(5))
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| "cannot build control client")?;
        let slots = Arc::new(Semaphore::new(cfg.policy.tier0_slots));
        let burst = std::iter::once(&cfg.tier1).chain(cfg.fallback.iter());
        let (journal, hydrated) = Journal::open_and_hydrate(&cfg);
        let budget = Budget::new(&cfg.policy, hydrated.totals, hydrated.now)?;
        let boot_grace = Duration::from_secs(cfg.policy.boot_grace_s);
        let mut rentals = burst
            .clone()
            .zip(hydrated.meters)
            .map(|(slot, meter)| Rental::new(slot, meter, hydrated.now, boot_grace))
            .collect::<Result<Vec<_>>>()?;
        // The demand behind an adopted boot is unknown. Assume it was for tier1's model.
        rentals[0].spills = cfg
            .fallback
            .as_ref()
            .is_some_and(|f| f.model.is_none() || f.model == cfg.tier1.model);
        let mut scopes = HashMap::new();
        let mut providers = Vec::new();
        for (slot, rental) in burst.zip(&rentals) {
            let scope = scopes
                .entry((slot.provider, slot.api_base()?))
                .or_insert_with(Arc::default);
            let provider = Provider::new(control.clone(), slot, Arc::clone(scope));
            provider.resume(slot, &rental.meter);
            providers.push(provider);
        }
        Ok(Arc::new(Self {
            cfg,
            upstream,
            control,
            probe,
            slots,
            providers,
            notify: Notify::new(),
            registered: Notify::new(),
            state: Mutex::new(State {
                rentals,
                selected: 0,
                generation: hydrated.generation,
                boot_grace,
                floor_streams: 0,
                legacy_floor_streams: 0,
                burst_streams: 0,
                floor_healthy: false,
                floor_canary: Canary::default(),
                registry: Registry::default(),
                breakers: HashMap::new(),
                recent: hydrated.recent,
                started: Instant::now(),
                started_utc: hydrated.now,
                budget,
                journal,
            }),
        }))
    }
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("fabric state")
    }
    pub fn slot(&self, idx: usize) -> &Slot {
        if idx == 0 {
            &self.cfg.tier1
        } else {
            self.cfg.fallback.as_ref().expect("configured fallback")
        }
    }

    fn serves(&self, idx: usize, model: Option<&str>) -> bool {
        let served = self.slot(idx).model.as_deref();
        model.is_none() || served.is_none() || served == model
    }
    /// The rental that demand for this model may wake. Prefer the selected one.
    fn eligible(&self, s: &State, model: Option<&str>) -> Option<usize> {
        std::iter::once(s.selected)
            .chain(0..s.rentals.len())
            .find(|idx| self.serves(*idx, model))
    }
    fn wake(&self, s: &mut State, idx: usize, model: Option<&str>) {
        let spills = idx == 0 && self.cfg.fallback.is_some() && self.serves(1, model);
        s.demand(idx, spills);
        self.notify.notify_one();
    }

    pub fn status(&self) -> Value {
        let s = self.lock();
        let r = &s.rentals[s.selected];
        let rate: f64 = s
            .rentals
            .iter()
            .filter(|r| r.billable)
            .fold(0.0_f64, |total, r| total + r.rate);
        let rate = if rate == 0.0 { 0.0 } else { rate };
        let slot = self.slot(s.selected);
        let p = &self.cfg.policy;
        json!({
            "budget": s.budget.status(s.journal.unavailable()),
            "tier0": {
                "pinned": self.cfg.tier0.pinned,
                "pin_reason": self.cfg.tier0.pin_reason,
                "lease_ttl_s": self.cfg.tier0.lease_ttl(p),
                "stopped_disk_ttl_s": self.cfg.tier0.disk_ttl(p),
                "state": if s.floor_healthy {"ready"} else {"unready"},
                "active_streams": s.floor_streams,
                "dph_usd": 0.0,
                "billable": false
            },
            "tier1": {
                "pinned": slot.pinned,
                "pin_reason": slot.pin_reason,
                "lease_ttl_s": slot.lease_ttl(p),
                "stopped_disk_ttl_s": slot.disk_ttl(p),
                "lease_started_utc": r.meter.lease.map(|t| t.to_rfc3339()),
                "stopped_since_utc": r.meter.stopped.map(|t| t.to_rfc3339()),
                "state": r.phase.label(),
                "active_streams": s.burst_streams,
                "dph_usd": rate,
                "billable": s.rentals.iter().any(|r| r.billable)
            },
            "generation": s.generation,
            "idle_seconds": s.idle().as_secs_f64(),
            "active_streams": s.floor_streams + s.burst_streams + s.registry.active_streams(),
            "journal": s.journal.status(),
            "estimated_dph_usd": rate,
            "recent_receipts": s.recent.receipts(),
            "slots": self.slot_telemetry(&s)
        })
    }
    pub fn ready(&self) -> bool {
        self.lock().floor_available()
    }

    /// Profile listeners require a declared match for a named model. The legacy
    /// listener retains its permissive floor and selected-rental behavior.
    pub fn route_for_profile(
        self: &Arc<Self>,
        profile: Option<&ComputeProfile>,
        model: Option<&str>,
        heavy: bool,
        excluded: &HashSet<BackendId>,
    ) -> Option<Lease> {
        let Some(profile) = profile else {
            return self.route(model, heavy);
        };
        let mut s = self.lock();
        let floor = s.floor_available()
            && !excluded.contains(&BackendId::Static(BackendTier::Tier0))
            && s.allows_static(Some(profile), &self.cfg.tier0, BackendTier::Tier0)
            && (model.is_none() || model == self.cfg.tier0.model.as_deref());
        let registered = model.and_then(|m| s.pick_registered(m, Some(profile), excluded));
        let prefer_burst = heavy || self.floor_busy(&s);
        let eligible = self.profile_rental(
            &mut s,
            profile,
            model,
            excluded,
            prefer_burst || (!floor && registered.is_none()),
        );
        let burst = eligible.filter(|&idx| s.burst_available(idx));
        let lease = |burst, dynamic| Lease {
            fabric: self.clone(),
            profile_listener: true,
            burst,
            dynamic,
            burst_eligible: eligible.is_some(),
            starting: None,
            warms: None,
            permit: None,
        };
        if !prefer_burst || burst.is_none() {
            if floor {
                s.floor_streams += 1;
                return Some(lease(None, None));
            }
            if registered
                .as_ref()
                .is_some_and(|r| burst.is_none_or(|idx| r.tier < burst_tier(idx)))
            {
                return Some(lease(None, registered));
            }
        }
        let idx = burst?;
        s.rentals[idx].active_streams += 1;
        s.burst_streams += 1;
        s.rentals[idx].activity = Instant::now();
        Some(lease(Some(idx), None))
    }

    fn profile_allows(
        &self,
        s: &State,
        idx: usize,
        profile: &ComputeProfile,
        model: Option<&str>,
        excluded: &HashSet<BackendId>,
    ) -> bool {
        let tier = burst_tier(idx);
        idx < s.rentals.len()
            && !s.rentals[idx].retired
            && !excluded.contains(&BackendId::Static(tier))
            && s.allows_static(Some(profile), self.slot(idx), tier)
            && (model.is_none() || self.slot(idx).model.as_deref() == model)
    }

    /// Whether the floor, or otherwise a burst slot, declares this model.
    fn owners(&self, model: Option<&str>) -> (bool, bool) {
        let floor = model.is_none() || model == self.cfg.tier0.model.as_deref();
        let burst = !floor
            && [Some(&self.cfg.tier1), self.cfg.fallback.as_ref()]
                .into_iter()
                .flatten()
                .any(|slot| slot.model.as_deref() == model);
        (floor, burst)
    }

    fn ready_in(
        &self,
        s: &State,
        profile: Option<&ComputeProfile>,
        model: Option<&str>,
        excluded: &HashSet<BackendId>,
    ) -> Option<u64> {
        let (floor_owns, burst_owns) = self.owners(model);
        // The legacy listener leaves such a model to its registered slots.
        if profile.is_none()
            && !floor_owns
            && !burst_owns
            && model.is_some_and(|m| s.registry.owns(m))
        {
            return None;
        }
        (0..s.rentals.len())
            .filter(|&idx| {
                !s.blocked(idx)
                    && match profile {
                        Some(p) => self.profile_allows(s, idx, p, model, excluded),
                        None => self.serves(idx, model),
                    }
            })
            .filter_map(|idx| s.rentals[idx].ready_in(s.boot_grace))
            .min()
    }

    /// Seconds until a rental that is waking now can serve a request that found no
    /// backend. None means that nothing is starting for it.
    pub fn starting(
        &self,
        profile: Option<&ComputeProfile>,
        model: Option<&str>,
        excluded: &HashSet<BackendId>,
    ) -> Option<u64> {
        self.ready_in(&self.lock(), profile, model, excluded)
    }

    fn profile_rental(
        &self,
        s: &mut State,
        profile: &ComputeProfile,
        model: Option<&str>,
        excluded: &HashSet<BackendId>,
        demand: bool,
    ) -> Option<usize> {
        let allowed = [0, 1].map(|idx| self.profile_allows(s, idx, profile, model, excluded));
        // Use an existing ready rental before starting another one.
        let mut candidates = std::iter::once(s.selected)
            .chain(0..s.rentals.len())
            .filter(|&idx| allowed[idx]);
        if let Some(idx) = candidates.clone().find(|&idx| s.burst_available(idx)) {
            return Some(idx);
        }
        let idx = candidates.next()?;
        if demand {
            s.demand(idx, idx == 0 && allowed[1]);
            self.notify.notify_one();
        }
        Some(idx)
    }

    pub fn press_for_profile(
        &self,
        profile: Option<&ComputeProfile>,
        model: Option<&str>,
        heavy: bool,
        excluded: &HashSet<BackendId>,
    ) {
        let Some(profile) = profile else {
            return self.press(model);
        };
        let mut s = self.lock();
        if heavy || self.floor_busy(&s) {
            self.profile_rental(&mut s, profile, model, excluded, true);
        }
    }

    fn floor_busy(&self, s: &State) -> bool {
        let policy = &self.cfg.policy;
        let limit = policy
            .wake_concurrency
            .unwrap_or_else(|| policy.tier0_slots.saturating_mul(7).div_ceil(10));
        s.floor_streams + 1 >= limit && (policy.tier0_slots > 1 || s.floor_streams > 0)
    }

    /// Choose a backend for a request. None means that the model has an owner,
    /// but no healthy backend can serve it.
    pub fn route(self: &Arc<Self>, model: Option<&str>, heavy: bool) -> Option<Lease> {
        let mut guard = self.lock();
        let s = &mut *guard;
        let lease = |burst, dynamic, burst_eligible| Lease {
            fabric: self.clone(),
            profile_listener: false,
            burst,
            dynamic,
            burst_eligible,
            starting: None,
            warms: None,
            permit: None,
        };
        let (floor_owns, burst_owns) = self.owners(model);
        let registered = model.and_then(|m| s.pick_registered(m, None, &HashSet::new()));
        if !floor_owns && !burst_owns {
            if registered.is_some() {
                return Some(lease(None, registered, false));
            }
            if model.is_some_and(|m| s.registry.owns(m)) {
                return None;
            }
        }
        // A rental that declares another model cannot serve this one.
        let eligible = self.eligible(s, model);
        let burst_eligible = eligible.is_some();
        if let Some(idx) = eligible
            && (heavy
                || burst_owns
                || self.floor_busy(s)
                || matches!(
                    s.rentals[idx].phase,
                    Phase::Draining(_) | Phase::Sleeping | Phase::SoftSleeping
                ))
        {
            self.wake(s, idx, model);
        }
        // Requests for models without any known owner may use a ready rental, but
        // never wake one.
        let target = eligible.or((!floor_owns && !burst_owns).then_some(s.selected));
        if let Some(idx) = target
            && s.burst_available(idx)
        {
            s.rentals[idx].active_streams += 1;
            s.burst_streams += 1;
            s.rentals[idx].activity = Instant::now();
            return Some(lease(Some(idx), None, true));
        }
        if registered.is_some() && (burst_owns || !s.floor_available()) {
            return Some(lease(None, registered, burst_eligible));
        }
        if s.floor_canary.evicted() {
            return None;
        }
        // A floor that declares no model may serve any of them.
        let floor_serves = s.floor_available() && (!burst_owns || self.cfg.tier0.model.is_none());
        let starting = if floor_serves {
            None
        } else {
            self.ready_in(s, None, model, &HashSet::new())
        };
        // A floor that declares another model would answer with the wrong one.
        if starting.is_none() && burst_owns && self.cfg.tier0.model.is_some() {
            return None;
        }
        let mut lease = lease(None, None, burst_eligible);
        lease.starting = starting;
        if starting.is_none() {
            s.floor_streams += 1;
            s.legacy_floor_streams += 1;
            // Demand for another model must not keep a paid rental awake.
            lease.warms = Some(s.selected).filter(|&idx| self.serves(idx, model));
            if let Some(idx) = lease.warms {
                s.rentals[idx].floor_streams += 1;
                s.rentals[idx].activity = Instant::now();
            }
        }
        Some(lease)
    }
    #[cfg(test)]
    pub fn admit(self: &Arc<Self>, heavy: bool) -> Lease {
        self.route(None, heavy).expect("available floor")
    }
    #[cfg(test)]
    pub fn queue_pressure(&self) {
        self.press(None);
    }
    /// A request for this model waited too long for the floor.
    pub fn press(&self, model: Option<&str>) {
        let mut s = self.lock();
        if let Some(idx) = self.eligible(&s, model) {
            self.wake(&mut s, idx, model);
        }
    }
    /// Persist the accounting before exit.
    pub fn flush(&self) {
        let mut s = self.lock();
        s.account();
        let now = s.budget.now;
        s.flush(now);
    }

    async fn health(&self, slot: &Slot) -> bool {
        let health = format!("{}/health", slot.endpoint.trim_end_matches('/'));
        for url in std::iter::once(health.as_str()).chain(slot.heartbeat_url.as_deref()) {
            if !self
                .probe
                .get(url)
                .send()
                .await
                .is_ok_and(|r| r.status() == StatusCode::OK)
            {
                return false;
            }
        }
        true
    }
    async fn readiness(&self, slot: &Slot) -> Readiness {
        if slot.sleep_mode_enabled && self.is_sleeping(slot).await == Some(true) {
            return Readiness::Sleeping;
        }
        if !self.inference_ready(slot).await {
            return Readiness::Unready;
        }
        if slot.sleep_mode_enabled {
            return match self.is_sleeping(slot).await {
                Some(false) => Readiness::Ready,
                Some(true) => Readiness::Sleeping,
                None => Readiness::Unready,
            };
        }
        Readiness::Ready
    }

    async fn inference_ready(&self, slot: &Slot) -> bool {
        if !self.health(slot).await {
            return false;
        }
        let Some(models) = self.listed_models(&slot.endpoint).await else {
            return false;
        };
        let Some(model) = models
            .iter()
            .find(|id| slot.model.as_ref().is_none_or(|want| want == *id))
        else {
            return false;
        };
        !slot.canary || self.completes(&slot.endpoint, model).await
    }
    async fn is_sleeping(&self, slot: &Slot) -> Option<bool> {
        let base = slot.dev_sleep_url.as_ref()?.trim_end_matches('/');
        let r = self
            .control
            .get(format!("{base}/is_sleeping"))
            .send()
            .await
            .ok()?;
        if r.status() != StatusCode::OK {
            return None;
        }
        let v = r.json::<Value>().await.ok()?;
        v.as_bool().or_else(|| v["is_sleeping"].as_bool())
    }
    // None means the backend may have applied the action before the response was lost.
    async fn sleep_action(&self, slot: &Slot, sleep: bool) -> Option<bool> {
        let base = slot
            .dev_sleep_url
            .as_ref()
            .expect("validated")
            .trim_end_matches('/');
        let req = if sleep {
            self.control
                .post(format!("{base}/sleep?level=1"))
                .json(&json!({"level":"1"}))
        } else {
            self.control.post(format!("{base}/wake_up"))
        };
        let status = req.send().await.ok()?.status();
        if status.is_success() {
            Some(true)
        } else if matches!(
            status,
            StatusCode::BAD_REQUEST
                | StatusCode::UNAUTHORIZED
                | StatusCode::FORBIDDEN
                | StatusCode::NOT_FOUND
                | StatusCode::METHOD_NOT_ALLOWED
        ) {
            Some(false)
        } else {
            None
        }
    }

    pub async fn initialize(&self) {
        let healthy = self.health(&self.cfg.tier0).await;
        self.lock().floor_healthy = healthy;
        for (idx, provider) in self.providers.iter().enumerate() {
            let slot = self.slot(idx);
            let create = self.create_generation(idx);
            let info = match provider.inspect_owned(slot, None, create).await {
                Ok(InspectOutcome::Observed(info)) => info,
                Ok(InspectOutcome::Deferred) => continue,
                Err(err) => {
                    self.lock().unreadable(idx, slot, &err);
                    continue;
                }
            };
            let mut s = self.lock();
            s.rentals[idx].update_vast_rates(slot, &info);
            s.account();
            // Machines on record can be missing from one reading after a restart.
            if !s.settle(idx, slot, &info, self.reconcile_window()) {
                continue;
            }
            let unsettled = s.rentals[idx].start_unsettled(info.status, self.reconcile_window());
            if !unsettled {
                s.observe(idx, info.status);
            }
            s.record_confirmation(idx);
            let off = info.off(slot.provider);
            let r = &mut s.rentals[idx];
            r.alert = info.alert;
            r.billable = unsettled || !off;
            r.rate = info.rate;
            r.receipt_id.clone_from(&info.receipt_id);
            if off {
                r.phase = Phase::Stopped;
            } else if !info.activates(slot) {
                r.alert = Some(NOT_SPOT);
                r.phase = Phase::Unready;
            } else if info.status == ProviderStatus::Scheduling {
                r.adopt_scheduling();
            }
        }
    }

    fn create_generation(&self, idx: usize) -> Option<u64> {
        let s = self.lock();
        s.rentals[idx].meter.create.as_ref().map(|c| c.generation)
    }

    pub async fn run(&self) -> Result<()> {
        tokio::select! {
            result = self.reconcile() => result,
            () = self.accounting() => Ok(()),
        }
    }

    // Meter spend and enforce its limits on a clock of their own, so that no
    // provider or health request can delay them.
    async fn accounting(&self) {
        let mut flush =
            tokio::time::interval(Duration::from_secs(self.cfg.policy.reconcile_interval_s));
        let mut sweep = tokio::time::interval(Duration::from_millis(200));
        flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let flush = tokio::select! { _=flush.tick()=>true,_=sweep.tick()=>false };
            self.enforce_limits(flush);
        }
    }

    fn enforce_limits(&self, flush: bool) {
        let mut s = self.lock();
        let before = s.budget.blocked();
        s.account();
        if flush {
            let now = s.budget.now;
            s.flush(now);
        }
        let mut changed = s.budget.blocked() != before;
        for idx in 0..s.rentals.len() {
            let phase = s.rentals[idx].phase;
            s.enforce(idx, self.slot(idx), &self.cfg.policy);
            changed |= s.rentals[idx].phase != phase;
        }
        if changed {
            self.notify.notify_one();
        }
    }

    async fn reconcile(&self) -> Result<()> {
        let mut reconcile =
            tokio::time::interval(Duration::from_secs(self.cfg.policy.reconcile_interval_s));
        let mut scale = tokio::time::interval(Duration::from_millis(200));
        reconcile.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        scale.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut first = 0;
        loop {
            let watchdog = tokio::select! { _=reconcile.tick()=>true,_=scale.tick()=>false,_=self.notify.notified()=>false };
            let mut next = first;
            for offset in 0..self.providers.len() {
                let idx = (first + offset) % self.providers.len();
                if self.tick(idx, watchdog).await? && offset == 0 {
                    next = (idx + 1) % self.providers.len();
                }
            }
            first = next;
            if watchdog {
                let healthy = self.health(&self.cfg.tier0).await;
                self.lock().floor_healthy = healthy;
            }
        }
    }

    // How long a machine that is already rented may take to leave an unclear sleep.
    fn recovery_horizon(&self) -> Duration {
        let policy = &self.cfg.policy;
        Duration::from_secs(policy.boot_grace_s.max(policy.scheduling_timeout_s))
    }

    fn reconcile_window(&self) -> Duration {
        Duration::from_secs(self.cfg.policy.create_reconcile_s.into())
    }

    async fn tick(&self, idx: usize, watchdog: bool) -> Result<bool> {
        let slot = self.slot(idx);
        let boot_grace = Duration::from_secs(self.cfg.policy.boot_grace_s);
        let (phase, generation, activity, idle_stop_due, target, watchdog, create) = {
            let mut s = self.lock();
            let p = &self.cfg.policy;
            s.account();
            if watchdog {
                let now = s.budget.now;
                s.flush(now);
            }
            s.enforce(idx, slot, p);
            let idle = s.rental_idle(idx);
            let generation = s.generation;
            let r = &mut s.rentals[idx];
            let was_draining = matches!(r.phase, Phase::Draining(_));
            match r.phase {
                Phase::RecoveringSleep { .. } if r.boot.elapsed() >= self.recovery_horizon() => {
                    r.phase = Phase::Stopping(Stop::SleepRecovery);
                }
                Phase::Ready | Phase::SoftSleeping
                    if idle >= Duration::from_secs(p.idle_stop_s) =>
                {
                    r.drain();
                }
                Phase::Ready
                    if slot.sleep_mode_enabled
                        && p.soft_sleep_idle_s
                            .is_some_and(|s| idle >= Duration::from_secs(s))
                        && !idle.is_zero() =>
                {
                    r.phase = Phase::Sleeping
                }
                _ => {}
            }
            let due = was_draining
                && matches!(r.phase, Phase::Draining(at) if at.elapsed() >= Duration::from_secs(p.drain_grace_s))
                && idle >= Duration::from_secs(p.idle_stop_s);
            r.watchdog_due |= watchdog;
            let target = r.stop_target.clone();
            // Follow a create or a missing machine closely until its fate is known.
            let create = r.meter.create.as_ref().map(|c| c.generation);
            let unsettled =
                r.kind == Kind::Verda && (create.is_some() || r.stopped_reads.is_some());
            let inspect = r.watchdog_due || unsettled;
            (
                r.phase, generation, r.activity, due, target, inspect, create,
            )
        };
        if matches!(phase, Phase::Terminating(..)) {
            return Ok(false);
        }
        if phase == Phase::Sleeping {
            let slept = self.sleep_action(slot, true).await;
            let mut s = self.lock();
            let r = &mut s.rentals[idx];
            // A lease or budget limit may have claimed the rental during the request.
            if r.phase != phase {
                return Ok(true);
            }
            let pending = std::mem::take(&mut r.wake_pending);
            match slept {
                Some(true) => r.phase = Phase::SoftSleeping,
                Some(false) => r.phase = Phase::Ready,
                None => {
                    r.phase = Phase::SoftSleeping;
                    r.wake(Instant::now());
                    r.phase = Phase::RecoveringSleep {
                        asleep_observed: false,
                    };
                }
            }
            r.wake_from_sleep = slept != Some(false);
            if r.phase == Phase::SoftSleeping {
                let spills = r.spills;
                s.resume_demand(idx, spills, pending);
            }
            return Ok(false);
        }
        if !watchdog
            && !idle_stop_due
            && !matches!(
                phase,
                Phase::Waking
                    | Phase::RecoveringSleep { .. }
                    | Phase::CreatePending { .. }
                    | Phase::Stopping(_)
            )
        {
            return Ok(false);
        }
        let provider = &self.providers[idx];
        let result = provider
            .inspect_owned(slot, target.as_deref(), create)
            .await;
        let info = match result {
            Ok(InspectOutcome::Deferred) => {
                // A long back-off must not extend a wake past its boot time.
                self.lock().rentals[idx].expire_wake(boot_grace);
                return Ok(false);
            }
            Ok(InspectOutcome::Observed(info)) => {
                self.lock().rentals[idx].watchdog_due = false;
                info
            }
            Err(err) => {
                {
                    let mut s = self.lock();
                    s.unreadable(idx, slot, &err);
                    let idle = s.rental_idle(idx);
                    let r = &mut s.rentals[idx];
                    r.watchdog_due = false;
                    let expired = r.expire_wake(boot_grace);
                    // A stopped spot slot without a lease rents nothing, so a failed read
                    // cannot make it billable. Assume the worst for any other slot.
                    let empty = slot.spot() && r.phase == Phase::Stopped && r.meter.lease.is_none();
                    if !expired && !empty {
                        r.billable = true;
                    }
                    r.reset_failures();
                    if r.phase != phase || err.owned.is_empty() {
                        return Ok(true);
                    }
                    if idle_stop_due
                        && r.activity == activity
                        && idle >= Duration::from_secs(self.cfg.policy.idle_stop_s)
                    {
                        r.phase = Phase::Stopping(Stop::Idle);
                    }
                }
                self.stop_all(idx, err.owned).await;
                return Ok(true);
            }
        };
        {
            let mut s = self.lock();
            if s.generation != generation {
                return Ok(true);
            }
            if s.rentals[idx].phase != phase {
                if s.rentals[idx].phase == Phase::Ready && info.status == ProviderStatus::Scheduling
                {
                    s.rentals[idx].adopt_scheduling();
                }
                return Ok(true);
            }
            s.rentals[idx].update_vast_rates(slot, &info);
            s.account();
            if !s.settle(idx, slot, &info, self.reconcile_window()) {
                let r = &mut s.rentals[idx];
                r.billable = true;
                r.expire_wake(boot_grace);
                return Ok(true);
            }
            s.rentals[idx].alert = info.alert;
            // A stopped/absent read can lag an acknowledged or ambiguous start.
            let unsettled = s.rentals[idx].start_unsettled(info.status, self.reconcile_window());
            let pending = unsettled
                || matches!(phase, Phase::CreatePending { .. })
                || (phase == Phase::Waking && s.rentals[idx].started);
            if !pending
                || !matches!(
                    info.status,
                    ProviderStatus::Stopped | ProviderStatus::Exited | ProviderStatus::Deleted
                )
            {
                s.observe(idx, info.status);
            }
            s.record_confirmation(idx);
            let r = &mut s.rentals[idx];
            let started = matches!(phase, Phase::CreatePending { .. })
                || (phase == Phase::Waking && r.started);
            if slot.provider == Kind::Verda && started && info.status == ProviderStatus::Deleted {
                // Verda placed no machine, or evicted it during the boot.
                r.billable = false;
                r.phase = Phase::Waking;
                r.wake_from_sleep = false;
                r.wake_refused();
                r.reset_failures();
                s.observe(idx, ProviderStatus::Deleted);
                return Ok(true);
            }
            if phase == Phase::Stopping(Stop::StoppedDisk)
                && !matches!(
                    info.status,
                    ProviderStatus::Stopped | ProviderStatus::Exited | ProviderStatus::Deleted
                )
                && r.stop_sent.is_none()
            {
                r.phase = Phase::Unready;
                return Ok(true);
            }
            if !info.off(slot.provider) {
                r.record_identity(&info);
                r.rate = info.rate;
                if !r.billable && phase == Phase::Stopped {
                    r.boot = Instant::now();
                }
                r.billable = true;
                if !info.activates(slot) {
                    // Meter the machine and stop it when idle, but never start or use it.
                    r.alert = Some(NOT_SPOT);
                    if !matches!(
                        phase,
                        Phase::Stopped | Phase::Unready | Phase::Draining(_) | Phase::Stopping(_)
                    ) {
                        r.phase = Phase::Unready;
                        r.started = false;
                        r.wake_from_sleep = false;
                        return Ok(true);
                    }
                } else if info.status == ProviderStatus::Scheduling
                    && matches!(phase, Phase::Stopped | Phase::Unready | Phase::Ready)
                {
                    r.adopt_scheduling();
                    return Ok(true);
                }
            } else if !idle_stop_due
                && !matches!(
                    phase,
                    Phase::Waking
                        | Phase::RecoveringSleep { .. }
                        | Phase::CreatePending { .. }
                        | Phase::Stopping(_)
                )
            {
                r.billable = unsettled;
                r.phase = Phase::Stopped;
                r.reset_failures();
                return Ok(true);
            } else if phase == Phase::Waking && !pending {
                r.billable = false;
            }
        }
        match phase {
            Phase::Draining(_) if idle_stop_due => {
                self.stopping(idx, Stop::Idle, &info, phase, generation, activity)
                    .await?
            }
            Phase::Stopping(reason) => {
                self.stopping(idx, reason, &info, phase, generation, activity)
                    .await?
            }
            Phase::RecoveringSleep { asleep_observed } => {
                let remaining = self
                    .recovery_horizon()
                    .saturating_sub(self.lock().rentals[idx].boot.elapsed());
                let recover = async {
                    // A false snapshot cannot order a wake after the timed-out sleep.
                    if asleep_observed || self.is_sleeping(slot).await == Some(true) {
                        {
                            let mut s = self.lock();
                            let r = &mut s.rentals[idx];
                            if r.phase != phase {
                                return;
                            }
                            r.phase = Phase::RecoveringSleep {
                                asleep_observed: true,
                            };
                        }
                        self.waking(idx, &info, generation).await;
                    }
                };
                if remaining.is_zero() || tokio::time::timeout(remaining, recover).await.is_err() {
                    let mut s = self.lock();
                    let r = &mut s.rentals[idx];
                    if matches!(r.phase, Phase::RecoveringSleep { .. }) {
                        r.phase = Phase::Stopping(Stop::SleepRecovery);
                    }
                }
            }
            Phase::CreatePending { .. } => {
                self.lock().rentals[idx].phase = Phase::Waking;
                self.waking(idx, &info, generation).await;
            }
            Phase::Waking => self.waking(idx, &info, generation).await,
            Phase::SoftSleeping | Phase::Draining(_) => {}
            _ => self.watchdog(idx, phase, generation, &info).await?,
        }
        Ok(true)
    }

    async fn waking(&self, idx: usize, info: &Inspection, generation: u64) {
        let slot = self.slot(idx);
        let (phase, started, from_sleep, boot, boot_grace) = {
            let s = self.lock();
            let r = &s.rentals[idx];
            (r.phase, r.started, r.wake_from_sleep, r.boot, s.boot_grace)
        };
        if !started {
            // Capacity can stay out for hours. Rent it only while the demand is recent.
            if slot.provider == Kind::Verda && phase == Phase::Waking {
                let mut s = self.lock();
                let r = &mut s.rentals[idx];
                if r.phase == phase && r.expire_wake(boot_grace) {
                    return;
                }
            }
            if self.lock().rentals[idx]
                .wake_retry
                .is_some_and(|at| Instant::now() < at)
            {
                return;
            }
            {
                let mut s = self.lock();
                s.account();
                if s.block_wake(idx) {
                    s.rentals[idx].phase = if info.off(slot.provider) {
                        Phase::Stopped
                    } else {
                        Phase::Unready
                    };
                    return;
                }
            }
            let ok = if from_sleep {
                self.sleep_action(slot, false).await == Some(true)
            } else if matches!(
                info.status,
                ProviderStatus::Stopped | ProviderStatus::Deleted | ProviderStatus::Exited
            ) {
                self.lock().rentals[idx].billable = true;
                // A token renewal can outlast the demand, the budget or this wake.
                let admit = || {
                    let mut s = self.lock();
                    s.account();
                    let r = &s.rentals[idx];
                    let late = slot.provider == Kind::Verda && r.boot.elapsed() >= boot_grace;
                    r.phase == phase && r.boot == boot && !late && !s.blocked(idx)
                };
                let creates =
                    slot.provider == Kind::Verda && info.status == ProviderStatus::Deleted;
                let outcome = if creates && !self.record_create(idx, slot, generation).await {
                    Err("cannot record the create")
                } else {
                    let provider = &self.providers[idx];
                    provider.start(slot, info, generation, &admit).await
                };
                let mut s = self.lock();
                if creates && outcome.is_err() {
                    // Verda did not accept it, so nothing is outstanding.
                    s.rentals[idx].meter.create = None;
                    s.event(idx, "create_refused", None);
                }
                if let Ok(outcome) = &outcome {
                    let ambiguous = matches!(outcome, StartOutcome::Ambiguous);
                    s.rentals[idx].unconfirmed(ambiguous && slot.provider == Kind::Vast);
                    s.observe(idx, ProviderStatus::Loading);
                    s.record_confirmation(idx);
                }
                match outcome {
                    Ok(StartOutcome::Acknowledged) => true,
                    // Repeating a start is safe, so retry it while the lease runs.
                    Ok(StartOutcome::Ambiguous) if slot.provider == Kind::Vast => false,
                    Ok(StartOutcome::Ambiguous) => {
                        let r = &mut s.rentals[idx];
                        if r.phase == phase {
                            r.phase = Phase::CreatePending { generation };
                        }
                        return;
                    }
                    Err(_) => false,
                }
            } else {
                info.status != ProviderStatus::Unknown
            };
            let mut s = self.lock();
            let r = &mut s.rentals[idx];
            if ok {
                r.started = true;
                r.billable = true;
            } else {
                // An unconfirmed start may still be running.
                r.billable = r.meter.unconfirmed_start || !info.off(slot.provider);
                r.wake_refused();
            }
            return;
        }
        if info.status == ProviderStatus::Scheduling {
            let mut s = self.lock();
            let r = &mut s.rentals[idx];
            if r.phase == Phase::Waking
                && r.active_streams == 0
                && r.scheduling_since
                    .get_or_insert_with(Instant::now)
                    .elapsed()
                    >= Duration::from_secs(self.cfg.policy.scheduling_timeout_s)
            {
                r.phase = Phase::Stopping(Stop::Unschedulable);
            }
            return;
        }
        self.lock().rentals[idx].scheduling_since = None;
        let readiness = if info.status == ProviderStatus::Running {
            self.readiness(slot).await
        } else {
            Readiness::Unready
        };
        let mut s = self.lock();
        let r = &mut s.rentals[idx];
        // A lease or budget limit may have claimed the rental during the checks.
        if r.phase != phase {
            return;
        }
        let recovering = matches!(r.phase, Phase::RecoveringSleep { .. });
        let horizon = if recovering {
            self.recovery_horizon()
        } else {
            boot_grace
        };
        let expired = r.boot.elapsed() >= horizon;
        if expired && recovering {
            r.phase = Phase::Stopping(Stop::SleepRecovery);
            return;
        }
        match readiness {
            Readiness::Sleeping => {
                r.wake_from_sleep = true;
                r.started = false;
            }
            Readiness::Ready => {
                if phase == Phase::Waking {
                    r.activity = Instant::now();
                }
                r.phase = Phase::Ready;
                r.wake_from_sleep = false;
            }
            Readiness::Unready => {
                if expired {
                    r.phase = Phase::Unready;
                }
            }
        }
    }

    // Put a create on record before Verda can receive it.
    async fn record_create(&self, idx: usize, slot: &Slot, generation: u64) -> bool {
        let synced = {
            let mut s = self.lock();
            let Some(deployment) = &slot.deployment else {
                return false;
            };
            let started = s.budget.now;
            let r = &mut s.rentals[idx];
            let unlisted = r.unlisted == Some(generation);
            let age = chrono::TimeDelta::from_std(r.boot.elapsed()).unwrap_or_default();
            r.meter.create = Some(PendingCreate {
                generation,
                started,
                demanded: started - age,
                disk: deployment.disk_mode(),
                before: self.providers[idx].begin_create(slot, generation, unlisted),
            });
            let place = s.event(idx, "create_requested", None);
            s.journal.synced(place)
        };
        synced.await
    }

    // Delete every machine of a slot that has several, once a stop has claimed it.
    async fn stop_all(&self, idx: usize, machines: Vec<String>) {
        let slot = self.slot(idx);
        let phase = {
            let mut s = self.lock();
            let r = &mut s.rentals[idx];
            let Phase::Stopping(reason) = r.phase else {
                return;
            };
            let recent = |at: Instant| at.elapsed() < STOP_RESEND;
            if r.stop_sent.is_some_and(recent) || (!reason.destroy() && r.active_streams > 0) {
                return;
            }
            r.stop_sent = Some(Instant::now());
            r.stop_acked = false;
            r.phase
        };
        let provider = &self.providers[idx];
        let mut acknowledged = true;
        for id in &machines {
            acknowledged &= match provider.prepare_stop(slot, id).await {
                Ok(request) => provider.submit_stop(slot, request).await,
                Err(_) => false,
            };
        }
        let r = &mut self.lock().rentals[idx];
        if r.phase == phase {
            r.stop_acked = acknowledged;
        }
    }

    async fn watchdog(
        &self,
        idx: usize,
        phase: Phase,
        generation: u64,
        info: &Inspection,
    ) -> Result<()> {
        let slot = self.slot(idx);
        let healthy = info.status == ProviderStatus::Running && self.health(slot).await;
        let usable = healthy && info.activates(slot);
        let readiness = if usable && matches!(phase, Phase::Stopped | Phase::Unready) {
            self.readiness(slot).await
        } else {
            Readiness::Unready
        };
        let mut s = self.lock();
        if s.generation != generation || s.rentals[idx].phase != phase {
            return Ok(());
        }
        let pinned = s.rentals[idx].active_streams > 0;
        let idle = s.rental_idle(idx);
        let r = &mut s.rentals[idx];
        if healthy {
            r.reset_failures();
            if readiness == Readiness::Sleeping {
                r.phase = Phase::SoftSleeping;
                r.wake_from_sleep = true;
            } else if readiness == Readiness::Ready {
                r.phase = Phase::Ready;
            } else if matches!(phase, Phase::Unready | Phase::Stopped) {
                r.phase = Phase::Unready;
                if !pinned
                    && idle >= Duration::from_secs(self.cfg.policy.idle_stop_s)
                    && r.boot.elapsed() >= Duration::from_secs(self.cfg.policy.boot_grace_s)
                {
                    r.drain();
                }
            }
        } else {
            r.phase = Phase::Unready;
            if info.status != ProviderStatus::Running
                || pinned
                || r.boot.elapsed() < Duration::from_secs(self.cfg.policy.boot_grace_s)
            {
                r.reset_failures();
                if slot.provider == Kind::Verda
                    && !slot.pinned
                    && !self.cfg.policy.dry_run
                    && info.status == ProviderStatus::Stopped
                    && idle >= Duration::from_secs(self.cfg.policy.idle_stop_s)
                    && r.boot.elapsed() >= Duration::from_secs(self.cfg.policy.boot_grace_s)
                {
                    r.drain();
                }
                return Ok(());
            }
            r.failures = r.failures.saturating_add(1);
            if r.failed_since.get_or_insert_with(Instant::now).elapsed()
                >= Duration::from_secs(self.cfg.policy.zombie_grace_s)
            {
                if self.cfg.policy.dry_run {
                    if !r.dry_reported {
                        r.dry_reported = true;
                        s.event(idx, "zombie_detected_dry_run", Some(0.0));
                    }
                } else {
                    r.phase = Phase::Stopping(Stop::Zombie);
                }
            }
        }
        Ok(())
    }

    async fn stopping(
        &self,
        idx: usize,
        reason: Stop,
        info: &Inspection,
        observed: Phase,
        generation: u64,
        activity: Instant,
    ) -> Result<()> {
        let slot = self.slot(idx);
        let off = if reason.destroy() {
            info.status == ProviderStatus::Deleted
        } else {
            info.off(slot.provider)
        };
        if reason == Stop::Unschedulable
            && !off
            && info.status != ProviderStatus::Scheduling
            && self.lock().rentals[idx].stop_sent.is_none()
        {
            if matches!(
                info.status,
                ProviderStatus::Running | ProviderStatus::Loading
            ) {
                let mut s = self.lock();
                let r = &mut s.rentals[idx];
                r.phase = Phase::Waking;
                r.started = true;
                r.scheduling_since = None;
                r.boot = Instant::now();
            }
            return Ok(());
        }
        let request = if off {
            None
        } else {
            let prepared = if reason.destroy() {
                self.providers[idx].prepare_destroy(slot, &info.id).await
            } else {
                self.providers[idx].prepare_stop(slot, &info.id).await
            };
            let Ok(req) = prepared else {
                return Ok(());
            };
            req
        };
        {
            let mut s = self.lock();
            if s.generation != generation
                || s.rentals[idx].phase != observed
                || (!reason.destroy() && s.rentals[idx].active_streams != 0)
            {
                return Ok(());
            }
            if matches!(observed, Phase::Draining(_))
                && (s.rentals[idx].activity != activity
                    || s.rental_idle(idx) < Duration::from_secs(self.cfg.policy.idle_stop_s))
            {
                return Ok(());
            }
            let r = &mut s.rentals[idx];
            if !off {
                if (info.status == ProviderStatus::Unknown
                    && !matches!(reason, Stop::LeaseExpired | Stop::BudgetExhausted))
                    || r.stop_sent.is_some_and(|at| at.elapsed() < STOP_RESEND)
                {
                    return Ok(());
                }
                if r.stop_target.as_ref() != Some(&info.id) {
                    r.stop_acked = false;
                    r.stop_target = Some(info.id.clone());
                }
                r.stop_sent = Some(Instant::now());
            }
            r.phase = Phase::Stopping(reason);
        }
        if !off {
            // A lost acknowledgement also needs readback before any retry.
            let acknowledged = if reason.destroy() {
                self.providers[idx].submit_destroy(slot, request).await
            } else {
                self.providers[idx].submit_stop(slot, request).await
            };
            let r = &mut self.lock().rentals[idx];
            r.stop_acked |= acknowledged && r.phase == Phase::Stopping(reason);
            return Ok(());
        }
        let mut s = self.lock();
        let r = &mut s.rentals[idx];
        let saved = r.rate;
        r.billable = false;
        r.record_identity(info);
        r.phase = Phase::Stopped;
        r.stop_sent = None;
        r.stop_acked = false;
        let (pending, spills) = (std::mem::take(&mut r.wake_pending), r.spills);
        let demanded = pending.unwrap_or(r.boot);
        let event = match reason {
            Stop::BudgetExhausted => "budget_exhausted_destroyed",
            Stop::LeaseExpired => "lease_expired_destroyed",
            Stop::StoppedDisk => "stopped_disk_auto_destroyed",
            Stop::Idle => "tier1_auto_stopped",
            Stop::SleepRecovery => "sleep_recovery_stopped",
            Stop::Zombie => "zombie_auto_stopped",
            Stop::Unschedulable => "slot_unschedulable",
        };
        r.retired = reason.retires(slot.provider);
        s.event(idx, event, Some(saved));
        s.rentals[idx].stop_target = None;
        s.rentals[idx].reset_failures();
        if info.replacement_present {
            let r = &mut s.rentals[idx];
            r.billable = true;
            r.phase = Phase::Unready;
            r.watchdog_due = true;
            r.boot = Instant::now();
        }
        if reason == Stop::Unschedulable && idx == 0 && self.cfg.fallback.is_some() {
            s.selected = 1;
            if spills {
                s.resume_demand(1, false, Some(demanded));
            }
        } else {
            s.resume_demand(idx, spills, pending);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
