mod accounting;
mod breaker;
mod canary;
mod registry;
mod verda;

use crate::{
    Config, Result,
    budget::{Budget, Charge, Created, Meter, Time},
    config::{Kind, Slot, micros as usd_to_micros},
    journal::{Journal, Recent},
    provider::{
        CreateOutcome, InspectOutcome, Inspection, NOT_SPOT, Provider, ProviderStatus,
        RATE_LIMITED, StartOutcome, http_client,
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
// How long a slot sends no create after Verda refused one, whatever demand it gets.
const REFUSAL_DELAY: Duration = Duration::from_secs(60);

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
        (self == Self::Unschedulable && provider != Kind::Verda)
            || (self.destroy() && provider == Kind::Vast)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Stopped,
    Unready,
    Waking,
    RecoveringSleep { asleep_observed: bool },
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
            Self::Waking | Self::RecoveringSleep { .. } => "waking",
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
    // The configured hourly rate, and the one that charges each machine now.
    base_compute: u64,
    compute: u64,
    storage: u64,
    meter: Meter,
    // Counted in the totals but not yet itemized in a receipt.
    pending: Charge,
    canary: Canary,
    // Reads without the rental, or without the machine on record of a Verda slot.
    absent: verda::Absence,
    // Verda machines besides its own that count and block the slot: the earlier machines
    // that may still run, and others that carry its name.
    strangers: u64,
    // The others alone, and reads that found fewer of them.
    others: u64,
    fewer: verda::Decrease,
    // Whether the last read of a Verda slot found exactly its own spot machine.
    trusted: bool,
    // Whether that read failed.
    unread: bool,
    // Whether the last receipt still describes the start as unconfirmed.
    recorded_unconfirmed: bool,
    reported: Option<Stop>,
    blocked_at: Option<Time>,
    phase: Phase,
    billable: bool,
    rate: f64,
    // The rate of a Verda machine that is gone, for the receipt of its stop.
    gone_rate: Option<f64>,
    receipt_id: String,
    watchdog_due: bool,
    // The clock of the machine, for its readiness.
    boot: Instant,
    // When the demand behind this wake arrived. It limits the promise to callers and the
    // time in which a Verda slot may create. Nothing about the machine renews it.
    demand: Option<Instant>,
    failed_since: Option<Instant>,
    failures: u64,
    scheduling_since: Option<Instant>,
    started: bool,
    wake_from_sleep: bool,
    stop_sent: Option<Instant>,
    // Whether the provider acknowledged the deletion.
    stop_acked: bool,
    // When Verda last refused a create.
    refused: Option<Instant>,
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
        let mut rental = Self {
            kind: slot.provider,
            slot_id: slot.instance_id.clone(),
            paid: slot.paid(),
            base_compute: slot.compute_micros()?,
            compute: slot.compute_micros()?,
            storage: slot.storage_micros()?,
            recorded_unconfirmed: meter.unconfirmed_start,
            meter,
            pending: Charge::default(),
            canary: Canary::default(),
            absent: None,
            strangers: 0,
            others: 0,
            fewer: verda::Decrease::default(),
            trusted: slot.provider != Kind::Verda,
            unread: false,
            reported: None,
            blocked_at: None,
            phase: Phase::Unready,
            billable: true,
            rate: slot.dph_usd,
            gone_rate: None,
            receipt_id: slot.instance_id.clone(),
            watchdog_due: false,
            boot: Instant::now(),
            demand: None,
            failed_since: None,
            failures: 0,
            scheduling_since: None,
            started: false,
            wake_from_sleep: false,
            stop_sent: None,
            stop_acked: false,
            refused: None,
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
        };
        if rental.kind == Kind::Verda {
            rental.restore_verda(now, boot_grace);
        }
        Ok(rental)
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
                if !verda::absent(&mut self.absent, window) {
                    return true;
                }
            }
            ProviderStatus::Unknown => {
                self.absent = None;
                return false;
            }
            _ => {}
        }
        self.unconfirmed(false);
        false
    }
    fn unconfirmed(&mut self, start: bool) {
        self.meter.unconfirmed_start = start;
        self.absent = None;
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
    /// The estimated hourly rate of every machine that this slot charges.
    fn hourly(&self) -> f64 {
        self.rate * self.meter.machines.max(1) as f64
    }
    fn became_ready(&mut self) {
        self.phase = Phase::Ready;
        self.demand = None;
        // This machine serves the demand that waited for a stop, too.
        self.wake_pending = None;
        self.wake_retry = None;
        self.wake_failures = 0;
    }
    /// Count a floor stream that keeps this rental awake.
    fn warm(&mut self) {
        self.floor_streams += 1;
        self.activity = Instant::now();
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
    fn demand_expired(&self, boot_grace: Duration) -> bool {
        self.demand.is_none_or(|at| at.elapsed() >= boot_grace)
    }
    // End a wake at the deadline of its demand, whether or not it can be inspected. What
    // it may have started stays metered and tracked. Only new demand wakes it again.
    fn expire_wake(&mut self, boot_grace: Duration) -> bool {
        let since = self.demand.unwrap_or(self.boot);
        if self.phase != Phase::Waking || since.elapsed() < boot_grace {
            return false;
        }
        self.wake_retry = None;
        self.wake_failures = 0;
        self.demand = None;
        self.billable = self.started || self.meter.lease.is_some();
        if self.billable {
            self.phase = Phase::Unready;
            self.watchdog_due = true;
        } else {
            self.phase = Phase::Stopped;
        }
        true
    }
    /// Seconds until a wake in progress should be ready, or None without one. A wake
    /// past its boot time promises nothing. One past the hint only is just slow.
    fn ready_in(&self, boot_grace: Duration, boot_hint: Duration) -> Option<u64> {
        let demanded = match self.phase {
            _ if self.retired => return None,
            Phase::Waking | Phase::RecoveringSleep { .. } => self.demand?,
            // The next boot starts only after this stop or sleep settles.
            Phase::Sleeping | Phase::SoftSleeping => self.wake_pending?,
            Phase::Stopping(reason) if !reason.retires(self.kind) => self.wake_pending?,
            _ => return None,
        };
        let elapsed = demanded.elapsed();
        let left = |limit: Duration| {
            let left = limit.saturating_sub(elapsed);
            left.as_secs() + u64::from(left.subsec_nanos() > 0)
        };
        match (left(boot_grace), left(boot_hint)) {
            (0, _) => None,
            (grace, 0) => Some(grace.min(60)),
            (_, hint) => Some(hint),
        }
    }
    fn wake(&mut self, demanded: Instant) {
        self.wake_from_sleep = self.phase == Phase::SoftSleeping;
        self.phase = Phase::Waking;
        self.boot = demanded;
        self.demand = Some(demanded);
        self.scheduling_since = None;
        self.started = false;
        // A Verda slot keeps its delay after a create that brought up no machine.
        if self.kind != Kind::Verda {
            self.wake_retry = None;
            self.wake_failures = 0;
        }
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
    // Only for the wait that callers are told.
    boot_hint: Duration,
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
        r.phase == Phase::Ready && r.trusted && !r.canary.evicted() && !self.blocked(idx)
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
        if self.barred(idx) {
            return;
        }
        let r = &mut self.rentals[idx];
        let expired = |at: Instant| at.elapsed() >= boot_grace;
        let new_boot = r.wake_pending.is_none_or(expired)
            && match r.phase {
                Phase::Stopped => true,
                Phase::Stopping(reason) => !reason.retires(r.kind),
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
            // More demand does not extend a wait that is still within its boot time. A
            // stop that cannot be confirmed now promises nothing new.
            Phase::Stopping(_) if r.unread => return,
            Phase::Stopping(_) | Phase::Sleeping => {
                if r.wake_pending.is_none_or(expired) {
                    r.wake_pending = Some(demanded);
                }
            }
            // Demand cannot save a machine that the slot must not use.
            Phase::Draining(_) if !r.trusted => return,
            Phase::Draining(_) if r.wake_from_sleep => {
                r.phase = Phase::SoftSleeping;
                r.wake(demanded);
            }
            Phase::Draining(_) => r.phase = r.before_drain,
            // An adopted wake has no demand of its own yet.
            Phase::Waking | Phase::RecoveringSleep { .. } => {
                r.demand.get_or_insert(demanded);
            }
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

/// What routing needs to know about one request.
#[derive(Clone, Copy, Default)]
pub(crate) struct Ask<'a> {
    pub model: Option<&'a str>,
    // Prefers a rental, which it also wakes.
    pub heavy: bool,
    // The prompt does not fit the floor, which must never get it.
    pub too_long: bool,
    pub image: bool,
    // The floor never answers for another model here: no chat model can speak.
    pub audio: bool,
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
    // The floor model that answers instead of the requested one.
    pub rewrite_model: Option<String>,
    profile_listener: bool,
    // The rental that this legacy floor stream keeps warm.
    warms: Option<usize>,
    // The rental to keep warm once this request gets its slot in a bounded floor queue.
    pending_warms: Option<usize>,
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
    /// The request has its floor slot. Only now does it count as activity on a rental.
    pub fn activate_floor(&mut self) {
        if let Some(idx) = self.pending_warms.take() {
            let mut s = self.fabric.lock();
            let blocked = s.blocked(idx);
            let r = &mut s.rentals[idx];
            r.warm();
            // Admission left the drain of an unready rental alone.
            if matches!(r.phase, Phase::Draining(_)) && r.trusted && !r.wake_from_sleep && !blocked
            {
                r.phase = r.before_drain;
            }
            drop(s);
            self.warms = Some(idx);
        }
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
        // Limit only the connection. Streams have their own inactivity timeout.
        let upstream = http_client(UPSTREAM_CONNECT_TIMEOUT)
            .build()
            .map_err(|_| "cannot build proxy client")?;
        let probe = http_client(UPSTREAM_CONNECT_TIMEOUT)
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| "cannot build probe client")?;
        let control = http_client(Duration::from_secs(5))
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| "cannot build control client")?;
        let slots = Arc::new(Semaphore::new(cfg.policy.tier0_slots));
        let burst = std::iter::once(&cfg.tier1).chain(cfg.fallback.iter());
        let (journal, hydrated) = Journal::open_and_hydrate(&cfg);
        let budget = Budget::new(&cfg.policy, hydrated.totals, hydrated.now)?;
        let boot_grace = Duration::from_secs(cfg.policy.boot_grace_s);
        let boot_hint = cfg
            .policy
            .boot_hint_s
            .map_or(boot_grace, Duration::from_secs);
        let mut rentals = burst
            .clone()
            .zip(hydrated.meters)
            .map(|(slot, meter)| Rental::new(slot, meter, hydrated.now, boot_grace))
            .collect::<Result<Vec<_>>>()?;
        // The demand behind an adopted boot is unknown. It spills only if the fallback
        // serves every model of tier1.
        rentals[0].spills = cfg.fallback.as_ref().is_some_and(|f| {
            let wanted = cfg.tier1.declared_models();
            f.declared_models().is_empty()
                || (!wanted.is_empty() && wanted.iter().all(|m| f.declares(m)))
        });
        let mut scopes = HashMap::new();
        let mut providers = Vec::new();
        for slot in burst {
            let scope = scopes
                .entry((slot.provider, slot.api_base()?))
                .or_insert_with(Arc::default);
            providers.push(Provider::new(control.clone(), slot, Arc::clone(scope))?);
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
                generation: 0,
                boot_grace,
                boot_hint,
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
        let served = self.slot(idx).declared_models();
        served.is_empty() || model.is_none_or(|m| served.contains(&m))
    }
    /// The rental that demand for this model may wake. Prefer the selected one.
    fn eligible(&self, s: &State, model: Option<&str>) -> Option<usize> {
        let mut serving = std::iter::once(s.selected)
            .chain(0..s.rentals.len())
            .filter(|&idx| self.serves(idx, model));
        let first = serving.next()?;
        // A blocked slot must not hide a ready one for the same model. It passes on no
        // demand, because its own create may still be under way.
        if model.is_some() && s.barred(first) {
            return serving.find(|&idx| s.burst_available(idx)).or(Some(first));
        }
        Some(first)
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
            .fold(0.0_f64, |total, r| total + r.hourly());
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

    fn burst_declares(&self, model: &str) -> bool {
        let mut slots = std::iter::once(&self.cfg.tier1).chain(self.cfg.fallback.iter());
        slots.any(|slot| slot.declares(model))
    }

    /// Whether the floor may see this request. It never gets a prompt beyond its
    /// context, and a text-only floor never gets an image.
    fn floor_fits(&self, ask: &Ask) -> bool {
        !ask.too_long && self.floor_sees(ask)
    }

    fn floor_sees(&self, ask: &Ask) -> bool {
        !(ask.image && self.cfg.tier0.text_only)
    }

    /// Whether this image names a model that only the text-only floor answers on this
    /// listener. Waiting cannot help then, whatever the state of the floor.
    pub fn cannot_read(&self, profile: Option<&ComputeProfile>, ask: &Ask) -> bool {
        let Some(model) = ask.model else {
            return false;
        };
        if self.floor_sees(ask) || self.burst_declares(model) {
            return false;
        }
        let floor = &self.cfg.tier0;
        // The default listener also sends the floor any name that no rental may serve.
        let floor_answers = floor.declares(model)
            || if profile.is_some() {
                floor.fallback_rewrites.contains_key(model)
            } else {
                (0..self.providers.len()).all(|idx| !self.serves(idx, Some(model)))
            };
        floor_answers && !self.lock().registry.owns(model)
    }

    /// The floor model that may answer this request until a rental can.
    fn rewrite(&self, ask: &Ask) -> Option<&String> {
        let target = self.cfg.tier0.fallback_rewrites.get(ask.model?)?;
        (!ask.audio && self.floor_fits(ask)).then_some(target)
    }

    /// Whether the floor can take over this request when a rental fails it.
    pub fn covers(&self, ask: &Ask) -> bool {
        self.rewrite(ask).is_some() && self.lock().floor_available()
    }

    /// Profile listeners require a declared match for a named model. The legacy
    /// listener retains its permissive floor and selected-rental behavior.
    pub fn route_request(
        self: &Arc<Self>,
        profile: Option<&ComputeProfile>,
        ask: &Ask,
        excluded: &HashSet<BackendId>,
    ) -> Option<Lease> {
        let Some(profile) = profile else {
            return self.route_legacy(ask, excluded);
        };
        let Ask { model, heavy, .. } = *ask;
        let mut s = self.lock();
        let allowed = s.floor_available()
            && !excluded.contains(&BackendId::Static(BackendTier::Tier0))
            && s.allows_static(Some(profile), &self.cfg.tier0, BackendTier::Tier0);
        let floor = allowed && self.owners(model).0 && self.floor_fits(ask);
        let rewrite = self.rewrite(ask).filter(|_| allowed);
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
            burst,
            dynamic,
            burst_eligible: eligible.is_some(),
            starting: None,
            rewrite_model: None,
            profile_listener: true,
            warms: None,
            pending_warms: None,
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
        let Some(idx) = burst else {
            let floor_model = rewrite?.clone();
            s.floor_streams += 1;
            let mut lease = lease(None, None);
            lease.rewrite_model = Some(floor_model);
            return Some(lease);
        };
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
            && model.is_none_or(|m| self.slot(idx).declares(m))
    }

    /// Whether the floor, or otherwise a burst slot, declares this model.
    fn owners(&self, model: Option<&str>) -> (bool, bool) {
        let Some(model) = model else {
            return (true, false);
        };
        let floor = self.cfg.tier0.declares(model);
        (floor, !floor && self.burst_declares(model))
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
            .filter_map(|idx| s.rentals[idx].ready_in(s.boot_grace, s.boot_hint))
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
    fn route_legacy(self: &Arc<Self>, ask: &Ask, excluded: &HashSet<BackendId>) -> Option<Lease> {
        let Ask { model, heavy, .. } = *ask;
        let mut guard = self.lock();
        let s = &mut *guard;
        let lease = |burst, dynamic, burst_eligible| Lease {
            fabric: self.clone(),
            burst,
            dynamic,
            burst_eligible,
            starting: None,
            rewrite_model: None,
            profile_listener: false,
            warms: None,
            pending_warms: None,
            permit: None,
        };
        let (floor_owns, burst_owns) = self.owners(model);
        let fits = self.floor_fits(ask);
        let rewrite = self.rewrite(ask);
        let registered = model.and_then(|m| s.pick_registered(m, None, excluded));
        if !floor_owns && !burst_owns {
            if registered.is_some() {
                return Some(lease(None, registered, false));
            }
            if rewrite.is_none() && model.is_some_and(|m| s.registry.owns(m)) {
                return None;
            }
        }
        // A rental that declares another model cannot serve this one.
        let eligible = self.eligible(s, model);
        let burst_eligible = eligible.is_some();
        if let Some(idx) = eligible
            && (heavy
                || burst_owns
                || rewrite.is_some()
                || !fits
                || self.floor_busy(s)
                || match s.rentals[idx].phase {
                    Phase::Sleeping | Phase::SoftSleeping => true,
                    // An unready rental cannot serve this request, and a bounded floor
                    // queue may refuse it. Its drain ends only once the floor serves it.
                    Phase::Draining(_) => {
                        self.cfg.policy.tier0_queue_timeout_s.is_none()
                            || s.rentals[idx].before_drain == Phase::Ready
                            || s.rentals[idx].wake_from_sleep
                    }
                    _ => false,
                })
        {
            self.wake(s, idx, model);
        }
        // Requests for models without any known owner may use a ready rental, but
        // never wake one.
        let ownerless = !floor_owns && !burst_owns && rewrite.is_none();
        let target = eligible.or(ownerless.then_some(s.selected));
        if let Some(idx) = target
            && s.burst_available(idx)
            && !excluded.contains(&BackendId::Static(burst_tier(idx)))
        {
            s.rentals[idx].active_streams += 1;
            s.burst_streams += 1;
            s.rentals[idx].activity = Instant::now();
            return Some(lease(Some(idx), None, true));
        }
        if registered.is_some() && (burst_owns || !fits || !s.floor_available()) {
            return Some(lease(None, registered, burst_eligible));
        }
        if s.floor_canary.evicted() {
            return None;
        }
        // A floor that declares no model may serve any of them.
        let floor_serves = fits
            && (!burst_owns
                || self.cfg.tier0.declared_models().is_empty()
                || (rewrite.is_some() && s.floor_available()));
        let starting = if floor_serves && s.floor_available() {
            None
        } else {
            self.ready_in(s, None, model, &HashSet::new())
        };
        // A floor that declares another model would answer with the wrong one.
        if !floor_serves && starting.is_none() {
            return None;
        }
        let mut lease = lease(None, None, burst_eligible);
        lease.starting = starting;
        lease.rewrite_model = rewrite.cloned();
        // A cold start reaches no backend, so it holds no stream and keeps nothing warm.
        if lease.starting.is_none() {
            s.floor_streams += 1;
            s.legacy_floor_streams += 1;
            // Demand for another model must not keep a paid rental awake. A rewritten
            // request already woke it, and the next one moves there once it is ready.
            let warms = Some(s.selected)
                .filter(|&idx| lease.rewrite_model.is_none() && self.serves(idx, model));
            if self.cfg.policy.tier0_queue_timeout_s.is_some() {
                // The floor may still refuse this request.
                lease.pending_warms = warms;
            } else if let Some(idx) = warms {
                s.rentals[idx].warm();
                lease.warms = warms;
            }
        }
        Some(lease)
    }
    #[cfg(test)]
    pub fn route(self: &Arc<Self>, model: Option<&str>, heavy: bool) -> Option<Lease> {
        self.route_for_profile(None, model, heavy, &HashSet::new())
    }
    #[cfg(test)]
    pub fn route_for_profile(
        self: &Arc<Self>,
        profile: Option<&ComputeProfile>,
        model: Option<&str>,
        heavy: bool,
        excluded: &HashSet<BackendId>,
    ) -> Option<Lease> {
        let ask = Ask {
            model,
            heavy,
            ..Ask::default()
        };
        self.route_request(profile, &ask, excluded)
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
        // One machine can serve several models. It is ready only when it lists them all.
        let declared = slot.declared_models();
        if !declared
            .iter()
            .all(|want| models.iter().any(|id| id == want))
        {
            return false;
        }
        // The canary is a chat request, for the first declared model.
        let Some(model) = declared
            .first()
            .copied()
            .or(models.first().map(String::as_str))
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
        for idx in 0..self.providers.len() {
            self.lock().restore_alarm(idx);
        }
        let healthy = self.health(&self.cfg.tier0).await;
        self.lock().floor_healthy = healthy;
        for (idx, provider) in self.providers.iter().enumerate() {
            let slot = self.slot(idx);
            let created = self.created(idx);
            let info = match provider.inspect(slot, &created).await {
                Ok(InspectOutcome::Observed(info)) => info,
                Ok(InspectOutcome::Deferred { .. }) => continue,
                Err(err) => {
                    self.lock().unreadable(idx, err.message);
                    continue;
                }
            };
            let mut s = self.lock();
            s.rentals[idx].update_vast_rates(slot, &info);
            s.account();
            // A Verda slot uses only a machine on record.
            if slot.provider == Kind::Verda && !s.settle(idx, &info, self.reconcile_window()) {
                continue;
            }
            let unsettled = s.rentals[idx].start_unsettled(info.status, self.reconcile_window());
            if !unsettled && slot.provider != Kind::Verda {
                s.observe(idx, info.status);
            }
            s.record_confirmation(idx);
            let off = info.off(slot.provider);
            let r = &mut s.rentals[idx];
            r.billable = unsettled || !off;
            // See `settle` for the rate of a Verda slot.
            if slot.provider != Kind::Verda {
                r.rate = info.rate;
            }
            r.receipt_id.clone_from(&info.id);
            if off {
                r.phase = Phase::Stopped;
            } else if info.status == ProviderStatus::Scheduling {
                r.adopt_scheduling();
            }
        }
    }

    /// What this Verda slot created, for the next inspection.
    fn created(&self, idx: usize) -> Created {
        self.lock().rentals[idx].meter.created.clone()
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
        let (phase, generation, activity, idle_stop_due, watchdog) = {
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
                // Nothing may use this machine, but its own idle time still ends it.
                Phase::Unready | Phase::Draining(_)
                    if !r.trusted
                        && r.meter.created.id().is_some()
                        && idle >= Duration::from_secs(p.idle_stop_s) =>
                {
                    r.phase = Phase::Stopping(Stop::Idle);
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
            // Follow a create or a missing machine closely until its fate is known.
            let inspect = r.watchdog_due || (r.kind == Kind::Verda && r.unsettled());
            (r.phase, generation, r.activity, due, inspect)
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
                    r.demand = pending;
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
                Phase::Waking | Phase::RecoveringSleep { .. } | Phase::Stopping(_)
            )
        {
            return Ok(false);
        }
        let provider = &self.providers[idx];
        let created = self.created(idx);
        let info = match provider.inspect(slot, &created).await {
            Ok(InspectOutcome::Deferred { limited }) => {
                // A long back-off must not extend a wake past its boot time.
                let unread = {
                    let mut s = self.lock();
                    // The refusal of a read by another slot holds for this one.
                    if limited && slot.provider == Kind::Verda && !s.rentals[idx].unread {
                        s.unreadable(idx, RATE_LIMITED);
                    }
                    let r = &mut s.rentals[idx];
                    r.expire_wake(boot_grace);
                    r.unread
                };
                // It must not postpone a due deletion either.
                if unread {
                    self.delete_unread(idx).await;
                }
                return Ok(false);
            }
            Ok(InspectOutcome::Observed(info)) => {
                self.lock().rentals[idx].watchdog_due = false;
                info
            }
            Err(err) => {
                {
                    let mut s = self.lock();
                    let r = &mut s.rentals[idx];
                    r.watchdog_due = false;
                    r.reset_failures();
                    if r.kind != Kind::Verda && !r.expire_wake(boot_grace) {
                        r.billable = true;
                    }
                    s.unreadable(idx, err.message);
                }
                if slot.provider == Kind::Verda {
                    self.delete_unread(idx).await;
                }
                return Ok(true);
            }
        };
        let (changed, act) = {
            let mut s = self.lock();
            let changed = s.rentals[idx].phase != phase;
            let window = self.reconcile_window();
            let act = slot.provider != Kind::Verda || s.settle(idx, &info, window);
            (changed, act)
        };
        self.delete_formers(idx, &info.fleet.formers).await;
        if !act {
            return Ok(true);
        }
        {
            let mut s = self.lock();
            if s.generation != generation {
                return Ok(true);
            }
            if changed || s.rentals[idx].phase != phase {
                if s.rentals[idx].phase == Phase::Ready && info.status == ProviderStatus::Scheduling
                {
                    s.rentals[idx].adopt_scheduling();
                }
                return Ok(true);
            }
            s.rentals[idx].update_vast_rates(slot, &info);
            s.account();
            // A stopped/absent read can lag an acknowledged or ambiguous start.
            let unsettled = s.rentals[idx].start_unsettled(info.status, self.reconcile_window());
            let pending = unsettled || (phase == Phase::Waking && s.rentals[idx].started);
            // The lease of a Verda slot covers every machine that it counts. See `settle`.
            if slot.provider != Kind::Verda
                && (!pending
                    || !matches!(
                        info.status,
                        ProviderStatus::Stopped | ProviderStatus::Exited | ProviderStatus::Deleted
                    ))
            {
                s.observe(idx, info.status);
            }
            s.record_confirmation(idx);
            let r = &mut s.rentals[idx];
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
                r.receipt_id.clone_from(&info.id);
                if slot.provider != Kind::Verda {
                    r.rate = info.rate;
                }
                if !r.billable && phase == Phase::Stopped {
                    r.boot = Instant::now();
                }
                r.billable = true;
                if info.status == ProviderStatus::Scheduling
                    && matches!(phase, Phase::Stopped | Phase::Unready | Phase::Ready)
                {
                    r.adopt_scheduling();
                    return Ok(true);
                }
            } else if !idle_stop_due
                && !matches!(
                    phase,
                    Phase::Waking | Phase::RecoveringSleep { .. } | Phase::Stopping(_)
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
                        self.waking(idx, &info).await;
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
            Phase::Waking => self.waking(idx, &info).await,
            Phase::SoftSleeping | Phase::Draining(_) => {}
            _ => self.watchdog(idx, phase, generation, &info).await?,
        }
        Ok(true)
    }

    async fn waking(&self, idx: usize, info: &Inspection) {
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
            {
                let s = self.lock();
                let r = &s.rentals[idx];
                if r.wake_retry.is_some_and(|at| Instant::now() < at)
                    || r.refused.is_some_and(|at| at.elapsed() < REFUSAL_DELAY)
                {
                    return;
                }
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
            } else if slot.provider == Kind::Verda && info.status == ProviderStatus::Deleted {
                return self.create(idx).await;
            } else if slot.provider == Kind::Verda {
                true
            } else if matches!(
                info.status,
                ProviderStatus::Stopped | ProviderStatus::Deleted | ProviderStatus::Exited
            ) {
                self.lock().rentals[idx].billable = true;
                // A token renewal can outlast the budget or this wake.
                let admit = || {
                    let mut s = self.lock();
                    s.account();
                    let r = &s.rentals[idx];
                    r.phase == phase && r.boot == boot && !s.blocked(idx)
                };
                let outcome = self.providers[idx].start(slot, &admit).await;
                let mut s = self.lock();
                if let Ok(outcome) = &outcome {
                    let ambiguous = matches!(outcome, StartOutcome::Ambiguous);
                    s.rentals[idx].unconfirmed(ambiguous && slot.provider == Kind::Vast);
                    s.observe(idx, ProviderStatus::Loading);
                    s.record_confirmation(idx);
                }
                match outcome {
                    Ok(StartOutcome::Acknowledged) => true,
                    // Repeating a start is safe, so retry it while the lease runs.
                    Ok(StartOutcome::Ambiguous) | Err(_) => false,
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
                r.became_ready();
                r.wake_from_sleep = false;
            }
            Readiness::Unready => {
                if expired {
                    r.phase = Phase::Unready;
                }
            }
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
        let readiness = if healthy && matches!(phase, Phase::Stopped | Phase::Unready) {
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
                r.became_ready();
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
                    && info.status != ProviderStatus::Running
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
                // Demand from during the stop now waits for this machine.
                let pending = r.wake_pending.take();
                r.demand = r.demand.or(pending);
            }
            return Ok(());
        }
        // Without its exact ID on disk, no Verda machine may be deleted.
        if !off
            && slot.provider == Kind::Verda
            && self.lock().saved_id(idx) != Some(info.id.as_str())
        {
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
                // The exact ID of a Verda machine is on record, whatever its state.
                if (info.status == ProviderStatus::Unknown
                    && slot.provider != Kind::Verda
                    && !matches!(reason, Stop::LeaseExpired | Stop::BudgetExhausted))
                    || r.stop_sent.is_some_and(|at| at.elapsed() < STOP_RESEND)
                {
                    return Ok(());
                }
                r.stop_sent = Some(Instant::now());
            }
            r.phase = Phase::Stopping(reason);
        }
        if !off {
            // A lost acknowledgement also needs readback before any retry.
            let acknowledged = if reason.destroy() {
                self.providers[idx].submit_destroy(request).await
            } else {
                self.providers[idx].submit_stop(request).await
            };
            let r = &mut self.lock().rentals[idx];
            r.stop_acked |= acknowledged && r.phase == Phase::Stopping(reason);
            return Ok(());
        }
        let mut s = self.lock();
        let r = &mut s.rentals[idx];
        let saved = r.gone_rate.take().unwrap_or(r.rate);
        r.billable = false;
        r.receipt_id.clone_from(&info.id);
        r.phase = Phase::Stopped;
        r.stop_sent = None;
        r.stop_acked = false;
        let (pending, spills) = (std::mem::take(&mut r.wake_pending), r.spills);
        let original = r.demand.take();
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
        s.rentals[idx].reset_failures();
        if s.rentals[idx].strangers > 0 {
            let r = &mut s.rentals[idx];
            r.billable = true;
            r.phase = Phase::Unready;
        }
        let moves = reason == Stop::Unschedulable && idx == 0 && self.cfg.fallback.is_some();
        let barred = moves && s.barred(1);
        // Requests follow the slot that takes the demand. A blocked one takes none, unless
        // the first slot can never wake again.
        if moves && (!barred || s.rentals[0].retired) {
            s.selected = 1;
        }
        if moves && spills && !barred {
            // One demand never creates two Verda machines, not even in two slots. Demand
            // that arrived during the stop has created none yet.
            let both = [slot, self.slot(1)].map(|s| s.provider == Kind::Verda) == [true; 2];
            let demanded = if both { pending } else { pending.or(original) };
            s.resume_demand(1, false, demanded);
        } else {
            s.resume_demand(idx, spills, pending);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
