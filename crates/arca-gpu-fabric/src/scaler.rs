mod accounting;
mod canary;
mod registry;

use crate::{
    Config, Result,
    budget::{Budget, Charge, Meter, Time},
    config::{Kind, Slot, micros as usd_to_micros},
    journal::{Journal, Recent},
    provider::{InspectOutcome, Inspection, Provider, ProviderStatus, StartOutcome},
};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::{
    sync::{Notify, Semaphore},
    time::Instant,
};

use canary::Canary;
pub(crate) use registry::{Registration, RegistryError};
use registry::{Registry, Route};

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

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
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Stopped,
    Unready,
    Waking,
    RecoveringSleep { asleep_observed: bool },
    CreatePending { since: Instant, empty_reads: u32 },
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
    // An ambiguous start: when it was sent, and the stopped reads since then.
    unconfirmed_start: Option<(Instant, u32)>,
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
    active_streams: usize,
    before_drain: Phase,
    wake_retry: Option<Instant>,
    wake_failures: u32,
    wake_pending: bool,
    retired: bool,
    dry_reported: bool,
}

impl Rental {
    fn new(slot: &Slot, meter: Meter) -> Result<Self> {
        Ok(Self {
            kind: slot.provider,
            slot_id: slot.instance_id.clone(),
            paid: slot.paid(),
            compute: slot.compute_micros()?,
            storage: slot.storage_micros()?,
            meter,
            pending: Charge::default(),
            canary: Canary::default(),
            unconfirmed_start: None,
            reported: None,
            blocked_at: None,
            phase: Phase::Unready,
            billable: true,
            rate: slot.dph_usd,
            receipt_id: slot.instance_id.clone(),
            watchdog_due: false,
            boot: Instant::now(),
            failed_since: None,
            failures: 0,
            scheduling_since: None,
            started: false,
            wake_from_sleep: false,
            stop_sent: None,
            stop_target: None,
            active_streams: 0,
            before_drain: Phase::Unready,
            wake_retry: None,
            wake_failures: 0,
            wake_pending: false,
            retired: false,
            dry_reported: false,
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
    // Keep the lease until repeated reads across the reconcile window agree.
    fn start_unsettled(&mut self, status: ProviderStatus, window: Duration) -> bool {
        let Some((since, reads)) = &mut self.unconfirmed_start else {
            return false;
        };
        match status {
            ProviderStatus::Stopped | ProviderStatus::Exited
                if !matches!(self.phase, Phase::Stopping(_)) =>
            {
                *reads = reads.saturating_add(1);
                if *reads < 3 || since.elapsed() < window {
                    return true;
                }
            }
            ProviderStatus::Unknown => {
                *reads = 0;
                return false;
            }
            _ => {}
        }
        self.unconfirmed_start = None;
        false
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
    fn wake(&mut self) {
        self.wake_from_sleep = self.phase == Phase::SoftSleeping;
        self.phase = Phase::Waking;
        self.boot = Instant::now();
        self.scheduling_since = None;
        self.started = false;
        self.wake_retry = None;
        self.wake_failures = 0;
        self.wake_pending = false;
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
    activity: Instant,
    floor_streams: usize,
    burst_streams: usize,
    floor_healthy: bool,
    floor_canary: Canary,
    registry: Registry,
    recent: Recent,
    journal: Journal,
}

impl State {
    fn floor_available(&self) -> bool {
        self.floor_healthy && !self.floor_canary.evicted()
    }
    fn burst_available(&self, idx: usize) -> bool {
        let r = &self.rentals[idx];
        r.phase == Phase::Ready && !r.canary.evicted() && !self.blocked(idx)
    }
    fn idle(&self) -> Duration {
        if self.floor_streams + self.burst_streams == 0 {
            self.activity.elapsed()
        } else {
            Duration::ZERO
        }
    }
    fn demand(&mut self) {
        self.account();
        if self.block_wake(self.selected) {
            return;
        }
        let r = &mut self.rentals[self.selected];
        match r.phase {
            Phase::Stopped if !r.retired => {
                self.generation += 1;
                r.wake();
            }
            Phase::Unready if r.wake_from_sleep => {
                r.phase = Phase::SoftSleeping;
                r.wake();
            }
            Phase::SoftSleeping => r.wake(),
            Phase::Stopping(_) | Phase::Sleeping => r.wake_pending = true,
            Phase::Draining(_) if r.wake_from_sleep => {
                r.phase = Phase::SoftSleeping;
                r.wake();
            }
            Phase::Draining(_) => r.phase = r.before_drain,
            _ => {}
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
        if self.dynamic.is_some() {
            return;
        }
        let mut s = self.fabric.lock();
        if let Some(idx) = self.burst {
            s.rentals[idx].active_streams -= 1;
            s.burst_streams -= 1;
        } else {
            s.floor_streams -= 1;
        }
        s.activity = Instant::now();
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
        let rentals = burst
            .clone()
            .zip(hydrated.meters)
            .map(|(slot, meter)| Rental::new(slot, meter))
            .collect::<Result<Vec<_>>>()?;
        let mut scopes = HashMap::new();
        let mut providers = Vec::new();
        for slot in burst {
            let scope = scopes
                .entry((slot.provider, slot.api_base()?))
                .or_insert_with(Arc::default);
            providers.push(Provider::new(control.clone(), slot, Arc::clone(scope)));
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
                activity: Instant::now(),
                floor_streams: 0,
                burst_streams: 0,
                floor_healthy: false,
                floor_canary: Canary::default(),
                registry: Registry::default(),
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

    /// Choose a backend for a request. None means that the model has an owner,
    /// but no healthy backend can serve it.
    pub fn route(self: &Arc<Self>, model: Option<&str>, heavy: bool) -> Option<Lease> {
        let mut guard = self.lock();
        let s = &mut *guard;
        let lease = |burst, dynamic, burst_eligible| Lease {
            fabric: self.clone(),
            burst,
            dynamic,
            burst_eligible,
            permit: None,
        };
        let floor_owns = model.is_none() || model == self.cfg.tier0.model.as_deref();
        let burst_owns = !floor_owns
            && [Some(&self.cfg.tier1), self.cfg.fallback.as_ref()]
                .into_iter()
                .flatten()
                .any(|slot| slot.model.as_deref() == model);
        let registered = model.and_then(|m| s.registry.pick(m));
        if !floor_owns && !burst_owns {
            if registered.is_some() {
                return Some(lease(None, registered, false));
            }
            if model.is_some_and(|m| s.registry.owns(m)) {
                return None;
            }
        }
        let idx = s.selected;
        let served = self.slot(idx).model.as_deref();
        // A rental that declares another model cannot serve this one. Requests for
        // models without any known owner keep using the configured tiers.
        let compatible =
            model.is_none() || served.is_none() || served == model || !(floor_owns || burst_owns);
        let burst_eligible = compatible || burst_owns;
        let limit = self
            .cfg
            .policy
            .wake_concurrency
            .unwrap_or_else(|| self.cfg.policy.tier0_slots.saturating_mul(7).div_ceil(10));
        if burst_eligible
            && (heavy
                || burst_owns
                || (s.floor_streams + 1 >= limit
                    && (self.cfg.policy.tier0_slots > 1 || s.floor_streams > 0))
                || matches!(
                    s.rentals[idx].phase,
                    Phase::Draining(_) | Phase::Sleeping | Phase::SoftSleeping
                ))
        {
            s.demand();
            self.notify.notify_one();
        }
        s.activity = Instant::now();
        if compatible && s.burst_available(idx) {
            s.rentals[idx].active_streams += 1;
            s.burst_streams += 1;
            return Some(lease(Some(idx), None, true));
        }
        if registered.is_some() && (burst_owns || !s.floor_available()) {
            return Some(lease(None, registered, burst_eligible));
        }
        if s.floor_canary.evicted() {
            return None;
        }
        s.floor_streams += 1;
        Some(lease(None, None, burst_eligible))
    }
    #[cfg(test)]
    pub fn admit(self: &Arc<Self>, heavy: bool) -> Lease {
        self.route(None, heavy).expect("available floor")
    }
    pub fn queue_pressure(&self) {
        self.lock().demand();
        self.notify.notify_one();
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
            if let Ok(InspectOutcome::Observed(info)) =
                provider.inspect(self.slot(idx), None, None).await
            {
                let mut s = self.lock();
                s.rentals[idx].update_vast_rates(self.slot(idx), &info);
                s.account();
                s.observe(idx, info.status);
                let r = &mut s.rentals[idx];
                r.billable = !info.off(self.slot(idx).provider);
                r.rate = info.rate;
                r.receipt_id = info.receipt_id;
                if !r.billable {
                    r.phase = Phase::Stopped;
                } else if info.status == ProviderStatus::Scheduling {
                    r.adopt_scheduling();
                }
            }
        }
    }

    pub async fn run(&self) -> Result<()> {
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

    fn wake_horizon(&self) -> Duration {
        let policy = &self.cfg.policy;
        Duration::from_secs(policy.boot_grace_s.max(policy.scheduling_timeout_s))
    }

    async fn tick(&self, idx: usize, watchdog: bool) -> Result<bool> {
        let slot = self.slot(idx);
        let (phase, generation, activity, idle_stop_due, target, watchdog) = {
            let mut s = self.lock();
            let p = &self.cfg.policy;
            s.account();
            if watchdog {
                let now = s.budget.now;
                s.flush(now);
            }
            s.enforce(idx, slot, p);
            let idle = s.idle();
            let r = &mut s.rentals[idx];
            let was_draining = matches!(r.phase, Phase::Draining(_));
            match r.phase {
                Phase::RecoveringSleep { .. } if r.boot.elapsed() >= self.wake_horizon() => {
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
            let due_watchdog = r.watchdog_due;
            (r.phase, s.generation, s.activity, due, target, due_watchdog)
        };
        if matches!(phase, Phase::Terminating(..)) {
            return Ok(false);
        }
        if phase == Phase::Sleeping {
            let slept = self.sleep_action(slot, true).await;
            let mut s = self.lock();
            let r = &mut s.rentals[idx];
            match slept {
                Some(true) => r.phase = Phase::SoftSleeping,
                Some(false) => r.phase = Phase::Ready,
                None => {
                    r.phase = Phase::SoftSleeping;
                    r.wake();
                    r.phase = Phase::RecoveringSleep {
                        asleep_observed: false,
                    };
                }
            }
            r.wake_from_sleep = slept != Some(false);
            if r.wake_pending && s.selected == idx {
                s.demand();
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
        let create_generation = matches!(phase, Phase::CreatePending { .. }).then_some(generation);
        let result = provider
            .inspect(slot, target.as_deref(), create_generation)
            .await;
        let info = {
            let mut s = self.lock();
            let r = &mut s.rentals[idx];
            match result {
                Ok(InspectOutcome::Deferred) => return Ok(false),
                Ok(InspectOutcome::Observed(info)) => {
                    r.watchdog_due = false;
                    info
                }
                Err(_) => {
                    r.watchdog_due = false;
                    r.billable = true;
                    r.reset_failures();
                    return Ok(true);
                }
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
            // A stopped/absent read can lag an acknowledged or ambiguous start.
            let window = Duration::from_secs(self.cfg.policy.create_reconcile_s.into());
            let unsettled = s.rentals[idx].start_unsettled(info.status, window);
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
                r.record_identity(&info);
                r.rate = info.rate;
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
                    .wake_horizon()
                    .saturating_sub(self.lock().rentals[idx].boot.elapsed());
                let recover = async {
                    // A false snapshot cannot order a wake after the timed-out sleep.
                    if asleep_observed || self.is_sleeping(slot).await == Some(true) {
                        self.lock().rentals[idx].phase = Phase::RecoveringSleep {
                            asleep_observed: true,
                        };
                        self.waking(idx, &info, generation).await;
                    }
                };
                if remaining.is_zero() || tokio::time::timeout(remaining, recover).await.is_err() {
                    self.lock().rentals[idx].phase = Phase::Stopping(Stop::SleepRecovery);
                }
            }
            Phase::CreatePending { since, empty_reads }
                if info.status == ProviderStatus::Deleted =>
            {
                let mut s = self.lock();
                let r = &mut s.rentals[idx];
                let empty_reads = empty_reads.saturating_add(1);
                r.phase = if empty_reads >= 3
                    && since.elapsed()
                        >= Duration::from_secs(self.cfg.policy.create_reconcile_s.into())
                {
                    Phase::Waking
                } else {
                    Phase::CreatePending { since, empty_reads }
                };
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
        let (started, from_sleep) = {
            let s = self.lock();
            (s.rentals[idx].started, s.rentals[idx].wake_from_sleep)
        };
        if !started {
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
                let outcome = self.providers[idx].start(slot, info, generation).await;
                let mut s = self.lock();
                if outcome.is_ok() {
                    s.observe(idx, ProviderStatus::Loading);
                }
                match outcome {
                    Ok(StartOutcome::Acknowledged) => {
                        s.rentals[idx].unconfirmed_start = None;
                        true
                    }
                    // Repeating a start is safe, so retry it while the lease runs.
                    Ok(StartOutcome::Ambiguous) if slot.provider == Kind::Vast => {
                        s.rentals[idx].unconfirmed_start = Some((Instant::now(), 0));
                        false
                    }
                    Ok(StartOutcome::Ambiguous) => {
                        s.rentals[idx].phase = Phase::CreatePending {
                            since: Instant::now(),
                            empty_reads: 0,
                        };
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
                r.wake_failures = r.wake_failures.saturating_add(1);
                r.wake_retry =
                    Some(Instant::now() + Duration::from_secs(1 << r.wake_failures.min(6)));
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
        let expired = r.boot.elapsed() >= self.wake_horizon();
        if expired && matches!(r.phase, Phase::RecoveringSleep { .. }) {
            r.phase = Phase::Stopping(Stop::SleepRecovery);
            return;
        }
        match readiness {
            Readiness::Sleeping => {
                r.wake_from_sleep = true;
                r.started = false;
            }
            Readiness::Ready => {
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
        let idle = s.idle();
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
                self.providers[idx].prepare_destroy(slot, &info.id)
            } else {
                self.providers[idx].prepare_stop(slot, &info.id)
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
                && (s.activity != activity
                    || s.idle() < Duration::from_secs(self.cfg.policy.idle_stop_s))
            {
                return Ok(());
            }
            let r = &mut s.rentals[idx];
            if !off {
                if (info.status == ProviderStatus::Unknown
                    && !matches!(reason, Stop::LeaseExpired | Stop::BudgetExhausted))
                    || r.stop_sent
                        .is_some_and(|at| at.elapsed() < Duration::from_secs(10))
                {
                    return Ok(());
                }
                r.stop_target = Some(info.id.clone());
                r.stop_sent = Some(Instant::now());
            }
            r.phase = Phase::Stopping(reason);
        }
        if !off {
            // A lost acknowledgement also needs readback before any retry.
            if reason.destroy() {
                self.providers[idx].submit_destroy(request).await;
            } else {
                self.providers[idx].submit_stop(request).await;
            }
            return Ok(());
        }
        let mut s = self.lock();
        let r = &mut s.rentals[idx];
        let saved = r.rate;
        r.billable = false;
        r.record_identity(info);
        r.phase = Phase::Stopped;
        r.stop_sent = None;
        let pending = r.wake_pending;
        let event = match reason {
            Stop::BudgetExhausted => "budget_exhausted_destroyed",
            Stop::LeaseExpired => "lease_expired_destroyed",
            Stop::StoppedDisk => "stopped_disk_auto_destroyed",
            Stop::Idle => "tier1_auto_stopped",
            Stop::SleepRecovery => "sleep_recovery_stopped",
            Stop::Zombie => "zombie_auto_stopped",
            Stop::Unschedulable => "slot_unschedulable",
        };
        r.retired =
            reason == Stop::Unschedulable || (reason.destroy() && slot.provider == Kind::Vast);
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
            s.demand();
        } else if pending && s.selected == idx {
            s.demand();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
