//! Probe routable backends and stop routing to the ones that cannot complete a request.
use super::*;
use crate::budget::Time;
use serde::de::DeserializeOwned;
use tokio::task::JoinSet;

const EVICT_AFTER: u32 = 2;
// Confirm a failure, and notice a recovery, sooner than the regular interval.
const RETRY: Duration = Duration::from_secs(5);
const SWEEP: Duration = Duration::from_millis(200);
const MAX_RESPONSE: usize = 1024 * 1024;

#[derive(Default)]
pub(super) struct Canary {
    failures: u32,
    evicted: bool,
    probing: bool,
    next: Option<Instant>,
    last_ok: Option<Time>,
    latency_ms: Option<u64>,
}

impl Canary {
    pub fn evicted(&self) -> bool {
        self.evicted
    }
    pub fn passing(&self) -> bool {
        self.last_ok.is_some() && !self.evicted
    }
    pub fn failures(&self) -> u32 {
        self.failures
    }
    pub fn restart(&mut self) {
        *self = Self {
            last_ok: self.last_ok,
            latency_ms: self.latency_ms,
            ..Self::default()
        };
    }
    /// Claim a due probe. The caller must settle it.
    pub fn claim(&mut self) -> bool {
        let due = !self.probing && self.next.is_none_or(|at| at <= Instant::now());
        self.probing |= due;
        due
    }
    fn release(&mut self) {
        self.probing = false;
    }
    fn settle(
        &mut self,
        passed: Option<Duration>,
        now: Time,
        interval: Duration,
    ) -> Option<&'static str> {
        self.probing = false;
        if let Some(latency) = passed {
            self.next = Some(Instant::now() + interval);
            self.failures = 0;
            self.last_ok = Some(now);
            self.latency_ms = u64::try_from(latency.as_millis()).ok();
            return std::mem::take(&mut self.evicted).then_some("slot_recovered");
        }
        self.next = Some(Instant::now() + interval.min(RETRY));
        self.failures = self.failures.saturating_add(1);
        if self.evicted || self.failures < EVICT_AFTER {
            return None;
        }
        self.evicted = true;
        Some("slot_canary_evicted")
    }
    pub fn describe(&self, telemetry: &mut Value) {
        telemetry["evicted"] = json!(self.evicted);
        telemetry["last_canary_ok_utc"] = json!(self.last_ok.map(|t| t.to_rfc3339()));
        telemetry["last_canary_latency_ms"] = json!(self.latency_ms);
        telemetry["consecutive_failures"] = json!(self.failures);
    }
}

/// What a probe covered, so that a late result cannot change a newer boot or registration.
pub(super) enum Target {
    Floor,
    Burst { idx: usize, boot: Instant },
    Registered(registry::Probe),
}

async fn bounded_json<T: DeserializeOwned>(mut response: reqwest::Response) -> Option<T> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if body.len() + chunk.len() > MAX_RESPONSE {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).ok()
}

impl Fabric {
    pub(super) async fn listed_models(&self, endpoint: &str) -> Option<Vec<String>> {
        #[derive(serde::Deserialize)]
        struct Model {
            id: String,
        }
        #[derive(serde::Deserialize)]
        struct Models {
            data: Vec<Model>,
        }
        let url = format!("{}/v1/models", endpoint.trim_end_matches('/'));
        let response = self.probe.get(url).send().await.ok()?;
        if response.status() != StatusCode::OK {
            return None;
        }
        let models = bounded_json::<Models>(response).await?;
        if models.data.iter().any(|m| m.id.trim().is_empty()) {
            return None;
        }
        Some(models.data.into_iter().map(|m| m.id).collect())
    }

    async fn probe_inference(&self, endpoint: &str, path: &str, payload: &Value) -> Option<Value> {
        let url = format!("{}{path}", endpoint.trim_end_matches('/'));
        let response = self.probe.post(url).json(payload).send().await.ok()?;
        let streamed = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/event-stream"));
        if response.status() != StatusCode::OK || streamed {
            return None;
        }
        bounded_json(response).await
    }

    pub(super) async fn completes(&self, endpoint: &str, model: &str) -> bool {
        let payload = json!({
            "model": model,
            "messages": [{"role": "user", "content": "ping"}],
            "stream": false, "max_tokens": 16, "temperature": 0,
        });
        self.probe_inference(endpoint, "/v1/chat/completions", &payload)
            .await
            .is_some_and(|v| valid_completion(&v))
    }

    async fn embeds(&self, endpoint: &str, model: &str) -> bool {
        let payload = json!({"model": model, "input": "ping"});
        self.probe_inference(endpoint, "/v1/embeddings", &payload)
            .await
            .is_some_and(|v| {
                v["error"].is_null()
                    && v["data"][0]["embedding"]
                        .as_array()
                        .is_some_and(|values| !values.is_empty())
            })
    }

    async fn registered_ready(&self, probe: &registry::Probe) -> bool {
        let Some(listed) = self.listed_models(&probe.endpoint).await else {
            return false;
        };
        for model in &probe.models {
            let served = listed.contains(model)
                && match probe.check {
                    registry::Check::Chat => self.completes(&probe.endpoint, model).await,
                    registry::Check::Embeddings => self.embeds(&probe.endpoint, model).await,
                    registry::Check::Models => true,
                };
            if !served {
                return false;
            }
        }
        true
    }

    pub(super) fn due_canaries(&self) -> Vec<Target> {
        let mut guard = self.lock();
        let s = &mut *guard;
        s.expire_registrations();
        let mut due = Vec::new();
        if s.floor_canary.claim() {
            due.push(Target::Floor);
        }
        for (idx, r) in s.rentals.iter_mut().enumerate() {
            // Never probe an idle service awake. Only ready rentals receive requests.
            if r.phase == Phase::Ready && r.canary.claim() {
                due.push(Target::Burst { idx, boot: r.boot });
            }
        }
        due.extend(s.registry.due().map(Target::Registered));
        due
    }

    pub(super) async fn canary(&self, target: Target) {
        let started = Instant::now();
        let passed = match &target {
            Target::Floor if self.cfg.tier0.canary => self.inference_ready(&self.cfg.tier0).await,
            Target::Floor => self.health(&self.cfg.tier0).await,
            Target::Burst { idx, .. } => self.inference_ready(self.slot(*idx)).await,
            Target::Registered(probe) => self.registered_ready(probe).await,
        };
        let passed = passed.then(|| started.elapsed());
        let interval = Duration::from_secs(self.cfg.policy.canary_interval_s);
        let mut guard = self.lock();
        let s = &mut *guard;
        let now = s.clock();
        match target {
            Target::Floor => {
                if let Some(event) = s.floor_canary.settle(passed, now, interval) {
                    let failures = s.floor_canary.failures();
                    s.slot_event(event, "owned", registry::FLOOR_ID, failures);
                }
            }
            Target::Burst { idx, boot } => {
                let r = &mut s.rentals[idx];
                if r.boot != boot {
                    return;
                }
                if r.phase != Phase::Ready {
                    // The rental stopped or slept during the probe, which says nothing.
                    r.canary.release();
                    return;
                }
                if let Some(event) = r.canary.settle(passed, now, interval) {
                    s.event(idx, event, None);
                }
            }
            Target::Registered(probe) => {
                let Some(canary) = s.registry.canary(&probe) else {
                    return;
                };
                if let Some(event) = canary.settle(passed, now, interval) {
                    let failures = canary.failures();
                    s.slot_event(event, registry::PROVIDER, &probe.slot_id, failures);
                }
            }
        }
    }

    /// Probe each backend on its own schedule. A stalled backend delays no other.
    pub async fn canaries(self: Arc<Self>) {
        let mut running = JoinSet::new();
        let mut sweep = tokio::time::interval(SWEEP);
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = sweep.tick() => {}
                () = self.registered.notified() => {}
            }
            while running.try_join_next().is_some() {}
            for target in self.due_canaries() {
                let fabric = Arc::clone(&self);
                running.spawn(async move { fabric.canary(target).await });
            }
        }
    }
}
