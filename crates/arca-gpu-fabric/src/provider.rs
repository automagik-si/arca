use crate::{
    Result,
    config::{Kind, Slot, instance_id_valid, token},
};
use reqwest::{Client, RequestBuilder, Response, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{sync::Mutex, time::Instant};

#[derive(Default)]
pub(crate) struct InspectionBudget {
    next: Option<Instant>,
    failures: u32,
}

#[derive(Debug)]
struct InspectError {
    message: &'static str,
    retry_after: Option<Duration>,
    scope_limited: bool,
}

impl From<&'static str> for InspectError {
    fn from(message: &'static str) -> Self {
        Self {
            message,
            retry_after: None,
            scope_limited: false,
        }
    }
}

fn inspect_response(response: Response) -> std::result::Result<Response, InspectError> {
    if response.status() == StatusCode::TOO_MANY_REQUESTS {
        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                v.parse::<u64>().ok().map(Duration::from_secs).or_else(|| {
                    let date = chrono::DateTime::parse_from_rfc2822(v).ok()?;
                    (date.to_utc() - chrono::Utc::now()).to_std().ok()
                })
            });
        return Err(InspectError {
            message: "provider inspection rate limited",
            retry_after,
            scope_limited: true,
        });
    }
    response
        .error_for_status()
        .map_err(|_| "cannot inspect compute".into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderStatus {
    Running,
    Stopped,
    Exited,
    Loading,
    Scheduling,
    Deleted,
    Unknown,
}

impl ProviderStatus {
    fn parse(raw: &str) -> Self {
        match raw.to_ascii_lowercase().as_str() {
            "running" | "online" => Self::Running,
            "stopped" | "offline" | "shutdown" => Self::Stopped,
            "exited" => Self::Exited,
            "loading" | "starting" | "ordered" | "provisioning" => Self::Loading,
            "scheduling" => Self::Scheduling,
            "deleted" => Self::Deleted,
            _ => Self::Unknown,
        }
    }
}

pub(crate) struct Inspection {
    pub status: ProviderStatus,
    pub id: String,
    pub receipt_id: String,
    pub replacement_present: bool,
    pub rate: f64,
    pub gpu_util: Option<f64>,
    pub storage_cost: Option<f64>,
}

impl Inspection {
    pub fn off(&self, provider: Kind) -> bool {
        self.status == ProviderStatus::Deleted
            || (provider != Kind::Verda
                && matches!(
                    self.status,
                    ProviderStatus::Stopped | ProviderStatus::Exited
                ))
    }
}

pub(crate) enum InspectOutcome {
    Observed(Inspection),
    Deferred,
}

pub(crate) enum StartOutcome {
    Acknowledged,
    // The provider may have accepted the request before its response was lost.
    Ambiguous,
}

fn start_outcome(response: reqwest::Result<Response>) -> Result<StartOutcome> {
    match response {
        Ok(r) if r.status().is_success() && r.status() != StatusCode::MULTI_STATUS => {
            Ok(StartOutcome::Acknowledged)
        }
        Ok(r) if r.status().is_client_error() && r.status() != StatusCode::REQUEST_TIMEOUT => {
            Err("provider start refused")
        }
        _ => Ok(StartOutcome::Ambiguous),
    }
}

fn create_marker(slot: &Slot, generation: u64) -> String {
    format!("fabric-{}-{generation}", slot.instance_id)
}

pub(crate) struct Provider {
    http: Client,
    active: AtomicBool,
    destroyed: AtomicBool,
    budget: Arc<Mutex<InspectionBudget>>,
    target_budget: Mutex<InspectionBudget>,
}

impl Provider {
    pub fn new(http: Client, slot: &Slot, budget: Arc<Mutex<InspectionBudget>>) -> Self {
        Self {
            http,
            budget,
            target_budget: Mutex::default(),
            destroyed: AtomicBool::new(false),
            active: AtomicBool::new(slot.mock_running || slot.provider == Kind::Owned),
        }
    }

    fn request(&self, slot: &Slot, method: reqwest::Method, path: &str) -> Result<RequestBuilder> {
        let credential = token(slot.token_file.as_ref().ok_or("missing token file")?)?;
        self.authenticated_request(slot, method, path, &credential)
    }

    fn authenticated_request(
        &self,
        slot: &Slot,
        method: reqwest::Method,
        path: &str,
        credential: &str,
    ) -> Result<RequestBuilder> {
        let base = slot.api_base()?;
        Ok(self
            .http
            .request(method, format!("{base}{path}"))
            .bearer_auth(credential))
    }

    async fn action(
        &self,
        slot: &Slot,
        method: reqwest::Method,
        path: &str,
        body: Value,
    ) -> Result<()> {
        let response = send(self.request(slot, method, path)?.json(&body)).await?;
        if !response.status().is_success() || response.status() == StatusCode::MULTI_STATUS {
            return Err("provider action refused");
        }
        Ok(())
    }
}

async fn send(req: RequestBuilder) -> Result<Response> {
    req.send().await.map_err(|_| "provider unavailable")
}

#[derive(Deserialize)]
struct VastRecord {
    actual_status: Option<String>,
    cur_state: Option<String>,
    next_state: Option<String>,
    intended_status: Option<String>,
    gpu_util: Option<f64>,
    dph_total: Option<f64>,
    dph_base: Option<f64>,
    storage_cost: Option<f64>,
    storage_total_cost: Option<f64>,
    disk_space: Option<f64>,
}

impl VastRecord {
    fn hourly_storage_rate(&self) -> Option<f64> {
        if let Some(hourly) = self.storage_total_cost {
            return (hourly.is_finite() && hourly >= 0.0).then_some(hourly);
        }
        // Vast quotes storage_cost per GB per month, not per hour.
        let valid = |r: &f64| r.is_finite() && *r >= 0.0;
        let hourly = self.storage_cost.filter(valid)? * self.disk_space.filter(valid)? / 720.0;
        hourly.is_finite().then_some(hourly)
    }

    fn compute_rate(&self) -> Option<f64> {
        if let Some(base) = self.dph_base.filter(|r| r.is_finite() && *r > 0.0) {
            return Some(base);
        }
        let total = self.dph_total.filter(|r| r.is_finite() && *r >= 0.0)?;
        if let Some(disk) = self
            .storage_total_cost
            .filter(|r| r.is_finite() && *r >= 0.0)
        {
            return Some((total - disk).max(0.0));
        }
        Some(total)
    }

    fn status(&self) -> ProviderStatus {
        let actual = self.actual_status.as_deref().unwrap_or("");
        let current = self.cur_state.as_deref().unwrap_or("");
        if [actual, current].contains(&"scheduling") {
            return ProviderStatus::Scheduling;
        }
        let stopped = |s: &str| matches!(s, "stopped" | "exited");
        if stopped(actual)
            && stopped(current)
            && [&self.next_state, &self.intended_status]
                .into_iter()
                .flatten()
                .all(|s| s.is_empty() || stopped(s))
        {
            return ProviderStatus::Stopped;
        }
        match ProviderStatus::parse(actual) {
            ProviderStatus::Running => ProviderStatus::Running,
            ProviderStatus::Loading => ProviderStatus::Loading,
            ProviderStatus::Deleted if current == "deleted" => ProviderStatus::Deleted,
            _ => ProviderStatus::Unknown,
        }
    }
}

impl Provider {
    async fn inspect_raw(
        &self,
        slot: &Slot,
        target: Option<&str>,
        create_generation: Option<u64>,
    ) -> std::result::Result<Inspection, InspectError> {
        let mut info = Inspection {
            status: ProviderStatus::Unknown,
            id: slot.instance_id.clone(),
            receipt_id: slot.instance_id.clone(),
            replacement_present: false,
            rate: slot.dph_usd,
            gpu_util: None,
            storage_cost: None,
        };
        match slot.provider {
            Kind::Vast => {
                let response = send(self.request(
                    slot,
                    reqwest::Method::GET,
                    &format!("/instances/{}/", slot.instance_id),
                )?)
                .await?;
                // Only interpret absence as deletion after a targeted DELETE.
                let destroyed = self.destroyed.load(Ordering::Acquire);
                let status = response.status();
                if status == StatusCode::NOT_FOUND && destroyed {
                    info.status = ProviderStatus::Deleted;
                    return Ok(info);
                }
                let value: Value = inspect_response(response)?
                    .json()
                    .await
                    .map_err(|_| "invalid instance record")?;
                if destroyed
                    && status == StatusCode::OK
                    && value.get("instances").is_some_and(Value::is_null)
                {
                    info.status = ProviderStatus::Deleted;
                    return Ok(info);
                }
                let record = value.get("instances").unwrap_or(&value);
                let v: VastRecord = serde_json::from_value(record.clone())
                    .map_err(|_| "invalid Vast instance record")?;
                info.status = v.status();
                info.rate = v.compute_rate().unwrap_or(slot.dph_usd);
                info.gpu_util = v.gpu_util;
                info.storage_cost = v.hourly_storage_rate();
            }
            Kind::Verda => {
                // IDs change on redeploy. The retained OS volume identifies this slot across restarts.
                let deploy = slot.deployment.as_ref().ok_or("missing Verda deployment")?;
                let credential = token(slot.token_file.as_ref().ok_or("missing token file")?)?;
                let response = send(self.authenticated_request(
                    slot,
                    reqwest::Method::GET,
                    "/instances",
                    &credential,
                )?)
                .await?;
                #[derive(Deserialize)]
                struct Instance {
                    id: String,
                    os_volume_id: Option<String>,
                    status: String,
                    description: Option<String>,
                }
                let records: Vec<Instance> = inspect_response(response)?
                    .json()
                    .await
                    .map_err(|_| "invalid active compute list")?;
                let matches_volume =
                    |r: &Instance| r.os_volume_id.as_deref() == Some(&deploy.os_volume_id);
                let mut found = records.iter().filter(|r| match target {
                    Some(id) => r.id == id,
                    None => r.id == slot.instance_id || matches_volume(r),
                });
                info.replacement_present = target
                    .is_some_and(|id| records.iter().any(|r| r.id != id && matches_volume(r)));
                let receipt_id = |id: &str| {
                    if id.contains(&credential) {
                        "burst-slot".to_owned()
                    } else {
                        id.to_owned()
                    }
                };
                if let Some(target) = target {
                    info.receipt_id = receipt_id(target);
                }
                if let Some(r) = found.next() {
                    if !instance_id_valid(Kind::Verda, &r.id)
                        || found.next().is_some()
                        || !matches_volume(r)
                        || create_generation.is_some_and(|g| {
                            r.description
                                .as_ref()
                                .is_some_and(|d| d != &create_marker(slot, g))
                        })
                    {
                        return Err("ambiguous Verda compute identity".into());
                    }
                    info.id = r.id.clone();
                    info.receipt_id = receipt_id(&r.id);
                    info.status = ProviderStatus::parse(&r.status);
                    if info.status == ProviderStatus::Deleted {
                        info.status = ProviderStatus::Unknown;
                    }
                } else {
                    info.status = ProviderStatus::Deleted;
                }
            }
            Kind::Owned | Kind::Mock | Kind::CloudRun => {
                info.status = if self.destroyed.load(Ordering::Acquire) {
                    ProviderStatus::Deleted
                } else if self.active.load(Ordering::Acquire) {
                    ProviderStatus::Running
                } else {
                    ProviderStatus::Stopped
                };
            }
        }
        Ok(info)
    }
}

impl Provider {
    pub async fn inspect(
        &self,
        slot: &Slot,
        target: Option<&str>,
        create_generation: Option<u64>,
    ) -> Result<InspectOutcome> {
        if !matches!(slot.provider, Kind::Vast | Kind::Verda) {
            return self
                .inspect_raw(slot, target, create_generation)
                .await
                .map(InspectOutcome::Observed)
                .map_err(|e| e.message);
        }
        let mut local = self.target_budget.lock().await;
        let mut scope = self.budget.lock().await;
        let now = Instant::now();
        if [local.next, scope.next]
            .into_iter()
            .flatten()
            .any(|next| now < next)
        {
            return Ok(InspectOutcome::Deferred);
        }
        let result = self.inspect_raw(slot, target, create_generation).await;
        scope.next = Some(Instant::now() + Duration::from_secs(1));
        match &result {
            Ok(_) => {
                local.failures = 0;
                scope.failures = 0;
            }
            Err(err) => {
                let budget = if err.scope_limited {
                    &mut *scope
                } else {
                    &mut *local
                };
                budget.failures = budget.failures.saturating_add(1);
                let delay = Duration::from_secs(1 << budget.failures.min(6))
                    .max(err.retry_after.unwrap_or_default())
                    .min(Duration::from_secs(100 * 366 * 86400));
                budget.next = Some(Instant::now() + delay);
            }
        }
        result.map(InspectOutcome::Observed).map_err(|e| e.message)
    }

    pub async fn start(
        &self,
        slot: &Slot,
        prior: &Inspection,
        generation: u64,
    ) -> Result<StartOutcome> {
        match slot.provider {
            Kind::Vast => {
                let path = format!("/instances/{}/", slot.instance_id);
                let request = self
                    .request(slot, reqwest::Method::PUT, &path)?
                    .json(&json!({"state":"running"}))
                    .build()
                    .map_err(|_| "invalid start request")?;
                return start_outcome(self.http.execute(request).await);
            }
            Kind::Verda if prior.status == ProviderStatus::Deleted => {
                let d = slot.deployment.as_ref().ok_or("missing Verda deployment")?;
                let request = self.request(slot, reqwest::Method::POST, "/instances")?.json(&json!({
                    "instance_type":d.instance_type, "hostname":d.hostname,
                    "description":create_marker(slot, generation), "location_code":d.location_code,
                    "image":d.os_volume_id, "ssh_key_ids":d.ssh_key_ids
                })).build().map_err(|_| "invalid create request")?;
                return start_outcome(self.http.execute(request).await);
            }
            Kind::Verda => {
                self.action(
                    slot,
                    reqwest::Method::PUT,
                    "/instances",
                    json!({"action":"start","id":prior.id}),
                )
                .await
            }
            Kind::Mock | Kind::CloudRun => {
                self.destroyed.store(false, Ordering::Release);
                self.active.store(true, Ordering::Release);
                Ok(())
            }
            Kind::Owned => Ok(()),
        }
        .map(|()| StartOutcome::Acknowledged)
    }

    pub fn prepare_destroy(&self, slot: &Slot, id: &str) -> Result<Option<reqwest::Request>> {
        let request = match slot.provider {
            Kind::Vast => self.request(slot, reqwest::Method::DELETE, &format!("/instances/{id}/"))?,
            Kind::Verda => self.request(slot, reqwest::Method::PUT, "/instances")?
                .json(&json!({"action":"delete","id":id,"volume_ids":[],"delete_permanently":slot.deployment.is_none()})),
            Kind::Mock | Kind::CloudRun => return Ok(None),
            Kind::Owned => return Err("owned floor cannot be destroyed"),
        };
        request
            .build()
            .map(Some)
            .map_err(|_| "invalid destroy request")
    }

    pub async fn submit_destroy(&self, request: Option<reqwest::Request>) {
        if let Some(request) = request {
            // Keep inspecting until deletion is confirmed, even after a lost acknowledgement.
            let _ = self.http.execute(request).await;
        } else {
            self.active.store(false, Ordering::Release);
        }
        self.destroyed.store(true, Ordering::Release);
    }

    pub fn prepare_stop(&self, slot: &Slot, id: &str) -> Result<Option<reqwest::Request>> {
        let (path, body) = match slot.provider {
            Kind::Vast => (format!("/instances/{id}/"), json!({"state":"stopped"})),
            Kind::Verda => (
                "/instances".into(),
                json!({"id":id,"action":"delete","volume_ids":[],"delete_permanently":false}),
            ),
            Kind::Mock | Kind::CloudRun => return Ok(None),
            Kind::Owned => return Err("owned floor cannot be stopped"),
        };
        self.request(slot, reqwest::Method::PUT, &path)?
            .json(&body)
            .build()
            .map(Some)
            .map_err(|_| "invalid stop request")
    }

    pub async fn submit_stop(&self, request: Option<reqwest::Request>) {
        if let Some(request) = request {
            let _ = self.http.execute(request).await;
        } else {
            self.active.store(false, Ordering::Release);
        }
    }
}
