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
}

impl From<&'static str> for InspectError {
    fn from(message: &'static str) -> Self {
        Self {
            message,
            retry_after: None,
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

pub(crate) trait ProviderClient {
    async fn inspect(&self, slot: &Slot) -> Result<Inspection>;
    async fn start(&self, slot: &Slot, prior: &Inspection) -> Result<()>;
    async fn stop(&self, slot: &Slot, id: &str) -> Result<()>;
}

pub(crate) struct Provider {
    http: Client,
    active: AtomicBool,
    budget: Arc<Mutex<InspectionBudget>>,
}

impl Provider {
    pub fn new(http: Client, slot: &Slot, budget: Arc<Mutex<InspectionBudget>>) -> Self {
        Self {
            http,
            budget,
            active: AtomicBool::new(slot.mock_running || slot.provider == Kind::Owned),
        }
    }

    fn request(&self, slot: &Slot, method: reqwest::Method, path: &str) -> Result<RequestBuilder> {
        let base = slot.api_base()?;
        let credential = token(slot.token_file.as_ref().ok_or("missing token file")?)?;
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

    async fn delete_compute_keep_volume(&self, slot: &Slot, id: &str) -> Result<()> {
        self.action(
            slot,
            reqwest::Method::PUT,
            "/instances",
            json!({"id":id,"action":"delete","volume_ids":[],"delete_permanently":false}),
        )
        .await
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
    storage_total_cost: Option<f64>,
}

impl VastRecord {
    fn status(&self) -> ProviderStatus {
        let actual = self.actual_status.as_deref().unwrap_or("");
        let current = self.cur_state.as_deref().unwrap_or("");
        if [actual, current].contains(&"scheduling") {
            return ProviderStatus::Scheduling;
        }
        if [actual, current].contains(&"offline") {
            return ProviderStatus::Unknown;
        }
        let starting = [&self.next_state, &self.intended_status]
            .into_iter()
            .flatten()
            .any(|s| matches!(s.as_str(), "running" | "loading" | "scheduling"));
        if !starting
            && !matches!(
                ProviderStatus::parse(actual),
                ProviderStatus::Running | ProviderStatus::Loading
            )
            && (current == "stopped"
                || (self.intended_status.as_deref() == Some("stopped")
                    && matches!(actual, "exited" | "stopped")))
        {
            return ProviderStatus::Stopped;
        }
        match ProviderStatus::parse(actual) {
            ProviderStatus::Running => ProviderStatus::Running,
            ProviderStatus::Loading => ProviderStatus::Loading,
            _ => ProviderStatus::Unknown,
        }
    }
}

impl Provider {
    async fn inspect_raw(&self, slot: &Slot) -> std::result::Result<Inspection, InspectError> {
        let mut info = Inspection {
            status: ProviderStatus::Unknown,
            id: slot.instance_id.clone(),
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
                let value: Value = inspect_response(response)?
                    .json()
                    .await
                    .map_err(|_| "invalid instance record")?;
                let record = value.get("instances").unwrap_or(&value);
                let v: VastRecord = serde_json::from_value(record.clone())
                    .map_err(|_| "invalid Vast instance record")?;
                info.status = v.status();
                info.rate = v.dph_total.filter(|r| *r > 0.0).unwrap_or(slot.dph_usd);
                info.gpu_util = v.gpu_util;
                info.storage_cost = v.storage_total_cost;
            }
            Kind::Verda => {
                // IDs change on redeploy. The retained OS volume identifies this slot across restarts.
                let deploy = slot.deployment.as_ref().ok_or("missing Verda deployment")?;
                let response =
                    send(self.request(slot, reqwest::Method::GET, "/instances")?).await?;
                #[derive(Deserialize)]
                struct Instance {
                    id: String,
                    os_volume_id: Option<String>,
                    status: String,
                }
                let records: Vec<Instance> = inspect_response(response)?
                    .json()
                    .await
                    .map_err(|_| "invalid active compute list")?;
                let mut found = records.into_iter().filter(|r| {
                    r.id == slot.instance_id
                        || r.os_volume_id.as_ref() == Some(&deploy.os_volume_id)
                });
                if let Some(r) = found.next() {
                    if !instance_id_valid(Kind::Verda, &r.id)
                        || found.next().is_some()
                        || r.os_volume_id.as_ref() != Some(&deploy.os_volume_id)
                    {
                        return Err("ambiguous Verda compute identity".into());
                    }
                    info.id = r.id;
                    info.status = ProviderStatus::parse(&r.status);
                    if info.status == ProviderStatus::Deleted {
                        info.status = ProviderStatus::Unknown;
                    }
                } else {
                    info.status = ProviderStatus::Deleted;
                }
            }
            Kind::Owned | Kind::Mock | Kind::CloudRun => {
                info.status = if self.active.load(Ordering::Acquire) {
                    ProviderStatus::Running
                } else {
                    ProviderStatus::Stopped
                };
            }
        }
        Ok(info)
    }
}

impl ProviderClient for Provider {
    async fn inspect(&self, slot: &Slot) -> Result<Inspection> {
        if !matches!(slot.provider, Kind::Vast | Kind::Verda) {
            return self.inspect_raw(slot).await.map_err(|e| e.message);
        }
        let mut budget = self.budget.lock().await;
        if let Some(next) = budget.next {
            if budget.failures > 0 && Instant::now() < next {
                return Err("provider inspection backing off");
            }
            tokio::time::sleep_until(next).await;
        }
        let result = self.inspect_raw(slot).await;
        let delay = match &result {
            Ok(_) => {
                budget.failures = 0;
                Duration::from_secs(1)
            }
            Err(err) => {
                budget.failures = budget.failures.saturating_add(1);
                Duration::from_secs(1 << budget.failures.min(6))
                    .max(err.retry_after.unwrap_or_default())
            }
        };
        // Saturate unrepresentable HTTP dates at a horizon beyond the service lifetime.
        budget.next = Some(Instant::now() + delay.min(Duration::from_secs(100 * 366 * 86400)));
        result.map_err(|e| e.message)
    }

    async fn start(&self, slot: &Slot, prior: &Inspection) -> Result<()> {
        match slot.provider {
            Kind::Vast => {
                self.action(
                    slot,
                    reqwest::Method::PUT,
                    &format!("/instances/{}/", slot.instance_id),
                    json!({"state":"running"}),
                )
                .await
            }
            Kind::Verda if prior.status == ProviderStatus::Deleted => {
                let d = slot.deployment.as_ref().ok_or("missing Verda deployment")?;
                self.action(slot,reqwest::Method::POST,"/instances",json!({"instance_type":d.instance_type,"hostname":d.hostname,"description":"GPU fabric","location_code":d.location_code,"image":d.os_volume_id,"ssh_key_ids":d.ssh_key_ids})).await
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
                self.active.store(true, Ordering::Release);
                Ok(())
            }
            Kind::Owned => Ok(()),
        }
    }
    async fn stop(&self, slot: &Slot, id: &str) -> Result<()> {
        match slot.provider {
            Kind::Vast => {
                self.action(
                    slot,
                    reqwest::Method::PUT,
                    &format!("/instances/{id}/"),
                    json!({"state":"stopped"}),
                )
                .await
            }
            Kind::Verda => self.delete_compute_keep_volume(slot, id).await,
            Kind::Mock | Kind::CloudRun => {
                self.active.store(false, Ordering::Release);
                Ok(())
            }
            Kind::Owned => Err("owned floor cannot be stopped"),
        }
    }
}
