use crate::{
    Result,
    config::{Kind, Slot, token, valid_id},
};
use reqwest::{Client, RequestBuilder, Response, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, Ordering};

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
}

impl Provider {
    pub fn new(http: Client, slot: &Slot) -> Self {
        Self {
            http,
            active: AtomicBool::new(slot.mock_running || slot.provider == Kind::Owned),
        }
    }

    fn request(&self, slot: &Slot, method: reqwest::Method, path: &str) -> Result<RequestBuilder> {
        let base = slot.api_base.as_deref().unwrap_or(match slot.provider {
            Kind::Vast => "https://console.vast.ai/api/v0",
            Kind::Verda => "https://api.verda.com/v1",
            _ => return Err("provider has no control API"),
        });
        let credential = token(slot.token_file.as_ref().ok_or("missing token file")?)?;
        Ok(self
            .http
            .request(method, format!("{}{path}", base.trim_end_matches('/')))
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
    actual_status: String,
    gpu_util: Option<f64>,
    dph_total: Option<f64>,
    storage_total_cost: Option<f64>,
}

impl ProviderClient for Provider {
    async fn inspect(&self, slot: &Slot) -> Result<Inspection> {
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
                if response.status() == StatusCode::NOT_FOUND {
                    info.status = ProviderStatus::Deleted;
                    return Ok(info);
                }
                let value: Value = response
                    .error_for_status()
                    .map_err(|_| "cannot inspect instance")?
                    .json()
                    .await
                    .map_err(|_| "invalid instance record")?;
                let record = value.get("instances").unwrap_or(&value);
                let v: VastRecord = serde_json::from_value(record.clone())
                    .map_err(|_| "invalid Vast instance record")?;
                info.status = ProviderStatus::parse(&v.actual_status);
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
                let records: Vec<Instance> = response
                    .error_for_status()
                    .map_err(|_| "cannot inspect compute")?
                    .json()
                    .await
                    .map_err(|_| "invalid active compute list")?;
                let mut found = records.into_iter().filter(|r| {
                    r.id == slot.instance_id
                        || r.os_volume_id.as_ref() == Some(&deploy.os_volume_id)
                });
                if let Some(r) = found.next() {
                    if !valid_id(&r.id)
                        || found.next().is_some()
                        || r.os_volume_id.as_ref() != Some(&deploy.os_volume_id)
                    {
                        return Err("ambiguous Verda compute identity");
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
