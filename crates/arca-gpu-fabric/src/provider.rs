use crate::{
    Result,
    config::{
        Deployment, Disk, Kind, OauthCredentials, Slot, instance_id_valid, oauth_credentials,
        token, valid_secret,
    },
};
use reqwest::{
    Client, Method, Request, Response, StatusCode,
    header::{AUTHORIZATION, HeaderValue},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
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
    // The provider lists the machine of the latest create as ended. Unlike an absent
    // record, this cannot be a create that is not visible yet.
    pub create_ended: bool,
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

fn deployment(slot: &Slot) -> Result<&Deployment> {
    slot.deployment.as_ref().ok_or("missing Verda deployment")
}

fn create_prefix(slot: &Slot) -> String {
    format!("fabric-{}-", slot.instance_id)
}

fn create_marker(slot: &Slot, generation: u64) -> String {
    format!("{}{generation}", create_prefix(slot))
}

/// The bearer of one control request, and every secret to keep out of receipts.
struct Access {
    bearer: String,
    client: Option<OauthCredentials>,
}

impl Access {
    // Status and receipts repeat instance IDs, so replace one that holds a secret.
    fn receipt_id(&self, id: &str) -> String {
        let client = self.client.iter();
        let secrets = client.flat_map(|c| [&c.client_id, &c.client_secret]);
        if secrets.chain([&self.bearer]).any(|s| id.contains(s)) {
            "burst-slot".to_owned()
        } else {
            id.to_owned()
        }
    }
}

struct Session {
    bearer: String,
    client: OauthCredentials,
    renew_at: Instant,
}

/// A control request that already holds a credential.
pub(crate) struct Authorized {
    request: Request,
    access: Access,
}

fn set_bearer(request: &mut Request, bearer: &str) -> Result<()> {
    let mut value =
        HeaderValue::from_str(&format!("Bearer {bearer}")).map_err(|_| "invalid access token")?;
    value.set_sensitive(true);
    request.headers_mut().insert(AUTHORIZATION, value);
    Ok(())
}

// Machines seen for this slot, and those that already existed at the latest create.
#[derive(Default)]
struct Creates {
    seen: HashSet<String>,
    latest: Option<(String, HashSet<String>)>,
}

pub(crate) struct Provider {
    http: Client,
    active: AtomicBool,
    destroyed: AtomicBool,
    budget: Arc<Mutex<InspectionBudget>>,
    target_budget: Mutex<InspectionBudget>,
    // Held during a renewal, so that concurrent calls share it.
    session: Mutex<Option<Session>>,
    creates: std::sync::Mutex<Creates>,
}

impl Provider {
    pub fn new(http: Client, slot: &Slot, budget: Arc<Mutex<InspectionBudget>>) -> Self {
        Self {
            http,
            budget,
            target_budget: Mutex::default(),
            destroyed: AtomicBool::new(false),
            active: AtomicBool::new(slot.mock_running || slot.provider == Kind::Owned),
            session: Mutex::default(),
            creates: std::sync::Mutex::default(),
        }
    }

    /// The current credential, renewed when it is due or was `rejected`.
    async fn access(&self, slot: &Slot, rejected: Option<&str>) -> Result<Access> {
        let Some(path) = &slot.oauth_credentials_file else {
            let path = slot.token_file.as_ref().ok_or("missing token file")?;
            return Ok(Access {
                bearer: token(path)?,
                client: None,
            });
        };
        let mut session = self.session.lock().await;
        // Another call may have replaced the rejected token already.
        if let Some(s) = session
            .as_ref()
            .filter(|s| Instant::now() < s.renew_at && rejected != Some(s.bearer.as_str()))
        {
            return Ok(Access {
                bearer: s.bearer.clone(),
                client: Some(s.client.clone()),
            });
        }
        *session = None;
        let client = oauth_credentials(path)?;
        let (bearer, renew_at) = self.renew(slot, &client).await?;
        *session = Some(Session {
            bearer: bearer.clone(),
            client: client.clone(),
            renew_at,
        });
        Ok(Access {
            bearer,
            client: Some(client),
        })
    }

    async fn renew(&self, slot: &Slot, client: &OauthCredentials) -> Result<(String, Instant)> {
        #[derive(Deserialize)]
        struct Grant {
            access_token: String,
            expires_in: u64,
        }
        let requested = Instant::now();
        let grant: Grant = self
            .http
            .post(format!("{}/oauth2/token", slot.api_base()?))
            .json(&json!({"grant_type":"client_credentials",
                "client_id":client.client_id, "client_secret":client.client_secret}))
            .send()
            .await
            .and_then(Response::error_for_status)
            .map_err(|_| "cannot renew access token")?
            .json()
            .await
            .map_err(|_| "invalid access token response")?;
        if !valid_secret(&grant.access_token) {
            return Err("invalid access token response");
        }
        // Renew before expiry. The cap only keeps the deadline representable.
        let life = grant.expires_in - (grant.expires_in / 4).min(60);
        let renew_at = requested + Duration::from_secs(life.min(365 * 86400));
        Ok((grant.access_token, renew_at))
    }

    async fn authorize(
        &self,
        slot: &Slot,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Authorized> {
        let access = self.access(slot, None).await?;
        let mut request = self
            .http
            .request(method, format!("{}{path}", slot.api_base()?));
        if let Some(body) = body {
            request = request.json(&body);
        }
        let mut request = request.build().map_err(|_| "invalid provider request")?;
        set_bearer(&mut request, &access.bearer)?;
        Ok(Authorized { request, access })
    }

    /// Submit a request. A 401 means that the provider did not act on it, so an OAuth2
    /// slot renews its token and repeats the request once.
    async fn execute(&self, slot: &Slot, call: Authorized) -> (reqwest::Result<Response>, Access) {
        let Authorized { request, access } = call;
        let repeat = access.client.as_ref().and_then(|_| request.try_clone());
        let response = self.http.execute(request).await;
        if let Some(mut repeat) = repeat
            && matches!(&response, Ok(r) if r.status() == StatusCode::UNAUTHORIZED)
            && let Ok(renewed) = self.access(slot, Some(&access.bearer)).await
            && set_bearer(&mut repeat, &renewed.bearer).is_ok()
        {
            return (self.http.execute(repeat).await, renewed);
        }
        (response, access)
    }

    async fn read(&self, slot: &Slot, path: &str) -> Result<(Response, Access)> {
        let call = self.authorize(slot, Method::GET, path, None).await?;
        let (response, access) = self.execute(slot, call).await;
        Ok((response.map_err(|_| "provider unavailable")?, access))
    }

    async fn action(&self, slot: &Slot, method: Method, path: &str, body: Value) -> Result<()> {
        let call = self.authorize(slot, method, path, Some(body)).await?;
        let response = self.execute(slot, call).await.0;
        let response = response.map_err(|_| "provider unavailable")?;
        if !response.status().is_success() || response.status() == StatusCode::MULTI_STATUS {
            return Err("provider action refused");
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct VerdaRecord {
    id: String,
    os_volume_id: Option<String>,
    status: String,
    description: Option<String>,
    is_spot: Option<bool>,
    contract: Option<String>,
}

impl VerdaRecord {
    // Verda can keep listing a machine that it deleted or evicted, and a spot machine
    // that it never placed. Such a machine holds no compute and no OS volume.
    fn ended(&self, spot: bool) -> bool {
        let is = |status: &str| self.status.eq_ignore_ascii_case(status);
        let spot = spot || self.is_spot == Some(true) || self.contract.as_deref() == Some("SPOT");
        is("discontinued") || is("notfound") || (spot && is("no_capacity"))
    }

    fn created_by(&self, slot: &Slot) -> bool {
        self.description
            .as_ref()
            .is_some_and(|d| d.starts_with(&create_prefix(slot)))
    }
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
            create_ended: false,
            rate: slot.dph_usd,
            gpu_util: None,
            storage_cost: None,
        };
        match slot.provider {
            Kind::Vast => {
                let path = format!("/instances/{}/", slot.instance_id);
                let (response, _) = self.read(slot, &path).await?;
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
                // IDs change on redeploy. The retained OS volume identifies this slot across
                // restarts. Without one, the marker of its creates does.
                let deploy = deployment(slot)?;
                let disk = deploy.disk()?;
                let (response, access) = self.read(slot, "/instances").await?;
                let records: Vec<VerdaRecord> = inspect_response(response)?
                    .json()
                    .await
                    .map_err(|_| "invalid active compute list")?;
                let matches_slot = |r: &VerdaRecord| match disk {
                    Disk::Keep(volume) => r.os_volume_id.as_deref() == Some(volume),
                    Disk::Ephemeral { .. } => r.created_by(slot),
                };
                let (ended, active): (Vec<_>, Vec<_>) =
                    records.iter().partition(|r| r.ended(deploy.spot));
                let mut found = active.iter().copied().filter(|r| match target {
                    Some(id) => r.id == id,
                    None => r.id == slot.instance_id || matches_slot(r),
                });
                info.replacement_present =
                    target.is_some_and(|id| active.iter().any(|r| r.id != id && matches_slot(r)));
                if let Some(target) = target {
                    info.receipt_id = access.receipt_id(target);
                }
                // An ended machine may have lost its volume, so match its marker too.
                let created = |r: &VerdaRecord, marker: &str| {
                    r.description.as_deref().is_some_and(|d| d == marker)
                };
                {
                    let mut creates = self.creates.lock().expect("create history");
                    info.create_ended = creates.latest.as_ref().is_some_and(|(marker, before)| {
                        ended
                            .iter()
                            .any(|r| created(r, marker) && !before.contains(&r.id))
                    });
                    let ours = |r: &&VerdaRecord| {
                        r.id == slot.instance_id || matches_slot(r) || r.created_by(slot)
                    };
                    creates
                        .seen
                        .extend(records.iter().filter(ours).map(|r| r.id.clone()));
                }
                if let Some(r) = found.next() {
                    if !instance_id_valid(Kind::Verda, &r.id)
                        || found.next().is_some()
                        || !matches_slot(r)
                        || create_generation.is_some_and(|g| {
                            r.description
                                .as_ref()
                                .is_some_and(|d| d != &create_marker(slot, g))
                        })
                    {
                        return Err("ambiguous Verda compute identity".into());
                    }
                    info.id = r.id.clone();
                    info.receipt_id = access.receipt_id(&r.id);
                    info.create_ended = false;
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
                let body = json!({"state":"running"});
                let call = self.authorize(slot, Method::PUT, &path, Some(body)).await?;
                return start_outcome(self.execute(slot, call).await.0);
            }
            Kind::Verda if prior.status == ProviderStatus::Deleted => {
                let d = deployment(slot)?;
                let marker = create_marker(slot, generation);
                let mut body = json!({
                    "instance_type":d.instance_type, "hostname":d.hostname,
                    "description":marker, "location_code":d.location_code,
                    "ssh_key_ids":d.ssh_key_ids
                });
                match d.disk()? {
                    // `image` boots the retained OS volume. An `os_volume` field would ask
                    // for a new one.
                    Disk::Keep(volume) => body["image"] = json!(volume),
                    Disk::Ephemeral { image, volume } => {
                        body["image"] = json!(image);
                        body["os_volume"] = json!({"name":volume.name, "size":volume.size,
                            "on_spot_discontinue":volume.on_spot_discontinue});
                    }
                }
                if let Some((field, script)) = d.startup_script()? {
                    body[field] = json!(script);
                }
                if d.spot {
                    body["is_spot"] = json!(true);
                    body["contract"] = json!("SPOT");
                }
                let call = self
                    .authorize(slot, Method::POST, "/instances", Some(body))
                    .await?;
                {
                    let mut creates = self.creates.lock().expect("create history");
                    creates.latest = Some((marker, creates.seen.clone()));
                }
                return start_outcome(self.execute(slot, call).await.0);
            }
            Kind::Verda => {
                self.action(
                    slot,
                    Method::PUT,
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

    pub async fn prepare_destroy(&self, slot: &Slot, id: &str) -> Result<Option<Authorized>> {
        let (method, path, body) = match slot.provider {
            Kind::Vast => (Method::DELETE, format!("/instances/{id}/"), None),
            Kind::Verda => (
                Method::PUT,
                "/instances".into(),
                Some(delete_request(slot, id)?),
            ),
            Kind::Mock | Kind::CloudRun => return Ok(None),
            Kind::Owned => return Err("owned floor cannot be destroyed"),
        };
        self.authorize(slot, method, &path, body).await.map(Some)
    }

    pub async fn submit_destroy(&self, slot: &Slot, request: Option<Authorized>) {
        // Keep inspecting until deletion is confirmed, even after a lost acknowledgement.
        self.submit_stop(slot, request).await;
        self.destroyed.store(true, Ordering::Release);
    }

    pub async fn prepare_stop(&self, slot: &Slot, id: &str) -> Result<Option<Authorized>> {
        let (path, body) = match slot.provider {
            Kind::Vast => (format!("/instances/{id}/"), json!({"state":"stopped"})),
            Kind::Verda => ("/instances".into(), delete_request(slot, id)?),
            Kind::Mock | Kind::CloudRun => return Ok(None),
            Kind::Owned => return Err("owned floor cannot be stopped"),
        };
        self.authorize(slot, Method::PUT, &path, Some(body))
            .await
            .map(Some)
    }

    pub async fn submit_stop(&self, slot: &Slot, request: Option<Authorized>) {
        if let Some(request) = request {
            let _ = self.execute(slot, request).await;
        } else {
            self.active.store(false, Ordering::Release);
        }
    }
}

fn delete_request(slot: &Slot, id: &str) -> Result<Value> {
    Ok(match deployment(slot)?.disk()? {
        // The explicit empty list keeps every volume. Verda deletes the OS volume without it.
        Disk::Keep(_) => {
            json!({"action":"delete","id":id,"volume_ids":[],"delete_permanently":false})
        }
        // Without `delete_permanently`, the OS volume stays in the trash and keeps billing.
        Disk::Ephemeral { .. } => json!({"action":"delete","id":id,"delete_permanently":true}),
    })
}
