use crate::{
    Result,
    budget::{Create, Created},
    config::{
        Deployment, Kind, OauthCredentials, Slot, instance_id_valid, oauth_credentials, token,
        valid_secret,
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
pub(crate) struct InspectError {
    pub message: &'static str,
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
    /// Whether Verda confirms this machine as spot. The slot uses no other.
    pub spot: bool,
    pub fleet: Fleet,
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

/// What the Verda list says about a slot, besides the state of its own machine.
#[derive(Default)]
pub(crate) struct Fleet {
    /// The machine or create on record is listed as ended.
    pub ended: bool,
    /// Active machines that carry the name of this slot, but are not its machine.
    pub strangers: u64,
    /// The unconfirmed create may have made one of the strangers.
    pub unconfirmed: bool,
    /// Several machines claim the unconfirmed create.
    pub contested: bool,
    /// The earlier machine on record is active again.
    pub former: bool,
    /// Machines of this slot that are listed as ended.
    pub before: Vec<String>,
    /// The latest generation in any marker of this slot.
    pub generation: u64,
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

fn start_outcome(response: &reqwest::Result<Response>) -> Result<StartOutcome> {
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

fn marker_prefix(slot: &Slot) -> String {
    format!("fabric-{}-", slot.instance_id)
}

// Only the exact form that the gateway writes is a marker. Its generation is never zero.
fn marker_generation(slot: &Slot, description: &str) -> Option<u64> {
    let suffix = description.strip_prefix(&marker_prefix(slot))?;
    let generation = suffix.parse::<u64>().ok().filter(|g| *g > 0)?;
    (generation.to_string() == suffix).then_some(generation)
}

fn create_marker(slot: &Slot, generation: u64) -> Result<String> {
    let marker = format!("{}{generation}", marker_prefix(slot));
    match marker_generation(slot, &marker) {
        Some(_) => Ok(marker),
        None => Err("refused an invalid Verda create marker"),
    }
}

// The reply is the new ID, either bare or as JSON.
fn created_id(body: &str) -> Option<String> {
    let bare = || Value::from(body.trim());
    let reply = serde_json::from_str::<Value>(body).unwrap_or_else(|_| bare());
    let id = reply.as_str().or_else(|| reply["id"].as_str())?;
    instance_id_valid(Kind::Verda, id).then(|| id.to_owned())
}

pub(crate) const NOT_SPOT: &str = "refused a Verda machine that is not confirmed as spot";

/// Stands for a machine whose ID is unknown or must stay out of receipts.
pub(crate) const HIDDEN_ID: &str = "burst-slot";

// Ended machines to note before a create. Their markers differ, so more prove nothing.
const MAX_BEFORE: usize = 16;
// A marker beyond this is not from the gateway, and must not use up its generations.
const MAX_GENERATION: u64 = u64::MAX / 2;

/// Checked right before a paid request leaves, since preparing it can take seconds.
pub(crate) type Admit<'a> = &'a (dyn Fn() -> bool + Sync);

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
            HIDDEN_ID.to_owned()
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

pub(crate) struct Provider {
    http: Client,
    active: AtomicBool,
    destroyed: AtomicBool,
    budget: Arc<Mutex<InspectionBudget>>,
    target_budget: Mutex<InspectionBudget>,
    // Held during a renewal, so that concurrent calls share it.
    session: Mutex<Option<Session>>,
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
        let life = Duration::from_secs(grant.expires_in.min(365 * 86400));
        let margin = (life / 4).min(Duration::from_secs(60));
        Ok((grant.access_token, requested + (life - margin)))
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
    /// slot renews its token and repeats the request once, if `admit` still allows it.
    async fn execute(
        &self,
        slot: &Slot,
        call: Authorized,
        admit: Admit<'_>,
    ) -> (reqwest::Result<Response>, Access) {
        let Authorized { request, access } = call;
        let repeat = access.client.as_ref().and_then(|_| request.try_clone());
        let response = self.http.execute(request).await;
        if let Some(mut repeat) = repeat
            && matches!(&response, Ok(r) if r.status() == StatusCode::UNAUTHORIZED)
            && let Ok(renewed) = self.access(slot, Some(&access.bearer)).await
            && set_bearer(&mut repeat, &renewed.bearer).is_ok()
            && admit()
        {
            return (self.http.execute(repeat).await, renewed);
        }
        (response, access)
    }

    async fn read(&self, slot: &Slot, path: &str) -> Result<(Response, Access)> {
        let call = self.authorize(slot, Method::GET, path, None).await?;
        let (response, access) = self.execute(slot, call, &|| true).await;
        Ok((response.map_err(|_| "provider unavailable")?, access))
    }

    /// Send a request that can start paid compute.
    async fn submit_start(
        &self,
        slot: &Slot,
        method: Method,
        path: &str,
        body: Value,
        admit: Admit<'_>,
    ) -> Result<(reqwest::Result<Response>, Access)> {
        let call = self.authorize(slot, method, path, Some(body)).await?;
        if !admit() {
            return Err("provider start no longer wanted");
        }
        Ok(self.execute(slot, call, admit).await)
    }
}

#[derive(Deserialize)]
struct VerdaRecord {
    id: String,
    status: String,
    description: Option<String>,
    is_spot: Option<bool>,
    contract: Option<String>,
}

impl VerdaRecord {
    // Verda can keep listing a machine that it deleted or evicted, and a spot machine
    // that it never placed. Such a machine holds no compute and no OS volume.
    fn ended(&self) -> bool {
        let is = |status: &str| self.status.eq_ignore_ascii_case(status);
        let maybe_spot =
            self.is_spot != Some(false) && self.contract.as_ref().is_none_or(|c| c == "SPOT");
        is("discontinued") || is("notfound") || (maybe_spot && is("no_capacity"))
    }

    fn spot(&self) -> bool {
        self.is_spot == Some(true) && self.contract.as_ref().is_none_or(|c| c == "SPOT")
    }

    /// Whether this machine claims to belong to the slot. That blocks the slot, but it
    /// never authorizes a deletion.
    fn names(&self, slot: &Slot) -> bool {
        let named = |d: &String| d.starts_with(&marker_prefix(slot));
        self.id == slot.instance_id || self.description.as_ref().is_some_and(named)
    }

    /// Whether this machine can come from an unconfirmed create.
    fn answers(&self, slot: &Slot, create: &Create) -> bool {
        let generation = |d: &String| marker_generation(slot, d);
        self.description.as_ref().and_then(generation) == Some(create.generation)
            && !create.before.contains(&self.id)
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
        created: &Created,
    ) -> std::result::Result<Inspection, InspectError> {
        let mut info = Inspection {
            status: ProviderStatus::Unknown,
            id: slot.instance_id.clone(),
            receipt_id: slot.instance_id.clone(),
            spot: false,
            fleet: Fleet::default(),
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
                let (response, access) = self.read(slot, "/instances").await?;
                let records: Vec<VerdaRecord> = inspect_response(response)?
                    .json()
                    .await
                    .map_err(|_| "invalid active compute list")?;
                let mut ids = HashSet::new();
                if !records.iter().all(|r| ids.insert(&r.id)) {
                    return Err("ambiguous active compute list".into());
                }
                let (ended, active): (Vec<_>, Vec<_>) = records.iter().partition(|r| r.ended());
                let fleet = &mut info.fleet;
                let mut machine = None;
                if let Some(id) = created.id() {
                    machine = active.iter().find(|r| r.id == id).copied();
                    fleet.ended = ended.iter().any(|r| r.id == id);
                    info.id = id.to_owned();
                } else if let Some(create) = &created.create {
                    let answers = |r: &&VerdaRecord| r.answers(slot, create);
                    let candidates: Vec<_> = records.iter().filter(answers).collect();
                    fleet.unconfirmed = candidates.iter().any(|r| !r.ended());
                    fleet.contested = create.contested || candidates.len() > 1;
                    if let ([only], false) = (&candidates[..], fleet.contested) {
                        fleet.ended = only.ended();
                        // It is the machine of this create only if no other one is around.
                        let alone = !active.iter().any(|r| r.names(slot) && r.id != only.id);
                        let valid = instance_id_valid(Kind::Verda, &only.id);
                        machine = (alone && valid && only.spot() && !fleet.ended).then_some(*only);
                    }
                }
                let own = machine.map(|r| r.id.as_str());
                let strangers = active
                    .iter()
                    .filter(|r| r.names(slot) && Some(r.id.as_str()) != own);
                fleet.strangers = strangers.count() as u64;
                let former = created.former.as_ref();
                fleet.former = active.iter().any(|r| Some(&r.id) == former);
                fleet.before = ended
                    .iter()
                    .filter(|r| r.names(slot) && access.receipt_id(&r.id) == r.id)
                    .filter(|r| instance_id_valid(Kind::Verda, &r.id))
                    .map(|r| r.id.clone())
                    .take(MAX_BEFORE)
                    .collect();
                fleet.generation = records
                    .iter()
                    .filter_map(|r| marker_generation(slot, r.description.as_ref()?))
                    .filter(|g| *g <= MAX_GENERATION)
                    .max()
                    .unwrap_or_default();
                info.status = ProviderStatus::Deleted;
                if let Some(r) = machine {
                    info.id = r.id.clone();
                    info.spot = r.spot();
                    // Only a missing or ended record proves that the machine is gone.
                    info.status = match ProviderStatus::parse(&r.status) {
                        ProviderStatus::Deleted => ProviderStatus::Unknown,
                        status => status,
                    };
                }
                info.receipt_id = access.receipt_id(&info.id);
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
    /// Read the machine of this slot. Verda finds it from what the slot created.
    pub async fn inspect(
        &self,
        slot: &Slot,
        created: &Created,
    ) -> std::result::Result<InspectOutcome, InspectError> {
        if !matches!(slot.provider, Kind::Vast | Kind::Verda) {
            return self
                .inspect_raw(slot, created)
                .await
                .map(InspectOutcome::Observed);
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
        let result = self.inspect_raw(slot, created).await;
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
        result.map(InspectOutcome::Observed)
    }

    pub async fn start(&self, slot: &Slot, admit: Admit<'_>) -> Result<StartOutcome> {
        match slot.provider {
            Kind::Vast => {
                let path = format!("/instances/{}/", slot.instance_id);
                let body = json!({"state":"running"});
                let sent = self.submit_start(slot, Method::PUT, &path, body, admit);
                return start_outcome(&sent.await?.0);
            }
            // A machine lives from its create to its deletion. See `create`.
            Kind::Verda => return Err("a Verda machine cannot be started"),
            Kind::Mock | Kind::CloudRun => {
                self.destroyed.store(false, Ordering::Release);
                self.active.store(true, Ordering::Release);
            }
            Kind::Owned => {}
        }
        Ok(StartOutcome::Acknowledged)
    }

    /// Ask Verda for one spot machine. Returns its ID, and whether that holds a credential.
    /// None means that Verda may have created a machine without a usable answer.
    pub async fn create(
        &self,
        slot: &Slot,
        generation: u64,
        admit: Admit<'_>,
    ) -> Result<Option<(String, bool)>> {
        let d = deployment(slot)?;
        let (image, volume) = d.disk()?;
        let mut body = json!({
            "instance_type":d.instance_type, "hostname":d.hostname,
            "description":create_marker(slot, generation)?, "location_code":d.location_code,
            "ssh_key_ids":d.ssh_key_ids, "is_spot":true, "contract":"SPOT", "image":image,
            "os_volume":{"name":volume.name, "size":volume.size,
                "on_spot_discontinue":"delete_permanently"}
        });
        if let Some((field, script)) = d.startup_script()? {
            body[field] = json!(script);
        }
        let sent = self.submit_start(slot, Method::POST, "/instances", body, admit);
        let (response, access) = sent.await?;
        let StartOutcome::Acknowledged = start_outcome(&response)? else {
            return Ok(None);
        };
        let body = match response {
            Ok(response) => response.text().await.unwrap_or_default(),
            Err(_) => return Ok(None),
        };
        Ok(created_id(&body).map(|id| {
            let hidden = access.receipt_id(&id) != id;
            (id, hidden)
        }))
    }

    pub async fn prepare_destroy(&self, slot: &Slot, id: &str) -> Result<Option<Authorized>> {
        let (method, path, body) = match slot.provider {
            Kind::Vast => (Method::DELETE, format!("/instances/{id}/"), None),
            Kind::Verda => (Method::PUT, "/instances".into(), Some(delete_request(id))),
            Kind::Mock | Kind::CloudRun => return Ok(None),
            Kind::Owned => return Err("owned floor cannot be destroyed"),
        };
        self.authorize(slot, method, &path, body).await.map(Some)
    }

    /// Returns whether the provider acknowledged the request.
    pub async fn submit_destroy(&self, slot: &Slot, request: Option<Authorized>) -> bool {
        // Keep inspecting until deletion is confirmed, even after a lost acknowledgement.
        let acknowledged = self.submit_stop(slot, request).await;
        self.destroyed.store(true, Ordering::Release);
        acknowledged
    }

    pub async fn prepare_stop(&self, slot: &Slot, id: &str) -> Result<Option<Authorized>> {
        let (path, body) = match slot.provider {
            Kind::Vast => (format!("/instances/{id}/"), json!({"state":"stopped"})),
            Kind::Verda => ("/instances".into(), delete_request(id)),
            Kind::Mock | Kind::CloudRun => return Ok(None),
            Kind::Owned => return Err("owned floor cannot be stopped"),
        };
        self.authorize(slot, Method::PUT, &path, Some(body))
            .await
            .map(Some)
    }

    /// Returns whether the provider acknowledged the request.
    pub async fn submit_stop(&self, slot: &Slot, request: Option<Authorized>) -> bool {
        // A deletion stays authorized, however long its token renewal takes.
        if let Some(request) = request {
            let response = self.execute(slot, request, &|| true).await.0;
            response
                .is_ok_and(|r| r.status().is_success() && r.status() != StatusCode::MULTI_STATUS)
        } else {
            self.active.store(false, Ordering::Release);
            true
        }
    }
}

// Without `volume_ids`, Verda deletes the OS volume of this machine and no other. Without
// `delete_permanently`, that volume stays in the trash and keeps billing.
fn delete_request(id: &str) -> Value {
    json!({"action":"delete","id":id,"delete_permanently":true})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_whole_machine_id_counts_as_the_answer_to_a_create() {
        let id = "12345678-0000-4000-8000-000000000001";
        for body in [
            id.to_owned(),
            format!("{id}\n"),
            format!("\"{id}\""),
            format!(r#"{{"id":"{id}","status":"ordered"}}"#),
        ] {
            assert_eq!(created_id(&body).as_deref(), Some(id), "{body}");
        }
        for body in [
            "",
            "null",
            "{}",
            "[]",
            "accepted",
            "12345678",
            r#"{"id":7}"#,
        ] {
            assert_eq!(created_id(body), None, "{body}");
        }
        assert_eq!(created_id(&format!("{id} {id}")), None);
    }
}
