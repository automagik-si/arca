use crate::{
    Result,
    budget::{Create, Created},
    config::{
        Deployment, Kind, OauthCredentials, Slot, instance_id_valid, micros, oauth_credentials,
        token, valid_secret,
    },
};
use reqwest::{
    Client, ClientBuilder, Method, Request, Response, StatusCode,
    header::{AUTHORIZATION, CONTENT_RANGE, HeaderValue},
};
use serde::{
    Deserialize, Deserializer,
    de::{self, IgnoredAny, MapAccess, Visitor},
};
use serde_json::{Value, json, value::RawValue};
use std::{
    collections::HashSet,
    fmt,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{sync::Mutex, time::Instant};

/// Verda can take many seconds to name a new machine. Without that answer, the machine may
/// run while the slot stays blocked, so a create waits longer than any other request.
const CREATE_TIMEOUT: Duration = Duration::from_secs(60);

/// The transport rules of every client: no redirects, no environment proxy.
pub(crate) fn http_client(connect: Duration) -> ClientBuilder {
    let _ = rustls::crypto::ring::default_provider().install_default();
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .http1_only()
        .connect_timeout(connect)
}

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
            message: RATE_LIMITED,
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
    /// The machine on record is listed as ended.
    pub ended: bool,
    /// Other active machines that carry the name of this slot or an ID on its record.
    pub strangers: u64,
    /// One of the strangers may come from the create without an answer.
    pub claimed: bool,
    /// The earlier machines on record that are active.
    pub formers: Vec<String>,
    /// The latest generation in any marker of this slot.
    pub generation: u64,
    /// The active machines in this list that count for the slot, its own included.
    pub listed_counted: u64,
    /// The highest hourly rate among them. None if the list has none of them.
    pub live_compute_micros: Option<u64>,
}

impl Fleet {
    fn count(&mut self, rate: u64) {
        self.listed_counted += 1;
        self.live_compute_micros = self.live_compute_micros.max(Some(rate));
    }
}

pub(crate) enum InspectOutcome {
    Observed(Inspection),
    Deferred {
        /// Verda or Vast refuses reads for now, to every slot that shares this API.
        limited: bool,
    },
}

pub(crate) enum StartOutcome {
    Acknowledged,
    // The provider may have accepted the request before its response was lost.
    Ambiguous,
}

/// What a create at Verda led to. An error instead means that no request was sent.
#[derive(Debug, PartialEq)]
pub(crate) enum CreateOutcome {
    /// Verda named the machine by this exact ID.
    Created(String),
    /// Verda created nothing.
    Refused,
    /// Verda refused an OAuth2 token for the first time in a row. It created nothing.
    Expired,
    /// Verda may have created a machine, without a usable answer.
    Unresolved,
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

/// The generation in the marker of a create. Only the exact form that the gateway writes
/// is a marker, and its generation is never zero.
pub(crate) fn marker_generation(prefix: &str, description: &str) -> Option<u64> {
    let suffix = description.strip_prefix(prefix)?;
    let generation = suffix.parse::<u64>().ok().filter(|g| *g > 0)?;
    (generation.to_string() == suffix).then_some(generation)
}

fn create_marker(slot: &Slot, generation: u64) -> Result<String> {
    let prefix = marker_prefix(slot);
    let marker = format!("{prefix}{generation}");
    match marker_generation(&prefix, &marker) {
        Some(_) => Ok(marker),
        None => Err("refused an invalid Verda create marker"),
    }
}

/// The ID in a JSON reply to a create: a string, or an object with exactly one `id`.
struct NamedId(String);

impl<'de> Deserialize<'de> for NamedId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Reply;
        impl<'de> Visitor<'de> for Reply {
            type Value = NamedId;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a machine ID, or an object with one `id`")
            }
            fn visit_str<E: de::Error>(self, id: &str) -> std::result::Result<NamedId, E> {
                Ok(NamedId(id.to_owned()))
            }
            // A `Value` would keep the last of several IDs, which may be another machine.
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<NamedId, A::Error> {
                let mut id = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key != "id" {
                        map.next_value::<IgnoredAny>()?;
                    } else if id.replace(map.next_value()?).is_some() {
                        return Err(de::Error::duplicate_field("id"));
                    }
                }
                id.map(NamedId)
                    .ok_or_else(|| de::Error::missing_field("id"))
            }
        }
        deserializer.deserialize_any(Reply)
    }
}

// The reply is the new ID, either bare or as JSON.
fn created_id(body: &str) -> Option<String> {
    let named = serde_json::from_str(body).map(|NamedId(id)| id);
    let id = named.unwrap_or_else(|_| body.trim().to_owned());
    instance_id_valid(Kind::Verda, &id).then_some(id)
}

pub(crate) const RATE_LIMITED: &str = "provider inspection rate limited";
pub(crate) const NOT_SPOT: &str = "refused a Verda machine that is not confirmed as spot";

// A marker beyond this is not from the gateway, and must not use up its generations.
const MAX_GENERATION: u64 = u64::MAX / 2;

/// Checked right before a paid request leaves, since preparing it can take seconds.
pub(crate) type Admit<'a> = &'a (dyn Fn() -> bool + Sync);

/// The bearer of one control request, with the client that renews it.
pub(crate) struct Access {
    bearer: String,
    client: Option<OauthCredentials>,
}

impl Access {
    pub fn appears_in(&self, text: &str) -> bool {
        let client = self.client.iter();
        let secrets = client.flat_map(|c| [&c.client_id, &c.client_secret]);
        secrets.chain([&self.bearer]).any(|s| text.contains(s))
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

/// One account at a provider's control plane, reached with either kind of credential.
pub(crate) struct Control {
    http: Client,
    base: String,
    token_file: Option<PathBuf>,
    oauth_credentials_file: Option<PathBuf>,
    // Held during a renewal, so that concurrent calls share it.
    session: Mutex<Option<Session>>,
}

impl Control {
    pub fn new(
        http: Client,
        base: String,
        token_file: Option<PathBuf>,
        oauth_credentials_file: Option<PathBuf>,
    ) -> Self {
        Self {
            http,
            base,
            token_file,
            oauth_credentials_file,
            session: Mutex::default(),
        }
    }

    /// The current credential, renewed when it is due or was `rejected`.
    async fn access(&self, rejected: Option<&str>) -> Result<Access> {
        let Some(path) = &self.oauth_credentials_file else {
            let path = self.token_file.as_ref().ok_or("missing token file")?;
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
        let (bearer, renew_at) = self.renew(&client).await?;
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

    async fn renew(&self, client: &OauthCredentials) -> Result<(String, Instant)> {
        #[derive(Deserialize)]
        struct Grant {
            access_token: String,
            expires_in: u64,
        }
        let requested = Instant::now();
        let grant: Grant = self
            .http
            .post(format!("{}/oauth2/token", self.base))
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
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Authorized> {
        let access = self.access(None).await?;
        let mut request = self.http.request(method, format!("{}{path}", self.base));
        if let Some(body) = body {
            request = request.json(&body);
        }
        let mut request = request.build().map_err(|_| "invalid provider request")?;
        set_bearer(&mut request, &access.bearer)?;
        Ok(Authorized { request, access })
    }

    /// Submit a request. A 401 means that the provider did not act on it, so an OAuth2
    /// client renews its token and repeats the request once. It never repeats a create,
    /// because that needs a fresh list first. See `Provider::create` for its renewal.
    async fn execute(&self, call: Authorized) -> (reqwest::Result<Response>, Access) {
        let Authorized { request, access } = call;
        let repeats = access.client.is_some() && request.method() != Method::POST;
        let repeat = repeats.then(|| request.try_clone()).flatten();
        let response = self.http.execute(request).await;
        if let Some(mut repeat) = repeat
            && matches!(&response, Ok(r) if r.status() == StatusCode::UNAUTHORIZED)
            && let Ok(renewed) = self.access(Some(&access.bearer)).await
            && set_bearer(&mut repeat, &renewed.bearer).is_ok()
        {
            return (self.http.execute(repeat).await, renewed);
        }
        (response, access)
    }

    async fn read(&self, path: &str) -> Result<(Response, Access)> {
        let call = self.authorize(Method::GET, path, None).await?;
        let (response, access) = self.execute(call).await;
        Ok((response.map_err(|_| "provider unavailable")?, access))
    }

    /// Read every Verda machine of this account, and the credential that listed them.
    pub async fn verda_list(&self) -> std::result::Result<(Response, Access), InspectError> {
        let (response, access) = self.read("/instances").await?;
        let response = inspect_response(response)?;
        // Any other answer may leave out a machine.
        if response.status() != StatusCode::OK || response.headers().contains_key(CONTENT_RANGE) {
            return Err("incomplete active compute list".into());
        }
        Ok((response, access))
    }

    /// Submit a request that must go out, however long its token renewal takes. Returns
    /// whether the provider acknowledged it.
    async fn acknowledged(&self, call: Authorized) -> bool {
        let response = self.execute(call).await.0;
        response.is_ok_and(|r| r.status().is_success() && r.status() != StatusCode::MULTI_STATUS)
    }

    /// Delete one Verda machine with its OS volume. Returns whether Verda acknowledged it.
    pub async fn verda_delete(&self, id: &str) -> bool {
        let body = Some(delete_request(id));
        match self.authorize(Method::PUT, "/instances", body).await {
            Ok(call) => self.acknowledged(call).await,
            Err(_) => false,
        }
    }

    /// Send a request that can start paid compute.
    async fn submit_start(
        &self,
        method: Method,
        path: &str,
        body: Value,
        admit: Admit<'_>,
    ) -> Result<(reqwest::Result<Response>, Access)> {
        let mut call = self.authorize(method, path, Some(body)).await?;
        if call.request.method() == Method::POST {
            *call.request.timeout_mut() = Some(CREATE_TIMEOUT);
        }
        if !admit() {
            return Err("provider start no longer wanted");
        }
        Ok(self.execute(call).await)
    }
}

pub(crate) struct Provider {
    control: Control,
    active: AtomicBool,
    destroyed: AtomicBool,
    budget: Arc<Mutex<InspectionBudget>>,
    target_budget: Mutex<InspectionBudget>,
    // Whether Verda answered the latest create with 401.
    unauthorized: AtomicBool,
}

impl Provider {
    pub fn new(http: Client, slot: &Slot, budget: Arc<Mutex<InspectionBudget>>) -> Result<Self> {
        let (token, oauth) = (&slot.token_file, &slot.oauth_credentials_file);
        Ok(Self {
            control: Control::new(http, slot.api_base()?, token.clone(), oauth.clone()),
            budget,
            target_budget: Mutex::default(),
            destroyed: AtomicBool::new(false),
            active: AtomicBool::new(slot.mock_running || slot.provider == Kind::Owned),
            unauthorized: AtomicBool::new(false),
        })
    }
}

/// Whether Verda lists a machine that it deleted or evicted, or a spot machine that it
/// never placed. Such a machine holds no compute and no OS volume.
pub(crate) fn verda_ended(status: &str, is_spot: Option<bool>, contract: Option<&str>) -> bool {
    let is = |s: &str| status.eq_ignore_ascii_case(s);
    let maybe_spot = is_spot != Some(false) && contract.is_none_or(|c| c == "SPOT");
    is("discontinued") || is("notfound") || (maybe_spot && is("no_capacity"))
}

/// The value of a positive JSON number, or infinity if it is too large for an f64. Rust also
/// parses words like "inf", but JSON has no such number.
fn positive_number(text: &str) -> Option<f64> {
    let number = serde_json::from_str::<&RawValue>(text).ok()?.get();
    let value: f64 = number
        .starts_with(|c: char| c.is_ascii_digit())
        .then(|| number.parse().ok())??;
    (value > 0.0).then_some(value)
}

#[derive(Deserialize)]
struct VerdaRecord {
    id: String,
    status: String,
    description: Option<String>,
    is_spot: Option<bool>,
    contract: Option<String>,
    // Any JSON text, so that a strange price never hides the machines in the list. A parsed
    // value could not hold a number like 1e999.
    price_per_hour: Option<Box<RawValue>>,
}

impl VerdaRecord {
    /// The price that Verda reports, unless it is unusable or rounds to nothing.
    fn price_micros(&self) -> Option<u64> {
        let raw = self.price_per_hour.as_ref()?.get();
        let price = if raw.starts_with('"') {
            positive_number(&serde_json::from_str::<String>(raw).ok()?)?
        } else {
            positive_number(raw)?
        };
        // An out-of-range price must exhaust credit rather than drop the charge.
        Some(micros(price).unwrap_or(u64::MAX)).filter(|rate| *rate > 0)
    }

    /// What this machine costs per hour. The configured rate already includes the disk.
    fn hourly_micros(&self, slot: &Slot) -> u64 {
        let (rate, disk) = match self.price_micros() {
            Some(price) => (Ok(price), slot.storage_micros()),
            None => (slot.compute_micros(), Ok(0)),
        };
        let [rate, disk] = [rate, disk].map(|r| r.unwrap_or(u64::MAX));
        rate.saturating_add(disk)
    }

    fn ended(&self) -> bool {
        verda_ended(&self.status, self.is_spot, self.contract.as_deref())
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

    /// Whether this machine may come from a create without an answer. Anybody can write
    /// its description, so this proves only that it may cost money.
    fn claims(&self, slot: &Slot, create: &Create) -> bool {
        let generation = |d: &String| marker_generation(&marker_prefix(slot), d);
        self.description.as_ref().and_then(generation) == Some(create.generation)
            || create.doubtful.as_ref() == Some(&self.id)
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
            id: created.id().unwrap_or(&slot.instance_id).to_owned(),
            spot: false,
            fleet: Fleet::default(),
            rate: slot.dph_usd,
            gpu_util: None,
            storage_cost: None,
        };
        match slot.provider {
            Kind::Vast => {
                let path = format!("/instances/{}/", slot.instance_id);
                let (response, _) = self.control.read(&path).await?;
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
                let (response, _) = self.control.verda_list().await?;
                let records: Vec<VerdaRecord> = response
                    .json()
                    .await
                    .map_err(|_| "invalid active compute list")?;
                let mut ids = HashSet::new();
                if !records.iter().all(|r| ids.insert(&r.id)) {
                    return Err("ambiguous active compute list".into());
                }
                let fleet = &mut info.fleet;
                let create = created.create.as_ref();
                let mut machine = None;
                for r in &records {
                    if created.id() == Some(&r.id) {
                        fleet.ended = r.ended();
                        machine = Some(r).filter(|r| !r.ended());
                        if machine.is_some() {
                            fleet.count(r.hourly_micros(slot));
                        }
                    } else if !r.ended() {
                        let former = created.formers.iter().any(|f| f.id == r.id);
                        let quarantined = created.quarantined.as_ref() == Some(&r.id);
                        let claims = create.is_some_and(|c| c.id.is_none() && r.claims(slot, c));
                        if former {
                            fleet.formers.push(r.id.clone());
                        }
                        fleet.claimed |= claims;
                        if former || quarantined || claims || r.names(slot) {
                            fleet.strangers += 1;
                            fleet.count(r.hourly_micros(slot));
                        }
                    }
                }
                fleet.generation = records
                    .iter()
                    .filter_map(|r| {
                        marker_generation(&marker_prefix(slot), r.description.as_ref()?)
                    })
                    .filter(|g| *g <= MAX_GENERATION)
                    .max()
                    .unwrap_or_default();
                info.status = ProviderStatus::Deleted;
                if let Some(r) = machine {
                    info.spot = r.spot();
                    // Only a missing or ended record proves that the machine is gone.
                    info.status = match ProviderStatus::parse(&r.status) {
                        ProviderStatus::Deleted => ProviderStatus::Unknown,
                        status => status,
                    };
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
            let limited = scope.failures > 0;
            return Ok(InspectOutcome::Deferred { limited });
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
                let sent = self.control.submit_start(Method::PUT, &path, body, admit);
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

    /// Ask Verda for one spot machine. Once the request is sent, only its answer decides:
    ///
    /// | Answer | Outcome |
    /// |---|---|
    /// | 200, 201 or 202 that names exactly one valid ID without a credential | `Created` |
    /// | 401 to an OAuth2 token, unless the create before it got a 401 too | `Expired` |
    /// | any other 401, and 400, 403, 422, 429 | `Refused` |
    /// | every other status or body, and no answer at all | `Unresolved` |
    ///
    /// The last row includes 408, 409, 499, every other 4xx, 203 to 207, every 3xx and every
    /// 5xx. None of them proves that Verda created nothing.
    pub async fn create(
        &self,
        slot: &Slot,
        generation: u64,
        admit: Admit<'_>,
    ) -> Result<CreateOutcome> {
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
        let sent = self
            .control
            .submit_start(Method::POST, "/instances", body, admit);
        let (response, access) = sent.await?;
        let Ok(response) = response else {
            return Ok(CreateOutcome::Unresolved);
        };
        let status = response.status();
        let unauthorized = status == StatusCode::UNAUTHORIZED;
        let repeated = self.unauthorized.swap(unauthorized, Ordering::AcqRel);
        Ok(match status {
            // Verda documents 202 for a create, with the ID of the machine.
            StatusCode::OK | StatusCode::CREATED | StatusCode::ACCEPTED => {
                let body = response.text().await.unwrap_or_default();
                // The journal must hold the ID, but never a credential.
                created_id(&body)
                    .filter(|id| !access.appears_in(id))
                    .map_or(CreateOutcome::Unresolved, CreateOutcome::Created)
            }
            StatusCode::UNAUTHORIZED if access.client.is_some() && !repeated => {
                // If this fails, the next read tries again and reports it.
                let _ = self.control.access(Some(&access.bearer)).await;
                CreateOutcome::Expired
            }
            StatusCode::UNAUTHORIZED
            | StatusCode::BAD_REQUEST
            | StatusCode::FORBIDDEN
            | StatusCode::UNPROCESSABLE_ENTITY
            | StatusCode::TOO_MANY_REQUESTS => CreateOutcome::Refused,
            _ => CreateOutcome::Unresolved,
        })
    }

    pub async fn prepare_destroy(&self, slot: &Slot, id: &str) -> Result<Option<Authorized>> {
        let (method, path, body) = match slot.provider {
            Kind::Vast => (Method::DELETE, format!("/instances/{id}/"), None),
            Kind::Verda => (Method::PUT, "/instances".into(), Some(delete_request(id))),
            Kind::Mock | Kind::CloudRun => return Ok(None),
            Kind::Owned => return Err("owned floor cannot be destroyed"),
        };
        self.control.authorize(method, &path, body).await.map(Some)
    }

    /// Returns whether the provider acknowledged the request.
    pub async fn submit_destroy(&self, request: Option<Authorized>) -> bool {
        // Keep inspecting until deletion is confirmed, even after a lost acknowledgement.
        let acknowledged = self.submit_stop(request).await;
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
        self.control
            .authorize(Method::PUT, &path, Some(body))
            .await
            .map(Some)
    }

    /// Returns whether the provider acknowledged the request.
    pub async fn submit_stop(&self, request: Option<Authorized>) -> bool {
        if let Some(request) = request {
            self.control.acknowledged(request).await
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
            format!(r#"{{"location":{{"id":"zone"}},"id":"{id}"}}"#),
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
        assert_eq!(created_id(&format!(r#"["{id}"]"#)), None);
        // Two IDs name no machine, not even when they agree or one is escaped.
        let other = "12345678-0000-4000-8000-000000000002";
        for (first, second) in [(id, other), (other, id), (id, id)] {
            for key in ["id", r"\u0069d"] {
                let body = format!(r#"{{"id":"{first}","{key}":"{second}"}}"#);
                assert_eq!(created_id(&body), None, "{body}");
            }
        }
        assert_eq!(created_id(&format!(r#"{{"id":"{id}","id":null}}"#)), None);
    }
}
