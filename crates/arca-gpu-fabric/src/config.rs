use crate::Result;
use arca_provider::{
    compute_profile::{
        BackendPosture, BackendTier, ComputeProfileId, PlacementError, effective_custody,
    },
    policy::Connector,
    wire::{Country, DataTier},
};
use reqwest::Url;
use rustix::fs::{CWD, Mode, OFlags, openat};
use serde::{Deserialize, Deserializer, de::IgnoredAny};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs::{self, File},
    io::Read,
    net::{IpAddr, SocketAddr},
    os::{fd::OwnedFd, unix::fs::MetadataExt},
    path::{Component, Path, PathBuf},
};

const MAX_CREDENTIAL: usize = 8192;
const MAX_MODELS: usize = 16;
// The longest startup script that Verda accepts.
const MAX_SCRIPT: usize = 65536;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Kind {
    Owned,
    Mock,
    Vast,
    Verda,
    CloudRun,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Owned => "owned",
            Self::Mock => "mock",
            Self::Vast => "vast",
            Self::Verda => "verda",
            Self::CloudRun => "cloud_run",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Deployment {
    pub instance_type: String,
    pub location_code: String,
    pub hostname: String,
    /// The OS image that every machine boots, on an OS volume of its own.
    pub image: Option<String>,
    pub os_volume: Option<OsVolume>,
    // A slot never keeps a disk. These exist only to refuse one with a clear reason.
    #[serde(default, deserialize_with = "present")]
    os_volume_id: bool,
    #[serde(default, deserialize_with = "present")]
    disk_mode: bool,
    pub startup_script_id: Option<String>,
    pub startup_script_file: Option<PathBuf>,
    #[serde(default)]
    pub ssh_key_ids: Vec<String>,
    // Required. The gateway rents interruptible compute only.
    #[serde(default)]
    pub spot: bool,
}

// Any value counts, even null.
fn present<'de, D: Deserializer<'de>>(value: D) -> std::result::Result<bool, D::Error> {
    IgnoredAny::deserialize(value).map(|_| true)
}

/// The OS volume that Verda creates with a machine.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct OsVolume {
    pub name: String,
    /// In GB.
    pub size: u32,
    #[serde(default, alias = "on_spot_discontinue")]
    pub on_spot_discontinue: OnSpotDiscontinue,
}

/// What Verda does with the OS volume when it evicts a spot machine. A slot accepts only
/// a permanent deletion.
#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OnSpotDiscontinue {
    KeepDetached,
    MoveToTrash,
    #[default]
    DeletePermanently,
}

impl Deployment {
    /// The image and the OS volume of every create. Both end with their machine.
    pub fn disk(&self) -> Result<(&str, &OsVolume)> {
        if self.os_volume_id || self.disk_mode {
            return Err("a Verda slot never keeps a disk: use image and osVolume");
        }
        if !self.spot {
            return Err("a Verda slot rents spot machines only: set spot to true");
        }
        let (Some(image), Some(volume)) = (&self.image, &self.os_volume) else {
            return Err("Verda requires image and osVolume");
        };
        if !valid_image(image) {
            return Err("invalid Verda image");
        }
        // Verda would boot an existing volume with this ID, and lose it with the machine.
        if instance_id_valid(Kind::Verda, &image.to_ascii_lowercase()) {
            return Err("a Verda image requires a name, not an ID");
        }
        if volume.name.trim().is_empty()
            || volume.name.chars().any(char::is_control)
            || volume.size == 0
        {
            return Err("osVolume requires a name and a positive size");
        }
        if volume.on_spot_discontinue != OnSpotDiscontinue::DeletePermanently {
            return Err("a spot osVolume requires delete_permanently");
        }
        Ok((image, volume))
    }

    /// The create field for the startup script, and its value. This reads the file.
    pub fn startup_script(&self) -> Result<Option<(&'static str, String)>> {
        match (&self.startup_script_id, &self.startup_script_file) {
            (None, None) => Ok(None),
            (Some(id), None) if valid_id(id) => Ok(Some(("startup_script_id", id.clone()))),
            (Some(_), None) => Err("invalid startupScriptId"),
            (None, Some(path)) => Ok(Some(("startup_script", read_script(path)?))),
            (Some(_), Some(_)) => Err("set only one of startupScriptId and startupScriptFile"),
        }
    }
}

/// A Verda API client. It has no `Debug`, so that it cannot reach a log.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct OauthCredentials {
    #[serde(alias = "client_id")]
    pub client_id: String,
    #[serde(alias = "client_secret")]
    pub client_secret: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Slot {
    pub provider: Kind,
    pub connector: Option<Connector>,
    pub custody: Option<DataTier>,
    pub country: Option<Country>,
    #[serde(default)]
    pub dpa_verified: bool,
    pub endpoint: String,
    #[serde(default)]
    pub instance_id: String,
    pub api_base: Option<String>,
    pub token_file: Option<PathBuf>,
    pub oauth_credentials_file: Option<PathBuf>,
    pub deployment: Option<Deployment>,
    // Either one model, or every model that the slot serves. See `declared_models`.
    pub model: Option<String>,
    #[serde(default)]
    pub models: Vec<String>,
    // Floor only: the floor model that answers for a burst model until a rental can.
    #[serde(default)]
    pub fallback_rewrites: BTreeMap<String, String>,
    // Floor only: it never receives a request that holds an image.
    #[serde(default)]
    pub text_only: bool,
    pub heartbeat_url: Option<String>,
    pub dev_sleep_url: Option<String>,
    #[serde(default)]
    pub sleep_mode_enabled: bool,
    #[serde(default)]
    pub canary: bool,
    #[serde(default)]
    pub dph_usd: f64,
    #[serde(default)]
    pub storage_dph_usd: f64,
    #[serde(default)]
    pub pinned: bool,
    pub pin_reason: Option<String>,
    pub lease_ttl_s: Option<u64>,
    pub stopped_disk_ttl_s: Option<u64>,
    #[serde(default)]
    pub mock_running: bool,
    #[serde(default)]
    pub min_instances: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub(crate) struct Policy {
    pub reconcile_interval_s: u64,
    pub boot_grace_s: u64,
    /// The usual boot time, for the wait that callers are told. It ends no wake.
    pub boot_hint_s: Option<u64>,
    pub zombie_grace_s: u64,
    pub scheduling_timeout_s: u64,
    pub create_reconcile_s: u32,
    pub idle_stop_s: u64,
    pub drain_grace_s: u64,
    pub soft_sleep_idle_s: Option<u64>,
    pub tier0_slots: usize,
    /// How long a request may wait for a floor slot. Without it, the floor has no limit.
    pub tier0_queue_timeout_s: Option<u64>,
    pub wake_concurrency: Option<usize>,
    pub wake_queue_ms: u64,
    pub tier0_max_context: usize,
    pub response_header_timeout_s: u32,
    pub circuit_breaker_base_s: u64,
    pub circuit_breaker_max_s: u64,
    pub max_pre_first_byte_attempts: usize,
    pub stream_inactivity_s: u32,
    pub dry_run: bool,
    pub stopped_disk_ttl_s: u64,
    pub lease_ttl_s: u64,
    pub daily_budget_usd: f64,
    pub weekly_budget_usd: Option<f64>,
    pub per_run_budget_usd: Option<f64>,
    pub canary_interval_s: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            reconcile_interval_s: 60,
            boot_grace_s: 300,
            boot_hint_s: None,
            zombie_grace_s: 300,
            scheduling_timeout_s: 45,
            create_reconcile_s: 60,
            idle_stop_s: 300,
            drain_grace_s: 30,
            soft_sleep_idle_s: None,
            tier0_slots: 2,
            tier0_queue_timeout_s: None,
            wake_concurrency: None,
            wake_queue_ms: 100,
            tier0_max_context: 8192,
            response_header_timeout_s: 30,
            circuit_breaker_base_s: 30,
            circuit_breaker_max_s: 90,
            max_pre_first_byte_attempts: 3,
            stream_inactivity_s: 60,
            dry_run: false,
            stopped_disk_ttl_s: 7200,
            lease_ttl_s: 7200,
            daily_budget_usd: 0.0,
            weekly_budget_usd: None,
            per_run_budget_usd: None,
            canary_interval_s: 60,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProfileListener {
    pub listen: SocketAddr,
    pub profile: ComputeProfileId,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub(crate) profile_listeners: Vec<ProfileListener>,
    pub(crate) listen: SocketAddr,
    pub(crate) admin_listen: Option<SocketAddr>,
    pub(crate) receipts_path: PathBuf,
    pub(crate) tier0: Slot,
    pub(crate) tier1: Slot,
    pub(crate) fallback: Option<Slot>,
    #[serde(default)]
    pub(crate) policy: Policy,
}

fn private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            v.is_loopback()
                || v.is_private()
                || (v.octets()[0] == 100 && (64..128).contains(&v.octets()[1]))
        }
        IpAddr::V6(v) => v.is_loopback(),
    }
}

pub(crate) fn endpoint(raw: &str, private: bool, credential: bool) -> Result<()> {
    let url = Url::parse(raw).map_err(|_| "invalid endpoint URL")?;
    let ip = url
        .host_str()
        .and_then(|s| s.trim_matches(['[', ']']).parse().ok());
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || (private && !ip.is_some_and(private_ip))
        || (credential && url.scheme() != "https" && !ip.is_some_and(|ip: IpAddr| ip.is_loopback()))
    {
        return Err("endpoint URL violates transport or address requirements");
    }
    Ok(())
}

/// An OS image slug. It may hold dots, such as in a version number.
fn valid_image(image: &str) -> bool {
    !image.is_empty()
        && image.len() <= 128
        && image
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !image.starts_with('.')
        && !image.ends_with('.')
        && !image.contains("..")
}

pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && !["secret", "api_key", "sk-"]
            .iter()
            .any(|s| id.to_ascii_lowercase().contains(s))
}

/// Status repeats free text, so refuse any that looks like it holds a credential.
pub(crate) fn names_credential(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "secret",
        "token",
        "bearer",
        "api_key",
        "api-key",
        "apikey",
        "api key",
        "sk-",
        "password",
        "authorization",
        "private key",
        "ghp_",
        "github_pat_",
        "credential",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

pub(crate) fn instance_id_valid(kind: Kind, id: &str) -> bool {
    match kind {
        Kind::Vast => id
            .parse::<u64>()
            .is_ok_and(|n| n > 0 && n.to_string() == id),
        Kind::Verda => {
            id.len() == 36
                && id.bytes().enumerate().all(|(i, b)| {
                    if matches!(i, 8 | 13 | 18 | 23) {
                        b == b'-'
                    } else {
                        b.is_ascii_hexdigit() && !b.is_ascii_uppercase()
                    }
                })
        }
        _ => valid_id(id),
    }
}

pub(crate) enum FileUse {
    Credential,
    // Any regular file. It needs no owner-only permissions.
    Script,
    JournalCheck,
    JournalAppend,
}

const PRIVATE_FLAGS: OFlags = OFlags::NOFOLLOW
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);

/// Open the directory of a private file without following a symlink, and name the file.
pub(crate) fn private_parent(path: &Path) -> Result<(OwnedFd, &OsStr)> {
    let parent = path.parent().ok_or("private file requires a filename")?;
    let name = path.file_name().ok_or("private file requires a filename")?;
    #[cfg(target_os = "linux")]
    let access = OFlags::PATH;
    #[cfg(not(target_os = "linux"))]
    let access = OFlags::RDONLY;
    let dir_flags = PRIVATE_FLAGS | OFlags::DIRECTORY | access;
    let mut dir =
        openat(CWD, ".", dir_flags, Mode::empty()).map_err(|_| "cannot open working directory")?;
    for component in parent.components() {
        if component == Component::CurDir {
            continue;
        }
        dir = openat(&dir, component.as_os_str(), dir_flags, Mode::empty())
            .map_err(|_| "cannot open private file parent")?;
    }
    Ok((dir, name))
}

pub(crate) fn private_file(path: &Path, usage: FileUse) -> Result<Option<File>> {
    let (dir, name) = private_parent(path)?;
    let access = match usage {
        FileUse::Credential | FileUse::Script => OFlags::RDONLY,
        FileUse::JournalCheck => OFlags::RDWR,
        FileUse::JournalAppend => OFlags::RDWR | OFlags::APPEND | OFlags::CREATE,
    };
    let f = match openat(&dir, name, PRIVATE_FLAGS | access, Mode::RUSR | Mode::WUSR) {
        Ok(fd) => File::from(fd),
        Err(rustix::io::Errno::NOENT) if matches!(usage, FileUse::JournalCheck) => return Ok(None),
        Err(_) => return Err("cannot open private file"),
    };
    let m = f.metadata().map_err(|_| "cannot inspect private file")?;
    if matches!(usage, FileUse::Script) {
        return if m.is_file() {
            Ok(Some(f))
        } else {
            Err("startup script requires a regular file")
        };
    }
    let mode = m.mode() & 0o7777;
    if !m.is_file()
        || m.uid() != rustix::process::geteuid().as_raw()
        || !(mode == 0o600 || (matches!(usage, FileUse::Credential) && mode == 0o400))
    {
        return Err("private file requires owner-only permissions");
    }
    Ok(Some(f))
}

pub(crate) fn token(path: &Path) -> Result<String> {
    read_token(&private_file(path, FileUse::Credential)?.ok_or("missing credential")?)
}

pub(crate) fn oauth_credentials(path: &Path) -> Result<OauthCredentials> {
    let file = private_file(path, FileUse::Credential)?.ok_or("missing credential")?;
    let credentials: OauthCredentials =
        serde_json::from_str(&read_credential(&file)?).map_err(|_| "invalid credential file")?;
    if !valid_secret(&credentials.client_id) || !valid_secret(&credentials.client_secret) {
        return Err("invalid credential file");
    }
    Ok(credentials)
}

fn read_script(path: &Path) -> Result<String> {
    let file = private_file(path, FileUse::Script)
        .ok()
        .flatten()
        .ok_or("cannot open startup script")?;
    let mut script = String::new();
    file.take(MAX_SCRIPT as u64 + 1)
        .read_to_string(&mut script)
        .map_err(|_| "cannot read startup script")?;
    if script.len() > MAX_SCRIPT || !script.starts_with("#!") {
        return Err("startup script requires a #! line and at most 64 KiB");
    }
    Ok(script)
}

pub(crate) fn valid_secret(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_CREDENTIAL && s.bytes().all(|b| b.is_ascii_graphic())
}

fn read_credential(file: &File) -> Result<String> {
    let mut s = String::new();
    file.take(MAX_CREDENTIAL as u64 + 1)
        .read_to_string(&mut s)
        .map_err(|_| "invalid credential file")?;
    if s.len() > MAX_CREDENTIAL {
        return Err("invalid credential file");
    }
    Ok(s)
}

fn read_token(file: &File) -> Result<String> {
    let s = read_credential(file)?;
    let t = s.trim_end_matches(['\r', '\n']);
    if !valid_secret(t) {
        return Err("invalid credential file");
    }
    Ok(t.into())
}

pub(crate) fn separate_files<'a>(
    journal: &File,
    paths: impl Iterator<Item = &'a PathBuf>,
) -> Result<()> {
    let receipts = journal.metadata().map_err(|_| "cannot inspect journal")?;
    for path in paths {
        let credential = private_file(path, FileUse::Credential)?.ok_or("missing credential")?;
        let key = credential
            .metadata()
            .map_err(|_| "cannot inspect credential file")?;
        if (key.dev(), key.ino()) == (receipts.dev(), receipts.ino()) {
            return Err("receipts and credentials require separate files");
        }
    }
    Ok(())
}

// Round the decimal representation once at the configuration boundary.
// Parsing the fixed-point digits also checks the upper bound without a lossy cast.
pub(crate) fn micros(usd: f64) -> Result<u64> {
    if !usd.is_finite() || usd < 0.0 {
        return Err("invalid USD amount");
    }
    let decimal = usd.abs().to_string();
    let (whole, fractional) = decimal.split_once('.').unwrap_or((&decimal, ""));
    let fraction = format!("{fractional:0<7}");
    let digits = format!("{whole}{}", &fraction[..6]);
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_add(u64::from(fraction.as_bytes()[6] >= b'5')))
        .ok_or("USD amount exceeds micros range")
}

impl Policy {
    pub fn daily_budget_micros(&self) -> Result<u64> {
        micros(self.daily_budget_usd)
    }
    pub fn weekly_budget_micros(&self) -> Result<u64> {
        match self.weekly_budget_usd {
            Some(usd) => micros(usd),
            None => self
                .daily_budget_micros()?
                .checked_mul(7)
                .ok_or("weekly budget overflow"),
        }
    }
    pub fn per_run_budget_micros(&self) -> Result<Option<u64>> {
        self.per_run_budget_usd.map(micros).transpose()
    }
}

impl Slot {
    fn default_connector(&self) -> Connector {
        match self.provider {
            Kind::Owned | Kind::Mock => Connector::Owner,
            Kind::CloudRun => Connector::EnterpriseCloud,
            Kind::Vast | Kind::Verda => Connector::RentalGpu,
        }
    }

    pub fn posture(&self, tier: BackendTier) -> BackendPosture {
        BackendPosture {
            connector: self.connector.unwrap_or_else(|| self.default_connector()),
            claimed_custody: self.custody.unwrap_or(match self.provider {
                Kind::Owned => DataTier::LocalPrivate,
                Kind::CloudRun if self.dpa_verified => DataTier::EnterpriseDPA,
                _ => DataTier::SyntheticOnly,
            }),
            country: self.country.clone(),
            tier,
            dpa_verified: self.dpa_verified,
        }
    }

    pub fn paid(&self) -> bool {
        self.provider != Kind::Owned && (self.dph_usd > 0.0 || self.storage_dph_usd > 0.0)
    }
    pub fn compute_micros(&self) -> Result<u64> {
        micros(self.dph_usd)
    }
    pub fn storage_micros(&self) -> Result<u64> {
        micros(self.storage_dph_usd)
    }
    pub fn lease_ttl(&self, policy: &Policy) -> u64 {
        self.lease_ttl_s.unwrap_or(policy.lease_ttl_s)
    }
    pub fn disk_ttl(&self, policy: &Policy) -> u64 {
        self.stopped_disk_ttl_s.unwrap_or(policy.stopped_disk_ttl_s)
    }

    pub(crate) fn api_base(&self) -> Result<String> {
        let raw = self.api_base.as_deref().unwrap_or(match self.provider {
            Kind::Vast => "https://console.vast.ai/api/v0",
            Kind::Verda => "https://api.verda.com/v1",
            _ => return Ok(String::new()),
        });
        Ok(Url::parse(raw)
            .map_err(|_| "invalid provider API base")?
            .as_str()
            .trim_end_matches('/')
            .to_owned())
    }

    /// Every model that the operator declared for this slot. None means any model.
    pub fn declared_models(&self) -> Vec<&str> {
        let models = self.model.iter().chain(&self.models);
        models.map(String::as_str).collect()
    }
    pub fn declares(&self, model: &str) -> bool {
        self.declared_models().contains(&model)
    }

    fn validate_models(&self, floor: bool) -> Result<()> {
        let declared = self.declared_models();
        if self.model.is_some() && !self.models.is_empty() {
            return Err("set only one of model and models");
        }
        if declared.len() > MAX_MODELS
            || declared.iter().any(|m| m.trim().is_empty())
            || declared.iter().collect::<BTreeSet<_>>().len() != declared.len()
        {
            return Err("models requires at most 16 distinct names");
        }
        if !floor && (self.text_only || !self.fallback_rewrites.is_empty()) {
            return Err("fallbackRewrites and textOnly require tier0");
        }
        if self
            .fallback_rewrites
            .iter()
            .any(|(from, to)| from.trim().is_empty() || self.declares(from) || !self.declares(to))
        {
            return Err("fallbackRewrites must map other models to a declared tier0 model");
        }
        Ok(())
    }

    /// Every configured secret, for checks that no public field repeats one.
    fn secrets(&self) -> Result<Vec<String>> {
        let mut secrets = Vec::new();
        if let Some(path) = &self.token_file {
            secrets.push(token(path)?);
        }
        if let Some(path) = &self.oauth_credentials_file {
            let OauthCredentials {
                client_id,
                client_secret,
            } = oauth_credentials(path)?;
            secrets.extend([client_id, client_secret]);
        }
        Ok(secrets)
    }

    fn validate(&self, tier: BackendTier) -> Result<()> {
        let floor = tier == BackendTier::Tier0;
        let posture = self.posture(tier);
        // An override may narrow the provider's custody ceiling.
        for connector in [self.default_connector(), posture.connector] {
            effective_custody(connector, posture.claimed_custody, self.dpa_verified)
                .map_err(PlacementError::message)?;
        }
        endpoint(&self.endpoint, false, false)?;
        self.validate_models(floor)?;
        if let Some(raw) = &self.dev_sleep_url {
            endpoint(raw, true, false)?;
        }
        if let Some(raw) = &self.heartbeat_url {
            endpoint(raw, false, false)?;
        }
        if self.sleep_mode_enabled && self.dev_sleep_url.is_none() {
            return Err("sleep mode requires devSleepUrl");
        }
        if self.pinned != self.pin_reason.is_some()
            || self.pin_reason.as_ref().is_some_and(|reason| {
                reason.trim().is_empty()
                    || reason.len() > 256
                    || reason.chars().any(char::is_control)
                    || names_credential(reason)
            })
        {
            return Err("invalid pin reason");
        }
        if self.lease_ttl_s.is_some_and(|s| !(1..=21600).contains(&s))
            || self.stopped_disk_ttl_s == Some(0)
        {
            return Err("invalid rental lifetime");
        }
        self.compute_micros()?;
        self.storage_micros()?;
        if floor != (self.provider == Kind::Owned)
            || (floor && (self.dph_usd != 0.0 || self.storage_dph_usd != 0.0))
            || self.min_instances != 0
        {
            return Err("invalid tier provider, rate or minimum instances");
        }
        if !floor && !instance_id_valid(self.provider, &self.instance_id) {
            return Err("invalid instance identifier");
        }
        if let Some(base) = &self.api_base {
            endpoint(base, false, true)?;
        }
        match (
            self.provider,
            self.token_file.is_some(),
            self.oauth_credentials_file.is_some(),
        ) {
            (Kind::Vast, true, false) | (Kind::Verda, true, false) | (Kind::Verda, false, true) => {
            }
            (Kind::Vast, ..) => return Err("Vast requires tokenFile only"),
            (Kind::Verda, ..) => {
                return Err("Verda requires either tokenFile or oauthCredentialsFile");
            }
            (_, false, false) => {}
            _ => return Err("credential files require a Vast or Verda slot"),
        }
        if self.mock_running && self.provider != Kind::Mock {
            return Err("mockRunning requires a mock provider");
        }
        // A rate that rounds to zero micros would escape the budget like a missing one.
        if matches!(self.provider, Kind::Vast | Kind::Verda | Kind::CloudRun)
            && self.compute_micros()? == 0
        {
            return Err("Vast, Verda and Cloud Run require positive dphUsd");
        }
        if self.provider == Kind::Verda {
            let d = self
                .deployment
                .as_ref()
                .ok_or("Verda requires a deployment")?;
            if d.instance_type.is_empty() || d.location_code.is_empty() || d.hostname.is_empty() {
                return Err("incomplete Verda deployment");
            }
            d.disk()?;
            d.startup_script()?;
        } else if self.deployment.is_some() {
            return Err("deployment requires a Verda slot");
        }
        Ok(())
    }
}

impl Config {
    pub fn load(path: &str) -> Result<Self> {
        let cfg = Self::load_for_serve(path)?;
        cfg.check_journal()?;
        Ok(cfg)
    }

    pub fn load_for_serve(path: &str) -> Result<Self> {
        let bytes = fs::read(path).map_err(|_| "cannot read GPU fabric configuration")?;
        let cfg: Self =
            serde_json::from_slice(&bytes).map_err(|_| "invalid GPU fabric configuration")?;
        cfg.validate_service()?;
        Ok(cfg)
    }
    pub fn is_mock(&self) -> bool {
        self.tier1.provider == Kind::Mock
            && self
                .fallback
                .as_ref()
                .is_none_or(|s| s.provider == Kind::Mock)
    }
    #[cfg(test)]
    pub(crate) fn validate(&self) -> Result<()> {
        self.validate_service()?;
        self.check_journal()
    }

    pub(crate) fn credential_paths(&self) -> impl Iterator<Item = &PathBuf> {
        std::iter::once(&self.tier1)
            .chain(self.fallback.iter())
            .flat_map(|s| s.token_file.iter().chain(&s.oauth_credentials_file))
    }

    fn check_journal(&self) -> Result<()> {
        if let Some(mut file) = private_file(&self.receipts_path, FileUse::JournalCheck)? {
            separate_files(&file, self.credential_paths())?;
            crate::journal::check(self, &mut file)?;
        }
        Ok(())
    }

    pub(crate) fn validate_service(&self) -> Result<()> {
        if !self.admin_listen.unwrap_or(self.listen).ip().is_loopback() {
            return Err("admin listener must use loopback");
        }
        let mut bound = vec![self.listen];
        bound.extend(self.admin_listen);
        for listener in &self.profile_listeners {
            let addr = listener.listen;
            if bound.iter().any(|other| {
                other.port() == addr.port()
                    && (other.ip().to_canonical() == addr.ip().to_canonical()
                        || other.ip().is_unspecified()
                        || addr.ip().is_unspecified())
            }) {
                return Err("profile listeners require distinct addresses");
            }
            bound.push(addr);
        }
        self.tier0.validate(BackendTier::Tier0)?;
        self.tier1.validate(BackendTier::Tier1)?;
        if let Some(f) = &self.fallback {
            f.validate(BackendTier::Fallback)?;
        }
        let slots = std::iter::once(&self.tier1).chain(self.fallback.iter());
        for slot in slots.clone() {
            for credential in slot.secrets()? {
                if slots.clone().chain([&self.tier0]).any(|s| {
                    s.instance_id.contains(&credential)
                        || s.pin_reason
                            .as_ref()
                            .is_some_and(|r| r.contains(&credential))
                }) {
                    return Err("invalid instance identifier");
                }
            }
        }
        if let Some(f) = &self.fallback
            && f.provider == self.tier1.provider
            // The journal knows a slot only by its provider and ID.
            && (f.provider == Kind::Verda || f.api_base()? == self.tier1.api_base()?)
            && f.instance_id == self.tier1.instance_id
        {
            return Err("fallback requires a distinct instance");
        }
        let p = &self.policy;
        p.daily_budget_micros()?;
        p.weekly_budget_micros()?;
        p.per_run_budget_micros()?;
        if p.stopped_disk_ttl_s == 0
            || !(1..=21600).contains(&p.lease_ttl_s)
            || p.circuit_breaker_base_s == 0
            || p.circuit_breaker_max_s < p.circuit_breaker_base_s
            || p.max_pre_first_byte_attempts == 0
            || p.response_header_timeout_s == 0
            || p.stream_inactivity_s == 0
            || p.reconcile_interval_s == 0
            || p.create_reconcile_s == 0
            || p.scheduling_timeout_s == 0
            || p.idle_stop_s == 0
            || p.tier0_slots == 0
            || p.tier0_slots > tokio::sync::Semaphore::MAX_PERMITS
            || p.tier0_queue_timeout_s
                .is_some_and(|s| !(1..=3600).contains(&s))
            || p.boot_hint_s
                .is_some_and(|s| !(1..=p.boot_grace_s).contains(&s))
            || p.wake_concurrency == Some(0)
            || !(1..=3600).contains(&p.canary_interval_s)
            || p.soft_sleep_idle_s.is_some_and(|s| s >= p.idle_stop_s)
        {
            return Err("invalid GPU fabric policy");
        }
        if p.tier0_max_context == 0 {
            return Err("tier0MaxContext must be at least 1");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn decimal_micros_round_once_and_reject_out_of_range_amounts() {
        assert_eq!(micros(0.00000049), Ok(0));
        assert_eq!(micros(0.0000005), Ok(1));
        assert_eq!(micros(1.2345675), Ok(1_234_568));
        assert_eq!(micros(-0.0), Ok(0));
        for amount in [f64::MAX, f64::INFINITY, f64::NAN, -1.0] {
            assert!(micros(amount).is_err());
        }
        let policy = Policy {
            daily_budget_usd: 3e12,
            ..Policy::default()
        };
        assert!(policy.daily_budget_micros().is_ok());
        assert!(policy.weekly_budget_micros().is_err());
    }

    #[test]
    fn the_context_of_the_floor_is_never_zero() {
        let check = |context: usize| {
            let cfg = serde_json::json!({"listen":"127.0.0.1:0","receiptsPath":"journal",
                "tier0":{"provider":"owned","endpoint":"http://127.0.0.1:8080"},
                "tier1":{"provider":"mock","instanceId":"mock-1",
                    "endpoint":"http://127.0.0.1:8081"},
                "policy":{"tier0MaxContext":context}});
            let cfg: Config = serde_json::from_value(cfg).unwrap();
            cfg.validate_service()
        };
        assert_eq!(check(0), Err("tier0MaxContext must be at least 1"));
        assert_eq!(check(1), Ok(()));
    }

    #[test]
    fn the_floor_queue_and_the_boot_hint_are_bounded() {
        let check = |policy: serde_json::Value| {
            let cfg = serde_json::json!({"listen":"127.0.0.1:0","receiptsPath":"journal",
                "tier0":{"provider":"owned","endpoint":"http://127.0.0.1:8080"},
                "tier1":{"provider":"mock","instanceId":"mock-1",
                    "endpoint":"http://127.0.0.1:8081"},
                "policy":policy});
            let cfg: Config = serde_json::from_value(cfg).unwrap();
            cfg.validate_service()
        };
        let invalid = Err("invalid GPU fabric policy");
        for (seconds, expected) in [(0, invalid), (1, Ok(())), (3600, Ok(())), (3601, invalid)] {
            let policy = serde_json::json!({"tier0QueueTimeoutS":seconds});
            assert_eq!(check(policy), expected, "{seconds}");
        }
        for (seconds, expected) in [(0, invalid), (1, Ok(())), (900, Ok(())), (901, invalid)] {
            let policy = serde_json::json!({"bootGraceS":900,"bootHintS":seconds});
            assert_eq!(check(policy), expected, "{seconds}");
        }
        assert_eq!(check(serde_json::json!({"bootGraceS":0})), Ok(()));
        // Without a boot time, no hint fits in it.
        let policy = serde_json::json!({"bootGraceS":0,"bootHintS":1});
        assert_eq!(check(policy), invalid);
    }

    #[test]
    fn an_image_slug_may_hold_dots_but_no_path_or_control_character() {
        let longest = "a".repeat(128);
        for image in [
            "24.04.cuda12.9-v100.docker",
            "00000000-0000-4000-8000-000000000001",
            "disk-image",
            "task-runner_2",
            "a",
            longest.as_str(),
        ] {
            assert!(valid_image(image), "{image}");
        }
        let oversized = "a".repeat(129);
        for image in [
            "",
            ".",
            "..",
            ".hidden",
            "trailing.",
            "24..04",
            "a/b",
            "../image",
            "a\\b",
            "an image",
            " image",
            "image\n",
            "image\0",
            "imagé",
            oversized.as_str(),
        ] {
            assert!(!valid_image(image), "{image:?}");
        }
    }

    #[test]
    fn sleep_endpoint_requires_a_private_literal() {
        for host in [
            "127.0.0.1",
            "[::1]",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "100.64.0.0",
            "100.127.255.255",
        ] {
            assert!(endpoint(&format!("http://{host}:8000"), true, false).is_ok());
        }
        for url in [
            "http://100.128.0.0",
            "http://100.63.255.255",
            "http://192.0.2.1",
            "http://backend.invalid",
            "file:///tmp",
            "http://user@127.0.0.1",
            "http://[::]",
        ] {
            assert!(endpoint(url, true, false).is_err());
        }
    }
    #[test]
    fn credential_permissions_checked_on_the_open_descriptor() {
        let path = std::env::temp_dir().join(format!("fabric-credential-{}", std::process::id()));
        fs::write(&path, "fixture-token\n").unwrap();
        for mode in [0o600, 0o400, 0o644, 0o640, 0o700] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(token(&path).is_ok(), matches!(mode, 0o600 | 0o400));
        }
        fs::remove_file(path).unwrap();
    }
}
