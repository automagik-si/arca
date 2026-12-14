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
use serde::Deserialize;
use std::{
    fs::{self, File},
    io::Read,
    net::{IpAddr, SocketAddr},
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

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
    pub os_volume_id: String,
    #[serde(default)]
    pub ssh_key_ids: Vec<String>,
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
    pub deployment: Option<Deployment>,
    pub model: Option<String>,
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
    pub zombie_grace_s: u64,
    pub scheduling_timeout_s: u64,
    pub create_reconcile_s: u32,
    pub idle_stop_s: u64,
    pub drain_grace_s: u64,
    pub soft_sleep_idle_s: Option<u64>,
    pub tier0_slots: usize,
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
            zombie_grace_s: 300,
            scheduling_timeout_s: 45,
            create_reconcile_s: 60,
            idle_stop_s: 300,
            drain_grace_s: 30,
            soft_sleep_idle_s: None,
            tier0_slots: 2,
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
    JournalCheck,
    JournalAppend,
}

pub(crate) fn private_file(path: &Path, usage: FileUse) -> Result<Option<File>> {
    let parent = path.parent().ok_or("private file requires a filename")?;
    let name = path.file_name().ok_or("private file requires a filename")?;
    let flags = OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    #[cfg(target_os = "linux")]
    let access = OFlags::PATH;
    #[cfg(not(target_os = "linux"))]
    let access = OFlags::RDONLY;
    let dir_flags = flags | OFlags::DIRECTORY | access;
    let mut dir =
        openat(CWD, ".", dir_flags, Mode::empty()).map_err(|_| "cannot open working directory")?;
    for component in parent.components() {
        if component == Component::CurDir {
            continue;
        }
        dir = openat(&dir, component.as_os_str(), dir_flags, Mode::empty())
            .map_err(|_| "cannot open private file parent")?;
    }
    let access = match usage {
        FileUse::Credential => OFlags::RDONLY,
        FileUse::JournalCheck => OFlags::RDWR,
        FileUse::JournalAppend => OFlags::RDWR | OFlags::APPEND | OFlags::CREATE,
    };
    let f = match openat(&dir, name, flags | access, Mode::RUSR | Mode::WUSR) {
        Ok(fd) => File::from(fd),
        Err(rustix::io::Errno::NOENT) if matches!(usage, FileUse::JournalCheck) => return Ok(None),
        Err(_) => return Err("cannot open private file"),
    };
    let m = f.metadata().map_err(|_| "cannot inspect private file")?;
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

fn read_token(file: &File) -> Result<String> {
    let mut s = String::new();
    file.take(8193)
        .read_to_string(&mut s)
        .map_err(|_| "invalid credential file")?;
    let t = s.trim_end_matches(['\r', '\n']);
    if s.len() > 8192 || t.is_empty() || !t.bytes().all(|b| b.is_ascii_graphic()) {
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

    fn validate(&self, tier: BackendTier) -> Result<()> {
        let floor = tier == BackendTier::Tier0;
        let posture = self.posture(tier);
        // An override may narrow the provider's custody ceiling.
        for connector in [self.default_connector(), posture.connector] {
            effective_custody(connector, posture.claimed_custody, self.dpa_verified)
                .map_err(PlacementError::message)?;
        }
        endpoint(&self.endpoint, false, false)?;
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
        if matches!(self.provider, Kind::Vast | Kind::Verda) != self.token_file.is_some() {
            return Err("Vast and Verda require tokenFile");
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
                .ok_or("Verda requires a deployment with an existing OS volume")?;
            if d.instance_type.is_empty()
                || d.location_code.is_empty()
                || d.hostname.is_empty()
                || !valid_id(&d.os_volume_id)
            {
                return Err("incomplete Verda deployment");
            }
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
            .filter_map(|s| s.token_file.as_ref())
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
        for path in slots.clone().filter_map(|s| s.token_file.as_ref()) {
            let credential = token(path)?;
            if slots.clone().chain([&self.tier0]).any(|s| {
                s.instance_id.contains(&credential)
                    || s.pin_reason
                        .as_ref()
                        .is_some_and(|r| r.contains(&credential))
            }) {
                return Err("invalid instance identifier");
            }
        }
        if let Some(f) = &self.fallback
            && f.provider == self.tier1.provider
            && ((f.api_base()? == self.tier1.api_base()?
                && f.instance_id == self.tier1.instance_id)
                || f.deployment
                    .as_ref()
                    .zip(self.tier1.deployment.as_ref())
                    .is_some_and(|(a, b)| a.os_volume_id.eq_ignore_ascii_case(&b.os_volume_id)))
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
            || p.wake_concurrency == Some(0)
            || !(1..=3600).contains(&p.canary_interval_s)
            || p.soft_sleep_idle_s.is_some_and(|s| s >= p.idle_stop_s)
        {
            return Err("invalid GPU fabric policy");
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
