use crate::Result;
use reqwest::Url;
use serde::Deserialize;
use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    net::{IpAddr, SocketAddr},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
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
    pub idle_stop_s: u64,
    pub drain_grace_s: u64,
    pub soft_sleep_idle_s: Option<u64>,
    pub tier0_slots: usize,
    pub wake_concurrency: Option<usize>,
    pub wake_queue_ms: u64,
    pub tier0_max_context: usize,
    pub dry_run: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            reconcile_interval_s: 60,
            boot_grace_s: 300,
            zombie_grace_s: 300,
            scheduling_timeout_s: 45,
            idle_stop_s: 300,
            drain_grace_s: 30,
            soft_sleep_idle_s: None,
            tier0_slots: 2,
            wake_concurrency: None,
            wake_queue_ms: 100,
            tier0_max_context: 8192,
            dry_run: false,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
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

fn endpoint(raw: &str, private: bool, credential: bool) -> Result<()> {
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

pub(crate) fn private_file(path: &Path, append: bool) -> Result<File> {
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let f = OpenOptions::new()
        .read(!append)
        .append(append)
        .create(append)
        .mode(0o600)
        .custom_flags(flags.bits() as i32)
        .open(path)
        .map_err(|_| "cannot open private file")?;
    let m = f.metadata().map_err(|_| "cannot inspect private file")?;
    let mode = m.mode() & 0o7777;
    if !m.is_file()
        || m.uid() != rustix::process::geteuid().as_raw()
        || !(mode == 0o600 || (!append && mode == 0o400))
    {
        return Err("private file requires owner-only permissions");
    }
    Ok(f)
}

pub(crate) fn token(path: &Path) -> Result<String> {
    let mut s = String::new();
    private_file(path, false)?
        .take(8193)
        .read_to_string(&mut s)
        .map_err(|_| "invalid credential file")?;
    let t = s.trim_end_matches(['\r', '\n']);
    if s.len() > 8192 || t.is_empty() || !t.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("invalid credential file");
    }
    Ok(t.into())
}

impl Slot {
    fn validate(&self, floor: bool) -> Result<()> {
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
        if floor != (self.provider == Kind::Owned)
            || !self.dph_usd.is_finite()
            || self.dph_usd < 0.0
            || (floor && self.dph_usd != 0.0)
            || self.min_instances != 0
        {
            return Err("invalid tier provider, rate or minimum instances");
        }
        if !floor && !valid_id(&self.instance_id) {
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
        let bytes = fs::read(path).map_err(|_| "cannot read GPU fabric configuration")?;
        let cfg: Self =
            serde_json::from_slice(&bytes).map_err(|_| "invalid GPU fabric configuration")?;
        cfg.validate()?;
        Ok(cfg)
    }
    pub fn is_mock(&self) -> bool {
        self.tier1.provider == Kind::Mock
            && self
                .fallback
                .as_ref()
                .is_none_or(|s| s.provider == Kind::Mock)
    }
    pub(crate) fn validate(&self) -> Result<()> {
        if !self.admin_listen.unwrap_or(self.listen).ip().is_loopback() {
            return Err("admin listener must use loopback");
        }
        self.tier0.validate(true)?;
        self.tier1.validate(false)?;
        if let Some(f) = &self.fallback {
            f.validate(false)?;
        }
        let slots = std::iter::once(&self.tier1).chain(self.fallback.iter());
        for path in slots.clone().filter_map(|s| s.token_file.as_ref()) {
            let credential = token(path)?;
            if slots.clone().any(|s| s.instance_id.contains(&credential)) {
                return Err("invalid instance identifier");
            }
            if let Ok(receipts) = fs::metadata(&self.receipts_path) {
                let key = fs::metadata(path).map_err(|_| "cannot inspect credential file")?;
                if key.dev() == receipts.dev() && key.ino() == receipts.ino() {
                    return Err("receipts and credentials require separate files");
                }
            }
        }
        if let Some(f) = &self.fallback
            && f.provider == self.tier1.provider
            && f.api_base == self.tier1.api_base
            && f.instance_id == self.tier1.instance_id
        {
            return Err("fallback requires a distinct instance");
        }
        let p = &self.policy;
        if p.reconcile_interval_s == 0
            || p.scheduling_timeout_s == 0
            || p.idle_stop_s == 0
            || p.tier0_slots == 0
            || p.tier0_slots > tokio::sync::Semaphore::MAX_PERMITS
            || p.wake_concurrency == Some(0)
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
