//! Declarative WireGuard planes, mesh link hints, and read-only health observations.

use arca_witness::FailoverPolicy;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Deserializer, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

pub const DEFAULT_LINK_PORT: u16 = 7000;
const DEFAULT_MTU: u16 = 8920;
const HANDSHAKE_MAX_AGE_SECS: u64 = 180;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FabricConfig {
    #[serde(deserialize_with = "storage_plane")]
    pub storage: FabricPlaneConfig,
    #[serde(deserialize_with = "mesh_plane")]
    pub mesh: FabricPlaneConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FabricPlaneConfig {
    pub interface: String,
    pub mtu: u16,
    pub listen_port: u16,
    pub underlay_mtu: Option<u16>,
    pub address: String,
    pub private_key_file: PathBuf,
    pub peers: Vec<FabricPeerConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FabricPeerConfig {
    pub name: String,
    pub public_key: String,
    pub endpoint: SocketAddr,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
    pub link_port: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum FabricPlane {
    Storage,
    Mesh,
}

impl FabricPlane {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Storage => "storage",
            Self::Mesh => "mesh",
        }
    }
}

fn storage_plane<'de, D: Deserializer<'de>>(de: D) -> Result<FabricPlaneConfig, D::Error> {
    deserialize_plane(de, "wg-arca-stor", 51820)
}

fn mesh_plane<'de, D: Deserializer<'de>>(de: D) -> Result<FabricPlaneConfig, D::Error> {
    deserialize_plane(de, "wg-arca-mesh", 51821)
}

fn deserialize_plane<'de, D: Deserializer<'de>>(
    de: D,
    default_interface: &str,
    default_port: u16,
) -> Result<FabricPlaneConfig, D::Error> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Fields {
        interface: Option<String>,
        mtu: Option<u16>,
        listen_port: Option<u16>,
        underlay_mtu: Option<u16>,
        address: String,
        private_key_file: PathBuf,
        #[serde(default)]
        peers: Vec<FabricPeerConfig>,
    }

    let fields = Fields::deserialize(de)?;
    Ok(FabricPlaneConfig {
        interface: fields.interface.unwrap_or_else(|| default_interface.into()),
        mtu: fields.mtu.unwrap_or(DEFAULT_MTU),
        listen_port: fields.listen_port.unwrap_or(default_port),
        underlay_mtu: fields.underlay_mtu,
        address: fields.address,
        private_key_file: fields.private_key_file,
        peers: fields.peers,
    })
}

#[derive(Clone, Copy)]
struct Cidr {
    ip: IpAddr,
    prefix: u8,
}

impl Cidr {
    fn parse(text: &str) -> Option<Self> {
        let (ip, prefix) = text.split_once('/')?;
        let ip: IpAddr = ip.parse().ok()?;
        if !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let prefix = prefix.parse().ok()?;
        (prefix <= Self::bits(ip)).then_some(Self { ip, prefix })
    }

    fn bits(ip: IpAddr) -> u8 {
        if ip.is_ipv4() { 32 } else { 128 }
    }

    fn overlaps(self, other: Self) -> bool {
        fn network(ip: IpAddr, prefix: u8) -> u128 {
            let (value, bits) = match ip {
                IpAddr::V4(ip) => (u128::from(u32::from(ip)), 32),
                IpAddr::V6(ip) => (u128::from(ip), 128),
            };
            value.checked_shr(u32::from(bits - prefix)).unwrap_or(0)
        }

        let shared = self.prefix.min(other.prefix);
        self.ip.is_ipv4() == other.ip.is_ipv4()
            && network(self.ip, shared) == network(other.ip, shared)
    }

    fn host(self) -> Option<IpAddr> {
        (self.prefix == Self::bits(self.ip) && !self.ip.is_unspecified() && !self.ip.is_multicast())
            .then_some(self.ip)
    }
}

fn valid_interface(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}

fn valid_public_key(key: &str) -> bool {
    STANDARD
        .decode(key)
        .is_ok_and(|bytes| bytes.len() == 32 && bytes.iter().any(|&byte| byte != 0))
}

impl FabricConfig {
    /// One host address per /32 mesh route. Subnet routes and the local address are excluded.
    pub fn mesh_peer_ipv4(&self) -> BTreeMap<String, BTreeSet<Ipv4Addr>> {
        let local = Cidr::parse(&self.mesh.address).map(|cidr| cidr.ip);
        self.mesh
            .peers
            .iter()
            .filter_map(|peer| {
                let addresses: BTreeSet<_> = peer
                    .allowed_ips
                    .iter()
                    .filter_map(|cidr| match Cidr::parse(cidr)?.host()? {
                        IpAddr::V4(ip)
                            if Some(IpAddr::V4(ip)) != local
                                && crate::route::PeerUpstream::address_ok(ip) =>
                        {
                            Some(ip)
                        }
                        _ => None,
                    })
                    .collect();
                (!addresses.is_empty()).then(|| (peer.name.clone(), addresses))
            })
            .collect()
    }

    pub fn validate(&self) -> Result<(), String> {
        let storage = self.storage.validate(FabricPlane::Storage)?;
        let mesh = self.mesh.validate(FabricPlane::Mesh)?;
        if self.storage.interface == self.mesh.interface {
            return Err("fabric storage and mesh interfaces must be distinct".into());
        }
        if self.storage.listen_port == self.mesh.listen_port {
            return Err("fabric storage and mesh listen ports must be distinct".into());
        }
        if storage.overlaps(mesh) {
            return Err("fabric storage and mesh address ranges must not overlap".into());
        }
        Ok(())
    }

    pub fn mesh_link_hints(&self) -> BTreeMap<String, Vec<SocketAddr>> {
        self.mesh
            .peers
            .iter()
            .filter_map(|peer| {
                let port = peer.link_port.unwrap_or(DEFAULT_LINK_PORT);
                let addresses: BTreeSet<_> = peer
                    .allowed_ips
                    .iter()
                    .filter_map(|cidr| Cidr::parse(cidr)?.host())
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect();
                (!addresses.is_empty())
                    .then(|| (peer.name.clone(), addresses.into_iter().collect()))
            })
            .collect()
    }

    pub fn probe(&self, probe: &impl FabricProbe) -> FabricHealth {
        let storage = PlaneHealth::observe(&self.storage, probe);
        let mesh = PlaneHealth::observe(&self.mesh, probe);
        let names: BTreeSet<_> = storage.peers.keys().chain(mesh.peers.keys()).collect();
        let peers = names
            .into_iter()
            .map(|name| {
                let reachable =
                    |plane: &PlaneHealth| plane.peers.get(name).is_some_and(|peer| peer.reachable);
                (
                    name.clone(),
                    PeerHealth::new(reachable(&storage), reachable(&mesh)),
                )
            })
            .collect();
        FabricHealth {
            storage,
            mesh,
            peers,
        }
    }
}

impl FabricPlaneConfig {
    fn validate(&self, plane: FabricPlane) -> Result<Cidr, String> {
        let error = |message: &str| format!("fabric.{}.{message}", plane.label());
        if !valid_interface(&self.interface) {
            return Err(error(
                "interface must be 1 to 15 ASCII letters, digits, underscores or hyphens and cannot start with a hyphen",
            ));
        }
        if !(1280..=DEFAULT_MTU).contains(&self.mtu) {
            return Err(error("mtu must be between 1280 and 8920"));
        }
        if self.underlay_mtu.is_some_and(|mtu| self.mtu + 80 > mtu) {
            return Err(error("underlayMtu must be at least mtu + 80"));
        }
        if self.listen_port == 0 {
            return Err(error("listenPort must be nonzero"));
        }
        let address = Cidr::parse(&self.address)
            .ok_or_else(|| error("address must be an IPv4 or IPv6 CIDR"))?;
        let key_file = self.private_key_file.to_str().unwrap_or_default();
        if !self.private_key_file.is_absolute()
            || key_file.is_empty()
            || key_file.trim_end() != key_file
            || key_file.ends_with('\\')
            || key_file.chars().any(char::is_control)
        {
            return Err(error(
                "privateKeyFile must be an absolute path suitable for a configuration line",
            ));
        }
        let mut names = BTreeSet::new();
        let mut public_keys = BTreeSet::new();
        let mut allowed_ips: Vec<Cidr> = Vec::new();
        for (index, peer) in self.peers.iter().enumerate() {
            let error = |message| error(&format!("peers[{index}].{message}"));
            if peer.name.trim().is_empty()
                || peer.name.chars().count() > 60
                || peer.name.chars().any(char::is_control)
                || !names.insert(&peer.name)
            {
                return Err(error(
                    "name must be unique within the plane, with 1 to 60 characters and no controls",
                ));
            }
            if !valid_public_key(&peer.public_key) || !public_keys.insert(&peer.public_key) {
                return Err(error(
                    "publicKey must be unique within the plane and encode a nonzero 32-byte key in standard base64",
                ));
            }
            if peer.endpoint.port() == 0 {
                return Err(error("endpoint must have a nonzero port"));
            }
            if peer.allowed_ips.is_empty() {
                return Err(error("allowedIps must contain valid IPv4 or IPv6 CIDRs"));
            }
            let previous_peer_routes = allowed_ips.len();
            for cidr in &peer.allowed_ips {
                let cidr = Cidr::parse(cidr)
                    .ok_or_else(|| error("allowedIps must contain valid IPv4 or IPv6 CIDRs"))?;
                if allowed_ips[..previous_peer_routes]
                    .iter()
                    .any(|other| cidr.overlaps(*other))
                {
                    return Err(error("allowedIps must not overlap routes of other peers"));
                }
                allowed_ips.push(cidr);
            }
            if peer.link_port == Some(0)
                || (plane == FabricPlane::Storage && peer.link_port.is_some())
            {
                return Err(error("linkPort is a nonzero UDP port for mesh peers only"));
            }
        }
        Ok(address)
    }
}

/// Render the .netdev and .network sections of a validated plane for systemd-networkd.
pub fn render_plane_config(plane: &FabricPlaneConfig) -> String {
    let interface = &plane.interface;
    let mut text = format!(
        "# {interface}.netdev\n[NetDev]\nName={interface}\nKind=wireguard\nMTUBytes={}\n\n[WireGuard]\nListenPort={}\nPrivateKeyFile={}\n",
        plane.mtu,
        plane.listen_port,
        plane.private_key_file.display(),
    );
    let mut peers: Vec<_> = plane.peers.iter().collect();
    peers.sort_unstable_by_key(|peer| &peer.name);
    for peer in peers {
        writeln!(
            text,
            "\n[WireGuardPeer]\nPublicKey={}\nEndpoint={}\nAllowedIPs={}",
            peer.public_key,
            peer.endpoint,
            peer.allowed_ips.join(","),
        )
        .expect("writing to a String succeeds");
        if let Some(keepalive) = peer.persistent_keepalive {
            writeln!(text, "PersistentKeepalive={keepalive}")
                .expect("writing to a String succeeds");
        }
    }
    writeln!(
        text,
        "\n# {interface}.network\n[Match]\nName={interface}\n\n[Network]\nAddress={}",
        plane.address,
    )
    .expect("writing to a String succeeds");
    text
}

pub trait FabricProbe {
    fn interface_up(&self, interface: &str) -> Result<bool, ProbeError>;
    fn mtu(&self, interface: &str) -> Result<u16, ProbeError>;
    fn handshake_ages(&self, interface: &str) -> Result<BTreeMap<String, u64>, ProbeError>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProbeError {
    pub check: &'static str,
    pub message: String,
}

impl ProbeError {
    fn new(check: &'static str, message: impl Into<String>) -> Self {
        Self {
            check,
            message: message.into(),
        }
    }
}

pub struct SystemFabricProbe;

impl SystemFabricProbe {
    fn read(interface: &str, attribute: &'static str) -> Result<String, ProbeError> {
        if !valid_interface(interface) {
            return Err(ProbeError::new(attribute, "invalid interface name"));
        }
        let path = Path::new("/sys/class/net").join(interface).join(attribute);
        fs::read_to_string(path).map_err(|error| ProbeError::new(attribute, error.to_string()))
    }
}

impl FabricProbe for SystemFabricProbe {
    fn interface_up(&self, interface: &str) -> Result<bool, ProbeError> {
        match Self::read(interface, "operstate")?.trim() {
            "up" => Ok(true),
            // WireGuard can report IF_OPER_UNKNOWN while its administrative flag is up.
            "unknown" => {
                let flags = Self::read(interface, "flags")?;
                let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)
                    .map_err(|_| ProbeError::new("flags", "invalid interface flags"))?;
                Ok(flags & 1 != 0)
            }
            "down" | "lowerlayerdown" | "dormant" | "testing" | "notpresent" => Ok(false),
            _ => Err(ProbeError::new("operstate", "invalid interface operstate")),
        }
    }

    fn mtu(&self, interface: &str) -> Result<u16, ProbeError> {
        Self::read(interface, "mtu")?
            .trim()
            .parse()
            .map_err(|_| ProbeError::new("mtu", "invalid interface MTU"))
    }

    fn handshake_ages(&self, interface: &str) -> Result<BTreeMap<String, u64>, ProbeError> {
        const CHECK: &str = "latestHandshakes";
        if !valid_interface(interface) {
            return Err(ProbeError::new(CHECK, "invalid interface name"));
        }
        let output = Command::new("wg")
            .args(["show", interface, "latest-handshakes"])
            .output()
            .map_err(|error| ProbeError::new(CHECK, format!("cannot run wg show: {error}")))?;
        if !output.status.success() {
            return Err(ProbeError::new(
                CHECK,
                format!("wg show failed ({})", output.status),
            ));
        }
        let output = std::str::from_utf8(&output.stdout)
            .map_err(|_| ProbeError::new(CHECK, "invalid wg show output"))?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ProbeError::new(CHECK, "system clock precedes the Unix epoch"))?;
        handshake_ages(interface, output, now.as_secs())
            .ok_or_else(|| ProbeError::new(CHECK, "invalid handshake data from wg show"))
    }
}

fn handshake_ages(interface: &str, output: &str, now_secs: u64) -> Option<BTreeMap<String, u64>> {
    let mut ages = BTreeMap::new();
    for line in output.lines() {
        let mut fields = line.split_whitespace();
        // wg reserves “all” for a listing that prefixes each row with its interface name.
        if interface == "all" && fields.next()? != interface {
            continue;
        }
        let key = fields.next()?;
        let stamp = fields.next()?.parse::<u64>().ok()?;
        if fields.next().is_some() || !valid_public_key(key) {
            return None;
        }
        if stamp > 0
            && let Some(age) = now_secs.checked_sub(stamp)
        {
            ages.insert(key.to_owned(), age);
        }
    }
    Some(ages)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FabricHealth {
    pub storage: PlaneHealth,
    pub mesh: PlaneHealth,
    pub peers: BTreeMap<String, PeerHealth>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaneHealth {
    pub interface: String,
    pub up: Option<bool>,
    pub mtu: Option<u16>,
    pub configured_mtu: u16,
    pub peers: BTreeMap<String, PlanePeerHealth>,
    pub errors: Vec<ProbeError>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanePeerHealth {
    pub handshake_age_secs: Option<u64>,
    pub reachable: bool,
}

impl PlaneHealth {
    fn observe(plane: &FabricPlaneConfig, probe: &impl FabricProbe) -> Self {
        let interface = &plane.interface;
        let mut errors = Vec::new();
        let up = probe
            .interface_up(interface)
            .map_err(|error| errors.push(error))
            .ok();
        let mtu = probe
            .mtu(interface)
            .map_err(|error| errors.push(error))
            .ok();
        let ages = probe.handshake_ages(interface).unwrap_or_else(|error| {
            errors.push(error);
            BTreeMap::new()
        });
        let ready = up == Some(true) && mtu.is_some_and(|mtu| mtu >= plane.mtu);
        let peers = plane
            .peers
            .iter()
            .map(|peer| {
                let handshake_age_secs = ages.get(&peer.public_key).copied();
                let reachable =
                    ready && handshake_age_secs.is_some_and(|age| age < HANDSHAKE_MAX_AGE_SECS);
                (
                    peer.name.clone(),
                    PlanePeerHealth {
                        handshake_age_secs,
                        reachable,
                    },
                )
            })
            .collect();
        Self {
            interface: interface.clone(),
            up,
            mtu,
            configured_mtu: plane.mtu,
            peers,
            errors,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state")]
pub enum PeerFabricState {
    BothUp,
    SinglePlaneDegraded { degraded: FabricPlane },
    BothPlanesLost,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerHealth {
    #[serde(flatten)]
    pub state: PeerFabricState,
    pub peer_reachable: bool,
    pub recommendation: &'static str,
}

impl PeerHealth {
    fn new(storage_up: bool, mesh_up: bool) -> Self {
        let state = match (storage_up, mesh_up) {
            (true, true) => PeerFabricState::BothUp,
            (true, false) => PeerFabricState::SinglePlaneDegraded {
                degraded: FabricPlane::Mesh,
            },
            (false, true) => PeerFabricState::SinglePlaneDegraded {
                degraded: FabricPlane::Storage,
            },
            (false, false) => PeerFabricState::BothPlanesLost,
        };
        let peer_reachable = storage_up || mesh_up;
        let recommendation = match FailoverPolicy::decide(peer_reachable) {
            FailoverPolicy::ContinueInDatacenter => "LocalSteadyState",
            FailoverPolicy::RequestWitness => "ConsultWitness",
        };
        Self {
            state,
            peer_reachable,
            recommendation,
        }
    }
}

#[cfg(test)]
mod tests;
