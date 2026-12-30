//! The node config file: one JSON document in camelCase. Every key is named and every unknown key is refused. The rules
//! the kernel depends on are checked here, before any command reads Incus: the tailnet and proxy addresses, the project
//! names the kernel may never write in, the scratch prefix, and the adoption allowlist.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

// The adoption types come from the writer, whose feature reaches this crate through `arca-providers`, the one crate that
// enables it (docs/OWNERSHIP.md, Rule 28).
pub use arca_incus::adopt::AdoptTarget;
use arca_mcp::{loopback_addr_ok, proxy_addr_ok, services_path_ok, tailnet_addr_ok};
use arca_runners::{LauncherKind, config::UnresolvedLauncher};
use serde::Deserialize;
use serde_json::error::Category;

/// The projects no config may name as a kernel project: the host's default project and the bench.
const FORBIDDEN_PROJECTS: [&str; 2] = ["bench", "default"];

/// The unix socket of the local Incus daemon on a host that installs Incus from its package. Any other socket path is a
/// proxy until the config says otherwise, because a proxy can reach another machine.
pub const LOCAL_INCUS_SOCKET: &str = "/var/lib/incus/unix.socket";

/// The local daemon's unprivileged unix socket, when Incus offers one. It reaches the same local daemon.
const LOCAL_INCUS_USER_SOCKET: &str = "/var/lib/incus/unix.socket.user";

/// The prefix every project of a scratch run carries.
const SCRATCH_PREFIX: &str = "arcak-scratch-";

/// The whole node config.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
#[serde(bound(deserialize = "L: Default + Deserialize<'de>"))]
pub struct NodeConfig<L = LauncherKind> {
    /// The directory of the node's own state: the node key lives in it.
    pub state_dir: PathBuf,
    #[serde(default)]
    pub incus: Option<IncusConfig>,
    /// The names of the phones that are this node's identity phones. The watch flags an instance with one of these names.
    #[serde(default)]
    pub identity_phones: Vec<String>,
    pub listen: ListenConfig,
    pub tokens: TokenConfig,
    pub kernel: KernelConfig,
    /// The host name every owner approval statement names. When it is not set, the system's host name is used.
    #[serde(default)]
    pub approval_host: Option<String>,
    /// The page origin the owner approval page is served at: `https://` plus a host name and at most a non-443 port, or
    /// `http://localhost:<port>` where `<port>` is `listen.loopback`'s, the page of a node on its own machine with no
    /// domain and no certificate. It is the WebAuthn rp id and origin; it is not the host an approval statement names.
    #[serde(default)]
    pub approval_origin: Option<String>,
    /// Accepted and validated for compatibility with existing node configurations.
    /// Browser routes use the node's Canvas aggregate instead.
    #[serde(default = "default_canvas_origin")]
    pub canvas_origin: String,
    /// This process's serve DNS name and the owner's tailnet label, used by service publication.
    #[serde(default)]
    pub serve_host: Option<String>,
    #[serde(default)]
    pub tailnet: Option<String>,
    /// The node link endpoint and opaque ALPN routes.
    #[serde(default)]
    pub link: Option<arca_link::Config>,
    #[serde(default)]
    pub fleet: crate::fleet::Config,
    /// The kernel WireGuard storage and mesh planes.
    #[serde(default)]
    pub fabric: Option<crate::fabric::FabricConfig>,
    /// Declarative group tunnels copied to the edge by ingress_sync.
    #[serde(default)]
    pub group_tunnels: Option<Vec<crate::route::GroupTunnel>>,
    /// Multi-host approvals on one machine: the other kernels' passkeys files this kernel also trusts, and the linked hosts
    /// whose proposals this kernel's approval page lists and relays. Absent, a kernel trusts only its own owner keys and its
    /// page serves only its own proposals.
    #[serde(default)]
    pub approval: Option<ApprovalConfig>,
    /// The follower of Automagik's releases: how often it looks. Absent, every ten minutes.
    #[serde(default)]
    pub follow: FollowConfig,
    /// Where this node finds the root part that holds the host's forwarding and firewall as declared state. Absent, the
    /// places the install writes.
    #[serde(default)]
    pub host_network: HostNetworkConfig,
    /// The GitHub Actions runner pools this node runs: one fresh virtual machine per job (`docs/RUNNERS.md`). Absent,
    /// none. Served only by a kernel-mode node.
    #[serde(default)]
    pub runners: Option<RunnersConfig<L>>,
    #[serde(default)]
    pub cx: Option<crate::cx::Config>,
    #[serde(default)]
    pub workloads: Option<crate::workloads::Config>,
    /// The pool of the owner's containers with NVIDIA cards, on a node without Incus. Absent, the node runs none.
    #[serde(default)]
    pub gpu_services: Option<crate::gpu_services::Config>,
    /// The machine's own console (Arca OS's screen): the file `serve` writes the console's token to. Absent, no such token
    /// is made.
    #[serde(default)]
    pub console: Option<ConsoleConfig>,
    /// The kernel's own update: how often the node looks for a newer Arca release, in which channel, and when it may
    /// install one. Absent, it looks every six hours, for releases only, and installs at any hour.
    #[serde(default)]
    pub update: UpdateConfig,
    /// Where a machine that runs Arca OS 2 finds a newer OS version. It is staged and booted only when the owner approves.
    #[serde(default)]
    pub os_update: OsUpdateConfig,
}

impl<'de> Deserialize<'de> for NodeConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = NodeConfig::<UnresolvedLauncher>::deserialize(deserializer)?;
        let has_incus = raw.incus.is_some();
        Ok(Self {
            state_dir: raw.state_dir,
            incus: raw.incus,
            identity_phones: raw.identity_phones,
            listen: raw.listen,
            tokens: raw.tokens,
            kernel: raw.kernel,
            approval_host: raw.approval_host,
            approval_origin: raw.approval_origin,
            canvas_origin: raw.canvas_origin,
            serve_host: raw.serve_host,
            tailnet: raw.tailnet,
            link: raw.link,
            fleet: raw.fleet,
            fabric: raw.fabric,
            group_tunnels: raw.group_tunnels,
            approval: raw.approval,
            follow: raw.follow,
            host_network: raw.host_network,
            runners: raw.runners.map(|runners| RunnersConfig {
                pools: runners
                    .pools
                    .into_iter()
                    .map(|pool| pool.resolve_launcher(has_incus))
                    .collect(),
            }),
            cx: raw.cx,
            workloads: raw.workloads,
            gpu_services: raw.gpu_services,
            console: raw.console,
            update: raw.update,
            os_update: raw.os_update,
        })
    }
}

/// The `update` key: the kernel updater (`crate::self_update`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateConfig {
    /// Whether the node looks and installs on its own. `true` when absent; `false` leaves `arca update run` by hand.
    #[serde(default = "default_true")]
    pub automatic: bool,
    /// `stable` (releases only, the default) or `prerelease` (pre-releases too).
    #[serde(default)]
    pub channel: UpdateChannel,
    /// Seconds between two looks, 600 to 604800. 21600 (six hours) when absent.
    #[serde(default = "default_update_seconds")]
    pub check_every_seconds: u64,
    /// When an install may start, `HH:MM-HH:MM` in UTC; the end may be before the start, for a window over midnight. A
    /// look outside it still looks and says what is available. Absent, at any hour.
    #[serde(default)]
    pub window: Option<String>,
    /// The releases API of the repository: `https://api.github.com/repos/automagik-si/arca` when absent. Another `https`
    /// address is a mirror; `http` only for a loopback address (a test's release server).
    #[serde(default = "default_update_source")]
    pub source: String,
    /// How long a restarted unit has to come back and stay up before the update is rolled back, 5 to 600 seconds. 30 when
    /// absent.
    #[serde(default = "default_update_health_seconds")]
    pub health_seconds: u64,
}

/// The `osUpdate` key: the OS updates of an Arca OS 2 machine (`crate::os2_update`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct OsUpdateConfig {
    /// The address releases are served at: the release downloads of Arca OS on GitHub when absent. Another `https` address is
    /// a mirror; `http` only for a loopback address. The machine takes only a release signed by the key in its own image.
    pub source: String,
    /// The channel to follow, `stable` when absent.
    pub channel: String,
    /// Seconds between two looks, 600 to 604800. 21600 (six hours) when absent.
    pub check_every_seconds: u64,
}

impl Default for OsUpdateConfig {
    fn default() -> Self {
        Self {
            source: "https://github.com/automagik-si/arca-os/releases/download".into(),
            channel: "stable".into(),
            check_every_seconds: default_update_seconds(),
        }
    }
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            automatic: true,
            channel: UpdateChannel::default(),
            check_every_seconds: default_update_seconds(),
            window: None,
            source: default_update_source(),
            health_seconds: default_update_health_seconds(),
        }
    }
}

/// Which releases the kernel updater installs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpdateChannel {
    /// Releases only.
    #[default]
    Stable,
    /// Pre-releases too.
    Prerelease,
}

impl UpdateChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Prerelease => "prerelease",
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_update_seconds() -> u64 {
    21_600
}

fn default_update_source() -> String {
    "https://api.github.com/repos/automagik-si/arca".to_string()
}

fn default_update_health_seconds() -> u64 {
    30
}

/// A window `HH:MM-HH:MM` as its two minutes of the day, in UTC.
pub fn update_window(text: &str) -> Option<(u32, u32)> {
    let minute = |part: &str| -> Option<u32> {
        let (hours, minutes) = part.split_once(':')?;
        if hours.len() != 2 || minutes.len() != 2 {
            return None;
        }
        let (hours, minutes): (u32, u32) = (hours.parse().ok()?, minutes.parse().ok()?);
        (hours < 24 && minutes < 60).then_some(hours * 60 + minutes)
    };
    let (start, end) = text.split_once('-')?;
    let (start, end) = (minute(start)?, minute(end)?);
    (start != end).then_some((start, end))
}

/// Whether the releases address may be used: `https://` and a host, or `http://` and a loopback host.
pub fn update_source_ok(source: &str) -> bool {
    if source.chars().any(|c| c.is_whitespace() || c.is_control()) || source.ends_with('/') {
        return false;
    }
    if let Some(rest) = source.strip_prefix("https://") {
        return !rest.is_empty() && !rest.starts_with('/');
    }
    let Some(rest) = source.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or_default();
    let host = host.rsplit_once(':').map_or(host, |(host, _)| host);
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

/// The `runners` key.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[serde(bound(deserialize = "L: Default + Deserialize<'de>"))]
pub struct RunnersConfig<L = LauncherKind> {
    /// The pools. Each signs in with the GitHub signer's connection its `binding` names.
    pub pools: Vec<arca_runners::PoolConfig<L>>,
}

/// The `console` key. `tokenFile` is an absolute path to a file in a directory only the node's user enters: at each start
/// `serve` makes one viewer token limited to [`crate::console::CONSOLE_TOOLS`], holds it in memory only and writes it
/// there at mode 0400; a clean stop removes the file. The read list is fixed in code, not here.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConsoleConfig {
    pub token_file: PathBuf,
}

/// The `hostNetwork` key: the socket and the status file of the root part (`arca host-network run`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostNetworkConfig {
    /// The root part's socket. An absolute path; `/run/arca-host-network/host-network.sock` when absent.
    #[serde(default = "default_host_network_socket")]
    pub socket: PathBuf,
    /// The status file the root part writes. An absolute path; `/run/arca-host-network/status.json` when absent.
    #[serde(default = "default_host_network_status")]
    pub status: PathBuf,
}

impl Default for HostNetworkConfig {
    fn default() -> Self {
        Self {
            socket: default_host_network_socket(),
            status: default_host_network_status(),
        }
    }
}

fn default_host_network_socket() -> PathBuf {
    PathBuf::from(arca_hostnet::SOCKET_FILE)
}

fn default_host_network_status() -> PathBuf {
    PathBuf::from(arca_hostnet::STATUS_FILE)
}

/// The `follow` key: the services that follow Automagik's releases are looked at on this timer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FollowConfig {
    /// Seconds between two looks, 60 to 86400. 600 when absent.
    #[serde(default = "default_follow_seconds")]
    pub interval_seconds: u64,
}

impl Default for FollowConfig {
    fn default() -> Self {
        Self {
            interval_seconds: default_follow_seconds(),
        }
    }
}

fn default_follow_seconds() -> u64 {
    600
}

/// The `approval` key. Every list may be empty.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApprovalConfig {
    /// Other kernels' owner passkeys files, read read-only at each approval check. A file that is missing or cannot be trusted
    /// adds no key.
    #[serde(default)]
    pub trust_owner_keys_from: Vec<PathBuf>,
    /// The page origins a passkey from those files may answer from. Required when `trustOwnerKeysFrom` names a file.
    #[serde(default)]
    pub origins: Vec<String>,
    /// The owner's other pages, such as their Void: this kernel's own passkeys also approve actions from these origins. The
    /// approval page lists them for browsers at `/.well-known/webauthn`. Needs an https `approvalOrigin` with no port.
    #[serde(default)]
    pub pages: Vec<String>,
    /// The kernels whose waiting cards this kernel's approval page lists and relays approvals to: on this machine, or on
    /// another machine whose MCP socket is forwarded to a path here.
    #[serde(default)]
    pub linked_hosts: Vec<LinkedHost>,
    /// The page hosts on other machines whose owner passkeys this kernel keeps in sync (`peer_keys_sync`) and trusts for
    /// approvals: one source as an object, or a list of sources. Absent, `peer_keys_sync` is not served and no peer
    /// passkey is trusted.
    #[serde(default)]
    pub peer_keys: Option<PeerKeys>,
}

/// The `approval.peerKeys` key: one source as a single object, or a list of sources. The first source (or the single
/// object) keeps the state file `peer-passkeys`; each further source keeps `peer-passkeys-<from>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerKeys {
    One(PeerKeysConfig),
    Many(Vec<PeerKeysConfig>),
}

impl PeerKeys {
    /// The sources in the config's order.
    pub fn sources(&self) -> &[PeerKeysConfig] {
        match self {
            Self::One(source) => std::slice::from_ref(source),
            Self::Many(sources) => sources,
        }
    }

    /// Whether the key was written as a list.
    pub fn is_list(&self) -> bool {
        matches!(self, Self::Many(_))
    }
}

impl<'de> Deserialize<'de> for PeerKeys {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::value::{MapAccessDeserializer, SeqAccessDeserializer};
        struct Either;
        impl<'de> serde::de::Visitor<'de> for Either {
            type Value = PeerKeys;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("one peerKeys source {from, origins} or a list of them")
            }

            // The single object is read exactly as it was before the list form existed.
            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<PeerKeys, A::Error> {
                PeerKeysConfig::deserialize(MapAccessDeserializer::new(map)).map(PeerKeys::One)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, seq: A) -> Result<PeerKeys, A::Error> {
                Vec::deserialize(SeqAccessDeserializer::new(seq)).map(PeerKeys::Many)
            }
        }
        deserializer.deserialize_any(Either)
    }
}

/// One `approval.peerKeys` source: the page host's name, as its own kernel names itself (its approval host), and the page
/// origins its passkeys may answer from.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PeerKeysConfig {
    pub from: String,
    pub origins: Vec<String>,
}

/// One linked kernel: the name the canvas knows it by, its MCP unix socket, and the file holding the token this kernel relays
/// with: the approval page and the MCP door's calls that name it with
/// `node` (the reads and `action_propose`). Scope `doctor`, limited to the verbs relayed with it. `incusSocket`, when set,
/// is that machine's Incus socket on this one (local, or forwarded to a path here): `instance_move_preflight` reads the
/// linked host's facts through it, with GETs only.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinkedHost {
    pub name: String,
    pub socket: PathBuf,
    pub token_file: PathBuf,
    #[serde(default)]
    pub incus_socket: Option<PathBuf>,
    /// The linked host's Ceph cluster, as this node reaches it. Set, a stopped virtual machine on a Ceph pool here moves to
    /// a Ceph pool there by `rbd` from this node, not by an Incus push (see [`LinkedCeph`]).
    #[serde(default)]
    pub ceph: Option<LinkedCeph>,
}

/// The `ceph` key of a linked host. `cluster` is the linked host's Ceph cluster by the name of its config file on this node
/// (`/etc/ceph/<cluster>.conf`); it may be another cluster than this node's, or the same. `client` (default: the target
/// pool's `ceph.user.name`) is the Ceph client, without its `client.` prefix, that writes the target pool there, its keyring
/// at `/etc/ceph/<cluster>.client.<client>.keyring`. `readClient` (default: this node's pool's `ceph.user.name`) is the
/// client that reads the source pool here, on this node's own cluster (the source pool's `ceph.cluster_name`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LinkedCeph {
    pub cluster: String,
    #[serde(default)]
    pub client: Option<String>,
    #[serde(default)]
    pub read_client: Option<String>,
}

/// Where Incus listens, and which storage pools the sampler reports. The pools come from Incus's own pool list. `pools` is an
/// allow-filter over that list: an absent key or `[]` admits every pool Incus lists, and a name Incus does not list has no row.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IncusConfig {
    pub socket: PathBuf,
    #[serde(default)]
    pub pools: Vec<String>,
    /// Whether `socket` reaches the local Incus daemon. When absent, the runtime check compares the Incus server name with
    /// the local host name; the socket path is only the fallback. An explicit value wins.
    #[serde(default)]
    pub local: Option<bool>,
}

impl IncusConfig {
    /// The socket-path rule: whether the standard local daemon socket is configured. It is the fallback for the runtime
    /// choice of [`crate::handlers::new_sampler`], never the whole answer: a shim path reaches the local daemon too, and a
    /// host socket mounted at the standard path inside a container does not make the container's `/proc` the host's.
    pub fn socket_is_local(&self) -> bool {
        self.socket == Path::new(LOCAL_INCUS_SOCKET)
            || self.socket == Path::new(LOCAL_INCUS_USER_SOCKET)
    }
}

/// The listeners: the unix socket, and one loopback address, one tailnet address, one proxy address and the services
/// socket when each is named.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListenConfig {
    pub unix: PathBuf,
    /// The loopback listener: one loopback address and port, for a client on the same machine that takes an MCP server
    /// URL or opens first-access onboarding. Requests must come from loopback peers that name the listener by its own
    /// address or as `localhost`. Any other address is refused here: it is `tailnet`'s or `proxy`'s.
    #[serde(default)]
    pub loopback: Option<SocketAddr>,
    #[serde(default)]
    pub tailnet: Option<SocketAddr>,
    #[serde(default)]
    pub proxy: Option<ProxyListen>,
    /// The services socket: a second unix socket, mode 0600, served to the server's own user and to root, with the MCP
    /// routes and nothing else: no approval page, and a bearer token on every call. Incus connects to it for a service
    /// with kernel access.
    #[serde(default)]
    pub services: Option<PathBuf>,
}

/// The proxy listener: one fixed address outside the tailnet ranges, served to the single peer address `peer`, which is a
/// reverse proxy on the same host. Any other peer is closed with no bytes sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProxyListen {
    pub addr: SocketAddr,
    pub peer: IpAddr,
}

impl NodeConfig {
    pub(crate) fn link_config(&self) -> arca_link::Config {
        let mut link = self.link.clone().unwrap_or_default();
        if let Some(fabric) = &self.fabric {
            if !link.local_only {
                link.port.get_or_insert(crate::fabric::DEFAULT_LINK_PORT);
            }
            link = link.with_merged_hints(fabric.mesh_link_hints());
        }
        link
    }

    /// The socket a service with kernel access connects to: `listen.services`, which serves the MCP routes alone, each
    /// behind a bearer token, and never the approval page. `None` on a node that names none: such a node gives no
    /// service kernel access, whatever its other listeners are.
    pub fn kernel_access(&self) -> Option<String> {
        self.listen
            .services
            .as_deref()
            .and_then(Path::to_str)
            .map(str::to_string)
    }
}

/// The directory of the hash files the server reads.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenConfig {
    pub hash_dir: PathBuf,
}

/// The kernel's project family and the projects that belong to droidd. `droidd_projects` is required; it may be empty only
/// while `projects` is.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KernelConfig {
    #[serde(default)]
    pub projects: Vec<String>,
    #[serde(default)]
    pub scratch: bool,
    pub droidd_projects: Vec<String>,
    #[serde(default)]
    pub reserved_cidrs: Vec<String>,
    #[serde(default)]
    pub service_cidr: Option<String>,
    /// The digest-pinned database image a proposed `postgres_create` uses. A proposal cannot choose another image; when
    /// this is absent, a proposed database create is refused.
    #[serde(default)]
    pub postgres_image: Option<String>,
    /// The containers `arca adopt` may take from the default project, each with its adoption project. A config that lists any
    /// is for `arca adopt` alone: `serve` refuses it.
    #[serde(default)]
    pub adopt: Vec<AdoptTarget>,
    /// The bridges in the default project an adoption project's grant may name, though they carry no kernel mark. Nothing
    /// writes them.
    #[serde(default)]
    pub attach_networks: Vec<String>,
    /// The host bridges, which already exist, that a virtual machine's NIC may name. Without `serviceCidr` the node is
    /// bridged: it runs virtual machines only and Arca creates no Incus network on it. With `serviceCidr` it is mixed.
    #[serde(default)]
    pub bridged: Option<BridgedConfig>,
    /// The virtual-machine caps of a node with `serviceCidr` and no `bridged`. A node with `bridged` states them there.
    #[serde(default)]
    pub vm_limits: Option<BridgedLimits>,
    /// The services another manager created that `service_import` may take over where they stand. Each entry names the
    /// service, the project it is in (one of `droiddProjects`) and that project's service subnet. Empty by default: nothing
    /// is imported, and no write reaches another manager's project.
    #[serde(default)]
    pub import_services: Vec<ImportService>,
    /// Tenants: absent, the node is a single-project node and no tenant verb does anything. Present, the node may hold
    /// tenants, each in its own restricted project on the managed service bridge.
    #[serde(default)]
    pub tenants: Option<TenantsConfig>,
    /// Use Firecracker for new Cloud Automagik workspaces and set the preferred root image on start.
    #[serde(default)]
    pub workspace_microvm: Option<WorkspaceMicrovm>,
    /// The private addresses named services of the node's own project may reach through the node, each on one tcp
    /// port. Empty by default: a service's network rules reject every private range. An entry alone opens nothing: the
    /// service's create runs only from a proposal the owner approved, whose card shows the address.
    #[serde(default)]
    pub service_destinations: Vec<ServiceDestination>,
    /// The host addresses a service's private port may listen on, each one IPv4 unicast address that exists on this
    /// host (a private link between two nodes, or a VPN address). Empty by default: no service has a private port. An
    /// entry alone opens nothing: the service's create runs only from a proposal the owner approved, whose card shows
    /// the address and the port.
    #[serde(default)]
    pub service_listen_addresses: Vec<String>,
    /// Moving virtual machines in from an outside hypervisor (`instance_import`): the Ceph pool their disks are in and the
    /// Ceph client that reads it. Absent, the node refuses `instance_import` when it is proposed.
    #[serde(default)]
    pub instance_import: Option<InstanceImportConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceMicrovm {
    /// Restrict new Firecracker workspaces to this tenant when set.
    pub tenant: Option<String>,
    pub rootfs: String,
    /// Boot guests on a local disk so that they can later move while they run, which is not finished.
    /// Off, a guest boots as it always did, and a move stops it.
    #[serde(default, rename = "liveMove")]
    pub live_move: bool,
}

/// The `kernel.instanceImport` key. `sourcePool` is the one Ceph pool an import reads disks from; `cephClient` (default
/// `arca-import`) is the Ceph client, without its `client.` prefix, that reads it, read-only; `cephCluster` (default
/// `ceph`) is the cluster the source pool is on, by the name of its config file on this node,
/// `/etc/ceph/<cephCluster>.conf`. It may be the cluster of the node's Incus Ceph pool or another one. The client's keyring
/// is at `/etc/ceph/<cephCluster>.client.<cephClient>.keyring`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstanceImportConfig {
    pub source_pool: String,
    #[serde(default = "default_import_client")]
    pub ceph_client: String,
    #[serde(default = "default_import_cluster")]
    pub ceph_cluster: String,
}

fn default_import_client() -> String {
    "arca-import".to_string()
}

fn default_import_cluster() -> String {
    "ceph".to_string()
}

impl KernelConfig {
    /// The addresses of `serviceListenAddresses`, as the load checked them.
    pub fn listen_addresses(&self) -> Vec<std::net::Ipv4Addr> {
        self.service_listen_addresses
            .iter()
            .filter_map(|address| address.parse().ok())
            .collect()
    }
}

/// The `kernel.tenants` key: what all tenants may hold together, how many there may be, and the caps a tenant gets when
/// its create names none. Tenants share the node's service /24, so the key needs `kernel.serviceCidr`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TenantsConfig {
    pub capacity: TenantCapacity,
    pub max_tenants: u32,
    pub default_caps: arca_netproject::tenant::TenantCaps,
    /// The one service of the node's own project whose address every tenant service admits on its declared ports, so
    /// what a tenant deploys can be reached through it. Absent, no service of the node's project reaches a tenant.
    #[serde(default)]
    pub front: Option<String>,
    /// How many tenants may be created in a span of time. It is counted from the journal, so a restart does not reset it.
    pub create_rate: CreateRate,
}

/// The `kernel.tenants.createRate` key: at most `count` tenants are created in any `perSeconds` seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateRate {
    pub count: u32,
    pub per_seconds: u64,
}

/// The `kernel.tenants.capacity` key: the sum of every tenant's caps never passes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TenantCapacity {
    pub instances: u32,
    pub cpu: u32,
    pub memory: String,
    pub disk: String,
}

/// One `kernel.importServices` entry: a service another manager created, by name, the project its instance is in, and the
/// IPv4 /24 its address must be inside.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportService {
    pub name: String,
    pub project: String,
    pub cidr: String,
}

/// One `kernel.serviceDestinations` entry: a service of the node's own project, by name, one IPv4 address and one tcp
/// port. Never a range and never a name: a name can be pointed elsewhere after the owner approved it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceDestination {
    pub service: String,
    pub address: String,
    pub port: u16,
}

impl KernelConfig {
    /// The destinations this config names for the service `name` of the node's own project, lowest address first.
    /// Empty for every service the config does not name.
    pub fn destinations_of(&self, name: &str) -> Vec<arca_netproject::destination::Destination> {
        let mut found: Vec<_> = self
            .service_destinations
            .iter()
            .filter(|entry| entry.service == name)
            .filter_map(|entry| {
                Some(arca_netproject::destination::Destination {
                    address: entry.address.parse().ok()?,
                    port: entry.port,
                })
            })
            .collect();
        found.sort_unstable();
        found
    }

    /// The import allowlist entry for the service `name` in `project`, when one is listed.
    pub fn import_service(&self, name: &str, project: &str) -> Option<&ImportService> {
        self.import_services
            .iter()
            .find(|entry| entry.name == name && entry.project == project)
    }

    /// The caps on all of Arca's virtual machines on this node, or `None` on a node that may create none.
    pub fn vm_caps(&self) -> Option<&BridgedLimits> {
        match &self.bridged {
            Some(bridged) => Some(&bridged.limits),
            None => self.vm_limits.as_ref(),
        }
    }
}

/// The `kernel.bridged` key: the host bridges a virtual machine's NIC may name, and the storage pool its root disk is on.
/// Nothing writes the bridges or the pool.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BridgedConfig {
    pub bridges: Vec<String>,
    /// The name of an Incus storage pool.
    pub pool: String,
    pub limits: BridgedLimits,
}

/// The `kernel.bridged.limits` and `kernel.vmLimits` keys: what all of Arca's virtual machines on this node may use
/// together. Every cap is required. Arca checks them before every create.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BridgedLimits {
    pub virtual_machines: u32,
    pub cpu: u32,
    pub memory: String,
    pub disk: String,
}

/// Why a config is refused. No variant carries a config value, except a project name the rules themselves name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// The file cannot be read. `why` is a fixed reason.
    Io {
        path: String,
        why: String,
    },
    /// The file does not parse, or a key is unknown or missing. The text names the key by its place in the file
    /// (`kernel.serviceCidr`), with values removed.
    Parse(String),
    /// The file at `path` reads, and `why` is what is refused in it: the refusal names the file to fix.
    File {
        path: String,
        why: Box<ConfigError>,
    },
    /// The loopback address is not a loopback address, or its port fails the port rules.
    LoopbackAddr(String),
    /// The tailnet address fails the tailnet rules.
    TailnetAddr(String),
    /// The proxy address fails the proxy rules, or its peer is not one address.
    ProxyAddr(String),
    /// The services socket's path fails the path rules, or is the unix socket's own.
    ServicesSocket(String),
    /// A kernel project is a name the kernel may never write in.
    ProjectForbidden(String),
    /// A scratch run names a project outside the scratch prefix.
    ScratchPrefix(String),
    /// The approval host is not a host name. The value is left out of the message.
    ApprovalHost,
    /// `follow.intervalSeconds` is not from 60 to 86400.
    FollowInterval,
    /// `hostNetwork.socket` or `hostNetwork.status` is not an absolute path.
    HostNetworkPath,
    /// A value of `update` breaks its rule; the key is named.
    Update(&'static str),
    /// A runner pool breaks a rule; the rule is named.
    Runners(String),
    Cx(String),
    Workloads(String),
    GpuServices(String),
    /// `console.tokenFile` is not an absolute path that names a file in a directory.
    ConsoleTokenFile,
    /// The approval origin is not an https origin with a host name and at most a non-443 port, nor the localhost origin.
    /// The value is left out.
    ApprovalOrigin,
    /// The approval origin is `http://localhost:<port>`, and `listen.loopback` is not set, is not on that port, or is not
    /// an address `localhost` names. The value is left out.
    ApprovalOriginLoopback,
    /// The canvas origin is not an http literal loopback IP and port. The value is left out.
    CanvasOrigin,
    /// Kernel projects are named, and no droidd project is listed to exclude.
    DroiddProjectsEmpty,
    /// The link config contains an invalid name or route.
    Link(String),
    Fleet(String),
    Fabric(String),
    ServiceCidr,
    /// The configured postgres image is not digest-pinned.
    PostgresImage,
    /// The adoption allowlist or its attach networks break a rule. The text names the rule, never a value.
    Adopt(&'static str),
    /// The `approval` key breaks a rule. The text names the rule, never a value.
    Approval(&'static str),
    /// The `kernel.bridged` key breaks a rule. The text names the rule, never a value.
    Bridged(&'static str),
    /// The `kernel.importServices` allowlist breaks a rule. The text names the rule, never a value.
    ImportServices(&'static str),
    /// The `kernel.tenants` key breaks a rule. The text names the rule, never a value.
    Tenants(&'static str),
    /// The `kernel.instanceImport` key breaks a rule. The text names the rule, never a value.
    InstanceImport(&'static str),
    /// The `kernel.serviceDestinations` list breaks a rule. The text names the rule, never a value.
    ServiceDestinations(&'static str),
    /// The `kernel.serviceListenAddresses` list breaks a rule. The text names the rule, never a value.
    ServiceListenAddresses(&'static str),
    /// A kernel project carries a tenant prefix: only a tenant's entry makes such a project.
    TenantProject(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, why } => write!(f, "cannot read the config file {path}: {why}"),
            Self::Parse(why) => write!(f, "the config file is refused: {why}"),
            Self::File { path, why } => match why.as_ref() {
                Self::Parse(why) => write!(f, "in the config file {path}: {why}"),
                why => write!(f, "in the config file {path}: {why}"),
            },
            Self::LoopbackAddr(why) => write!(f, "listen.loopback is refused: {why}"),
            Self::TailnetAddr(why) => write!(f, "listen.tailnet is refused: {why}"),
            Self::ProxyAddr(why) => write!(f, "listen.proxy is refused: {why}"),
            Self::ServicesSocket(why) => write!(f, "listen.services is refused: {why}"),
            Self::ProjectForbidden(name) => write!(
                f,
                "kernel project {name} is reserved: it is the host's default or bench project, or a droidd project"
            ),
            Self::ScratchPrefix(name) => write!(
                f,
                "a scratch run takes only projects starting {SCRATCH_PREFIX}, and {name} does not"
            ),
            Self::DroiddProjectsEmpty => write!(
                f,
                "kernel.droiddProjects must list droidd's projects when kernel.projects is not empty"
            ),
            Self::Link(why) | Self::Fleet(why) => f.write_str(why),
            Self::Fabric(why) => f.write_str(why),
            Self::ServiceCidr => write!(
                f,
                "kernel.serviceCidr must be an IPv4 /24 outside kernel.reservedCidrs"
            ),
            Self::PostgresImage => write!(
                f,
                "kernel.postgresImage must be a digest-pinned image reference (name@sha256:<64 hex>)"
            ),
            Self::Adopt(why) => write!(f, "kernel.adopt is refused: {why}"),
            Self::Approval(why) => write!(f, "approval is refused: {why}"),
            Self::Bridged(why) => write!(f, "kernel.bridged is refused: {why}"),
            Self::ImportServices(why) => write!(f, "kernel.importServices is refused: {why}"),
            Self::InstanceImport(why) => write!(f, "kernel.instanceImport is refused: {why}"),
            Self::Tenants(why) => write!(f, "kernel.tenants is refused: {why}"),
            Self::ServiceDestinations(why) => {
                write!(f, "kernel.serviceDestinations is refused: {why}")
            }
            Self::ServiceListenAddresses(why) => {
                write!(f, "kernel.serviceListenAddresses is refused: {why}")
            }
            Self::TenantProject(name) => write!(
                f,
                "kernel project {name} is refused: a name starting arcak-t- or arcak-scratch-t- is a tenant's project, which only tenant_create makes"
            ),
            Self::ApprovalHost => write!(
                f,
                "approvalHost is refused: it must be a host name of letters, digits, dots and hyphens"
            ),
            Self::FollowInterval => write!(
                f,
                "follow.intervalSeconds is refused: it must be a whole number of seconds from 60 to 86400"
            ),
            Self::Runners(rule) => write!(f, "runners is refused: {rule}"),
            Self::Cx(rule) => write!(f, "cx is refused: {rule}"),
            Self::Workloads(rule) => write!(f, "workloads are refused: {rule}"),
            Self::GpuServices(rule) => write!(f, "gpuServices is refused: {rule}"),
            Self::Update(rule) => write!(f, "update is refused: {rule}"),
            Self::HostNetworkPath => write!(
                f,
                "hostNetwork.socket and hostNetwork.status are refused: each must be an absolute path"
            ),
            Self::ConsoleTokenFile => write!(
                f,
                "console.tokenFile is refused: it must be an absolute path that names a file, such as /run/arca/console.token"
            ),
            Self::ApprovalOrigin => write!(
                f,
                "approvalOrigin is refused: it must be https://, a lowercase host name, and at most a non-443 port, with no path; or http://localhost:<port> with the port of listen.loopback, never an IP address"
            ),
            Self::ApprovalOriginLoopback => write!(
                f,
                "approvalOrigin is refused: http://localhost:<port> is the page on this machine's loopback listener, so listen.loopback must be set to 127.0.0.1 or [::1] on that same port"
            ),
            Self::CanvasOrigin => write!(
                f,
                "canvasOrigin is refused: it must be http:// and a literal loopback IP with a port, and no path"
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Reads and checks the config at `path`.
pub fn load(path: &Path) -> Result<NodeConfig, ConfigError> {
    let text = fs::read_to_string(path).map_err(|e| ConfigError::Io {
        path: path.display().to_string(),
        why: io_reason(&e),
    })?;
    let in_file = |why: ConfigError| ConfigError::File {
        path: path.display().to_string(),
        why: Box::new(why),
    };
    let config = parse(&text).map_err(|why| in_file(ConfigError::Parse(why)))?;
    check(&config).map_err(in_file)?;
    Ok(config)
}

/// The config in `text`, or why it does not parse, in [`parse_reason`]'s words.
fn parse(text: &str) -> Result<NodeConfig, String> {
    let mut json = serde_json::Deserializer::from_str(text);
    let config: NodeConfig =
        serde_path_to_error::deserialize(&mut json).map_err(|e| parse_reason(&e))?;
    // Anything after the one JSON value is refused, as `serde_json::from_str` refuses it.
    json.end().map_err(|e| {
        format!(
            "the file is not valid JSON (line {}, column {})",
            e.line(),
            e.column()
        )
    })?;
    Ok(config)
}

/// The rules of the `update` key.
fn check_update(update: &UpdateConfig) -> Result<(), ConfigError> {
    if !(600..=604_800).contains(&update.check_every_seconds) {
        return Err(ConfigError::Update(
            "update.checkEverySeconds must be a whole number of seconds from 600 to 604800",
        ));
    }
    if !(5..=600).contains(&update.health_seconds) {
        return Err(ConfigError::Update(
            "update.healthSeconds must be a whole number of seconds from 5 to 600",
        ));
    }
    if update
        .window
        .as_deref()
        .is_some_and(|window| update_window(window).is_none())
    {
        return Err(ConfigError::Update(
            "update.window must be HH:MM-HH:MM in UTC, two different times",
        ));
    }
    if !update_source_ok(&update.source) {
        return Err(ConfigError::Update(
            "update.source must be an https address with no trailing slash, or http on a loopback address",
        ));
    }
    Ok(())
}

/// The rules of the `osUpdate` key.
pub(crate) fn check_os_update(update: &OsUpdateConfig) -> Result<(), ConfigError> {
    if !(600..=604_800).contains(&update.check_every_seconds) {
        return Err(ConfigError::Update(
            "osUpdate.checkEverySeconds must be a whole number of seconds from 600 to 604800",
        ));
    }
    if !matches!(update.channel.as_str(), "stable" | "testing") {
        return Err(ConfigError::Update(
            "osUpdate.channel must be stable or testing",
        ));
    }
    if !update_source_ok(&update.source) {
        return Err(ConfigError::Update(
            "osUpdate.source must be an https address with no trailing slash, or http on a loopback address",
        ));
    }
    Ok(())
}

/// The rules a parsed config must meet.
pub fn check(config: &NodeConfig) -> Result<(), ConfigError> {
    config
        .fleet
        .check()
        .map_err(|error| ConfigError::Fleet(error.to_owned()))?;
    if let Some(workloads) = &config.workloads {
        workloads.check(config).map_err(ConfigError::Workloads)?;
    }
    if let Some(gpu) = &config.gpu_services {
        gpu.check(config).map_err(ConfigError::GpuServices)?;
    }
    if let Some(link) = &config.link {
        link.check().map_err(|e| ConfigError::Link(e.to_string()))?;
    }
    if let Some(fabric) = &config.fabric {
        fabric.validate().map_err(ConfigError::Fabric)?;
        config
            .link_config()
            .check()
            .map_err(|e| ConfigError::Link(e.to_string()))?;
    }
    if let Some(addr) = config.listen.loopback {
        loopback_addr_ok(&addr).map_err(ConfigError::LoopbackAddr)?;
    }
    if let Some(addr) = config.listen.tailnet {
        tailnet_addr_ok(&addr).map_err(ConfigError::TailnetAddr)?;
    }
    if let Some(proxy) = &config.listen.proxy {
        proxy_addr_ok(&proxy.addr).map_err(ConfigError::ProxyAddr)?;
        if proxy.peer.to_canonical().is_unspecified() {
            return Err(ConfigError::ProxyAddr(
                "the peer must be one address, not a wildcard".to_string(),
            ));
        }
    }
    if let Some(path) = &config.listen.services {
        services_path_ok(path).map_err(ConfigError::ServicesSocket)?;
        // The unix socket may serve the approval page, and this one never does: they are two sockets.
        if *path == config.listen.unix {
            return Err(ConfigError::ServicesSocket(
                "it is listen.unix's path, and the two are separate sockets".to_string(),
            ));
        }
    }
    let kernel = &config.kernel;
    for name in &kernel.projects {
        if FORBIDDEN_PROJECTS.contains(&name.as_str()) || kernel.droidd_projects.contains(name) {
            return Err(ConfigError::ProjectForbidden(name.clone()));
        }
        // A tenant's project joins the family through its entry and never through the config.
        if name.starts_with(arca_kernel::ownership::TENANT_PROJECT_PREFIX)
            || name.starts_with(arca_kernel::ownership::SCRATCH_TENANT_PROJECT_PREFIX)
        {
            return Err(ConfigError::TenantProject(name.clone()));
        }
    }
    if !kernel.projects.is_empty() && kernel.droidd_projects.is_empty() {
        return Err(ConfigError::DroiddProjectsEmpty);
    }
    if let Some(cidr) = &kernel.service_cidr {
        arca_netproject::check_cidr(cidr, &kernel.reserved_cidrs)
            .map_err(|_| ConfigError::ServiceCidr)?;
    }
    if let Some(image) = &kernel.postgres_image
        && arca_postgres::fingerprint(image).is_err()
    {
        return Err(ConfigError::PostgresImage);
    }
    check_adopt(kernel)?;
    check_bridged(kernel)?;
    check_import_services(kernel)?;
    check_instance_import(kernel)?;
    check_tenants(kernel)?;
    if kernel.tenants.is_some()
        && config.incus.is_none()
        && config
            .workloads
            .as_ref()
            .and_then(|workloads| workloads.app.as_ref())
            .is_none()
        && (config.kernel.workspace_microvm.is_none() || crate::workspace::runner(config).is_err())
    {
        return Err(ConfigError::Tenants(
            "requires Incus or a Firecracker app or workspace runner",
        ));
    }
    check_service_destinations(kernel)?;
    check_service_listen_addresses(kernel)?;
    if kernel.scratch {
        for name in &kernel.projects {
            if !name.starts_with(SCRATCH_PREFIX) {
                return Err(ConfigError::ScratchPrefix(name.clone()));
            }
        }
    }
    if !(60..=86_400).contains(&config.follow.interval_seconds) {
        return Err(ConfigError::FollowInterval);
    }
    if !config.host_network.socket.is_absolute() || !config.host_network.status.is_absolute() {
        return Err(ConfigError::HostNetworkPath);
    }
    check_update(&config.update)?;
    check_os_update(&config.os_update)?;
    if let Some(runners) = &config.runners {
        let mut names = std::collections::BTreeSet::new();
        let mut ranges = std::collections::BTreeSet::new();
        for pool in &runners.pools {
            if config.incus.is_none() && pool.launcher == LauncherKind::Incus {
                return Err(ConfigError::Runners(format!(
                    "pool {} needs Incus, but this node runs without Incus",
                    pool.name
                )));
            }
            pool.check().map_err(ConfigError::Runners)?;
            if !names.insert(pool.name.as_str()) {
                return Err(ConfigError::Runners("two pools share a name".to_string()));
            }
            if pool.launcher == arca_runners::LauncherKind::Firecracker
                && let Some(firecracker) = &pool.firecracker
                && !ranges.insert(firecracker.uid_range)
            {
                return Err(ConfigError::Runners(format!(
                    "two Firecracker pools share uidRange {}",
                    firecracker.uid_range
                )));
            }
        }
    }
    if let Some(cx) = &config.cx {
        cx.check(config).map_err(ConfigError::Cx)?;
    }
    if let Some(console) = &config.console
        && !console_file_ok(&console.token_file)
    {
        return Err(ConfigError::ConsoleTokenFile);
    }
    if let Some(host) = &config.approval_host
        && !host_name_ok(host)
    {
        return Err(ConfigError::ApprovalHost);
    }
    if let Some(origin) = &config.approval_origin {
        match arca_approval::localhost_origin_port(origin) {
            // The page of this machine alone: it is served on the loopback listener, on the address `localhost`
            // names and on the port the origin names, or nowhere.
            Some(port) => {
                if !config
                    .listen
                    .loopback
                    .is_some_and(|addr| addr.port() == port && localhost_names(&addr.ip()))
                {
                    return Err(ConfigError::ApprovalOriginLoopback);
                }
            }
            None if !approval_origin_ok(origin) => return Err(ConfigError::ApprovalOrigin),
            None => {}
        }
    }
    if canvas_origin_addr(&config.canvas_origin).is_none() {
        return Err(ConfigError::CanvasOrigin);
    }
    if let Some(approval) = &config.approval {
        check_approval(approval)?;
        // A browser reads the list of pages at the rp id's own https address, on port 443 alone.
        if !approval.pages.is_empty()
            && !config
                .approval_origin
                .as_deref()
                .and_then(|origin| origin.strip_prefix("https://"))
                .is_some_and(|host| !host.contains(':'))
        {
            return Err(ConfigError::Approval(
                "pages needs an https:// approvalOrigin with no port: browsers read the list of pages there",
            ));
        }
    }
    Ok(())
}

/// An absolute path whose last part is a plain file name (not `..`, not `.`, no trailing slash) under a parent directory.
fn console_file_ok(path: &Path) -> bool {
    let text = path.as_os_str().as_encoded_bytes();
    path.is_absolute()
        && !text.ends_with(b"/")
        && matches!(
            path.components().next_back(),
            Some(std::path::Component::Normal(_))
        )
        && path.parent().is_some_and(|parent| parent != Path::new(""))
}

/// The `approval` rules: absolute trusted file paths with at least one origin, each origin an approval origin, and linked
/// hosts with unique plain names and absolute socket and token paths.
fn check_approval(approval: &ApprovalConfig) -> Result<(), ConfigError> {
    if !approval
        .trust_owner_keys_from
        .iter()
        .all(|path| path.is_absolute())
    {
        return Err(ConfigError::Approval(
            "each trustOwnerKeysFrom file must be an absolute path",
        ));
    }
    if !approval.trust_owner_keys_from.is_empty() && approval.origins.is_empty() {
        return Err(ConfigError::Approval(
            "origins must list the page origins the trusted files' passkeys answer from",
        ));
    }
    if !approval
        .origins
        .iter()
        .chain(&approval.pages)
        .all(|origin| approval_origin_ok(origin))
    {
        return Err(ConfigError::Approval(
            "each origin must be https://, a lowercase host name, and at most a non-443 port, with no path",
        ));
    }
    let sources = approval
        .peer_keys
        .as_ref()
        .map_or(&[][..], PeerKeys::sources);
    if approval.peer_keys.is_some() && sources.is_empty() {
        return Err(ConfigError::Approval(
            "peerKeys must name at least one source: {from, origins}, or a list of them",
        ));
    }
    for (index, peer) in sources.iter().enumerate() {
        if !host_name_ok(&peer.from) {
            return Err(ConfigError::Approval(
                "peerKeys.from must be the page host's name: letters, digits, dots and hyphens",
            ));
        }
        if peer.origins.is_empty() || !peer.origins.iter().all(|origin| approval_origin_ok(origin))
        {
            return Err(ConfigError::Approval(
                "peerKeys.origins must list at least one page origin, each https://, a lowercase host name, and at most a non-443 port",
            ));
        }
        // Each source keeps its own file, named for its page host, and its keys answer only for its own origins.
        let earlier = &sources[..index];
        if earlier
            .iter()
            .any(|other| other.from.eq_ignore_ascii_case(&peer.from))
        {
            return Err(ConfigError::Approval(
                "each peerKeys source needs its own from: two sources name the same page host",
            ));
        }
        if earlier
            .iter()
            .any(|other| other.origins.iter().any(|o| peer.origins.contains(o)))
        {
            return Err(ConfigError::Approval(
                "a page origin is listed by two peerKeys sources: each origin belongs to one source",
            ));
        }
    }
    let mut names = BTreeSet::new();
    for host in &approval.linked_hosts {
        if !host_name_ok(&host.name) || !names.insert(host.name.as_str()) {
            return Err(ConfigError::Approval(
                "each linked host needs a unique name of letters, digits, dots and hyphens",
            ));
        }
        if !host.socket.is_absolute() || !host.token_file.is_absolute() {
            return Err(ConfigError::Approval(
                "each linked host's socket and tokenFile must be absolute paths",
            ));
        }
        if let Some(ceph) = &host.ceph {
            let names = std::iter::once(&ceph.cluster)
                .chain(ceph.client.iter())
                .chain(ceph.read_client.iter());
            if !names
                .into_iter()
                .all(|name| arca_vmimport::source::ceph_name_ok(name))
            {
                return Err(ConfigError::Approval(
                    "a linked host's ceph cluster, client and readClient are plain Ceph names: letters, digits, dots, underscores and hyphens",
                ));
            }
        }
    }
    Ok(())
}

/// The default canvas DSH origin: literal loopback, the port the stock profile listens on.
pub fn default_canvas_origin() -> String {
    "http://127.0.0.1:3081".to_string()
}

/// The socket address of a literal loopback `http://` origin, or `None` for anything else. A host name, a non-loopback IP, a
/// path, credentials, https, a missing port or port 0 are refused.
pub fn canvas_origin_addr(origin: &str) -> Option<SocketAddr> {
    let authority = origin.strip_prefix("http://")?;
    if authority.is_empty() || authority.contains(['/', '?', '#', '@']) {
        return None;
    }
    let addr: SocketAddr = authority.parse().ok()?;
    (addr.ip().is_loopback() && addr.port() != 0).then_some(addr)
}

/// Whether `ip` is an address the name `localhost` stands for: `127.0.0.1` or `::1`. Another loopback address
/// (`127.0.0.2`) is a loopback listener's to take, and no browser reaches it as `localhost`.
fn localhost_names(ip: &IpAddr) -> bool {
    *ip == IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        || *ip == IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
}

/// Whether the config's page is the page of this machine alone: `approvalOrigin` is `http://localhost:<port>`. Such a page
/// is served on the loopback listener and the unix socket, and on no listener another machine reaches.
pub fn page_is_local(config: &NodeConfig) -> bool {
    config
        .approval_origin
        .as_deref()
        .is_some_and(|origin| arca_approval::localhost_origin_port(origin).is_some())
}

/// Whether `origin` is `https://`, a lowercase DNS host name, and at most a port that is not 443, with no path. The host is
/// the WebAuthn rp id, so the passkeys file's stricter DNS rule applies here too. `approval.origins` and
/// `approval.peerKeys.origins` take this form alone: the localhost origin is `approvalOrigin`'s only.
fn approval_origin_ok(origin: &str) -> bool {
    let Some(authority) = origin.strip_prefix("https://") else {
        return false;
    };
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '@'])
        || authority.contains(':') && authority.matches(':').count() > 1
    {
        return false;
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    let port_ok = port.is_none_or(|port| {
        !port.starts_with('0')
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u16>().is_ok_and(|p| p != 0 && p != 443)
    });
    port_ok && dns_name_ok(host)
}

/// Whether `name` is a lowercase DNS name: 1 to 253 bytes of dot-separated labels, each 1 to 63 lowercase letters, digits
/// and dashes, with no dash at either end.
fn dns_name_ok(name: &str) -> bool {
    (1..=253).contains(&name.len())
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// The caps rule: `virtualMachines` and `cpu` of at least 1, `memory` and `disk` as sizes.
fn limits_ok(limits: &BridgedLimits) -> bool {
    limits.virtual_machines != 0
        && limits.cpu != 0
        && crate::service::size_bytes(&limits.memory).is_some()
        && crate::service::size_bytes(&limits.disk).is_some()
}

/// The `kernel.vmLimits` rules: it states the caps of a node that has the managed service network and no
/// `kernel.bridged`, so the caps are stated once.
fn check_vm_limits(kernel: &KernelConfig) -> Result<(), ConfigError> {
    let Some(limits) = &kernel.vm_limits else {
        return Ok(());
    };
    if kernel.bridged.is_some() {
        return Err(ConfigError::Bridged(
            "kernel.vmLimits and kernel.bridged.limits are the same caps: a node with kernel.bridged states them there only",
        ));
    }
    if kernel.service_cidr.is_none() {
        return Err(ConfigError::Bridged(
            "kernel.vmLimits needs kernel.serviceCidr: a virtual machine joins the managed network or a bridge of kernel.bridged",
        ));
    }
    if !limits_ok(limits) {
        return Err(ConfigError::Bridged(
            "vmLimits must set virtualMachines and cpu of at least 1, and memory and disk as sizes such as 64GiB",
        ));
    }
    Ok(())
}

/// The bridged rules: at least one bridge, each a host interface name listed once and never the service bridge Arca
/// manages; a plain pool name; every cap; no scratch run. `kernel.serviceCidr` may be set beside it: the node is then mixed.
fn check_bridged(kernel: &KernelConfig) -> Result<(), ConfigError> {
    check_vm_limits(kernel)?;
    let Some(bridged) = &kernel.bridged else {
        return Ok(());
    };
    if kernel.scratch {
        return Err(ConfigError::Bridged(
            "kernel.scratch must be false on a bridged node",
        ));
    }
    let mut names = BTreeSet::new();
    if bridged.bridges.is_empty()
        || !bridged.bridges.iter().all(|bridge| {
            crate::service::host_bridge_ok(bridge)
                && bridge != arca_netproject::BRIDGE
                && names.insert(bridge)
        })
    {
        return Err(ConfigError::Bridged(
            "bridges must list at least one existing host bridge, each an interface name listed once",
        ));
    }
    if !arca_postgres::pool_ok(&bridged.pool) {
        return Err(ConfigError::Bridged(
            "pool must be the name of an Incus storage pool",
        ));
    }
    if !limits_ok(&bridged.limits) {
        return Err(ConfigError::Bridged(
            "limits must set virtualMachines and cpu of at least 1, and memory and disk as sizes such as 64GiB",
        ));
    }
    Ok(())
}

/// The `kernel.instanceImport` rules: the source pool, the Ceph client (without its `client.` prefix) and the cluster are
/// each a plain Ceph name, as `rbd` takes them.
fn check_instance_import(kernel: &KernelConfig) -> Result<(), ConfigError> {
    let Some(import) = &kernel.instance_import else {
        return Ok(());
    };
    let ceph = |name: &str| arca_vmimport::source::ceph_name_ok(name);
    if !ceph(&import.source_pool) {
        return Err(ConfigError::InstanceImport(
            "sourcePool is not a Ceph pool name",
        ));
    }
    if !ceph(&import.ceph_client) || import.ceph_client.starts_with("client.") {
        return Err(ConfigError::InstanceImport(
            "cephClient is not a Ceph client name without its client. prefix",
        ));
    }
    if !ceph(&import.ceph_cluster) {
        return Err(ConfigError::InstanceImport(
            "cephCluster is not a Ceph cluster name",
        ));
    }
    Ok(())
}

/// The import rules: each entry names a service by a service name, a project that `droiddProjects` lists, and an IPv4 /24;
/// no name is listed twice; and the node has a service network of its own (a managed or a mixed node, never a bridged
/// one) and is not a scratch run.
fn check_import_services(kernel: &KernelConfig) -> Result<(), ConfigError> {
    if kernel.import_services.is_empty() {
        return Ok(());
    }
    // An import needs the node's own service network. A bridged node has none; a mixed node, which sets
    // kernel.bridged beside kernel.serviceCidr, has it, so the host bridges do not stand in the way.
    if kernel.scratch || kernel.service_cidr.is_none() {
        return Err(ConfigError::ImportServices(
            "it needs kernel.serviceCidr and no kernel.scratch: a bridged node, which has no service network, imports nothing",
        ));
    }
    let mut names = BTreeSet::new();
    for entry in &kernel.import_services {
        if !crate::service::service_name_ok(&entry.name) {
            return Err(ConfigError::ImportServices(
                "each name must be a service name",
            ));
        }
        if !kernel.droidd_projects.contains(&entry.project) {
            return Err(ConfigError::ImportServices(
                "each project must be listed in kernel.droiddProjects",
            ));
        }
        if arca_netproject::check_cidr(&entry.cidr, &[]).is_err() {
            return Err(ConfigError::ImportServices("each cidr must be an IPv4 /24"));
        }
        if !names.insert(&entry.name) {
            return Err(ConfigError::ImportServices("a name is listed twice"));
        }
    }
    Ok(())
}

/// The destination rules: the managed service network (a destination is a hole in the rules Arca writes on it), each
/// entry a service name, one IPv4 address in a private or tailnet range outside the service subnet, and a tcp port;
/// no entry twice, at most 4 for one service and 16 in all. Whether an address is one of the node's own is not
/// known here: the rules themselves never open one.
fn check_service_destinations(kernel: &KernelConfig) -> Result<(), ConfigError> {
    use arca_netproject::destination;
    if kernel.service_destinations.is_empty() {
        return Ok(());
    }
    let Some(gateway) = kernel
        .service_cidr
        .as_ref()
        .and_then(|cidr| arca_netproject::check_cidr(cidr, &[]).ok())
    else {
        return Err(ConfigError::ServiceDestinations(
            "it needs kernel.serviceCidr: a destination is cut out of the rules of a service on the managed service network, and a machine on a host bridge has no such rules",
        ));
    };
    if kernel.service_destinations.len() > destination::MAX_PER_NODE {
        return Err(ConfigError::ServiceDestinations(
            "at most 16 entries in all",
        ));
    }
    let mut seen = BTreeSet::new();
    let mut count = BTreeMap::new();
    for entry in &kernel.service_destinations {
        if !crate::service::service_name_ok(&entry.service) {
            return Err(ConfigError::ServiceDestinations(
                "each service must be a service name",
            ));
        }
        let Ok(address) = entry.address.parse::<std::net::Ipv4Addr>() else {
            return Err(ConfigError::ServiceDestinations(
                "each address must be one IPv4 address, such as 10.1.2.3: never a range, and never a name, which could be pointed elsewhere later",
            ));
        };
        if let Some(why) = destination::refusal(address, entry.port, gateway) {
            return Err(ConfigError::ServiceDestinations(why));
        }
        if !seen.insert((&entry.service, address, entry.port)) {
            return Err(ConfigError::ServiceDestinations("an entry is listed twice"));
        }
        let held = count.entry(&entry.service).or_insert(0usize);
        *held += 1;
        if *held > destination::MAX_PER_SERVICE {
            return Err(ConfigError::ServiceDestinations(
                "at most 4 entries for one service",
            ));
        }
    }
    Ok(())
}

/// The `kernel.serviceListenAddresses` rules: at most 8 entries, each one IPv4 address written out (never a range or a
/// name), a unicast address (not unspecified, loopback, multicast or broadcast), none twice. Whether an address is on an
/// interface of this host is asked at start, not here: a config is read on machines that are not the node.
fn check_service_listen_addresses(kernel: &KernelConfig) -> Result<(), ConfigError> {
    if kernel.service_listen_addresses.len() > MAX_LISTEN_ADDRESSES {
        return Err(ConfigError::ServiceListenAddresses("at most 8 entries"));
    }
    let mut seen = BTreeSet::new();
    for entry in &kernel.service_listen_addresses {
        let Ok(address) = entry.parse::<std::net::Ipv4Addr>() else {
            return Err(ConfigError::ServiceListenAddresses(
                "each entry must be one IPv4 address, such as 192.0.2.10: never a range, and never a name, which could be pointed elsewhere later",
            ));
        };
        if address.is_unspecified()
            || address.is_loopback()
            || address.is_multicast()
            || address.is_broadcast()
        {
            return Err(ConfigError::ServiceListenAddresses(
                "each entry must be a unicast address of this host: not 0.0.0.0, a loopback, a multicast or the broadcast address",
            ));
        }
        if entry != &address.to_string() {
            return Err(ConfigError::ServiceListenAddresses(
                "each entry is written as four plain decimal numbers, such as 192.0.2.10",
            ));
        }
        if !seen.insert(address) {
            return Err(ConfigError::ServiceListenAddresses(
                "an address is listed twice",
            ));
        }
    }
    Ok(())
}

/// The most addresses `kernel.serviceListenAddresses` names.
const MAX_LISTEN_ADDRESSES: usize = 8;

/// The tenants rules: the managed service network (tenants share its /24), no adoption allowlist, a capacity with every
/// value set, at most 30 tenants (each holds a /29 or a /28 above the gateway's), default caps a tenant may hold and that
/// fit the capacity, a create rate, and a front that is a service name.
fn check_tenants(kernel: &KernelConfig) -> Result<(), ConfigError> {
    let Some(tenants) = &kernel.tenants else {
        return Ok(());
    };
    if kernel.service_cidr.is_none() {
        return Err(ConfigError::Tenants(
            "it needs kernel.serviceCidr: every tenant holds a block of the service subnet",
        ));
    }
    if !kernel.adopt.is_empty() {
        return Err(ConfigError::Tenants(
            "kernel.adopt must be empty on a node with tenants",
        ));
    }
    let size = |text: &str| crate::service::size_bytes(text);
    let capacity = &tenants.capacity;
    let (Some(memory), Some(disk)) = (size(&capacity.memory), size(&capacity.disk)) else {
        return Err(ConfigError::Tenants(
            "capacity must set memory and disk as sizes such as 64GiB",
        ));
    };
    if capacity.instances == 0 || capacity.cpu == 0 {
        return Err(ConfigError::Tenants(
            "capacity must set instances and cpu of at least 1",
        ));
    }
    if !(1..=30).contains(&tenants.max_tenants) {
        return Err(ConfigError::Tenants(
            "maxTenants must be 1 to 30: each tenant holds a /29 or a /28 of the service subnet",
        ));
    }
    let caps = &tenants.default_caps;
    if !arca_netproject::tenant::caps_ok(caps, crate::service::size_ok) {
        return Err(ConfigError::Tenants(
            "defaultCaps must set instances of 1 to 16, containers and virtualMachines of at most that, cpu of at least 1, and memory and disk as sizes",
        ));
    }
    if caps.instances > capacity.instances
        || caps.cpu > capacity.cpu
        || size(&caps.memory).is_none_or(|bytes| bytes > memory)
        || size(&caps.disk).is_none_or(|bytes| bytes > disk)
    {
        return Err(ConfigError::Tenants("defaultCaps must fit inside capacity"));
    }
    if tenants.create_rate.count == 0 || tenants.create_rate.per_seconds == 0 {
        return Err(ConfigError::Tenants(
            "createRate must set count and perSeconds of at least 1, such as 5 per 3600",
        ));
    }
    if tenants
        .front
        .as_deref()
        .is_some_and(|front| !crate::service::service_name_ok(front))
    {
        return Err(ConfigError::Tenants("front must be a service name"));
    }
    Ok(())
}

/// The adoption rules: plain names, each adoption project starting `arcak-adopt-` and listed in `kernel.projects`, no
/// instance or project listed twice, plain attach networks, and no scratch run.
fn check_adopt(kernel: &KernelConfig) -> Result<(), ConfigError> {
    if !kernel.adopt.is_empty() && kernel.scratch {
        return Err(ConfigError::Adopt(
            "kernel.scratch must be false when kernel.adopt is set",
        ));
    }
    let (mut instances, mut projects) = (BTreeSet::new(), BTreeSet::new());
    for target in &kernel.adopt {
        target.check().map_err(ConfigError::Adopt)?;
        if !kernel.projects.contains(&target.to) {
            return Err(ConfigError::Adopt(
                "each adoption project must be listed in kernel.projects",
            ));
        }
        if !instances.insert(&target.instance) || !projects.insert(&target.to) {
            return Err(ConfigError::Adopt(
                "an instance or an adoption project is listed twice",
            ));
        }
    }
    let plain = |name: &String| {
        (1..=63).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if !kernel.attach_networks.iter().all(plain) {
        return Err(ConfigError::Adopt("an attach network is not a plain name"));
    }
    Ok(())
}

/// Whether `host` is a host name the approval statement may carry: one letter or digit to start, then up to 252 letters,
/// digits, dots or hyphens. An empty name is refused.
pub fn host_name_ok(host: &str) -> bool {
    let bytes = host.as_bytes();
    let Some((first, rest)) = bytes.split_first() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && rest.len() <= 252
        && rest
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'-')
}

/// A fixed reason for a read failure. The operating system's text is left out.
fn io_reason(error: &io::Error) -> String {
    match error.kind() {
        io::ErrorKind::NotFound => "no such file".to_string(),
        io::ErrorKind::PermissionDenied => "permission denied".to_string(),
        _ => "the file could not be read".to_string(),
    }
}

/// A parse failure in the reader's words: which field, by its place in the file (`kernel.tenants.maxTenants`), and what is
/// wrong with it. A rejected value is never repeated: an unknown or missing key is named, a wrong type names what was
/// expected, and every other data error is a fixed phrase.
fn parse_reason(error: &serde_path_to_error::Error<serde_json::Error>) -> String {
    let inner = error.inner();
    let position = format!("line {}, column {}", inner.line(), inner.column());
    let at = error.path().to_string();
    let at = if at == "." { "" } else { at.as_str() };
    let message = match inner.classify() {
        Category::Data => {
            let text = inner.to_string();
            let head = text
                .rsplit_once(" at line ")
                .map_or(text.as_str(), |(head, _)| head);
            data_reason(head, at)
        }
        Category::Syntax | Category::Eof => "the file is not valid JSON".to_string(),
        Category::Io => "the file could not be read".to_string(),
    };
    format!("{message} ({position})")
}

/// serde's data error `head`, for the value at `at` (empty at the top of the file).
fn data_reason(head: &str, at: &str) -> String {
    // The names serde puts in backticks: the key it refused or missed first, then the keys it knows.
    let names: Vec<&str> = head.split('`').skip(1).step_by(2).collect();
    if head.starts_with("unknown field") {
        let Some((name, known)) = names.split_first() else {
            return "unknown field".to_string();
        };
        // The path ends at the refused key when the reader got as far as naming it.
        let parent = if at == *name {
            ""
        } else {
            at.strip_suffix(&format!(".{name}")).unwrap_or(at)
        };
        let hint = match crate::closest(name, known.iter().copied()) {
            Some(near) => format!("; did you mean {}?", dotted(parent, near)),
            None if known.is_empty() => String::new(),
            None => format!("; the fields here are {}", known.join(", ")),
        };
        return format!("unknown field {}{hint}", dotted(parent, name));
    }
    if head.starts_with("missing field") {
        return match names.first() {
            Some(name) => format!("the field {} is missing", dotted(at, name)),
            None => "a field is missing".to_string(),
        };
    }
    let subject = if at.is_empty() { "a value" } else { at };
    // Only serde's own forms end in what was expected; the text before it may hold the value, so it is dropped.
    let serde_form = [
        "invalid type: ",
        "invalid value: ",
        "invalid length ",
        "unknown variant ",
    ]
    .iter()
    .any(|form| head.starts_with(form));
    match head.rsplit_once(", expected ") {
        Some((_, expected)) if serde_form => {
            format!("{subject} has the wrong type or form: expected {expected}")
        }
        _ => format!("{subject} has the wrong type or form"),
    }
}

/// `name` under `parent`, as the keys from the top of the file.
fn dotted(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}.{name}")
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn workspace_microvm_is_an_optional_node_opt_in() {
        let base = serde_json::json!({"droiddProjects": []});
        let normal: KernelConfig = serde_json::from_value(base.clone()).unwrap();
        assert_eq!(normal.workspace_microvm, None);
        let mut opted_in = base;
        opted_in["workspaceMicrovm"] = serde_json::json!({
            "tenant": "aaaaaaaa",
            "rootfs": "workspace.ext4"
        });
        let config: KernelConfig = serde_json::from_value(opted_in).unwrap();
        let workspace = config.workspace_microvm.unwrap();
        assert_eq!(workspace.tenant.as_deref(), Some("aaaaaaaa"));
        assert_eq!(workspace.rootfs, "workspace.ext4");

        let config: KernelConfig = serde_json::from_value(serde_json::json!({
            "droiddProjects": [],
            "workspaceMicrovm": {"rootfs": "workspace.ext4"}
        }))
        .unwrap();
        let workspace = config.workspace_microvm.unwrap();
        assert_eq!(workspace.tenant, None);
        assert_eq!(workspace.rootfs, "workspace.ext4");
    }

    use super::*;

    /// A config file in a fresh directory under the system's temporary directory, removed when dropped.
    struct ConfigFile(PathBuf);

    impl ConfigFile {
        fn new(tag: &str, value: &serde_json::Value) -> ConfigFile {
            let dir =
                std::env::temp_dir().join(format!("arca-config-{tag}-{}", std::process::id()));
            fs::create_dir_all(&dir).expect("the scratch directory");
            let path = dir.join("node.json");
            let text = serde_json::to_string_pretty(value).expect("the config serializes");
            fs::write(&path, text).expect("the config file");
            ConfigFile(path)
        }

        /// What `load` refuses this file with.
        fn refusal(&self) -> String {
            load(&self.0)
                .expect_err("the config is refused")
                .to_string()
        }
    }

    impl Drop for ConfigFile {
        fn drop(&mut self) {
            if let Some(dir) = self.0.parent() {
                let _ = fs::remove_dir_all(dir);
            }
        }
    }

    fn plain() -> serde_json::Value {
        serde_json::json!({
            "stateDir": "/nonexistent/state",
            "incus": { "socket": "/nonexistent/incus.sock" },
            "listen": { "unix": "/nonexistent/arca.sock" },
            "tokens": { "hashDir": "/nonexistent/tokens" },
            "kernel": { "droiddProjects": ["droid"] }
        })
    }

    #[test]
    fn node_runner_pool_defaults_to_incus_without_a_launcher() {
        let mut node = plain();
        node["runners"] = serde_json::json!({"pools": [{
            "name": "acme", "binding": "gh-acme",
            "budget": {"cpu": 16, "memory": "64GiB"},
            "project": "arcak-runners",
            "image": "arca-runner-image/image",
            "classes": [{"labels": ["acme-ubuntu"], "cpu": 4, "memory": "16GiB", "max": 4}]
        }]});
        let cfg = parse(&node.to_string()).expect("parse node config");
        assert_eq!(
            cfg.runners.as_ref().unwrap().pools[0].launcher,
            arca_runners::LauncherKind::Incus
        );
        check(&cfg).expect("validate the node config");
    }

    #[test]
    fn incus_free_node_defaults_to_firecracker_and_rejects_incus_pools() {
        use serde_json::json;

        let mut node = plain();
        node.as_object_mut().unwrap().remove("incus");
        node["runners"] = json!({"pools": [{
            "name": "acme", "binding": "example",
            "budget": {"cpu": 2, "memory": "2GiB"},
            "classes": [{"labels": ["example"], "cpu": 2, "memory": "2GiB", "max": 1}],
            "firecracker": {"kernel": "vmlinux", "rootfs": "root.ext4", "subnet": "10.0.0.0/24"}
        }]});
        for node in [node.clone(), {
            let mut explicit_null = node.clone();
            explicit_null["incus"] = json!(null);
            explicit_null
        }] {
            let cfg = parse(&node.to_string()).unwrap();
            assert!(cfg.incus.is_none());
            assert_eq!(
                cfg.runners.as_ref().unwrap().pools[0].launcher,
                LauncherKind::Firecracker
            );
            check(&cfg).unwrap();
        }
        node["runners"]["pools"][0]["launcher"] = json!("incus");
        let cfg = parse(&node.to_string()).unwrap();
        assert!(
            check(&cfg)
                .unwrap_err()
                .to_string()
                .contains("pool acme needs Incus")
        );
    }

    #[test]
    fn firecracker_uid_ranges_follow_pool_names_across_config_order() {
        use serde_json::json;
        let node = plain();
        let original = json!({
            "name": "acme", "binding": "example", "launcher": "firecracker",
            "budget": {"cpu": 2, "memory": "2GiB"},
            "classes": [{"labels": ["example"], "cpu": 2, "memory": "2GiB", "max": 1}],
            "firecracker": {
                "kernel": "vmlinux", "rootfs": "root.ext4",
                "subnet": format!("{}/24", std::net::Ipv4Addr::new(10, 0, 0, 0)),
            },
        });
        let mut second = original.clone();
        second["name"] = json!("second");
        second["firecracker"]["uidRange"] = json!(1);
        let ranges = |pools| {
            let mut node = node.clone();
            node["runners"] = json!({"pools": pools});
            let file = ConfigFile::new("runner-ranges", &node);
            load(&file.0).map(|cfg| {
                cfg.runners
                    .unwrap()
                    .pools
                    .into_iter()
                    .map(|pool| (pool.name, pool.firecracker.unwrap().uid_range))
                    .collect::<std::collections::BTreeMap<_, _>>()
            })
        };
        let expected =
            std::collections::BTreeMap::from([("acme".to_string(), 0), ("second".to_string(), 1)]);
        assert_eq!(
            ranges([original.clone(), second.clone()]).unwrap(),
            expected
        );
        assert_eq!(
            ranges([second.clone(), original.clone()]).unwrap(),
            expected
        );
        second["firecracker"]["uidRange"] = json!(0);
        assert!(
            ranges([original, second])
                .unwrap_err()
                .to_string()
                .contains("share uidRange 0")
        );
    }

    #[test]
    fn an_unknown_field_is_named_by_its_place_with_the_file_and_the_closest_known_field() {
        let mut value = plain();
        value["kernel"]["serviceCdir"] = serde_json::json!("192.0.2.0/24");
        let file = ConfigFile::new("unknown", &value);
        let refusal = file.refusal();
        assert!(
            refusal.starts_with(&format!(
                "in the config file {}: unknown field kernel.serviceCdir; did you mean kernel.serviceCidr? (line ",
                file.0.display()
            )),
            "{refusal}"
        );
        assert!(
            !refusal.contains("192.0.2.0"),
            "the value is never repeated: {refusal}"
        );
    }

    #[test]
    fn an_unknown_field_at_the_top_with_no_close_name_lists_the_fields_there() {
        let mut value = plain();
        value["zzzzzzzzzzzz"] = serde_json::json!(1);
        let refusal = ConfigFile::new("unknown-top", &value).refusal();
        assert!(
            refusal.contains(": unknown field zzzzzzzzzzzz; the fields here are "),
            "{refusal}"
        );
        assert!(refusal.contains("stateDir"), "{refusal}");
    }

    #[test]
    fn a_missing_field_is_named_by_its_place_with_the_file() {
        let mut value = plain();
        value["listen"] = serde_json::json!({});
        let file = ConfigFile::new("missing", &value);
        let refusal = file.refusal();
        assert!(
            refusal.starts_with(&format!(
                "in the config file {}: the field listen.unix is missing (line ",
                file.0.display()
            )),
            "{refusal}"
        );
    }

    #[test]
    fn a_field_of_the_wrong_type_is_named_with_what_was_expected_and_never_its_value() {
        let mut value = plain();
        value["kernel"]["projects"] = serde_json::json!("a-secret-looking-value");
        let file = ConfigFile::new("wrong-type", &value);
        let refusal = file.refusal();
        assert!(
            refusal.starts_with(&format!(
                "in the config file {}: kernel.projects has the wrong type or form: expected a sequence (line ",
                file.0.display()
            )),
            "{refusal}"
        );
        assert!(!refusal.contains("a-secret-looking-value"), "{refusal}");
    }

    #[test]
    fn a_rule_a_parsed_config_breaks_names_the_file_too() {
        let mut value = plain();
        value["kernel"]["postgresImage"] = serde_json::json!("postgres:16");
        let file = ConfigFile::new("rule", &value);
        assert_eq!(
            file.refusal(),
            format!(
                "in the config file {}: kernel.postgresImage must be a digest-pinned image reference (name@sha256:<64 hex>)",
                file.0.display()
            )
        );
    }

    #[test]
    fn text_after_the_config_is_refused_as_invalid_json() {
        let file = ConfigFile::new("trailing", &plain());
        let mut text = fs::read_to_string(&file.0).expect("the config file");
        text.push_str("\n{}");
        fs::write(&file.0, text).expect("the config file");
        assert!(
            file.refusal().contains("the file is not valid JSON (line "),
            "{}",
            file.refusal()
        );
    }

    fn config_with(approval_host: Option<&str>) -> NodeConfig {
        let mut value = serde_json::json!({
            "stateDir": "/nonexistent/state",
            "incus": { "socket": "/nonexistent/incus.sock" },
            "listen": { "unix": "/nonexistent/arca.sock" },
            "tokens": { "hashDir": "/nonexistent/tokens" },
            "kernel": { "droiddProjects": ["droid"] }
        });
        if let Some(host) = approval_host {
            value["approvalHost"] = serde_json::json!(host);
        }
        serde_json::from_value(value).expect("the fixture config parses")
    }

    #[test]
    fn the_consoles_token_file_is_absent_by_default_and_must_be_an_absolute_file_path() {
        assert_eq!(config_with(None).console, None, "absent by default");
        let with = |file: &str| {
            let mut value = serde_json::to_value(serde_json::json!({
                "stateDir": "/nonexistent/state",
                "incus": { "socket": "/nonexistent/incus.sock" },
                "listen": { "unix": "/nonexistent/arca.sock" },
                "tokens": { "hashDir": "/nonexistent/tokens" },
                "kernel": { "droiddProjects": ["droid"] }
            }))
            .expect("json");
            value["console"] = serde_json::json!({ "tokenFile": file });
            let config: NodeConfig = serde_json::from_value(value).expect("parses");
            check(&config)
        };
        assert_eq!(with("/run/arca/console.token"), Ok(()));
        for bad in ["run/arca/console.token", "/", "/run/arca/", "/run/arca/.."] {
            let refused = with(bad).expect_err(bad);
            assert!(
                refused.to_string().contains("console.tokenFile"),
                "{bad}: {refused}"
            );
        }
        let unknown: Result<NodeConfig, _> = serde_json::from_value(serde_json::json!({
            "stateDir": "/s", "incus": { "socket": "/i" }, "listen": { "unix": "/u" },
            "tokens": { "hashDir": "/t" }, "kernel": { "droiddProjects": ["d"] },
            "console": { "tokenFile": "/run/arca/console.token", "tools": ["token_list"] }
        }));
        assert!(
            unknown.is_err(),
            "the read list is not the config's to widen"
        );
    }

    #[test]
    fn the_loopback_listener_takes_a_loopback_address_and_no_other() {
        let with = |addr: &str| {
            let mut config = config_with(None);
            config.listen.loopback = Some(addr.parse().expect("a socket address"));
            check(&config)
        };
        assert_eq!(config_with(None).listen.loopback, None, "absent by default");
        for good in ["127.0.0.1:7471", "127.0.0.2:7471", "[::1]:7471"] {
            assert_eq!(with(good), Ok(()), "{good}");
        }
        for bad in [
            "0.0.0.0:7471",
            "[::]:7471",
            "192.0.2.1:7471",
            "100.64.0.1:7471",
            "[::ffff:127.0.0.1]:7471",
            "127.0.0.1:0",
            "127.0.0.1:443",
        ] {
            let error = with(bad).expect_err(bad);
            assert!(
                matches!(error, ConfigError::LoopbackAddr(_)),
                "{bad}: {error:?}"
            );
            let said = error.to_string();
            assert!(said.starts_with("listen.loopback is refused: "), "{said}");
            // The refusal names the rule, never the address it was given.
            assert!(
                !said.contains(bad.rsplit_once(':').expect("a port").0),
                "{said}"
            );
        }
    }

    #[test]
    fn the_localhost_approval_origin_needs_the_loopback_listener_on_its_port_and_no_other_http_origin_passes()
     {
        let with = |origin: &str, loopback: Option<&str>| {
            let mut config = config_with(None);
            config.approval_origin = Some(origin.to_string());
            config.listen.loopback = loopback.map(|addr| addr.parse().expect("a socket address"));
            check(&config)
        };
        // The page of this machine: the loopback listener, on an address localhost names, on the origin's port.
        assert_eq!(
            with("http://localhost:7471", Some("127.0.0.1:7471")),
            Ok(())
        );
        assert_eq!(with("http://localhost:7471", Some("[::1]:7471")), Ok(()));
        for (origin, loopback) in [
            ("http://localhost:7471", None),
            ("http://localhost:7471", Some("127.0.0.1:7472")),
            ("http://localhost:7471", Some("127.0.0.2:7471")),
        ] {
            assert_eq!(
                with(origin, loopback),
                Err(ConfigError::ApprovalOriginLoopback),
                "{origin} beside {loopback:?}"
            );
        }
        // Every other http origin stays refused, with the loopback listener there or not: an IP address, another
        // name, a name under localhost, no port, the port a browser leaves out, a path, and the wrong case.
        for origin in [
            "http://127.0.0.1:7471",
            "http://[::1]:7471",
            "http://example.com:7471",
            "http://arca.localhost:7471",
            "http://localhost",
            "http://localhost:80",
            "http://localhost:07471",
            "http://localhost:7471/",
            "http://localhost:7471/approve",
            "http://LOCALHOST:7471",
            "http://user@localhost:7471",
        ] {
            for loopback in [None, Some("127.0.0.1:7471")] {
                assert_eq!(
                    with(origin, loopback),
                    Err(ConfigError::ApprovalOrigin),
                    "{origin} beside {loopback:?}"
                );
            }
        }
        // An https origin does not need the loopback listener, and is not changed by it.
        assert_eq!(with("https://arca.example.com", None), Ok(()));
        assert_eq!(
            with("https://arca.example.com", Some("127.0.0.1:7471")),
            Ok(())
        );
        // The origins a kernel trusts another kernel's passkeys from stay https only.
        let mut config = config_with(None);
        config.approval = Some(ApprovalConfig {
            trust_owner_keys_from: vec![PathBuf::from("/nonexistent/owner-passkeys")],
            origins: vec!["http://localhost:7471".to_string()],
            ..Default::default()
        });
        assert!(matches!(check(&config), Err(ConfigError::Approval(_))));
        let said = ConfigError::ApprovalOriginLoopback.to_string();
        assert!(said.contains("listen.loopback"), "{said}");
    }

    #[test]
    fn a_configured_postgres_image_must_be_digest_pinned() {
        let mut config = config_with(None);
        config.kernel.postgres_image = Some("docker.io/library/postgres:18".to_string());
        assert_eq!(check(&config), Err(ConfigError::PostgresImage));
        config.kernel.postgres_image = Some(format!(
            "docker.io/library/postgres@sha256:{}",
            "a".repeat(64)
        ));
        assert_eq!(check(&config), Ok(()));
    }

    #[test]
    fn invalid_link_names_are_refused_before_commands_run() {
        let mut config = config_with(None);
        for name in [
            String::new(),
            "x\n".to_string(),
            "\u{0000}\u{001f}".to_string(),
            "x".repeat(61),
        ] {
            config.link = Some(arca_link::Config {
                name: Some(name),
                ..Default::default()
            });
            let error = check(&config).unwrap_err();
            assert!(matches!(error, ConfigError::Link(_)));
            assert!(error.to_string().starts_with("link.name must contain"));
        }
        config.link = Some(arca_link::Config {
            name: Some("λ".repeat(60)),
            ..Default::default()
        });
        assert_eq!(check(&config), Ok(()));
    }

    #[test]
    fn the_approval_key_is_optional_and_its_rules_name_no_value() {
        let mut config = config_with(None);
        assert_eq!(
            config.approval, None,
            "absent, nothing more is trusted or linked"
        );
        let parse = |value: serde_json::Value| -> ApprovalConfig {
            serde_json::from_value(value).expect("the approval key parses")
        };
        config.approval = Some(parse(serde_json::json!({
            "trustOwnerKeysFrom": ["/var/lib/arca-alpha/owner-passkeys"],
            "origins": ["https://alpha.example.com:8443"],
            "linkedHosts": [
                { "name": "beta", "socket": "/run/arca-beta/arca.sock", "tokenFile": "/etc/arca/beta-relay.secret" }
            ]
        })));
        assert_eq!(check(&config), Ok(()));

        for (bad, rule) in [
            (
                serde_json::json!({ "trustOwnerKeysFrom": ["/var/lib/arca-alpha/owner-passkeys"] }),
                "origins must list",
            ),
            (
                serde_json::json!({ "trustOwnerKeysFrom": ["relative/owner-passkeys"], "origins": ["https://alpha.example.com"] }),
                "absolute path",
            ),
            (
                serde_json::json!({ "origins": ["http://alpha.example.com"] }),
                "each origin must be https://",
            ),
            (
                serde_json::json!({ "pages": ["http://void.localhost:7743"] }),
                "each origin must be https://",
            ),
            (
                serde_json::json!({ "pages": ["https://void.localhost:7743"] }),
                "pages needs an https:// approvalOrigin",
            ),
            (
                serde_json::json!({ "linkedHosts": [
                    { "name": "beta", "socket": "/run/b.sock", "tokenFile": "/etc/b" },
                    { "name": "beta", "socket": "/run/c.sock", "tokenFile": "/etc/c" }
                ] }),
                "unique name",
            ),
            (
                serde_json::json!({ "linkedHosts": [{ "name": "beta", "socket": "b.sock", "tokenFile": "/etc/b" }] }),
                "absolute paths",
            ),
        ] {
            config.approval = Some(parse(bad));
            let refused = check(&config).expect_err("the approval key is refused");
            assert!(matches!(refused, ConfigError::Approval(_)));
            assert!(refused.to_string().contains(rule), "{refused}");
            assert!(
                !refused.to_string().contains("alpha.example"),
                "no value is echoed"
            );
        }
        config.approval = Some(parse(serde_json::json!({
            "peerKeys": { "from": "alpha", "origins": ["https://alpha.example.com:8443"] }
        })));
        assert_eq!(check(&config), Ok(()), "peerKeys alone is enough");
        for (bad, rule) in [
            (
                serde_json::json!({ "peerKeys": { "from": "alpha", "origins": [] } }),
                "peerKeys.origins",
            ),
            (
                serde_json::json!({ "peerKeys": { "from": "alpha", "origins": ["http://alpha.example.com"] } }),
                "peerKeys.origins",
            ),
            (
                serde_json::json!({ "peerKeys": { "from": "al pha", "origins": ["https://alpha.example.com"] } }),
                "peerKeys.from",
            ),
        ] {
            config.approval = Some(parse(bad));
            let refused = check(&config).expect_err("the peerKeys key is refused");
            assert!(refused.to_string().contains(rule), "{refused}");
            assert!(
                !refused.to_string().contains("alpha.example"),
                "no value is echoed"
            );
        }
        let unknown: Result<ApprovalConfig, _> = serde_json::from_value(
            serde_json::json!({ "peerKeys": { "from": "alpha", "origins": [], "keys": [] } }),
        );
        assert!(unknown.is_err(), "an unknown peerKeys key is refused");

        // The single object and the list: the same source, read the same way.
        let single: ApprovalConfig = parse(serde_json::json!({
            "peerKeys": { "from": "alpha", "origins": ["https://alpha.example.com:8443"] }
        }));
        let source = PeerKeysConfig {
            from: "alpha".to_string(),
            origins: vec!["https://alpha.example.com:8443".to_string()],
        };
        assert_eq!(single.peer_keys, Some(PeerKeys::One(source.clone())));
        let listed: ApprovalConfig = parse(serde_json::json!({ "peerKeys": [
            { "from": "alpha", "origins": ["https://alpha.example.com:8443"] },
            { "from": "cloud.example", "origins": ["https://cloud.example.com", "https://cloud2.example.com"] }
        ] }));
        let keys = listed.peer_keys.clone().expect("the list");
        assert!(keys.is_list() && !single.peer_keys.as_ref().expect("one").is_list());
        assert_eq!(keys.sources().len(), 2);
        assert_eq!(keys.sources()[0], source);
        assert_eq!(single.peer_keys.as_ref().expect("one").sources(), [source]);
        config.approval = Some(listed);
        assert_eq!(check(&config), Ok(()), "two sources with their own origins");
        for (bad, rule) in [
            (serde_json::json!({ "peerKeys": [] }), "at least one source"),
            (
                serde_json::json!({ "peerKeys": [
                    { "from": "alpha", "origins": ["https://alpha.example.com"] },
                    { "from": "alpha", "origins": ["https://beta.example.com"] }
                ] }),
                "the same page host",
            ),
            (
                serde_json::json!({ "peerKeys": [
                    { "from": "alpha", "origins": ["https://alpha.example.com"] },
                    { "from": "ALPHA", "origins": ["https://beta.example.com"] }
                ] }),
                "the same page host",
            ),
            (
                serde_json::json!({ "peerKeys": [
                    { "from": "alpha", "origins": ["https://alpha.example.com", "https://shared.example.com"] },
                    { "from": "beta", "origins": ["https://beta.example.com", "https://shared.example.com"] }
                ] }),
                "each origin belongs to one source",
            ),
            (
                serde_json::json!({ "peerKeys": [
                    { "from": "alpha", "origins": ["https://alpha.example.com"] },
                    { "from": "be ta", "origins": ["https://beta.example.com"] }
                ] }),
                "peerKeys.from",
            ),
            (
                serde_json::json!({ "peerKeys": [
                    { "from": "alpha", "origins": ["https://alpha.example.com"] },
                    { "from": "beta", "origins": [] }
                ] }),
                "peerKeys.origins",
            ),
        ] {
            config.approval = Some(parse(bad));
            let refused = check(&config).expect_err("the peerKeys list is refused");
            assert!(matches!(refused, ConfigError::Approval(_)));
            assert!(refused.to_string().contains(rule), "{refused}");
            assert!(
                !refused.to_string().contains("example.com"),
                "no value is echoed"
            );
        }
        for bad in [
            serde_json::json!({ "peerKeys": [{ "from": "alpha", "origins": [], "keys": [] }] }),
            serde_json::json!({ "peerKeys": "alpha" }),
            serde_json::json!({ "peerKeys": [["alpha"]] }),
        ] {
            let unknown: Result<ApprovalConfig, _> = serde_json::from_value(bad);
            assert!(unknown.is_err(), "a peerKeys of another shape is refused");
        }
        let unknown: Result<ApprovalConfig, _> =
            serde_json::from_value(serde_json::json!({ "trustOwnerKeys": [] }));
        assert!(unknown.is_err(), "an unknown key is refused");

        let pages = parse(serde_json::json!({ "pages": ["https://void.localhost:7743"] }));
        config.approval = Some(pages);
        for (origin, ok) in [
            ("https://alpha.example.com", true),
            ("https://alpha.example.com:8443", false),
        ] {
            config.approval_origin = Some(origin.to_string());
            assert_eq!(check(&config).is_ok(), ok, "{origin}");
        }
    }

    #[test]
    fn the_follower_looks_every_ten_minutes_unless_the_config_says_otherwise_from_60_to_86400() {
        assert_eq!(config_with(None).follow.interval_seconds, 600);
        let with = |seconds: u64| {
            let mut config = config_with(None);
            config.follow.interval_seconds = seconds;
            check(&config)
        };
        assert_eq!(with(60), Ok(()));
        assert_eq!(with(86_400), Ok(()));
        assert_eq!(with(59), Err(ConfigError::FollowInterval));
        assert_eq!(with(86_401), Err(ConfigError::FollowInterval));
    }

    #[test]
    fn the_host_network_files_are_where_the_install_writes_them_unless_the_config_names_others() {
        let config = config_with(None);
        assert_eq!(
            config.host_network.socket,
            PathBuf::from("/run/arca-host-network/host-network.sock")
        );
        assert_eq!(
            config.host_network.status,
            PathBuf::from("/run/arca-host-network/status.json")
        );
        let named: HostNetworkConfig = serde_json::from_value(
            serde_json::json!({ "socket": "/tmp/host.sock", "status": "/tmp/host.json" }),
        )
        .expect("both named");
        assert_eq!(named.socket, PathBuf::from("/tmp/host.sock"));
        let unknown: Result<HostNetworkConfig, _> =
            serde_json::from_value(serde_json::json!({ "sockets": "/tmp/x" }));
        assert!(unknown.is_err(), "an unknown key is refused");
        let mut relative = config_with(None);
        relative.host_network.socket = PathBuf::from("host.sock");
        assert_eq!(check(&relative), Err(ConfigError::HostNetworkPath));
        let mut relative = config_with(None);
        relative.host_network.status = PathBuf::from("status.json");
        assert_eq!(check(&relative), Err(ConfigError::HostNetworkPath));
    }

    #[test]
    fn an_approval_host_that_is_not_a_host_name_is_refused() {
        for bad in ["under_score", "-leading", "has space", "", "node/1"] {
            let refused = check(&config_with(Some(bad)));
            assert_eq!(
                refused,
                Err(ConfigError::ApprovalHost),
                "{bad:?} is not a host name"
            );
        }
    }

    static LIMITS: std::sync::LazyLock<serde_json::Value> = std::sync::LazyLock::new(
        || serde_json::json!({ "virtualMachines": 4, "cpu": 8, "memory": "64GiB", "disk": "1TiB" }),
    );

    fn bridged(kernel: serde_json::Value) -> Result<(), ConfigError> {
        let mut value = serde_json::json!({
            "stateDir": "/nonexistent/state",
            "incus": { "socket": "/nonexistent/incus.sock" },
            "listen": { "unix": "/nonexistent/arca.sock" },
            "tokens": { "hashDir": "/nonexistent/tokens" },
            "kernel": { "droiddProjects": ["droid"], "projects": ["arcak-svc"],
                "bridged": { "bridges": ["br0", "vmbr1"], "pool": "vmpool", "limits": LIMITS.clone() } }
        });
        if let serde_json::Value::Object(extra) = kernel {
            value["kernel"]
                .as_object_mut()
                .expect("kernel")
                .extend(extra);
        }
        let config: NodeConfig =
            serde_json::from_value(value).map_err(|e| ConfigError::Parse(e.to_string()))?;
        check(&config)
    }

    fn importing(kernel: serde_json::Value) -> Result<NodeConfig, ConfigError> {
        let mut value = serde_json::json!({
            "stateDir": "/nonexistent/state",
            "incus": { "socket": "/nonexistent/incus.sock" },
            "listen": { "unix": "/nonexistent/arca.sock" },
            "tokens": { "hashDir": "/nonexistent/tokens" },
            "kernel": { "droiddProjects": ["app1"], "projects": ["arcak-svc"], "serviceCidr": "192.0.2.0/24" }
        });
        if let serde_json::Value::Object(extra) = kernel {
            value["kernel"]
                .as_object_mut()
                .expect("kernel")
                .extend(extra);
        }
        let config: NodeConfig =
            serde_json::from_value(value).map_err(|e| ConfigError::Parse(e.to_string()))?;
        check(&config)?;
        Ok(config)
    }

    #[test]
    fn the_instance_import_key_is_absent_by_default_and_has_defaults() {
        use serde_json::json;
        assert!(
            importing(json!({}))
                .expect("no key")
                .kernel
                .instance_import
                .is_none()
        );
        let set =
            importing(json!({ "instanceImport": { "sourcePool": "src-pool" } })).expect("a pool");
        let import = set.kernel.instance_import.expect("the key");
        assert_eq!(
            (
                import.source_pool.as_str(),
                import.ceph_client.as_str(),
                import.ceph_cluster.as_str()
            ),
            ("src-pool", "arca-import", "ceph")
        );
        for bad in [
            json!({ "sourcePool": "src pool" }),
            json!({ "sourcePool": "src-pool", "cephClient": "client.arca" }),
            json!({ "sourcePool": "src-pool", "cephCluster": "--id" }),
            json!({ "sourcePool": "src-pool", "unknown": 1 }),
        ] {
            assert!(importing(json!({ "instanceImport": bad })).is_err());
        }
    }

    #[test]
    fn the_service_listen_addresses_are_empty_by_default_and_refused_unless_every_rule_holds() {
        use serde_json::json;
        let none = importing(json!({})).expect("no addresses");
        assert!(none.kernel.service_listen_addresses.is_empty());
        let two = importing(json!({ "serviceListenAddresses": ["198.51.100.7", "203.0.113.9"] }))
            .expect("two unicast addresses");
        assert_eq!(
            two.kernel.listen_addresses(),
            vec![
                "198.51.100.7".parse::<std::net::Ipv4Addr>().unwrap(),
                "203.0.113.9".parse().unwrap()
            ]
        );
        // Not unicast, not one plain address, or listed twice.
        for bad in [
            json!(["0.0.0.0"]),
            json!(["127.0.0.1"]),
            json!(["224.0.0.1"]),
            json!(["255.255.255.255"]),
            json!(["198.51.100.0/24"]),
            json!(["198.51.100.007"]),
            json!(["host.example"]),
            json!(["::1"]),
            json!([""]),
            json!(["198.51.100.7", "198.51.100.7"]),
            json!([
                "198.51.100.1",
                "198.51.100.2",
                "198.51.100.3",
                "198.51.100.4",
                "198.51.100.5",
                "198.51.100.6",
                "198.51.100.7",
                "198.51.100.8",
                "198.51.100.9"
            ]),
        ] {
            match importing(json!({ "serviceListenAddresses": bad })) {
                Err(ConfigError::ServiceListenAddresses(_)) => {}
                other => panic!("{bad}: expected the refusal, got {other:?}"),
            }
        }
        // The words name the key and never a value.
        let why = importing(json!({ "serviceListenAddresses": ["255.255.255.255"] }))
            .expect_err("refused")
            .to_string();
        assert!(
            why.starts_with("kernel.serviceListenAddresses is refused: "),
            "{why}"
        );
        assert!(!why.contains("255.255.255.255"), "{why}");
        // Eight are the most.
        importing(json!({ "serviceListenAddresses": ["198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5", "198.51.100.6", "198.51.100.7", "198.51.100.8"] }))
            .expect("eight");
        // Anything but a list of text is a parse error.
        assert!(matches!(
            importing(json!({ "serviceListenAddresses": [7] })),
            Err(ConfigError::Parse(_))
        ));
    }

    #[test]
    fn the_import_allowlist_is_empty_by_default_and_refused_unless_every_rule_holds() {
        use serde_json::json;
        let none = importing(json!({})).expect("no allowlist");
        assert!(none.kernel.import_services.is_empty());
        let entry = json!({ "name": "db1", "project": "app1", "cidr": "10.0.5.0/24" });
        let listed = importing(json!({ "importServices": [entry] })).expect("one entry");
        assert_eq!(
            listed
                .kernel
                .import_service("db1", "app1")
                .map(|e| e.cidr.as_str()),
            Some("10.0.5.0/24")
        );
        assert!(listed.kernel.import_service("db1", "arcak-svc").is_none());
        assert!(listed.kernel.import_service("db2", "app1").is_none());
        // An unknown key is a parse refusal, never ignored.
        assert!(matches!(
            importing(json!({ "importServices": [
                { "name": "db1", "project": "app1", "cidr": "10.0.5.0/24", "force": true }
            ] })),
            Err(ConfigError::Parse(_))
        ));
        for bad in [
            // A project that is not another manager's: Arca's own, and one nobody listed.
            json!({ "importServices": [{ "name": "db1", "project": "arcak-svc", "cidr": "10.0.5.0/24" }] }),
            json!({ "importServices": [{ "name": "db1", "project": "elsewhere", "cidr": "10.0.5.0/24" }] }),
            json!({ "importServices": [{ "name": "Db1", "project": "app1", "cidr": "10.0.5.0/24" }] }),
            json!({ "importServices": [{ "name": "db1", "project": "app1", "cidr": "10.0.5.0/16" }] }),
            json!({ "importServices": [{ "name": "db1", "project": "app1", "cidr": "nowhere" }] }),
            json!({ "importServices": [entry, entry] }),
            json!({ "importServices": [entry], "serviceCidr": null }),
        ] {
            assert!(
                matches!(importing(bad.clone()), Err(ConfigError::ImportServices(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_destinations_are_empty_by_default_and_refused_unless_every_rule_holds() {
        use serde_json::json;
        let none = importing(json!({})).expect("no destinations");
        assert!(none.kernel.service_destinations.is_empty());
        assert!(none.kernel.destinations_of("runners").is_empty());
        // The two a first user needs: an address on another bridge of the node, and one on the tailnet.
        let bridge = json!({ "service": "runners", "address": "10.20.30.40", "port": 443 });
        let tailnet = json!({ "service": "runners", "address": "100.101.102.103", "port": 443 });
        let other = json!({ "service": "mirror", "address": "172.16.9.9", "port": 22 });
        let listed = importing(json!({ "serviceDestinations": [tailnet, bridge, other] }))
            .expect("three entries");
        assert_eq!(
            serde_json::to_value(listed.kernel.destinations_of("runners")).unwrap(),
            json!([
                { "address": "10.20.30.40", "port": 443 },
                { "address": "100.101.102.103", "port": 443 }
            ])
        );
        assert_eq!(listed.kernel.destinations_of("mirror").len(), 1);
        assert!(listed.kernel.destinations_of("nats").is_empty());
        // An unknown key and a port that is no port are parse refusals, never ignored.
        for bad in [
            json!({ "service": "runners", "address": "10.20.30.40", "port": 443, "protocol": "udp" }),
            json!({ "service": "runners", "address": "10.20.30.40", "port": 70000 }),
            json!({ "service": "runners", "address": "10.20.30.40" }),
        ] {
            assert!(
                matches!(
                    importing(json!({ "serviceDestinations": [bad] })),
                    Err(ConfigError::Parse(_))
                ),
                "{bad}"
            );
        }
        let entry = |address: &str, port: u16| json!({ "service": "runners", "address": address, "port": port });
        let five: Vec<_> = (1..=5)
            .map(|n| entry(&format!("10.20.30.{n}"), 443))
            .collect();
        let seventeen: Vec<_> = (0..17)
            .map(|n| json!({ "service": format!("s{n}"), "address": "10.20.30.40", "port": 443 }))
            .collect();
        for bad in [
            // A range, a name, an address with a port in it, and no address at all.
            json!([entry("10.20.30.0/24", 443)]),
            json!([entry("10.20.30.40/32", 443)]),
            json!([entry("gitlab.example", 443)]),
            json!([entry("10.20.30.40:443", 443)]),
            json!([entry("", 443)]),
            // A public address, loopback, link-local (where a cloud's metadata answers), multicast.
            json!([entry("203.0.113.9", 443)]),
            json!([entry("127.0.0.1", 443)]),
            json!([entry("169.254.169.254", 80)]),
            json!([entry("224.0.0.1", 443)]),
            // The test network this rig's service subnet is: outside every private range, so refused as a public
            // address is. The subnet's own rule is tried below, on a node whose subnet is a private one.
            json!([entry("192.0.2.1", 443)]),
            json!([entry("192.0.2.77", 443)]),
            // An IPv6 address, and an IPv4 one written inside one.
            json!([entry("fd00::1", 443)]),
            json!([entry("::ffff:10.20.30.40", 443)]),
            // The address every Tailscale answers on itself, and a cloud's metadata address in the tailnet range.
            json!([entry("100.100.100.100", 443)]),
            json!([entry("100.100.100.200", 80)]),
            json!([entry("10.20.30.40", 0)]),
            json!([{ "service": "Runners", "address": "10.20.30.40", "port": 443 }]),
            json!([bridge, bridge]),
            json!(five),
            json!(seventeen),
        ] {
            assert!(
                matches!(
                    importing(json!({ "serviceDestinations": bad })),
                    Err(ConfigError::ServiceDestinations(_))
                ),
                "{bad}"
            );
        }
        // An address of the node's own service subnet, on a node whose subnet is a private one.
        for inside in ["10.90.0.1", "10.90.0.77"] {
            assert_eq!(
                importing(json!({ "serviceCidr": "10.90.0.0/24", "serviceDestinations": [entry(inside, 443)] }))
                    .unwrap_err()
                    .to_string(),
                "kernel.serviceDestinations is refused: an address is inside kernel.serviceCidr: one service reaches another through a link"
            );
        }
        importing(json!({ "serviceCidr": "10.90.0.0/24", "serviceDestinations": [entry("10.90.1.77", 443)] }))
            .expect("the next subnet");
        // Four for one service and sixteen in all are the most there may be.
        let sixteen: Vec<_> = seventeen[..16].to_vec();
        importing(json!({ "serviceDestinations": sixteen })).expect("sixteen entries");
        importing(json!({ "serviceDestinations": five[..4] })).expect("four for one service");
        // A node with no service network of its own has no rules to cut one out of.
        let host_bridges =
            json!({ "bridges": ["br0"], "pool": "vmpool", "limits": LIMITS.clone() });
        assert!(matches!(
            importing(
                json!({ "serviceDestinations": [bridge], "bridged": host_bridges, "serviceCidr": null })
            ),
            Err(ConfigError::ServiceDestinations(_))
        ));
        importing(json!({ "serviceDestinations": [bridge], "bridged": host_bridges }))
            .expect("a mixed node");
    }

    #[test]
    fn a_mixed_node_may_list_imports_and_a_bridged_node_may_not() {
        use serde_json::json;
        let entry = json!({ "name": "db1", "project": "app1", "cidr": "10.0.5.0/24" });
        let host_bridges =
            json!({ "bridges": ["br0"], "pool": "vmpool", "limits": LIMITS.clone() });
        // The node has its own service network, so the host bridges beside it do not stand in the way.
        let mixed = importing(json!({ "importServices": [entry], "bridged": host_bridges }))
            .expect("a mixed node");
        assert!(mixed.kernel.import_service("db1", "app1").is_some());
        // A bridged node has no service network of its own.
        assert!(matches!(
            importing(
                json!({ "importServices": [entry], "bridged": host_bridges, "serviceCidr": null })
            ),
            Err(ConfigError::ImportServices(_))
        ));
    }

    #[test]
    fn vm_limits_are_the_caps_of_a_managed_node_without_host_bridges() {
        use serde_json::json;
        let managed = |extra: serde_json::Value| {
            let mut kernel = json!({ "bridged": null, "serviceCidr": "192.0.2.0/24" });
            kernel
                .as_object_mut()
                .expect("kernel")
                .extend(extra.as_object().expect("extra").clone());
            bridged(kernel)
        };
        assert_eq!(managed(json!({})), Ok(()));
        assert_eq!(managed(json!({ "vmLimits": LIMITS.clone() })), Ok(()));
        // Without the managed network a virtual machine has nowhere to go but a bridge of kernel.bridged.
        assert!(matches!(
            managed(json!({ "vmLimits": LIMITS.clone(), "serviceCidr": null })),
            Err(ConfigError::Bridged(_))
        ));
        assert!(matches!(
            managed(
                json!({ "vmLimits": { "virtualMachines": 0, "cpu": 8, "memory": "64GiB", "disk": "1TiB" } })
            ),
            Err(ConfigError::Bridged(_))
        ));
        assert!(matches!(
            managed(json!({ "vmLimits": { "virtualMachines": 1, "cpu": 8, "memory": "64GiB" } })),
            Err(ConfigError::Parse(_))
        ));
        let config = |kernel: serde_json::Value| -> KernelConfig {
            serde_json::from_value(kernel).expect("kernel")
        };
        let caps = |kernel: serde_json::Value| config(kernel).vm_caps().map(|caps| caps.cpu);
        assert_eq!(caps(json!({ "droiddProjects": [] })), None);
        assert_eq!(
            caps(json!({ "droiddProjects": [], "vmLimits": LIMITS.clone() })),
            Some(8)
        );
        assert_eq!(
            caps(
                json!({ "droiddProjects": [], "bridged": { "bridges": ["br0"], "pool": "p", "limits": LIMITS.clone() } })
            ),
            Some(8)
        );
    }

    #[test]
    fn a_bridged_node_is_refused_unless_every_rule_holds() {
        use serde_json::json;
        let limits = LIMITS.clone();
        for bad in [
            json!({ "virtualMachines": 0, "cpu": 8, "memory": "64GiB", "disk": "1TiB" }),
            json!({ "virtualMachines": 4, "cpu": 0, "memory": "64GiB", "disk": "1TiB" }),
            json!({ "virtualMachines": 4, "cpu": 8, "memory": "64", "disk": "1TiB" }),
            json!({ "virtualMachines": 4, "cpu": 8, "memory": "64GiB", "disk": "0TiB" }),
        ] {
            assert!(
                matches!(
                    bridged(
                        json!({ "bridged": { "bridges": ["br0"], "pool": "vmpool", "limits": bad } })
                    ),
                    Err(ConfigError::Bridged(_))
                ),
                "{bad}"
            );
        }
        for missing in ["virtualMachines", "cpu", "memory", "disk"] {
            let mut partial = limits.clone();
            partial.as_object_mut().expect("limits").remove(missing);
            assert!(
                matches!(
                    bridged(
                        json!({ "bridged": { "bridges": ["br0"], "pool": "vmpool", "limits": partial } })
                    ),
                    Err(ConfigError::Parse(_))
                ),
                "{missing} is required"
            );
        }
        assert!(matches!(
            bridged(json!({ "bridged": { "bridges": ["br0"], "pool": "vmpool" } })),
            Err(ConfigError::Parse(_))
        ));
        assert_eq!(bridged(json!({})), Ok(()));
        // The managed network beside the host bridges is a mixed node. Its caps are the bridged ones, stated once.
        assert_eq!(bridged(json!({ "serviceCidr": "192.0.2.0/24" })), Ok(()));
        let refused = [
            json!({ "serviceCidr": "192.0.2.0/24", "vmLimits": limits }),
            json!({ "scratch": true }),
            json!({ "bridged": { "bridges": [], "pool": "vmpool", "limits": limits } }),
            json!({ "bridged": { "bridges": ["br0", "br0"], "pool": "vmpool", "limits": limits } }),
            json!({ "bridged": { "bridges": ["br0,br1"], "pool": "vmpool", "limits": limits } }),
            json!({ "bridged": { "bridges": ["a-name-longer-than-an-interface"], "pool": "vmpool", "limits": limits } }),
            json!({ "bridged": { "bridges": ["arcak-svcbr"], "pool": "vmpool", "limits": limits } }),
            json!({ "bridged": { "bridges": ["br0"], "pool": "", "limits": limits } }),
            json!({ "bridged": { "bridges": ["br0"], "pool": "a/b", "limits": limits } }),
        ];
        for kernel in refused {
            assert!(
                matches!(bridged(kernel.clone()), Err(ConfigError::Bridged(_))),
                "{kernel}"
            );
        }
        assert!(matches!(
            bridged(
                json!({ "bridged": { "bridges": ["br0"], "pool": "vmpool", "limits": limits, "cidr": "x" } })
            ),
            Err(ConfigError::Parse(_))
        ));
    }

    #[test]
    fn the_tenants_key_is_refused_unless_every_rule_holds() {
        use serde_json::json;
        let caps = json!({ "instances": 4, "containers": 4, "virtualMachines": 1, "cpu": 4, "memory": "8GiB", "disk": "64GiB" });
        let capacity = json!({ "instances": 40, "cpu": 32, "memory": "64GiB", "disk": "1TiB" });
        let node = |tenants: serde_json::Value, extra: serde_json::Value| {
            let mut kernel =
                json!({ "bridged": null, "serviceCidr": "192.0.2.0/24", "tenants": tenants });
            kernel
                .as_object_mut()
                .expect("kernel")
                .extend(extra.as_object().expect("extra").clone());
            bridged(kernel)
        };
        let good = json!({ "capacity": capacity, "maxTenants": 28, "defaultCaps": caps,
            "createRate": { "count": 5, "perSeconds": 3600 } });
        assert_eq!(node(good.clone(), json!({})), Ok(()));
        let mut front = good.clone();
        front["front"] = json!("edge");
        assert_eq!(node(front, json!({})), Ok(()));
        // The key is exactly these: a pool, or any other key, is an unknown key.
        let mut pool = good.clone();
        pool["pool"] = json!("a-pool-of-its-own");
        assert!(matches!(node(pool, json!({})), Err(ConfigError::Parse(_))));
        assert!(matches!(
            node(good.clone(), json!({ "serviceCidr": null })),
            Err(ConfigError::Tenants(_))
        ));
        assert!(matches!(
            adopting(json!({ "serviceCidr": "192.0.2.0/24", "tenants": good.clone() })),
            Err(ConfigError::Tenants(_))
        ));
        // No config lists a tenant's project, with or without the key.
        for name in [
            "arcak-t-aaaaaaaa",
            "arcak-t-anything",
            "arcak-scratch-t-aaaaaaaa",
        ] {
            assert_eq!(
                bridged(
                    json!({ "bridged": null, "serviceCidr": "192.0.2.0/24", "projects": [name] })
                ),
                Err(ConfigError::TenantProject(name.to_string())),
                "{name}"
            );
        }
        // A scratch run may hold tenants: their projects carry the scratch prefix.
        assert_eq!(
            node(
                good.clone(),
                json!({ "scratch": true, "projects": ["arcak-scratch-probe"] })
            ),
            Ok(())
        );
        let with = |path: &[&str], value: serde_json::Value| {
            let mut tenants = good.clone();
            let mut at = &mut tenants;
            for key in &path[..path.len() - 1] {
                at = &mut at[*key];
            }
            at[path[path.len() - 1]] = value;
            tenants
        };
        for bad in [
            with(&["maxTenants"], json!(0)),
            with(&["maxTenants"], json!(31)),
            with(&["createRate", "count"], json!(0)),
            with(&["createRate", "perSeconds"], json!(0)),
            with(&["capacity", "instances"], json!(0)),
            with(&["capacity", "cpu"], json!(0)),
            with(&["capacity", "memory"], json!("64")),
            with(&["defaultCaps", "instances"], json!(17)),
            with(&["defaultCaps", "instances"], json!(0)),
            with(&["defaultCaps", "containers"], json!(5)),
            with(&["defaultCaps", "virtualMachines"], json!(5)),
            with(&["defaultCaps", "cpu"], json!(33)),
            with(&["defaultCaps", "memory"], json!("65GiB")),
            with(&["defaultCaps", "disk"], json!("2TiB")),
            with(&["front"], json!("Not A Name")),
        ] {
            assert!(
                matches!(node(bad.clone(), json!({})), Err(ConfigError::Tenants(_))),
                "{bad}"
            );
        }
        for missing in ["capacity", "maxTenants", "defaultCaps", "createRate"] {
            let mut partial = good.clone();
            partial.as_object_mut().expect("tenants").remove(missing);
            assert!(
                matches!(node(partial, json!({})), Err(ConfigError::Parse(_))),
                "{missing} is required"
            );
        }
    }

    fn adopting(kernel: serde_json::Value) -> Result<(), ConfigError> {
        let mut value = serde_json::json!({
            "stateDir": "/nonexistent/state",
            "incus": { "socket": "/nonexistent/incus.sock" },
            "listen": { "unix": "/nonexistent/arca.sock" },
            "tokens": { "hashDir": "/nonexistent/tokens" },
            "kernel": { "droiddProjects": ["droid"], "projects": ["arcak-adopt-svc1"],
                "adopt": [{ "instance": "svc1", "to": "arcak-adopt-svc1" }], "attachNetworks": ["br1"] }
        });
        if let serde_json::Value::Object(extra) = kernel {
            value["kernel"]
                .as_object_mut()
                .expect("kernel")
                .extend(extra);
        }
        let config: NodeConfig =
            serde_json::from_value(value).map_err(|e| ConfigError::Parse(e.to_string()))?;
        check(&config)
    }

    #[test]
    fn an_adoption_allowlist_is_refused_unless_every_rule_holds() {
        use serde_json::json;
        assert_eq!(adopting(json!({})), Ok(()));
        let refused = [
            json!({ "scratch": true }),
            json!({ "adopt": [{ "instance": "svc1", "to": "arcak-scratch-svc1" }], "projects": ["arcak-scratch-svc1"] }),
            json!({ "adopt": [{ "instance": "svc1", "to": "arcak-adopt-other" }] }),
            json!({ "adopt": [{ "instance": "Svc 1", "to": "arcak-adopt-svc1" }] }),
            json!({ "adopt": [{ "instance": "svc1", "to": "arcak-adopt-svc1" }, { "instance": "svc1", "to": "arcak-adopt-svc1" }] }),
            json!({ "attachNetworks": ["br1,br2"] }),
        ];
        for kernel in refused {
            assert!(
                matches!(
                    adopting(kernel.clone()),
                    Err(ConfigError::Adopt(_) | ConfigError::ScratchPrefix(_))
                ),
                "{kernel}"
            );
        }
        assert!(
            adopting(
                json!({ "adopt": [{ "instance": "svc1", "to": "arcak-adopt-svc1", "x": 1 }] })
            )
            .is_err()
        );
    }

    #[test]
    fn an_approval_host_that_is_a_host_name_or_none_is_accepted() {
        assert_eq!(check(&config_with(Some("node1.example"))), Ok(()));
        assert_eq!(check(&config_with(None)), Ok(()));
    }

    #[test]
    fn the_incus_socket_path_rule_marks_only_the_standard_local_sockets() {
        let mut config = config_with(None);
        let incus = config.incus.as_mut().unwrap();
        assert_eq!(incus.local, None);
        incus.socket = PathBuf::from(LOCAL_INCUS_SOCKET);
        assert!(
            incus.socket_is_local(),
            "the standard local daemon socket is local"
        );
        incus.socket = PathBuf::from("/var/lib/incus/unix.socket.user");
        assert!(
            incus.socket_is_local(),
            "the local daemon's unprivileged socket is the same daemon"
        );
        incus.socket = PathBuf::from("/nonexistent/incus-proxy.sock");
        assert!(
            !incus.socket_is_local(),
            "any other path is a proxy for the fallback"
        );
    }

    #[test]
    fn incus_local_parses_as_an_optional_bool_in_the_incus_section() {
        let mut value = serde_json::json!({
            "stateDir": "/nonexistent/state",
            "incus": { "socket": "/nonexistent/incus.sock", "local": true },
            "listen": { "unix": "/nonexistent/arca.sock" },
            "tokens": { "hashDir": "/nonexistent/tokens" },
            "kernel": { "droiddProjects": ["droid"] }
        });
        let config: NodeConfig =
            serde_json::from_value(value.clone()).expect("the local key parses");
        assert_eq!(config.incus.unwrap().local, Some(true));

        value["incus"]["local"] = serde_json::json!("yes");
        assert!(
            serde_json::from_value::<NodeConfig>(value).is_err(),
            "a local that is not a bool is refused"
        );
    }

    #[test]
    fn an_approval_origin_must_be_https_a_lowercase_host_and_an_optional_non_443_port() {
        let mut config = config_with(None);
        for bad in [
            "http://box1.example.com",
            "https://",
            "https://box1.example.com/approve",
            "https://box1.example.com:443",
            "https://box1.example.com:",
            "https://box1.example.com:0",
            "https://box1.example.com:65536",
            "https://Box1.example.com",
            "https://-box1.example.com",
            "https://box1.example.com:08443",
        ] {
            config.approval_origin = Some(bad.to_string());
            assert_eq!(
                check(&config),
                Err(ConfigError::ApprovalOrigin),
                "{bad:?} is not an approval origin"
            );
        }
        for good in [
            "https://box1.example.com",
            "https://box1.example.com:8443",
            "https://node1.example",
        ] {
            config.approval_origin = Some(good.to_string());
            assert_eq!(check(&config), Ok(()), "{good:?} is an approval origin");
        }
        config.approval_origin = None;
        assert_eq!(check(&config), Ok(()));
    }

    #[test]
    fn canvas_origin_must_be_http_loopback_literal_with_a_port() {
        let mut config = config_with(None);
        assert_eq!(config.canvas_origin, "http://127.0.0.1:3081");
        for bad in [
            "https://127.0.0.1:3081",
            "http://localhost:3081",
            "http://192.168.1.5:3081",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://127.0.0.1:3081/",
            "http://127.0.0.1:3081/canvas",
            "http://user@127.0.0.1:3081",
            "http://2130706433:3081",
            "http://0x7f000001:3081",
        ] {
            config.canvas_origin = bad.to_string();
            assert_eq!(
                check(&config),
                Err(ConfigError::CanvasOrigin),
                "{bad:?} is not a loopback canvas origin"
            );
        }
        for good in [
            "http://127.0.0.1:3081",
            "http://127.0.0.2:8080",
            "http://[::1]:3081",
        ] {
            config.canvas_origin = good.to_string();
            assert_eq!(
                check(&config),
                Ok(()),
                "{good:?} is a loopback canvas origin"
            );
        }
    }

    #[test]
    fn the_os_update_key_follows_the_stable_releases_and_refuses_an_unsafe_source() {
        let mut config =
            load(&ConfigFile::new("os-update-default", &plain()).0).expect("the default loads");
        assert_eq!(config.os_update.channel, "stable");
        assert!(config.os_update.source.starts_with("https://github.com/"));
        let fine = config.os_update.clone();
        for (word, change) in [
            ("checkEverySeconds", |c| c.check_every_seconds = 599),
            ("channel", |c| c.channel = "../testing".into()),
            ("source", |c| c.source = "http://example.com/arca-os".into()),
        ] as [(&str, fn(&mut OsUpdateConfig)); 3]
        {
            config.os_update = fine.clone();
            change(&mut config.os_update);
            let refused = check(&config).expect_err(word).to_string();
            assert!(refused.contains(&format!("osUpdate.{word}")), "{refused}");
        }
    }

    #[test]
    fn the_update_key_has_safe_defaults_and_its_rules_refuse_what_would_misbehave() {
        let config =
            load(&ConfigFile::new("update-default", &plain()).0).expect("the default loads");
        assert!(config.update.automatic);
        assert_eq!(config.update.channel, UpdateChannel::Stable);
        assert_eq!(config.update.check_every_seconds, 21_600);
        assert_eq!(config.update.health_seconds, 30);
        assert_eq!(config.update.window, None);
        assert_eq!(
            config.update.source,
            "https://api.github.com/repos/automagik-si/arca"
        );

        let with = |update: serde_json::Value| {
            let mut value = plain();
            value["update"] = update;
            value
        };
        let fine = with(serde_json::json!({
            "automatic": false, "channel": "prerelease", "checkEverySeconds": 600, "healthSeconds": 600,
            "window": "23:00-01:30", "source": "http://127.0.0.1:8080/repos/x/y"
        }));
        let config = load(&ConfigFile::new("update-fine", &fine).0).expect("the edges load");
        assert!(!config.update.automatic);
        assert_eq!(config.update.channel, UpdateChannel::Prerelease);
        assert_eq!(update_window("23:00-01:30"), Some((23 * 60, 90)));

        for (tag, update, words) in [
            (
                "often",
                serde_json::json!({ "checkEverySeconds": 599 }),
                "update.checkEverySeconds",
            ),
            (
                "seldom",
                serde_json::json!({ "checkEverySeconds": 604_801 }),
                "update.checkEverySeconds",
            ),
            (
                "short",
                serde_json::json!({ "healthSeconds": 4 }),
                "update.healthSeconds",
            ),
            (
                "long",
                serde_json::json!({ "healthSeconds": 601 }),
                "update.healthSeconds",
            ),
            (
                "window",
                serde_json::json!({ "window": "2:00-04:00" }),
                "update.window",
            ),
            (
                "same",
                serde_json::json!({ "window": "02:00-02:00" }),
                "update.window",
            ),
            (
                "hour",
                serde_json::json!({ "window": "24:00-01:00" }),
                "update.window",
            ),
            (
                "plain",
                serde_json::json!({ "source": "http://example.com/repos/x/y" }),
                "update.source",
            ),
            (
                "slash",
                serde_json::json!({ "source": "https://example.com/repos/x/y/" }),
                "update.source",
            ),
            (
                "space",
                serde_json::json!({ "source": "https://example.com/a b" }),
                "update.source",
            ),
            (
                "nohost",
                serde_json::json!({ "source": "https:///repos" }),
                "update.source",
            ),
            (
                "scheme",
                serde_json::json!({ "source": "ftp://127.0.0.1/x" }),
                "update.source",
            ),
        ] {
            let refusal = ConfigFile::new(&format!("update-{tag}"), &with(update)).refusal();
            assert!(
                refusal.contains("update is refused") && refusal.contains(words),
                "{tag}: {refusal}"
            );
        }
        assert!(update_source_ok("http://localhost:9/x"));
        assert!(update_source_ok("http://[::1]:9/x"));
        assert!(!update_source_ok("http://127.0.0.1.example.com/x"));
        assert!(update_source_ok("https://example.com"));
    }
}
