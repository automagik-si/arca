//! Routes: the names a person types to reach an instance of this node, served by the node's edge.
//!
//! A route is one hostname, the instance that serves it (in any project of this node), the instance's tcp port and
//! address, and its reach. The routes of a node live in the desired-state record of its edge: the one service made
//! from a template that says `"edge": true` (the shipped `arca-edge`, Caddy with Cloudflare DNS and Tailscale). From them
//! the kernel renders the edge's whole Caddyfile ([`caddyfile`]), writes it into the edge and reloads Caddy, and opens
//! each target address and port in the edge's NIC rules ([`destinations`]).
//!
//! The services linked to the edge (`service_connect` to it) may send it the PROXY header too: [`caddyfile`] allows each
//! one's address, and a connect, a disconnect or the removal of such a service writes the file again.
//!
//! The render is a pure function of the routes: sorted by hostname, every value checked when the route was made, so
//! nothing a caller gives can add a line of its own to the file.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

use arca_netproject::destination::Destination;

use crate::service::ServiceGrant;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Where Caddy reads its config in the edge: the path the `arca-edge` template's entrypoint names.
pub use arca_incus::exec::EDGE_CONFIG as EDGE_CONFIG_PATH;

/// The RFC1918 address ranges a LAN route answers. Every other client gets 403.
const LAN_RANGES: [&str; 3] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];

/// The address ranges a private route answers. Every other client gets 403.
pub const PRIVATE_RANGES: [&str; 4] =
    [LAN_RANGES[0], LAN_RANGES[1], LAN_RANGES[2], "100.64.0.0/10"];

/// Who may reach a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Reach {
    /// RFC1918 and Tailscale addresses ([`PRIVATE_RANGES`]) on the host listener.
    Private,
    /// Anyone who reaches the edge, including through the node's configured Cloudflare tunnel.
    Public,
    /// Only the edge's embedded Tailscale listener.
    Tailnet,
    /// Only RFC1918 networks on the host listener.
    Lan,
}

impl Reach {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "private" => Some(Self::Private),
            "public" => Some(Self::Public),
            "tailnet" => Some(Self::Tailnet),
            "lan" => Some(Self::Lan),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Public => "public",
            Self::Tailnet => "tailnet",
            Self::Lan => "lan",
        }
    }

    /// The words an approval card and a list say for this reach.
    pub fn words(self) -> &'static str {
        match self {
            Self::Private => {
                "only from RFC1918 networks and the tailnet address range (100.64.0.0/10) on the host HTTPS listener. Other addresses get 403"
            }
            Self::Public => {
                "publicly through the configured Cloudflare tunnel and managed DNS, or directly over HTTPS without a tunnel"
            }
            Self::Tailnet => "only through the edge's embedded Tailscale listener",
            Self::Lan => {
                "only from RFC1918 networks on the host HTTPS listener. Other addresses get 403"
            }
        }
    }
}

/// The `certificate` of a route whose name the authority checks on the edge's own port 443 (the TLS-ALPN-01 challenge),
/// for a domain whose DNS is not at Cloudflare.
pub const TLS_ALPN: &str = "tls-alpn";
/// The `certificate` every other route has: Cloudflare's DNS challenge or its tunnel, or Tailscale for `.ts.net`.
pub const CLOUDFLARE: &str = "cloudflare";

/// How often the edge may load a config that asks for a name's certificate before the request counts as failed. Caddy
/// starts a new order at each load, also of the same config, and Let's Encrypt takes five failed ones an hour for a name.
const MAX_LOADS: u8 = 4;

/// Where the certificate of a [`TLS_ALPN`] route stands. Caddy asks the authority only in `Requested` and `Issued`. In
/// the other two it serves the name with a certificate of the edge's own CA, which no browser trusts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", tag = "state")]
pub enum PortCertificate {
    /// The name does not reach this edge yet, so nothing is asked.
    Waiting,
    /// Asked for since `since` (ms), over `loads` loads of the edge's config.
    Requested { since: u64, loads: u8 },
    /// The authority gave it, and Caddy renews it by itself. No look takes this back: a look that fails says nothing
    /// about the certificate, and to serve the name with the edge's own CA again would take a working site down.
    Issued {
        /// Whether the last look did not see the certificate.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        unseen: bool,
        /// Whether the last look saw a certificate that ends in less than two weeks, so its renewal does not work.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        ending: bool,
    },
    /// Asked for at `since` (ms) and not given. Only a person's `route_add` starts over.
    Failed { since: u64 },
}

impl PortCertificate {
    pub(crate) const ISSUED: Self = Self::Issued {
        unseen: false,
        ending: false,
    };

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Requested { .. } => "requested",
            Self::Issued { .. } => "issued",
            Self::Failed { .. } => "failed",
        }
    }

    fn asks(self) -> bool {
        matches!(self, Self::Requested { .. } | Self::Issued { .. })
    }
}

/// Whether a `route_add` asks for a [`TLS_ALPN`] certificate. `None` when it does not say.
pub(crate) fn certificate_arg(args: &Value) -> Result<Option<bool>, String> {
    let own = match args.get("certificate") {
        None => return Ok(None),
        Some(value) if value == CLOUDFLARE => return Ok(Some(false)),
        Some(value) if value == TLS_ALPN => true,
        Some(_) => {
            return Err(format!("certificate: expected {CLOUDFLARE} or {TLS_ALPN}"));
        }
    };
    if args["reach"] != "public" {
        return Err(format!(
            "certificate: {TLS_ALPN} requires public reach, since the certificate authority connects to the name"
        ));
    }
    if args["adopt_unmanaged_dns"] == true {
        return Err(format!(
            "adopt_unmanaged_dns: does not go with certificate {TLS_ALPN}, whose DNS Arca does not manage"
        ));
    }
    Ok(Some(own))
}

/// One route, as the edge's record carries it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Route {
    pub hostname: String,
    /// The backend instance and its project on this node.
    pub instance: String,
    pub project: String,
    /// Stable service identity for a Firecracker workspace. Older routes default to Incus.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// The paired Firecracker workload served through the node router.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_id: Option<String>,
    /// The backend IPv4 address the edge connects to.
    pub address: Ipv4Addr,
    pub port: u16,
    pub reach: Reach,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peer_upstreams: Vec<PeerUpstream>,
    /// Present on a [`TLS_ALPN`] route only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<PortCertificate>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PeerUpstream {
    pub address: Ipv4Addr,
    pub port: u16,
}

impl PeerUpstream {
    pub(crate) fn address_ok(address: Ipv4Addr) -> bool {
        !(address.is_unspecified()
            || address.is_loopback()
            || address.is_multicast()
            || address.is_broadcast())
    }

    pub fn ok(self) -> bool {
        self.port != 0 && Self::address_ok(self.address)
    }
}

impl Route {
    /// Whether the record is one the render may write: a hostname [`hostname_ok`] takes, a port, and an instance name.
    pub fn ok(&self) -> bool {
        hostname_ok(&self.hostname)
            && self.port != 0
            && arca_incus::exec::node_ok(&self.instance)
            && project_ok(&self.project)
            && self.group.as_deref().is_none_or(group_ok)
            && self.peer_upstreams.iter().all(|peer| peer.ok())
    }

    /// The certificate the authority checks on port 443. Only a public route has one.
    pub fn port_certificate(&self) -> Option<PortCertificate> {
        self.certificate.filter(|_| self.reach == Reach::Public)
    }

    /// Whether the route is public through Cloudflare's tunnel and DNS where the node has them. A [`TLS_ALPN`] route is
    /// not: it is always served on the host's port 443, and its DNS is its owner's.
    pub fn cloudflare_public(&self) -> bool {
        self.reach == Reach::Public && self.certificate.is_none()
    }

    fn peers(&self) -> BTreeSet<PeerUpstream> {
        self.peer_upstreams
            .iter()
            .copied()
            .filter(|peer| peer.ok() && (peer.address, peer.port) != (self.address, self.port))
            .collect()
    }

    pub(crate) fn normalize_peers(&mut self) {
        self.peer_upstreams = self.peers().into_iter().collect();
    }

    pub(crate) fn targets_workspace(&self, workspace: &crate::service::ServiceConfig) -> bool {
        workspace.backend.is_some()
            && self.workspace_id.is_some()
            && self.workspace_id == workspace.id
            && self.project == workspace.project
            && self.instance == workspace.instance
    }

    /// The route as `route_list` and the verbs answer it.
    pub fn view(&self) -> Value {
        let mut view = json!({
            "hostname": self.hostname,
            "url": format!("https://{}", self.hostname),
            "instance": self.instance,
            "project": self.project,
            "address": self.address.to_string(),
            "port": self.port,
            "reach": self.reach.as_str(),
        });
        self.show_certificate(&mut view);
        view
    }

    /// Adds where a [`TLS_ALPN`] certificate stands to a view of the route.
    pub(crate) fn show_certificate(&self, view: &mut Value) {
        if let Some(certificate) = self.port_certificate() {
            view["certificate"] = json!(TLS_ALPN);
            view["certificateState"] = json!(certificate.as_str());
            match certificate {
                PortCertificate::Issued { unseen: true, .. } => {
                    view["certificateNote"] = json!(
                        "The node's last look at this certificate failed: the edge did not answer or finish the handshake, or showed a certificate this node does not trust, such as one that has run out or one of its own. The node looks again every minute, and has the edge load its config again when it shows one of its own."
                    );
                }
                PortCertificate::Issued { ending: true, .. } => {
                    view["certificateNote"] = json!(
                        "This certificate ends in less than two weeks, and Caddy should have renewed it by now. Check that the name still leads straight to this edge, with no proxy or CDN in front, and that no CAA record of the domain excludes letsencrypt.org."
                    );
                }
                _ => {}
            }
        }
    }
}

/// DNS adoption is bound to a public route for one call.
pub(crate) fn adopt_unmanaged_dns(args: &Value) -> Result<bool, String> {
    match args.get("adopt_unmanaged_dns") {
        None => Ok(false),
        Some(Value::Bool(true)) if args["reach"] != "public" => {
            Err("adopt_unmanaged_dns: requires public reach".into())
        }
        Some(Value::Bool(adopt)) => Ok(*adopt),
        Some(_) => Err("adopt_unmanaged_dns: expected a boolean".into()),
    }
}

pub const DEFAULT_TUNNEL_PORT: u16 = 8080;
pub const INGRESS_TOKEN: &str = "CLOUDFLARE_INGRESS_TOKEN";
pub const ACME_TOKEN: &str = "CLOUDFLARE_API_TOKEN";

fn default_tunnel_port() -> u16 {
    DEFAULT_TUNNEL_PORT
}

fn hex_segment(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub fn cloudflare_id_ok(value: &str) -> bool {
    hex_segment(value, 32)
}

pub fn tunnel_id_ok(value: &str) -> bool {
    let mut segments = value.split('-');
    [8, 4, 4, 4, 12]
        .into_iter()
        .all(|len| segments.next().is_some_and(|part| hex_segment(part, len)))
        && segments.next().is_none()
}

/// Non-secret settings for a dedicated, remotely managed Cloudflare tunnel.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloudflareIngress {
    pub account_id: String,
    pub tunnel_id: String,
    pub tunnel_service: String,
    #[serde(default = "default_tunnel_port")]
    pub tunnel_port: u16,
    pub node_tag: String,
}

impl CloudflareIngress {
    pub fn port_ok(port: u16) -> bool {
        !matches!(port, 0 | 80 | 443 | 2019)
    }

    pub fn ok(&self) -> bool {
        cloudflare_id_ok(&self.account_id)
            && tunnel_id_ok(&self.tunnel_id)
            && crate::service::service_name_ok(&self.tunnel_service)
            && Self::port_ok(self.tunnel_port)
            && (1..=64).contains(&self.node_tag.len())
            && self
                .node_tag
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    }

    /// The named connector's address, after the caller selects the edge's incoming service links.
    pub fn connector_address(&self, incoming: &[ServiceGrant]) -> Option<Ipv4Addr> {
        incoming
            .iter()
            .find(|grant| grant.consumer == self.tunnel_service)?
            .address
            .parse()
            .ok()
    }
}

pub(crate) fn group_ok(group: &str) -> bool {
    crate::service::service_name_ok(group)
        || group.strip_prefix("grp_").is_some_and(|id| {
            hex_segment(id, 32) && !id.bytes().any(|byte| byte.is_ascii_uppercase())
        })
}

/// A shared remotely managed tunnel with one local connector per group member.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupTunnel {
    pub group: String,
    pub account_id: String,
    pub tunnel_id: String,
    pub tunnel_service: String,
    pub tunnel_port: u16,
    pub owner: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_host: Option<String>,
}

impl GroupTunnel {
    pub fn origin_host(&self) -> &str {
        self.origin_host.as_deref().unwrap_or("arca-edge")
    }

    pub fn ok(&self) -> bool {
        group_ok(&self.group)
            && cloudflare_id_ok(&self.account_id)
            && tunnel_id_ok(&self.tunnel_id)
            && crate::service::service_name_ok(&self.tunnel_service)
            && CloudflareIngress::port_ok(self.tunnel_port)
            && (dns_label_ok(self.origin_host()) || hostname_ok(self.origin_host()))
    }

    pub fn connector_address(&self, incoming: &[ServiceGrant]) -> Option<Ipv4Addr> {
        incoming
            .iter()
            .find(|grant| grant.consumer == self.tunnel_service && grant.port == self.tunnel_port)?
            .address
            .parse()
            .ok()
            .filter(|address| PeerUpstream::address_ok(*address))
    }
}

/// The non-secret configuration of the edge's embedded Tailscale node.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TailnetEdge {
    pub node_name: String,
}

impl TailnetEdge {
    pub fn new(node_name: &str) -> Option<Self> {
        dns_label_ok(node_name).then(|| Self {
            node_name: node_name.into(),
        })
    }

    /// These global option names are reserved by caddy-tailscale's Caddyfile parser.
    pub(crate) fn binding(&self) -> std::borrow::Cow<'_, str> {
        match self.node_name.as_str() {
            name @ ("ephemeral" | "tags" | "webui") => format!("arca-{name}-").into(),
            name => name.into(),
        }
    }
}

/// The edge's routes and its optional Cloudflare tunnel and embedded Tailscale node.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EdgeRecord {
    #[serde(default)]
    pub routes: Vec<Route>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailnet: Option<TailnetEdge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloudflare: Option<CloudflareIngress>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_tunnels: Vec<GroupTunnel>,
    /// DNS removals survive partial failures and a restart after the local route is gone.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub cloudflare_removals: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub group_cloudflare_removals: BTreeMap<String, BTreeSet<String>>,
}

impl EdgeRecord {
    pub fn valid_group_tunnels(&self) -> impl Iterator<Item = &GroupTunnel> {
        self.group_tunnels.iter().filter(|tunnel| {
            tunnel.ok()
                && !self.cloudflare.as_ref().is_some_and(|node| {
                    tunnel.tunnel_port == node.tunnel_port
                        || tunnel.tunnel_service == node.tunnel_service
                        || tunnel.tunnel_id.eq_ignore_ascii_case(&node.tunnel_id)
                })
                && !self.group_tunnels.iter().any(|other| {
                    !std::ptr::eq(other, *tunnel)
                        && (tunnel.tunnel_port == other.tunnel_port
                            || tunnel.group == other.group
                            || tunnel.tunnel_service == other.tunnel_service
                            || tunnel.tunnel_id.eq_ignore_ascii_case(&other.tunnel_id))
                })
        })
    }

    pub(crate) fn invalid_group_tunnel(&self, route: &Route) -> bool {
        self.group_tunnels
            .iter()
            .any(|tunnel| route.group.as_deref() == Some(tunnel.group.as_str()))
            && self.group_tunnel(route).is_none()
    }

    pub(crate) fn group_tunnel(&self, route: &Route) -> Option<&GroupTunnel> {
        let group = route.group.as_deref()?;
        self.valid_group_tunnels()
            .find(|tunnel| tunnel.group == group)
    }

    /// Whether the edge gets the route's certificate by Cloudflare's DNS challenge. A tunnel's site is plain HTTP.
    pub(crate) fn by_dns(&self, route: &Route) -> bool {
        match route.reach {
            Reach::Private | Reach::Lan => true,
            Reach::Tailnet => !route.hostname.ends_with(".ts.net"),
            Reach::Public => {
                route.certificate.is_none()
                    && self.group_tunnel(route).is_none()
                    && !self.cloudflare.as_ref().is_some_and(CloudflareIngress::ok)
            }
        }
    }

    /// The configured node, if its name can safely be used as a Caddyfile token.
    pub fn tailnet(&self) -> Option<&TailnetEdge> {
        self.tailnet
            .as_ref()
            .filter(|node| dns_label_ok(&node.node_name))
    }

    /// Puts `route` in place of one of the same hostname, keeping the list sorted.
    pub fn put(&mut self, mut route: Route) {
        if route.peer_upstreams.iter().all(|peer| peer.ok()) {
            route.normalize_peers();
        }
        self.routes.retain(|held| held.hostname != route.hostname);
        self.routes.push(route);
        self.routes.sort_by(|a, b| a.hostname.cmp(&b.hostname));
    }

    /// Counts one more load of the edge's config against every certificate still asked for, and ends the requests that
    /// have had [`MAX_LOADS`]. `issued` says of a name whether its certificate is there by now, or `None` when the edge
    /// did not say: such a request goes on, since its certificate may be there. Without the count, each change of
    /// another route would be one more failed order for a name the authority cannot check.
    pub(crate) fn count_load(&mut self, issued: impl Fn(&str) -> Option<bool>) {
        for route in &mut self.routes {
            if let Some(PortCertificate::Requested { since, loads }) = route.certificate {
                route.certificate = Some(match issued(&route.hostname) {
                    Some(true) => PortCertificate::ISSUED,
                    Some(false) if loads >= MAX_LOADS => PortCertificate::Failed { since },
                    _ => PortCertificate::Requested {
                        since,
                        loads: loads.saturating_add(1),
                    },
                });
            }
        }
    }

    /// Takes back what was counted for a load that did not happen. `uncounted` is this record before
    /// [`Self::count_load`]. A name that was not asked for in an earlier load waits again.
    pub(crate) fn uncount_load(&mut self, uncounted: &Self) {
        for route in &mut self.routes {
            if matches!(route.certificate, Some(PortCertificate::Issued { .. })) {
                continue;
            }
            if let Some(before) = uncounted.find(&route.hostname) {
                route.certificate = match before.certificate {
                    Some(PortCertificate::Requested { loads: 0, .. }) => {
                        Some(PortCertificate::Waiting)
                    }
                    held => held,
                };
            }
        }
    }

    /// Takes the route of `hostname` out; the route it held, if any.
    pub fn remove(&mut self, hostname: &str) -> Option<Route> {
        let at = self
            .routes
            .iter()
            .position(|held| held.hostname == hostname)?;
        Some(self.routes.remove(at))
    }

    pub(crate) fn workspace_ports(
        &self,
        workspace: &crate::service::ServiceConfig,
    ) -> BTreeSet<u16> {
        let Ok(address) = workspace.ipv4.parse::<Ipv4Addr>() else {
            return BTreeSet::new();
        };
        self.routes
            .iter()
            .filter(|route| {
                route.targets_workspace(workspace)
                    && address == route.address
                    && Some(route.port) != workspace.droidd_port
                    && route.ok()
            })
            .map(|route| route.port)
            .collect()
    }

    pub fn find(&self, hostname: &str) -> Option<&Route> {
        self.routes.iter().find(|held| held.hostname == hostname)
    }
}

/// Whether `name` is a hostname a route may have: lowercase, at least two labels, each label 1 to 63 of `a-z`, `0-9`
/// and `-`, not starting or ending with `-`, 253 characters at most, and no wildcard. Nothing else can reach the
/// Caddyfile, so nothing else is let in.
pub fn hostname_ok(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = name.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|label| dns_label_ok(label))
        && labels
            .last()
            .is_some_and(|tld| tld.bytes().any(|b| b.is_ascii_lowercase()))
}

pub(crate) fn dns_label_ok(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// Whether Caddy can read every `xn--` label of `name`. It refuses a whole config over one it cannot.
pub(crate) fn punycode_ok(name: &str) -> bool {
    name.split('.')
        .filter_map(|label| label.strip_prefix("xn--"))
        .all(|label| idna::punycode::decode(label).is_some())
}

/// Whether `project` is an Incus project name a route may name: 1 to 63 of letters, digits, `-` and `_`.
pub fn project_ok(project: &str) -> bool {
    (1..=63).contains(&project.len())
        && project
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// The first IPv4 address of an instance's NIC as Incus's full instance reading gives it: the address of the first NIC
/// (by device name) with a fixed `ipv4.address`, else the first global IPv4 address the running instance holds on one
/// of its own Incus NICs. A NIC is found in `state.network` by its MAC address (`volatile.<nic>.hwaddr`, or the
/// device's own `hwaddr`), so a bridge the instance runs inside itself (docker, k8s) is never taken for it. This works
/// for a VM too, whose interfaces have the guest's names.
pub fn instance_address(full: &Value) -> Option<Ipv4Addr> {
    for devices in [&full["expanded_devices"], &full["devices"]] {
        let mut fixed: Vec<(&String, Ipv4Addr)> = devices
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(_, device)| device["type"] == "nic")
            .filter_map(|(name, device)| {
                device["ipv4.address"]
                    .as_str()
                    .and_then(|text| text.parse::<Ipv4Addr>().ok())
                    .map(|address| (name, address))
            })
            .collect();
        fixed.sort_by(|a, b| a.0.cmp(b.0));
        if let Some((_, address)) = fixed.first() {
            return Some(*address);
        }
    }
    let devices = full["expanded_devices"]
        .as_object()
        .filter(|devices| !devices.is_empty())
        .or_else(|| full["devices"].as_object())?;
    let mut nics: Vec<(&String, String)> = devices
        .iter()
        .filter(|(_, device)| device["type"] == "nic")
        .filter_map(|(name, device)| {
            full["config"][format!("volatile.{name}.hwaddr")]
                .as_str()
                .or_else(|| device["hwaddr"].as_str())
                .map(|mac| (name, mac.to_ascii_lowercase()))
        })
        .collect();
    nics.sort_by(|a, b| a.0.cmp(b.0));
    let network = full["state"]["network"].as_object()?;
    nics.into_iter().find_map(|(_, mac)| {
        let (_, interface) = network.iter().find(|(_, interface)| {
            interface["hwaddr"]
                .as_str()
                .is_some_and(|hwaddr| hwaddr.eq_ignore_ascii_case(&mac))
        })?;
        interface["addresses"]
            .as_array()?
            .iter()
            .filter(|address| address["family"] == "inet" && address["scope"] == "global")
            .find_map(|address| address["address"].as_str()?.parse::<Ipv4Addr>().ok())
    })
}

/// The HTTPS links whose consumers can send the PROXY header. An internal tunnel HTTP link gives no such permission.
pub fn linked(incoming: &[ServiceGrant]) -> Vec<Ipv4Addr> {
    incoming
        .iter()
        .filter(|grant| grant.port == 443)
        .filter_map(|grant| grant.address.parse().ok())
        .collect()
}

/// The addresses and ports the edge's NIC must open for its routes: each route's target, once. An address inside the
/// service /24 is a neighbour the edge reaches through a link, and the rules leave it out themselves.
pub fn destinations(record: &EdgeRecord) -> Vec<Destination> {
    let mut out: Vec<Destination> = record
        .routes
        .iter()
        .flat_map(|route| {
            let local = Destination {
                address: route.address,
                port: route.port,
            };
            std::iter::once(local).chain(route.peers().into_iter().map(|peer| Destination {
                address: peer.address,
                port: peer.port,
            }))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The whole Caddyfile of an edge whose record is `record`: the global options, then one site per route in hostname
/// order. The same routes always render the same bytes.
///
/// - Certificates come from Tailscale for tailnet routes under `.ts.net`, for a [`TLS_ALPN`] route by the challenge on
///   port 443 once Arca saw the name reach this edge (until then from the edge's own CA), and via Cloudflare DNS
///   challenge otherwise. With a [`TLS_ALPN`] route in the file each other site names the DNS challenge itself: Caddy
///   puts the global `acme_dns` on every issuer, also on one that must not have it.
/// - The edge is reached through an Incus proxy device that sends the PROXY protocol header, so Caddy reads the
///   client's own address from it; only the device's loopback connection may send one, and each service `linked` to the
///   edge (`service_connect` to it: a connector such as a tailnet node sends one too), by its own address, each once
///   in order. A source the list allows that sends no header is served as it is, from its own address.
/// - Both listeners use HTTP/1.1 and HTTP/2. The tailnet listener has no PROXY wrapper.
/// - LAN routes allow only RFC1918 addresses. Private routes also allow the Tailscale address range.
/// - Public routes use a dedicated HTTP listener restricted to the named connector when a tunnel is configured.
/// - Every site streams its answers unbuffered (`flush_interval -1`), for server-sent events and LLM completions.
pub fn caddyfile(record: &EdgeRecord, linked: &[Ipv4Addr]) -> String {
    render(record, linked, None, &[], true)
}

/// `dns_token` is false when the edge is known to have no Cloudflare token. Caddy refuses a config that names the DNS
/// challenge without one, so the file then names it only when a route needs it.
pub fn service_caddyfile(
    record: &EdgeRecord,
    incoming: &[ServiceGrant],
    edge: &str,
    dns_token: bool,
) -> String {
    render(
        record,
        &linked(incoming),
        edge.parse().ok(),
        incoming,
        dns_token,
    )
}

fn render(
    record: &EdgeRecord,
    linked: &[Ipv4Addr],
    edge: Option<Ipv4Addr>,
    incoming: &[ServiceGrant],
    dns_token: bool,
) -> String {
    let tailnet = record.tailnet();
    let mut routes: Vec<&Route> = record
        .routes
        .iter()
        .filter(|route| {
            route.ok()
                // One recorded by an earlier Arca, which did not refuse it.
                && punycode_ok(&route.hostname)
                && (route.certificate.is_none() || route.reach == Reach::Public)
                && (route.reach != Reach::Tailnet || tailnet.is_some())
                && (route.reach != Reach::Public || !record.invalid_group_tunnel(route))
        })
        .collect();
    routes.sort_by(|a, b| a.hostname.cmp(&b.hostname));
    routes.dedup_by(|a, b| a.hostname == b.hostname);
    let node_tunnel = record.cloudflare.as_ref().filter(|config| config.ok());
    let node_listener =
        node_tunnel.map(|node| (node.tunnel_port, node.connector_address(incoming)));
    let needs_health_listener = !routes.is_empty()
        && !routes.iter().any(|route| match route.reach {
            Reach::Private | Reach::Lan => true,
            Reach::Public => {
                route.certificate.is_some()
                    || (record.group_tunnel(route).is_none() && node_tunnel.is_none())
            }
            Reach::Tailnet => false,
        });
    let own = routes.iter().any(|route| route.certificate.is_some());
    let mut out = String::new();
    out.push_str("# Written by Arca from this node's routes (route_add, route_remove). Each change replaces the whole file.\n");
    out.push_str("{\n");
    out.push_str("\tadmin localhost:2019\n");
    if own {
        // The edge's own CA is for the names that wait. Its root stays out of the container's trust store.
        out.push_str("\tskip_install_trust\n");
    } else if dns_token || routes.iter().any(|route| record.by_dns(route)) {
        out.push_str("\tacme_dns cloudflare {env.CLOUDFLARE_API_TOKEN}\n");
    }
    if tailnet.is_some() {
        out.push_str("\tauto_https disable_redirects\n");
    }
    out.push_str("\tservers :443 {\n");
    out.push_str("\t\tlistener_wrappers {\n");
    out.push_str("\t\t\tproxy_protocol {\n");
    out.push_str("\t\t\t\ttimeout 5s\n");
    out.push_str("\t\t\t\tallow 127.0.0.1/32\n");
    let mut linked = linked.to_vec();
    linked.sort();
    linked.dedup();
    for address in linked {
        out.push_str(&format!("\t\t\t\tallow {address}/32\n"));
    }
    out.push_str("\t\t\t}\n");
    out.push_str("\t\t\ttls\n");
    out.push_str("\t\t}\n");
    out.push_str("\t\tprotocols h1 h2\n");
    out.push_str("\t}\n");
    let binding = tailnet.map(TailnetEdge::binding);
    if let Some((node, binding)) = tailnet.zip(binding.as_deref()) {
        // Starting HTTP/3 on this listener would wait for the Tailscale node to come up.
        writeln!(
            out,
            "\tservers tailscale/{binding}:443 {{\n\t\tprotocols h1 h2\n\t}}"
        )
        .expect("writing to a String");
        // caddy-tailscale reads TS_AUTHKEY from the environment when auth_key is omitted.
        writeln!(out, "\ttailscale {{\n\t\t{binding} {{").expect("writing to a String");
        if binding != node.node_name {
            writeln!(out, "\t\t\thostname {}", node.node_name).expect("writing to a String");
        }
        out.push_str("\t\t\tstate_dir /data/tsnet\n\t\t}\n\t}\n");
    }
    out.push_str("}\n");
    // The shipped edge's update health check connects to the host port even with only tunnel or tailnet routes.
    if needs_health_listener {
        out.push_str("\nhttps://:443 {\n\trespond 404\n}\n");
    }
    for route in routes {
        out.push('\n');
        out.push_str(&format!(
            "# {} -> {} ({}) port {}, {}\n",
            route.hostname,
            route.instance,
            route.project,
            route.port,
            route.reach.as_str()
        ));
        let group = record.group_tunnel(route);
        let tunnel = group
            .map(|group| (group.tunnel_port, group.connector_address(incoming)))
            .or(node_listener);
        if route.cloudflare_public()
            && let Some((port, connector)) = tunnel
        {
            tunnel_proxy(&mut out, route, port, edge, connector);
            // The old node CNAME can remain live until Cloudflare accepts the group DNS update.
            if group.is_some_and(|group| group.owner)
                && let Some((port, Some(connector))) = node_listener
            {
                out.push('\n');
                tunnel_proxy(&mut out, route, port, edge, Some(connector));
            }
            continue;
        }
        writeln!(out, "{} {{", route.hostname).expect("writing to a String");
        match route.certificate {
            Some(certificate) if certificate.asks() => out
                .push_str("\ttls {\n\t\tissuer acme {\n\t\t\tdisable_http_challenge\n\t\t}\n\t}\n"),
            Some(_) => out.push_str("\ttls internal\n"),
            None if own && record.by_dns(route) => {
                out.push_str("\ttls {\n\t\tdns cloudflare {env.CLOUDFLARE_API_TOKEN}\n\t}\n")
            }
            None => {}
        }
        let ranges: &[_] = match route.reach {
            Reach::Private => &PRIVATE_RANGES,
            Reach::Lan => &LAN_RANGES,
            Reach::Public | Reach::Tailnet => &[],
        };
        if !ranges.is_empty() {
            writeln!(out, "\t@outside not remote_ip {}", ranges.join(" "))
                .expect("writing to a String");
            if route.peers().is_empty() {
                out.push_str("\trespond @outside 403\n");
            }
        }
        if route.reach == Reach::Tailnet
            && let Some(binding) = &binding
        {
            writeln!(out, "\tbind tailscale/{binding}").expect("writing to a String");
            if route.hostname.ends_with(".ts.net") {
                out.push_str("\ttls {\n\t\tget_certificate tailscale\n\t}\n");
            }
        }
        let guard = (!ranges.is_empty() && !route.peers().is_empty()).then_some("@outside");
        proxy(&mut out, route, guard);
        out.push_str("}\n");
    }
    out
}

fn tunnel_proxy(
    out: &mut String,
    route: &Route,
    port: u16,
    edge: Option<Ipv4Addr>,
    connector: Option<Ipv4Addr>,
) {
    writeln!(out, "http://{}:{port} {{", route.hostname).expect("writing to a String");
    if let Some(edge) = edge {
        writeln!(out, "\tbind {edge}").expect("writing to a String");
    }
    if let Some((_, address)) = edge.zip(connector) {
        writeln!(out, "\t@not_tunnel not remote_ip {address}/32").expect("writing to a String");
        proxy(out, route, Some("@not_tunnel"));
    } else {
        out.push_str("\trespond 403\n\theader -Server\n");
    }
    out.push_str("}\n");
}

fn proxy(out: &mut String, route: &Route, guard: Option<&str>) {
    let peers = route.peers();
    if !peers.is_empty() {
        mesh_proxy(out, route, peers, guard);
        return;
    }
    if let Some(guard) = guard {
        writeln!(out, "\trespond {guard} 403").expect("writing to a String");
    }
    out.push_str(&format!(
        "\treverse_proxy {}:{} {{\n",
        route.address, route.port
    ));
    if route.workload_id.is_some() {
        // Tunnel origins also use HTTP. The public URL Caddy advertises is HTTPS.
        out.push_str("\t\theader_up Host {hostport}\n\t\theader_up X-Forwarded-Proto https\n");
    }
    out.push_str("\t\tflush_interval -1\n\t}\n\theader -Server\n");
}

fn mesh_proxy(out: &mut String, route: &Route, peers: BTreeSet<PeerUpstream>, guard: Option<&str>) {
    let local = format!("{}:{}", route.address, route.port);
    out.push_str("\t@from_mesh_peer header X-Arca-Mesh-Hop 1\n");
    let indent = if let Some(guard) = guard {
        // A route block preserves the access check before Caddy's handle directives.
        writeln!(out, "\troute {{\n\t\trespond {guard} 403").expect("writing to a String");
        "\t\t"
    } else {
        "\t"
    };
    write!(
        out,
        "{indent}handle @from_mesh_peer {{\n{indent}\treverse_proxy {local} {{\n\
         {indent}\t\tflush_interval -1\n{indent}\t}}\n{indent}}}\n\
         {indent}handle {{\n{indent}\treverse_proxy {local}",
    )
    .expect("writing to a String");
    for peer in peers {
        write!(out, " {}:{}", peer.address, peer.port).expect("writing to a String");
    }
    write!(
        out,
        " {{\n{indent}\t\tlb_policy first\n{indent}\t\tlb_try_duration 3s\n\
         {indent}\t\tlb_try_interval 100ms\n{indent}\t\tfail_duration 3s\n\
         {indent}\t\ttransport http {{\n{indent}\t\t\tdial_timeout 500ms\n{indent}\t\t}}\n\
         {indent}\t\theader_up X-Arca-Mesh-Hop 1\n{indent}\t\tflush_interval -1\n\
         {indent}\t}}\n{indent}}}\n",
    )
    .expect("writing to a String");
    if guard.is_some() {
        out.push_str("\t}\n");
    }
    out.push_str("\theader -Server\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(hostname: &str, reach: Reach) -> Route {
        Route {
            hostname: hostname.into(),
            instance: "app".into(),
            project: "default".into(),
            workspace_id: None,
            workload_id: None,
            group: None,
            peer_upstreams: Vec::new(),
            certificate: None,
            address: Ipv4Addr::new(192, 0, 2, 10),
            port: 8080,
            reach,
        }
    }

    fn group_tunnel() -> GroupTunnel {
        GroupTunnel {
            group: "web".into(),
            account_id: "a".repeat(32),
            tunnel_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
            tunnel_service: "group-tunnel".into(),
            tunnel_port: 9080,
            owner: false,
            origin_host: None,
        }
    }

    #[test]
    fn group_tunnel_uses_its_own_listener_and_grant() {
        let mut public = route("app.example.com", Reach::Public);
        public.group = Some("web".into());
        let mut record = EdgeRecord {
            routes: vec![public],
            group_tunnels: vec![group_tunnel()],
            ..Default::default()
        };
        let grant = ServiceGrant {
            consumer: "group-tunnel".into(),
            address: "192.0.2.15".into(),
            port: 9080,
            uuid: String::new(),
            provider_uuid: String::new(),
        };
        let text = service_caddyfile(&record, std::slice::from_ref(&grant), "192.0.2.20", true);
        assert!(text.contains(
            "https://:443 {
	respond 404
}"
        ));
        assert!(text.contains(
            "http://app.example.com:9080 {
	bind 192.0.2.20
	@not_tunnel not remote_ip 192.0.2.15/32
	respond @not_tunnel 403
"
        ));
        let missing = service_caddyfile(
            &record,
            &[ServiceGrant {
                port: 8080,
                ..grant
            }],
            "192.0.2.20",
            true,
        );
        assert!(missing.contains(
            "http://app.example.com:9080 {
	bind 192.0.2.20
	respond 403"
        ));
        assert!(!missing.contains("reverse_proxy"));
        record.group_tunnels[0].tunnel_port = 443;
        assert!(!service_caddyfile(&record, &[], "192.0.2.20", true).contains("app.example.com"));
    }

    #[test]
    fn group_owner_can_serve_a_migrating_hostname_through_its_node_connector() {
        let mut public = route("app.example.com", Reach::Public);
        public.group = Some("web".into());
        let mut group = group_tunnel();
        group.owner = true;
        let node = CloudflareIngress {
            account_id: "a".repeat(32),
            tunnel_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
            tunnel_service: "node-tunnel".into(),
            tunnel_port: 8080,
            node_tag: "node".into(),
        };
        let grants = [
            ServiceGrant {
                consumer: group.tunnel_service.clone(),
                address: "192.0.2.15".into(),
                port: group.tunnel_port,
                uuid: String::new(),
                provider_uuid: String::new(),
            },
            ServiceGrant {
                consumer: node.tunnel_service.clone(),
                address: "192.0.2.16".into(),
                port: node.tunnel_port,
                uuid: String::new(),
                provider_uuid: String::new(),
            },
        ];
        let mut record = EdgeRecord {
            routes: vec![public],
            group_tunnels: vec![group],
            cloudflare: Some(node),
            ..Default::default()
        };
        let text = service_caddyfile(&record, &grants, "192.0.2.20", true);
        for (port, address) in [(9080, "192.0.2.15"), (8080, "192.0.2.16")] {
            assert!(text.contains(&format!(
                "http://app.example.com:{port} {{\n\tbind 192.0.2.20\n\t@not_tunnel not remote_ip {address}/32\n\trespond @not_tunnel 403\n\treverse_proxy"
            )));
        }
        let unlinked = service_caddyfile(&record, &grants[..1], "192.0.2.20", true);
        assert!(!unlinked.contains("app.example.com:8080"));
        record.group_tunnels[0].owner = false;
        let replica = service_caddyfile(&record, &grants, "192.0.2.20", true);
        assert!(!replica.contains("app.example.com:8080"));
    }

    #[test]
    fn mesh_retries_local_first_without_forwarding_a_hop_twice() {
        let mut app = route("app.example.com", Reach::Lan);
        let peer = |address: &str| PeerUpstream {
            address: address.parse().unwrap(),
            port: app.port,
        };
        app.peer_upstreams = vec![
            peer("192.0.2.22"),
            peer("192.0.2.11"),
            peer("192.0.2.22"),
            PeerUpstream {
                address: app.address,
                port: app.port,
            },
        ];
        let mut record = EdgeRecord::default();
        record.put(app);
        let text = caddyfile(&record, &[]);
        assert!(text.contains("@from_mesh_peer header X-Arca-Mesh-Hop 1"));
        assert!(text.contains(
            "route {
		respond @outside 403
		handle @from_mesh_peer {
			reverse_proxy 192.0.2.10:8080 {"
        ));
        assert!(text.contains("reverse_proxy 192.0.2.10:8080 192.0.2.11:8080 192.0.2.22:8080 {"));
        for directive in [
            "lb_policy first",
            "lb_try_duration 3s",
            "lb_try_interval 100ms",
            "header_up X-Arca-Mesh-Hop 1",
            "header -Server",
        ] {
            assert!(text.contains(directive), "{directive}");
        }
        assert_eq!(record.routes[0].peer_upstreams.len(), 2);
        assert_eq!(
            destinations(&record),
            [10, 11, 22].map(|host| Destination {
                address: Ipv4Addr::new(192, 0, 2, host),
                port: 8080,
            })
        );
    }

    #[test]
    fn empty_group_and_peer_settings_preserve_legacy_wire_and_render_bytes() {
        let legacy = json!({"routes":[{"hostname":"app.example.com","instance":"app","project":"default",
            "address":"192.0.2.10","port":8080,"reach":"public"}]});
        let record: EdgeRecord = serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!(serde_json::to_value(&record).unwrap(), legacy);
        assert_eq!(
            caddyfile(&record, &[]),
            format!(
                "{GLOBAL}\n# app.example.com -> app (default) port 8080, public\napp.example.com {{\n\treverse_proxy 192.0.2.10:8080 {{\n\t\tflush_interval -1\n\t}}\n\theader -Server\n}}\n"
            )
        );
    }

    #[test]
    fn group_listener_collisions_and_invalid_peer_endpoints_are_rejected() {
        let mut tunnel = group_tunnel();
        for port in [0, 80, 443, 2019] {
            tunnel.tunnel_port = port;
            assert!(!tunnel.ok());
        }
        tunnel.tunnel_port = 9080;
        let mut record = EdgeRecord {
            group_tunnels: vec![tunnel.clone()],
            ..Default::default()
        };
        record.cloudflare = Some(CloudflareIngress {
            account_id: tunnel.account_id.clone(),
            tunnel_id: "12345678-89ab-cdef-0123-456789abcdef".into(),
            tunnel_service: "node-tunnel".into(),
            tunnel_port: 9080,
            node_tag: "node".into(),
        });
        assert_eq!(record.valid_group_tunnels().count(), 0);
        record.cloudflare = None;
        record.group_tunnels.push(GroupTunnel {
            group: "other".into(),
            tunnel_service: "other-tunnel".into(),
            tunnel_id: "12345678-89ab-cdef-0123-456789abcdef".into(),
            ..tunnel
        });
        assert_eq!(record.valid_group_tunnels().count(), 0);
        for (address, port) in [
            ("0.0.0.0", 8080),
            ("127.0.0.1", 8080),
            ("224.0.0.1", 8080),
            ("255.255.255.255", 8080),
            ("192.0.2.22", 0),
        ] {
            let mut app = route("app.example.com", Reach::Public);
            app.peer_upstreams = vec![PeerUpstream {
                address: address.parse().unwrap(),
                port,
            }];
            assert!(!app.ok(), "{address}:{port}");
            let record = EdgeRecord {
                routes: vec![app],
                ..Default::default()
            };
            assert_eq!(destinations(&record).len(), 1);
        }
    }

    #[test]
    fn a_hostname_is_lowercase_labels_and_nothing_that_could_write_a_line() {
        for good in [
            "llm.example.com",
            "a.b",
            "x-1.example.com",
            "1a.example.org",
        ] {
            assert!(hostname_ok(good), "{good}");
        }
        for bad in [
            "",
            "example",
            "LLM.example.com",
            "*.example.com",
            "-a.example.com",
            "a-.example.com",
            "a..example.com",
            "a.example.com.",
            "a.example.com {",
            "a.example.com\nrespond 200",
            "a b.example.com",
            "a.123",
        ] {
            assert!(!hostname_ok(bad), "{bad:?}");
        }
        assert!(!hostname_ok(&format!("{}.com", "a".repeat(64))));
    }

    #[test]
    fn the_render_is_the_same_bytes_for_the_same_routes_in_any_order() {
        let mut one = EdgeRecord::default();
        one.put(route("b.example.com", Reach::Private));
        one.put(route("a.example.com", Reach::Public));
        let mut two = EdgeRecord::default();
        two.put(route("a.example.com", Reach::Public));
        two.put(route("b.example.com", Reach::Private));
        assert_eq!(caddyfile(&one, &[]), caddyfile(&two, &[]));
        let text = caddyfile(&one, &[]);
        assert!(text.find("a.example.com {").unwrap() < text.find("b.example.com {").unwrap());
    }

    #[test]
    fn a_private_site_answers_403_outside_the_private_ranges_and_a_public_one_has_no_filter() {
        let mut record = EdgeRecord::default();
        record.put(route("private.example.com", Reach::Private));
        record.put(route("public.example.com", Reach::Public));
        let text = caddyfile(&record, &[]);
        let private = &text[text.find("private.example.com {").unwrap()..];
        let private = &private[..private.find("\n}\n").unwrap()];
        assert!(private.contains(
            "@outside not remote_ip 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10\n"
        ));
        assert!(private.contains("respond @outside 403"));
        assert!(private.contains("reverse_proxy 192.0.2.10:8080"));
        assert!(private.contains("flush_interval -1"));
        let public = &text[text.find("public.example.com {").unwrap()..];
        let public = &public[..public.find("\n}\n").unwrap()];
        assert!(!public.contains("remote_ip"));
        assert!(public.contains("reverse_proxy 192.0.2.10:8080"));
    }

    #[test]
    fn each_reach_keeps_its_exact_https_allow_list_and_legacy_private_round_trips() {
        let legacy: EdgeRecord = serde_json::from_value(json!({
            "routes": [{
                "hostname":"app.example.com", "instance":"app", "project":"default",
                "address":"192.0.2.10", "port":8080, "reach":"private"
            }]
        }))
        .unwrap();
        assert_eq!(legacy.routes[0].reach, Reach::Private);
        let saved = serde_json::to_value(&legacy).unwrap();
        assert_eq!(saved["routes"][0]["reach"], "private");
        assert!(saved.get("cloudflare").is_none());

        for (reach, ranges) in [
            (Reach::Lan, Some("10.0.0.0/8 172.16.0.0/12 192.168.0.0/16")),
            (
                Reach::Private,
                Some("10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10"),
            ),
            (Reach::Public, None),
            (Reach::Tailnet, None),
        ] {
            let record = EdgeRecord {
                routes: vec![route("app.example.com", reach)],
                tailnet: TailnetEdge::new("edge"),
                ..EdgeRecord::default()
            };
            let rendered = caddyfile(&record, &[]);
            let site = rendered.split_once("\napp.example.com {\n").unwrap().1;
            let filters: Vec<_> = site
                .lines()
                .filter_map(|line| line.strip_prefix("\t@outside not remote_ip "))
                .collect();
            assert_eq!(filters.as_slice(), ranges.as_slice());
            assert_eq!(site.contains("respond @outside 403"), ranges.is_some());
            assert_eq!(Reach::parse(reach.as_str()), Some(reach));
        }
    }

    #[test]
    fn cloudflare_tailnet_and_lan_routes_share_one_edge_and_use_their_own_listeners() {
        let health_site = "\nhttps://:443 {\n\trespond 404\n}";
        let mut record = EdgeRecord {
            cloudflare: Some(CloudflareIngress {
                account_id: "a".repeat(32),
                tunnel_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
                tunnel_service: "tunnel".into(),
                tunnel_port: DEFAULT_TUNNEL_PORT,
                node_tag: "node".into(),
            }),
            tailnet: TailnetEdge::new("edge"),
            ..EdgeRecord::default()
        };
        record.put(route("public.example.com", Reach::Public));
        record.put(route("lan.example.com", Reach::Lan));
        record.put(route("edge.example.ts.net", Reach::Tailnet));
        record.put(route("tail.example.com", Reach::Tailnet));
        let grant = |consumer: &str, address: &str| ServiceGrant {
            consumer: consumer.into(),
            address: address.into(),
            port: 443,
            uuid: String::new(),
            provider_uuid: String::new(),
        };
        let grants = [grant("tunnel", "192.0.2.30"), grant("peer", "192.0.2.31")];
        let text = service_caddyfile(&record, &grants, "192.0.2.20", true);
        assert!(!text.contains(health_site));
        assert!(text.contains("servers :443 {\n\t\tlistener_wrappers {"));
        assert!(text.contains("servers tailscale/edge:443 {\n\t\tprotocols h1 h2\n"));
        assert!(text.contains("tailscale {\n\t\tedge {\n\t\t\tstate_dir /data/tsnet"));
        assert!(text.contains(
            "lan.example.com {\n\t@outside not remote_ip 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16\n"
        ));
        assert!(text.contains(
            "edge.example.ts.net {\n\tbind tailscale/edge\n\ttls {\n\t\tget_certificate tailscale"
        ));
        assert!(text.contains("tail.example.com {\n\tbind tailscale/edge\n\treverse_proxy"));
        assert!(!text.contains("http://lan.example.com"));
        assert!(!text.contains("http://edge.example.ts.net"));
        assert!(!text.contains("http://tail.example.com"));
        assert!(!text.contains("\npublic.example.com {"));
        let tunnel = text
            .split_once("http://public.example.com:8080 {\n")
            .unwrap()
            .1
            .split_once("\n}\n")
            .unwrap()
            .0;
        assert!(tunnel.contains("bind 192.0.2.20"));
        assert!(tunnel.contains("@not_tunnel not remote_ip 192.0.2.30/32"));
        assert!(!tunnel.contains("192.0.2.31"));
        assert!(tunnel.contains("respond @not_tunnel 403"));
        assert!(tunnel.contains("reverse_proxy 192.0.2.10:8080"));
        assert!(tunnel.contains("flush_interval -1"));
        assert!(tunnel.contains("header -Server"));
        assert_eq!(
            text,
            service_caddyfile(
                &record,
                &[grants[1].clone(), grants[0].clone()],
                "192.0.2.20",
                true
            )
        );
        let blocked = service_caddyfile(&record, &grants[1..], "192.0.2.20", true);
        let tunnel = blocked
            .split_once("http://public.example.com:8080 {\n")
            .unwrap()
            .1
            .split_once("\n}\n")
            .unwrap()
            .0;
        assert!(tunnel.contains("respond 403"));
        assert!(!tunnel.contains("reverse_proxy"));

        record.remove("lan.example.com");
        let tunnel_and_tailnet = service_caddyfile(&record, &grants, "192.0.2.20", true);
        assert!(tunnel_and_tailnet.contains(health_site));
        assert!(!tunnel_and_tailnet.contains("\npublic.example.com {"));

        record.remove("edge.example.ts.net");
        record.remove("tail.example.com");
        record.tailnet = None;
        let tunnel_only = service_caddyfile(&record, &grants, "192.0.2.20", true);
        assert!(tunnel_only.contains(health_site));
        assert!(tunnel_only.contains("\nhttp://public.example.com:8080 {"));

        record.put(route("private.example.com", Reach::Private));
        let tunnel_and_private = service_caddyfile(&record, &grants, "192.0.2.20", true);
        assert!(!tunnel_and_private.contains(health_site));
        assert!(tunnel_and_private.contains("\nprivate.example.com {"));
    }

    #[test]
    fn the_global_options_read_the_client_address_from_the_proxy_header_and_use_the_dns_challenge()
    {
        let text = caddyfile(&EdgeRecord::default(), &[]);
        assert!(text.contains("acme_dns cloudflare {env.CLOUDFLARE_API_TOKEN}"));
        assert!(text.contains("proxy_protocol {"));
        assert!(text.contains("allow 127.0.0.1/32"));
        assert!(text.contains("protocols h1 h2"));
        // With no route there is no site at all.
        assert!(!text.contains("reverse_proxy"));
    }

    /// The global options of an edge with no embedded Tailscale node and no linked services.
    const GLOBAL: &str = "# Written by Arca from this node's routes (route_add, route_remove). Each change replaces the whole file.\n{\n\tadmin localhost:2019\n\tacme_dns cloudflare {env.CLOUDFLARE_API_TOKEN}\n\tservers :443 {\n\t\tlistener_wrappers {\n\t\t\tproxy_protocol {\n\t\t\t\ttimeout 5s\n\t\t\t\tallow 127.0.0.1/32\n\t\t\t}\n\t\t\ttls\n\t\t}\n\t\tprotocols h1 h2\n\t}\n}\n";

    #[test]
    fn an_edge_without_tailnet_or_links_renders_only_the_host_listener_options() {
        assert_eq!(caddyfile(&EdgeRecord::default(), &[]), GLOBAL);
        let mut record = EdgeRecord::default();
        record.put(route("a.example.com", Reach::Public));
        assert!(caddyfile(&record, &[]).starts_with(&format!("{GLOBAL}\n# a.example.com")));
    }

    #[test]
    fn reach_values_round_trip_and_an_old_edge_record_keeps_its_private_route() {
        for (name, reach) in [
            ("private", Reach::Private),
            ("public", Reach::Public),
            ("tailnet", Reach::Tailnet),
            ("lan", Reach::Lan),
        ] {
            assert_eq!(Reach::parse(name), Some(reach));
            assert_eq!(reach.as_str(), name);
            assert_eq!(serde_json::to_value(reach).unwrap(), name);
            assert_eq!(serde_json::from_value::<Reach>(json!(name)).unwrap(), reach);
        }
        let old = json!({"routes": [{
            "hostname": "app.example.com", "instance": "app", "project": "default",
            "address": "192.0.2.10", "port": 8080, "reach": "private"
        }]});
        let record: EdgeRecord = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(record.routes[0].reach, Reach::Private);
        assert!(record.tailnet.is_none());
        assert!(record.cloudflare.is_none());
        assert_eq!(serde_json::to_value(record).unwrap(), old);
    }

    #[test]
    fn tailnet_node_names_are_single_lowercase_dns_labels() {
        for good in ["a", "1", "edge-2", &"a".repeat(63)] {
            assert_eq!(TailnetEdge::new(good).unwrap().node_name, good);
        }
        for bad in [
            "",
            "a.b",
            "Edge",
            "-a",
            "a-",
            "a_b",
            "é",
            "a b",
            "a\t",
            "\"edge\"",
            "edge\nrespond 200",
            "edge{}",
            "edge/other",
            &"a".repeat(64),
        ] {
            assert!(TailnetEdge::new(bad).is_none(), "{bad:?}");
            let record = EdgeRecord {
                tailnet: Some(TailnetEdge {
                    node_name: bad.into(),
                }),
                routes: vec![route("tail.example.com", Reach::Tailnet)],
                ..EdgeRecord::default()
            };
            assert!(record.tailnet().is_none());
            assert_eq!(caddyfile(&record, &[]), GLOBAL);
        }
        let record = EdgeRecord {
            routes: vec![route("tail.example.com", Reach::Tailnet)],
            ..EdgeRecord::default()
        };
        assert_eq!(caddyfile(&record, &[]), GLOBAL);
    }

    #[test]
    fn mixed_reaches_use_the_sample_listener_and_certificate_syntax() {
        let sample = include_str!("../../../images/arca-edge/sample.Caddyfile");
        let mut record = EdgeRecord {
            tailnet: TailnetEdge::new("edge"),
            routes: vec![
                route("tail.example.com", Reach::Tailnet),
                route("lan.example.com", Reach::Lan),
                route("edge.example.ts.net", Reach::Tailnet),
                route("public.example.com", Reach::Public),
                route("private.example.com", Reach::Private),
            ],
            ..EdgeRecord::default()
        };
        let rendered = caddyfile(&record, &[]);
        record.routes.reverse();
        assert_eq!(rendered, caddyfile(&record, &[]));
        let (global, sites) = rendered.split_once("\n}\n").unwrap();
        for sample_syntax in [
            "\tauto_https disable_redirects\n\tservers :443 {",
            "\ttailscale {\n\t\tedge {\n\t\t\tstate_dir /data/tsnet\n\t\t}\n\t}",
            "\tacme_dns cloudflare {env.CLOUDFLARE_API_TOKEN}",
        ] {
            assert!(sample.contains(sample_syntax));
            assert!(global.contains(sample_syntax));
        }
        assert!(
            global.contains("\tservers :443 {\n\t\tlistener_wrappers {\n\t\t\tproxy_protocol {")
        );
        assert!(global.contains(
            "\t\tprotocols h1 h2\n\t}\n\tservers tailscale/edge:443 {\n\t\tprotocols h1 h2\n\t}\n"
        ));
        assert_eq!(rendered.matches("listener_wrappers").count(), 1);
        assert!(!rendered.contains("auth_key"));
        assert!(!rendered.contains("TS_AUTHKEY"));
        let site = |hostname: &str| {
            sites
                .split_once(&format!("\n{hostname} {{\n"))
                .unwrap()
                .1
                .split_once("\n}\n")
                .unwrap()
                .0
        };
        let native_tls = "\tbind tailscale/edge\n\ttls {\n\t\tget_certificate tailscale\n\t}";
        assert!(sample.contains(native_tls));
        assert!(site("edge.example.ts.net").starts_with(native_tls));
        let custom = site("tail.example.com");
        assert!(custom.starts_with("\tbind tailscale/edge\n\treverse_proxy"));
        assert!(!custom.contains("remote_ip"));
        assert!(!custom.contains("get_certificate"));
        let lan = site("lan.example.com");
        assert!(lan.starts_with(
            "\t@outside not remote_ip 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16\n\trespond @outside 403\n"
        ));
        assert!(!lan.contains("bind "));
        let public = site("public.example.com");
        assert!(public.starts_with("\treverse_proxy"));
        assert!(!public.contains("remote_ip"));
        let private = site("private.example.com");
        assert!(private.contains("100.64.0.0/10\n\trespond @outside 403"));
        for route in &record.routes {
            assert!(site(&route.hostname).contains(
                "\treverse_proxy 192.0.2.10:8080 {\n\t\tflush_interval -1\n\t}\n\theader -Server"
            ));
        }
    }

    #[test]
    fn plugin_options_can_still_be_used_as_tailnet_hostnames() {
        for name in ["ephemeral", "tags", "webui"] {
            let record = EdgeRecord {
                tailnet: TailnetEdge::new(name),
                routes: vec![route("tail.example.com", Reach::Tailnet)],
                ..EdgeRecord::default()
            };
            let rendered = caddyfile(&record, &[]);
            assert!(rendered.contains(&format!(
                "\t\tarca-{name}- {{\n\t\t\thostname {name}\n\t\t\tstate_dir /data/tsnet\n"
            )));
            assert!(rendered.contains(&format!(
                "\tservers tailscale/arca-{name}-:443 {{\n\t\tprotocols h1 h2\n\t}}\n"
            )));
            assert!(rendered.contains(&format!("\tbind tailscale/arca-{name}-\n")));
        }
    }

    #[test]
    fn each_linked_service_may_send_the_proxy_header_from_its_own_address_once_in_order() {
        let one = caddyfile(&EdgeRecord::default(), &[Ipv4Addr::new(10, 0, 0, 5)]);
        assert_eq!(
            one,
            GLOBAL.replace(
                "allow 127.0.0.1/32\n",
                "allow 127.0.0.1/32\n\t\t\t\tallow 10.0.0.5/32\n"
            )
        );
        let two = [Ipv4Addr::new(10, 0, 0, 12), Ipv4Addr::new(10, 0, 0, 5)];
        let mut record = EdgeRecord::default();
        record.put(route("a.example.com", Reach::Private));
        let text = caddyfile(&record, &two);
        assert!(text.contains(
            "\t\t\t\tallow 127.0.0.1/32\n\t\t\t\tallow 10.0.0.5/32\n\t\t\t\tallow 10.0.0.12/32\n\t\t\t}\n"
        ));
        // Any order, and an address given twice, render the same bytes; the routes are what they were.
        let again = [two[1], two[0], two[1]];
        assert_eq!(caddyfile(&record, &again), text);
        assert_eq!(
            text.replace(
                "\t\t\t\tallow 10.0.0.5/32\n\t\t\t\tallow 10.0.0.12/32\n",
                ""
            ),
            caddyfile(&record, &[])
        );
    }

    #[test]
    fn a_record_that_does_not_check_out_is_never_rendered() {
        let mut record = EdgeRecord::default();
        let mut bad = route("bad.example.com", Reach::Private);
        bad.hostname = "bad.example.com {\n}\nevil.example.com".into();
        record.routes.push(bad);
        let mut zero = route("zero.example.com", Reach::Private);
        zero.port = 0;
        record.routes.push(zero);
        let text = caddyfile(&record, &[]);
        assert!(!text.contains("evil"));
        assert!(!text.contains("zero.example.com"));
    }

    #[test]
    fn put_replaces_the_route_of_a_hostname_and_remove_takes_it_out() {
        let mut record = EdgeRecord::default();
        record.put(route("a.example.com", Reach::Private));
        let mut moved = route("a.example.com", Reach::Private);
        moved.address = Ipv4Addr::new(192, 0, 2, 20);
        record.put(moved.clone());
        assert_eq!(record.routes, vec![moved.clone()]);
        assert_eq!(record.remove("a.example.com"), Some(moved));
        assert_eq!(record.remove("a.example.com"), None);
        assert!(record.routes.is_empty());
    }

    #[test]
    fn destinations_are_each_target_once() {
        let mut record = EdgeRecord::default();
        record.put(route("a.example.com", Reach::Private));
        record.put(route("b.example.com", Reach::Public));
        assert_eq!(
            destinations(&record),
            vec![Destination {
                address: Ipv4Addr::new(192, 0, 2, 10),
                port: 8080
            }]
        );
    }

    #[test]
    fn an_instance_address_is_its_fixed_nic_address_or_else_its_own_nics_first_global_one() {
        let fixed = json!({"expanded_devices": {"eth0": {"type":"nic","ipv4.address":"192.0.2.63"},
            "root": {"type":"disk"}}});
        assert_eq!(instance_address(&fixed), Some(Ipv4Addr::new(192, 0, 2, 63)));
        // A docker compose bridge (br-<id>) and a docker0 sort before eth0 and hold global addresses: only the
        // interface whose MAC is the NIC's own is the instance's.
        let dynamic = json!({"expanded_devices": {"eth0": {"type":"nic","network":"br"}},
        "config": {"volatile.eth0.hwaddr": "00:16:3E:00:00:0A"},
        "state": {"network": {
            "lo": {"hwaddr":"","addresses":[{"family":"inet","address":"127.0.0.1","scope":"local"}]},
            "br-0123456789ab": {"hwaddr":"02:42:00:00:00:01","addresses":[{"family":"inet","address":"172.18.0.1","scope":"global"}]},
            "docker0": {"hwaddr":"02:42:00:00:00:02","addresses":[{"family":"inet","address":"198.51.100.1","scope":"global"}]},
            "eth0": {"hwaddr":"00:16:3e:00:00:0a","addresses":[{"family":"inet6","address":"fe80::1","scope":"link"},
                {"family":"inet","address":"192.0.2.10","scope":"global"}]}
        }}});
        assert_eq!(
            instance_address(&dynamic),
            Some(Ipv4Addr::new(192, 0, 2, 10))
        );
        // A VM names its interfaces itself: the MAC still finds the NIC.
        let vm = json!({"expanded_devices": {"eth0": {"type":"nic","network":"br"}},
        "config": {"volatile.eth0.hwaddr": "00:16:3e:00:00:0b"},
        "state": {"network": {
            "enp5s0": {"hwaddr":"00:16:3e:00:00:0b","addresses":[{"family":"inet","address":"192.0.2.11","scope":"global"}]}
        }}});
        assert_eq!(instance_address(&vm), Some(Ipv4Addr::new(192, 0, 2, 11)));
        // With no interface of its own NICs, there is no address, never a bridge's.
        let only_bridges = json!({"expanded_devices": {"eth0": {"type":"nic","network":"br"}},
        "config": {"volatile.eth0.hwaddr": "00:16:3e:00:00:0c"},
        "state": {"network": {
            "br-0123456789ab": {"hwaddr":"02:42:00:00:00:01","addresses":[{"family":"inet","address":"172.18.0.1","scope":"global"}]}
        }}});
        assert_eq!(instance_address(&only_bridges), None);
        assert_eq!(instance_address(&json!({})), None);
    }

    fn own(hostname: &str, certificate: PortCertificate) -> Route {
        Route {
            certificate: Some(certificate),
            ..route(hostname, Reach::Public)
        }
    }

    const REQUESTED: PortCertificate = PortCertificate::Requested { since: 1, loads: 1 };

    #[test]
    fn caddy_asks_for_an_own_domain_only_while_it_is_requested_or_issued() {
        for (certificate, asks) in [
            (PortCertificate::Waiting, false),
            (REQUESTED, true),
            (PortCertificate::ISSUED, true),
            (PortCertificate::Failed { since: 1 }, false),
        ] {
            let mut record = EdgeRecord::default();
            record.put(own("www.example.com", certificate));
            let text = service_caddyfile(&record, &[], "192.0.2.20", true);
            assert!(!text.contains("acme_dns"), "{text}");
            assert!(text.contains("\tskip_install_trust\n"));
            assert_eq!(
                text.contains(
                    "www.example.com {\n\ttls {\n\t\tissuer acme {\n\t\t\tdisable_http_challenge\n\t\t}\n\t}\n"
                ),
                asks,
                "{text}"
            );
            assert_eq!(text.contains("www.example.com {\n\ttls internal\n"), !asks);
        }
    }

    #[test]
    fn the_other_sites_keep_the_dns_challenge_beside_an_own_domain() {
        let mut record = EdgeRecord {
            tailnet: Some(TailnetEdge {
                node_name: "edge".into(),
            }),
            ..Default::default()
        };
        for route in [
            route("app.example.com", Reach::Private),
            route("edge.example.ts.net", Reach::Tailnet),
            route("lan.example.com", Reach::Lan),
            route("public.example.com", Reach::Public),
            route("tail.example.com", Reach::Tailnet),
        ] {
            record.put(route);
        }
        // Without an own domain the file says the challenge once, for all, whether the token is known or not.
        let before = service_caddyfile(&record, &[], "192.0.2.20", true);
        assert_eq!(before, service_caddyfile(&record, &[], "192.0.2.20", false));
        assert_eq!(before.matches("CLOUDFLARE_API_TOKEN").count(), 1);
        assert!(before.contains("\tacme_dns cloudflare {env.CLOUDFLARE_API_TOKEN}\n"));

        record.put(own("www.example.com", REQUESTED));
        let text = service_caddyfile(&record, &[], "192.0.2.20", true);
        for name in ["app", "lan", "public", "tail"] {
            assert!(
                text.contains(&format!(
                    "{name}.example.com {{\n\ttls {{\n\t\tdns cloudflare {{env.CLOUDFLARE_API_TOKEN}}\n\t}}\n"
                )),
                "{name}: {text}"
            );
        }
        assert_eq!(text.matches("CLOUDFLARE_API_TOKEN").count(), 4);
        record.remove("www.example.com");
        assert_eq!(service_caddyfile(&record, &[], "192.0.2.20", true), before);
    }

    #[test]
    fn a_tunnel_does_not_carry_an_own_domain() {
        let mut record = EdgeRecord {
            cloudflare: Some(CloudflareIngress {
                account_id: "a".repeat(32),
                tunnel_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
                tunnel_service: "node-tunnel".into(),
                tunnel_port: 8080,
                node_tag: "node".into(),
            }),
            ..Default::default()
        };
        record.put(route("app.example.com", Reach::Public));
        record.put(own("www.example.com", REQUESTED));
        let text = service_caddyfile(&record, &[], "192.0.2.20", true);
        assert!(text.contains("http://app.example.com:8080 {"));
        assert!(text.contains("\nwww.example.com {\n"));
        assert!(!text.contains("www.example.com:8080"));
        // The tunnel's site needs no certificate, so nothing here needs the token.
        assert!(!text.contains("CLOUDFLARE_API_TOKEN"));
    }

    #[test]
    fn an_edge_known_to_have_no_token_gets_a_file_that_names_none() {
        let mut record = EdgeRecord::default();
        assert!(!service_caddyfile(&record, &[], "192.0.2.20", false).contains("acme_dns"));
        assert!(service_caddyfile(&record, &[], "192.0.2.20", true).contains("acme_dns"));
        record.put(route("app.example.com", Reach::Private));
        assert!(service_caddyfile(&record, &[], "192.0.2.20", false).contains("acme_dns"));
    }

    #[test]
    fn a_name_caddy_cannot_read_does_not_reach_the_file() {
        // What the edge's Caddy 2.11.9 says of each.
        for good in [
            "app.example.com",
            "xn--bcher-kva.example",
            "xn--ls8h.example.com",
            "xn--mgbh0fb.xn--kgbechtv",
            "ab--c.example.com",
        ] {
            assert!(punycode_ok(good), "{good}");
        }
        let mut record = EdgeRecord::default();
        record.put(route("app.example.com", Reach::Private));
        let before = caddyfile(&record, &[]);
        for bad in [
            "xn--0.example.com",
            "xn--a-0.example.com",
            "www.xn--99999999.com",
        ] {
            assert!(hostname_ok(bad) && !punycode_ok(bad), "{bad}");
            record.put(route(bad, Reach::Private));
        }
        assert_eq!(caddyfile(&record, &[]), before);
    }

    #[test]
    fn a_load_that_did_not_happen_is_taken_back() {
        let asked = |loads| PortCertificate::Requested { since: 1, loads };
        let failed = PortCertificate::Failed { since: 1 };
        let issued = PortCertificate::ISSUED;
        let of = |certificate| {
            let mut record = EdgeRecord::default();
            record.put(own("www.example.com", certificate));
            record
        };
        for (before, says, counted, after) in [
            // The first load would have asked.
            (asked(0), Some(false), asked(1), PortCertificate::Waiting),
            (asked(2), Some(false), asked(3), asked(2)),
            (asked(4), Some(false), failed, asked(4)),
            // The edge did not say, so the request does not end.
            (asked(4), None, asked(5), asked(4)),
            (asked(2), Some(true), issued, issued),
        ] {
            let mut record = of(before);
            record.count_load(|_| says);
            assert_eq!(record, of(counted));
            record.uncount_load(&of(before));
            assert_eq!(record, of(after));
        }
    }

    #[test]
    fn a_record_without_an_own_domain_is_written_as_it_always_was() {
        let route = serde_json::to_value(route("app.example.com", Reach::Public)).unwrap();
        assert!(route.get("certificate").is_none());
        let route = serde_json::to_value(own("www.example.com", REQUESTED)).unwrap();
        assert_eq!(
            route["certificate"],
            json!({"state":"requested","since":1,"loads":1})
        );
        assert_eq!(
            serde_json::from_value::<Route>(route).unwrap().certificate,
            Some(REQUESTED)
        );
        let issued = serde_json::to_value(own("www.example.com", PortCertificate::ISSUED)).unwrap();
        assert_eq!(issued["certificate"], json!({"state":"issued"}));
    }
}

/// A router registration stored alongside the workload in desired state.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkloadRoute {
    pub port: u16,
    pub path_prefix: String,
    #[serde(default = "private_reach", skip_serializing_if = "is_private_reach")]
    pub reach: Reach,
}

fn private_reach() -> Reach {
    Reach::Private
}

fn is_private_reach(reach: &Reach) -> bool {
    *reach == Reach::Private
}

impl WorkloadRoute {
    pub(crate) fn entry(
        &self,
        host: &str,
        service: &crate::service::ServiceConfig,
        pool: &str,
    ) -> arca_router::RouteEntry {
        use arca_router::ServiceBackend;

        let id = service.entry_id();
        let backend = if service.function.is_some() {
            ServiceBackend::Function(id)
        } else {
            ServiceBackend::App(id)
        };
        arca_router::RouteEntry {
            id: host.into(),
            host: host.into(),
            path_prefix: self.path_prefix.clone(),
            backend,
            pool_id: pool.into(),
            target_port: self.port,
            edge_only: self.reach != Reach::Private,
            activation_deadline: crate::workloads::ACTIVATION,
            idle_timeout: crate::workloads::APP_IDLE,
            max_queue_depth: 32,
            max_concurrent: if service.function.is_some() { 1 } else { 32 },
        }
    }
}

#[cfg(test)]
#[test]
fn function_routes_admit_only_one_invocation_at_a_time() {
    let service: crate::service::ServiceConfig = serde_json::from_value(json!({
        "name":"worker","template":"worker","instance":"worker","ipv4":"",
        "ports":[],"created":0,"source":null,"pool":"functions","project":"arcak-svc","bridge":"","gateway":"",
        "runtime":"firecracker","function":{"image":"example.com/work","digest":format!("sha256:{}", "a".repeat(64)),"everySeconds":60,"seconds":10}
    })).unwrap();
    let route = WorkloadRoute {
        port: 8080,
        path_prefix: "/".into(),
        reach: Reach::Private,
    };
    let entry = route.entry("worker.example.com", &service, "functions");
    assert!(matches!(
        entry.backend,
        arca_router::ServiceBackend::Function(_)
    ));
    assert_eq!(entry.max_concurrent, 1);
}
