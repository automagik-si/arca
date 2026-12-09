//! Tenants: one restricted project per tenant, on the node's managed service bridge. A tenant is the entry `tenant-<id>`
//! (plugin `arca.tenant`). It owns its project and that project's service profile, and nothing else: it makes no bridge and
//! no network, and its instances sit on the bridge the node's services already use. Each tenant holds a /28 of the service
//! /24, and its instances take their addresses from it (Rules 61 to 65 of the ownership document).
use crate::destination::{self, Destination};
use crate::{BRIDGE, PROFILE, SNAPSHOTS_KEY, check_cidr, create, observed, project_ref};
use arca_kernel::{
    desired::PluginId,
    journal::EffectClass,
    ownership::{
        IncusKind, SCRATCH_TENANT_PROJECT_PREFIX, TENANT_PROJECT_PREFIX, tenant_entry,
        tenant_id_ok, tenant_project,
    },
    plugin::{Ctx, EffectOp, Manifest, Plugin, PluginError},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

/// The most addresses a tenant's block holds: a /28. The lowest /28 of the service subnet is never a tenant's.
pub const BLOCK_SIZE: u32 = 16;
/// The root disk size of a container in a tenant. The project's `limits.disk` counts it, so it is always stated.
pub const CONTAINER_ROOT_SIZE: &str = "16GiB";
/// The CPUs and memory a container takes from the tenant's service profile when its template states none.
pub const PROFILE_CPU: u32 = 2;
pub const PROFILE_MEMORY: &str = "2GiB";

/// The caps on everything in a tenant's project together: its `limits.*` keys.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TenantCaps {
    pub instances: u32,
    pub containers: u32,
    pub virtual_machines: u32,
    pub cpu: u32,
    pub memory: String,
    pub disk: String,
}

impl TenantCaps {
    /// The project keys the caps are written as, each with its value.
    pub fn limits(&self) -> [(&'static str, String); 6] {
        [
            ("limits.instances", self.instances.to_string()),
            ("limits.containers", self.containers.to_string()),
            ("limits.virtual-machines", self.virtual_machines.to_string()),
            ("limits.cpu", self.cpu.to_string()),
            ("limits.memory", self.memory.clone()),
            ("limits.disk", self.disk.clone()),
        ]
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TenantConfig {
    pub id: String,
    /// Display text. Incus names and ownership follow the tenant id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub project: String,
    pub bridge: String,
    /// The node's service /24.
    pub cidr: String,
    /// The tenant's block of it, with its size: `a.b.c.d/29`, or `a.b.c.d/28` for a tenant of more than 8 instances.
    pub block: String,
    /// The storage pool the profile's root disk is on.
    pub pool: String,
    pub caps: TenantCaps,
    pub created: u64,
    /// The owner step that lets this project hold Incus snapshots. Older entries omit it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub snapshots: bool,
}

/// The restrictions a tenant's project is created with, beside `restricted` itself. Each is the tighter value: no proxy
/// device, no GPU, disks from a pool only, NICs on a granted network only, and no nesting, privileged container or
/// low-level key. The Incus provider admits exactly these keys, with exactly these values, for a tenant's entry in its own
/// project.
pub const RESTRICTIONS: [(&str, &str); 8] = [
    ("restricted.devices.proxy", "block"),
    ("restricted.devices.gpu", "block"),
    ("restricted.devices.disk", "managed"),
    ("restricted.devices.nic", "managed"),
    ("restricted.containers.nesting", "block"),
    ("restricted.containers.privilege", "unprivileged"),
    ("restricted.containers.lowlevel", "block"),
    ("restricted.virtual-machines.lowlevel", "block"),
];

/// A tenant's block of the service /24: its first address and its prefix length, 29 (8 addresses) or 28 (16).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    pub base: Ipv4Addr,
    pub prefix: u32,
}

impl Block {
    /// How many addresses the block holds.
    pub fn size(self) -> u32 {
        1 << (32 - self.prefix)
    }

    /// Whether `ip` is inside the block.
    pub fn holds(self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & !(self.size() - 1) == u32::from(self.base)
    }

    /// Whether the two blocks share an address.
    pub fn overlaps(self, other: Block) -> bool {
        self.holds(other.base) || other.holds(self.base)
    }

    /// The addresses an instance may take: every one of the block but the /24's broadcast address.
    pub fn addresses(self) -> Vec<Ipv4Addr> {
        (0..self.size())
            .map(|offset| u32::from(self.base) + offset)
            .filter(|ip| ip & 0xff != 0xff)
            .map(Ipv4Addr::from)
            .collect()
    }

    /// The service /24 without the block, as the fewest CIDR ranges: one of each length from /25 to the block's own. A
    /// tenant's NIC ACL rejects them, so no instance of it reaches another tenant's block or the node's own services.
    pub fn outside(self) -> Vec<String> {
        let block = u32::from(self.base);
        let mut ranges: Vec<(u32, u32)> = (25..=self.prefix)
            .map(|length| {
                let size = 1u32 << (32 - length);
                ((block & !(size - 1)) ^ size, length)
            })
            .collect();
        ranges.sort_unstable();
        ranges
            .into_iter()
            .map(|(ip, length)| format!("{}/{length}", Ipv4Addr::from(ip)))
            .collect()
    }

    /// The block as an entry records it: `a.b.c.d/29` or `a.b.c.d/28`.
    pub fn text(self) -> String {
        format!("{}/{}", self.base, self.prefix)
    }
}

/// The prefix length of the block a tenant with these caps holds: a /29, or a /28 when it may hold more than 8 instances.
pub fn block_prefix(caps: &TenantCaps) -> u32 {
    if caps.instances > 8 { 28 } else { 29 }
}

/// The blocks of prefix length `prefix` a tenant may hold, from the top of the service /24 down. None is inside the
/// lowest /28: that one holds the gateway.
pub fn blocks(cidr: &str, prefix: u32) -> Result<Vec<Block>, &'static str> {
    if !(28..=29).contains(&prefix) {
        return Err("a tenant's block is a /29 or a /28");
    }
    let base = u32::from(check_cidr(cidr, &[])?) & 0xffff_ff00;
    let size = 1u32 << (32 - prefix);
    Ok((BLOCK_SIZE / size..256 / size)
        .rev()
        .map(|index| Block {
            base: Ipv4Addr::from(base | (index * size)),
            prefix,
        })
        .collect())
}

/// The block `block` names, when it is one of `cidr`'s tenant blocks written as `a.b.c.d/29` or `a.b.c.d/28`.
pub fn parse_block(block: &str, cidr: &str) -> Option<Block> {
    let (address, prefix) = block.split_once('/')?;
    let prefix = prefix.parse::<u32>().ok()?;
    let found = Block {
        base: address.parse::<Ipv4Addr>().ok()?,
        prefix,
    };
    blocks(cidr, prefix).ok()?.contains(&found).then_some(found)
}

/// Match Incus' complete ACL rule shape, including its empty optional fields.
pub fn rule(fields: Value) -> Value {
    let mut out = json!({"action":"", "source":"", "destination":"", "protocol":"",
        "source_port":"", "destination_port":"", "icmp_type":"", "icmp_code":"",
        "description":"", "state":"enabled"});
    out.as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    out
}

/// What one rule of a NIC's policy is for. A workspace's rule list ([`TenantPolicy::workspace_rules`]) keeps every
/// purpose but the three only an Incus NIC has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// The service subnet outside the tenant's block, or the subnets a job machine reaches nothing of.
    OutsideBlock,
    /// DHCP on the bridge gateway. Incus only: a workspace's address is static.
    Dhcp,
    /// DNS on the bridge gateway.
    Dns,
    /// The private ranges outside the service subnet, CGNAT (the tailnet), link-local and loopback.
    PrivateRanges,
    /// All IPv6.
    Ipv6,
    /// Multicast, broadcast, this-network and reserved.
    Special,
    /// The host's own addresses, the bridge gateway among them.
    Host,
    /// One of the four rules of a private address the node's config names for a service. Incus only: no service with
    /// a block has one.
    PrivateAddress,
    /// A linked service: tcp out to it on its port, or in from it to a granted port.
    Link,
    /// Everything no reject before it closes.
    Internet,
    /// The bridge gateway to droidd's port or a health check's. Incus only: a workspace takes nothing new from the host.
    Management,
    /// The node's front service to the declared ports.
    Front,
}

/// One rule of a NIC's policy: what it is for, and the fields of the Incus ACL rule it is written as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRule {
    pub purpose: Purpose,
    /// An allow, else a reject.
    pub allow: bool,
    /// The one address the rule takes traffic from, as `a.b.c.d/32`, or empty for any.
    pub source: String,
    /// The ranges the rule names, each `a.b.c.d/n` or `::/0`; none for any.
    pub destination: Vec<String>,
    /// `tcp`, `udp`, `icmp4`, or empty for any.
    pub protocol: &'static str,
    /// The destination ports, each `n` or `a-b`; none for any.
    pub ports: Vec<String>,
    pub description: String,
}

impl PolicyRule {
    pub fn new(
        purpose: Purpose,
        allow: bool,
        destination: Vec<String>,
        description: impl Into<String>,
    ) -> Self {
        PolicyRule {
            purpose,
            allow,
            source: String::new(),
            destination,
            protocol: "",
            ports: Vec::new(),
            description: description.into(),
        }
    }

    /// The rule for `protocol` only, and for `ports` (written as Incus writes them, comma-separated) when not empty.
    pub fn on(mut self, protocol: &'static str, ports: &str) -> Self {
        self.protocol = protocol;
        self.ports = ports
            .split(',')
            .filter(|port| !port.is_empty())
            .map(String::from)
            .collect();
        self
    }

    /// The rule for traffic from `address` only.
    pub fn from_address(mut self, address: impl std::fmt::Display) -> Self {
        self.source = format!("{address}/32");
        self
    }

    /// The rule as Incus reads it ([`rule`]).
    pub fn acl(&self) -> Value {
        rule(
            json!({"action": if self.allow { "allow" } else { "reject" },
            "source": self.source, "destination": self.destination.join(","),
            "protocol": self.protocol, "destination_port": self.ports.join(","),
            "description": self.description}),
        )
    }
}

/// Rules as Incus reads them, in their order.
pub fn acl(rules: &[PolicyRule]) -> Vec<Value> {
    rules.iter().map(PolicyRule::acl).collect()
}

/// The structured policy of a NIC on the managed service bridge: its ingress and egress rules, in the order an ACL
/// gives them to Incus. A service's ACL is written from it, and a workspace's table from its rule list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TenantPolicy {
    pub ingress: Vec<PolicyRule>,
    pub egress: Vec<PolicyRule>,
}

impl TenantPolicy {
    pub fn acl_ingress(&self) -> Vec<Value> {
        acl(&self.ingress)
    }

    pub fn acl_egress(&self) -> Vec<Value> {
        acl(&self.egress)
    }

    /// The rules a workspace's table is built from: the policy without what only an Incus NIC has. A workspace has a
    /// static address and asks no DHCP, a service with a block has no config-named private address, and the host
    /// opens nothing new into a workspace. Every other rule stays, in its order.
    pub fn workspace_rules(&self) -> TenantPolicy {
        let kept = |rules: &[PolicyRule]| {
            rules
                .iter()
                .filter(|rule| {
                    !matches!(
                        rule.purpose,
                        Purpose::Dhcp | Purpose::PrivateAddress | Purpose::Management
                    )
                })
                .cloned()
                .collect()
        };
        TenantPolicy {
            ingress: kept(&self.ingress),
            egress: kept(&self.egress),
        }
    }
}

/// The egress rules of a NIC on the managed service bridge, whose gateway is `gateway`: reject private ranges outside
/// the service /24 before allowing internet traffic. With `tenant`, the NIC is a tenant's: it also rejects the service
/// /24 outside the tenant's block, and it never has a destination.
///
/// `destinations` are the private addresses this one service may reach through the node, each on one tcp port. Incus
/// weighs a reject above an allow whatever the order of the rules, so an allow alone opens nothing: each address is
/// cut out of the reject of the private ranges, one allow opens tcp to it on the named port, and the last allow, which
/// lets everything else out to the internet, names every address but the opened ones. A packet to an opened address
/// that is not tcp on its port then matches no rule at all and meets the NIC's default action, which every service NIC
/// sets to reject: that closes every IP protocol, the ones a rule cannot name (GRE, IPIP, ESP, SCTP) among them. Three
/// rejects of the address's own (every other tcp port, udp, icmp) say the same again, should a NIC's default ever be
/// another. The reject of the host's own addresses is never cut, and neither is anything for a network or broadcast
/// address of the host's networks: none of them is a destination, whatever a record says. With no destination the
/// rules are the ones every service had before there were any.
pub fn egress_rules(
    gateway: Ipv4Addr,
    hosts: &Value,
    tenant_block: Option<Block>,
    destinations: &[Destination],
) -> Vec<Value> {
    acl(&egress_policy(gateway, hosts, tenant_block, destinations))
}

/// [`egress_rules`] as the policy's rules.
pub fn egress_policy(
    gateway: Ipv4Addr,
    hosts: &Value,
    tenant_block: Option<Block>,
    destinations: &[Destination],
) -> Vec<PolicyRule> {
    egress_rules_for(gateway, hosts, tenant_block, destinations, true)
}

/// The egress rules of a function's NIC on the managed service bridge. A function reaches only what its definition
/// names, so they are a service's rules ([`egress_rules`]) with two differences. The last rule, the allow that lets
/// everything else out to the internet, is not written: what no rule opens meets the NIC's default action, reject.
/// And since that allow is also what lets a service's packets reach its neighbours on the service /24, each service
/// the function is linked to is opened by a rule of its own: tcp to that service's address on the linked port.
///
/// `links` are those addresses and ports. One that is outside the service /24, that is one of the node's own
/// addresses, or whose port is 0 is never opened, whatever a record says. `destinations` are the private addresses the
/// node's config names for the function, opened exactly as a service's are.
///
/// `internet` is the definition's own word that the function may reach the internet. With it the rules end with one
/// allow of every address outside the service /24: the rejects before it still close every private range and the
/// node's own addresses, so what it opens is the public internet.
pub fn function_egress_rules(
    gateway: Ipv4Addr,
    hosts: &Value,
    destinations: &[Destination],
    links: &[Destination],
    internet: bool,
) -> Vec<Value> {
    acl(&function_egress_policy(
        gateway,
        hosts,
        destinations,
        links,
        internet,
    ))
}

/// [`function_egress_rules`] as the policy's rules.
pub fn function_egress_policy(
    gateway: Ipv4Addr,
    hosts: &Value,
    destinations: &[Destination],
    links: &[Destination],
    internet: bool,
) -> Vec<PolicyRule> {
    let mut rules = egress_rules_for(gateway, hosts, None, destinations, false);
    let own = u32::from(gateway) & 0xffffff00;
    let mut closed = destination::node_own(hosts);
    closed.insert(gateway);
    let mut open: BTreeMap<Ipv4Addr, std::collections::BTreeSet<u16>> = BTreeMap::new();
    for link in links {
        if link.port == 0
            || closed.contains(&link.address)
            || !destination::holds(own, 24, u32::from(link.address))
        {
            continue;
        }
        open.entry(link.address).or_default().insert(link.port);
    }
    for (address, ports) in open {
        let named = ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        rules.push(
            PolicyRule::new(
                Purpose::Link,
                true,
                vec![format!("{address}/32")],
                format!("the linked service at {address}, tcp port {named}"),
            )
            .on("tcp", &named),
        );
    }
    if internet {
        // A definition that names the internet lets out what a service's last rule lets out, less the service subnet:
        // a service's allow is also its way to its neighbours there, and a function's neighbours stay closed but for
        // its links. Every address the rejects above name (the private ranges, the node's own) stays rejected, since
        // a reject outweighs an allow, and a private destination keeps only its own rules, as a service's does.
        let mut closed = destination::node_own(hosts);
        closed.insert(gateway);
        let opened = destination::by_address(destinations, gateway, &closed);
        let internet = destination::cut(destination::without(0, own, 24), opened.keys().copied())
            .into_iter()
            .map(|(ip, length)| format!("{}/{length}", Ipv4Addr::from(ip)))
            .collect();
        rules.push(PolicyRule::new(
            Purpose::Internet,
            true,
            internet,
            "internet: every public address, named in the function's definition",
        ));
    }
    rules
}

/// The egress rules of a CI job machine's NIC on a bridge whose gateway is `gateway`: a tenant service's rules
/// ([`egress_rules`] with a block), in the same order and shape, except that the first rule rejects every subnet of
/// `closed` (`a.b.c.d/n` each: the bridge's whole subnet, at its real prefix, and the node's service subnet) and the
/// private ranges are rejected whole, so nothing assumes a /24. A job machine has no block of its own: it reaches no
/// service, no tenant and no other job machine, and it never has a destination. DHCP and DNS on the gateway pass as
/// they do for a tenant's service, through the rules Incus keeps for a bridge's own address.
pub fn job_egress_rules(gateway: Ipv4Addr, closed: &[String], hosts: &Value) -> Vec<Value> {
    acl(&egress_rules_inside(
        gateway,
        hosts,
        Inside::Nothing(closed),
        &[],
        true,
        BTreeSet::new(),
    ))
}

/// What a NIC on the bridge may reach inside the service subnet besides the gateway's DHCP and DNS.
#[derive(Clone, Copy)]
enum Inside<'a> {
    /// Every neighbour: a service of the node's own project.
    Neighbours,
    /// Its tenant's block only.
    Block(Block),
    /// Nothing: these subnets, each written as `a.b.c.d/n`, are rejected whole, and so are the private ranges (a CI
    /// job machine).
    Nothing(&'a [String]),
}

/// [`egress_rules`], with or without its last rule: the allow that lets everything not rejected out to the internet.
fn egress_rules_for(
    gateway: Ipv4Addr,
    hosts: &Value,
    tenant_block: Option<Block>,
    destinations: &[Destination],
    internet: bool,
) -> Vec<PolicyRule> {
    let inside = tenant_block.map_or(Inside::Neighbours, Inside::Block);
    egress_rules_inside(
        gateway,
        hosts,
        inside,
        destinations,
        internet,
        BTreeSet::new(),
    )
}

/// Egress for the node edge, which proxies workload routes to the router on its own gateway.
pub fn edge_egress_policy(
    gateway: Ipv4Addr,
    hosts: &Value,
    destinations: &[Destination],
    router_ports: BTreeSet<u16>,
) -> Vec<PolicyRule> {
    egress_rules_inside(
        gateway,
        hosts,
        Inside::Neighbours,
        destinations,
        true,
        router_ports,
    )
}

fn egress_rules_inside(
    gateway: Ipv4Addr,
    hosts: &Value,
    inside: Inside<'_>,
    destinations: &[Destination],
    internet: bool,
    router_ports: BTreeSet<u16>,
) -> Vec<PolicyRule> {
    let own = u32::from(gateway) & 0xffffff00;
    let mut host4 = std::collections::BTreeSet::from([gateway]);
    host4.extend(
        hosts
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|host| host.as_str()?.split('/').next()?.parse::<Ipv4Addr>().ok()),
    );
    let mut open = if !matches!(inside, Inside::Neighbours) {
        BTreeMap::new()
    } else {
        let mut closed = destination::node_own(hosts);
        closed.insert(gateway);
        destination::by_address(destinations, gateway, &closed)
    };
    if !router_ports.is_empty() {
        host4.remove(&gateway);
        open.insert(gateway, router_ports);
    }
    let mut ranges = Vec::new();
    for (base, prefix) in [
        (0x0a000000u32, 8u32),
        (0xac100000, 12),
        (0xc0a80000, 16),
        (0x64400000, 10),
        (0xa9fe0000, 16),
        (0x7f000000, 8),
    ] {
        if destination::holds(base, prefix, own) && !matches!(inside, Inside::Nothing(_)) {
            ranges.extend(destination::without(prefix, own, 24));
        } else {
            ranges.push((base, prefix));
        }
    }
    let rejected = destination::cut(ranges, open.keys().copied())
        .into_iter()
        .map(|(ip, length)| format!("{}/{length}", Ipv4Addr::from(ip)))
        .collect::<Vec<_>>();
    let host_list = host4.iter().map(|ip| format!("{ip}/32")).collect();
    let mut tenant = Vec::new();
    let closed = match inside {
        Inside::Neighbours => None,
        Inside::Block(block) => Some((
            block.outside(),
            "the service subnet outside this tenant's block",
        )),
        Inside::Nothing(closed) => Some((
            closed.to_vec(),
            "the job machines' whole subnet and the node's service subnet: a job machine has no block of its own",
        )),
    };
    if let Some((rejected, description)) = closed {
        // Inside the service subnet a tenant's service reaches its own block only, and a job machine nothing. Incus
        // weighs a reject above an allow, so the gateway stays rejected as it is for every service, and its DHCP and
        // DNS answer through the rules Incus keeps for a bridge's own address; the allows state that those two are
        // meant to pass.
        tenant.push(PolicyRule::new(
            Purpose::OutsideBlock,
            false,
            rejected,
            description,
        ));
        for (purpose, protocol, port, what) in [
            (Purpose::Dhcp, "udp", "67", "DHCP"),
            (Purpose::Dns, "udp", "53", "DNS"),
            (Purpose::Dns, "tcp", "53", "DNS"),
        ] {
            tenant.push(
                PolicyRule::new(
                    purpose,
                    true,
                    vec![format!("{gateway}/32")],
                    format!("{what} on the bridge gateway"),
                )
                .on(protocol, port),
            );
        }
    }
    let mut rules = tenant;
    let special = [
        "224.0.0.0/4",
        "255.255.255.255/32",
        "0.0.0.0/8",
        "240.0.0.0/4",
    ];
    rules.extend([
        PolicyRule::new(
            Purpose::PrivateRanges,
            false,
            rejected,
            "RFC1918 outside the service subnet, CGNAT (tailnet), link-local, loopback",
        ),
        PolicyRule::new(
            Purpose::Ipv6,
            false,
            vec!["::/0".into()],
            "all IPv6 (IPv4-only bridge), host addresses included",
        ),
        PolicyRule::new(
            Purpose::Special,
            false,
            special.map(String::from).to_vec(),
            "multicast, broadcast, this-network, reserved (as desktops)",
        ),
        PolicyRule::new(
            Purpose::Host,
            false,
            host_list,
            "host addresses, the bridge gateway among them",
        ),
    ]);
    rules.retain(|rule| rule.purpose != Purpose::Host || !rule.destination.is_empty());
    for (address, ports) in &open {
        let to = || vec![format!("{address}/32")];
        let private = |allow, description: String| {
            PolicyRule::new(Purpose::PrivateAddress, allow, to(), description)
        };
        let named = ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let others = destination::other_ports(ports);
        // An empty port list means every port: no rule is written for an address whose ports leave none over.
        if !others.is_empty() {
            let what = format!("the private address {address}: every tcp port but {named}");
            rules.push(private(false, what).on("tcp", &others));
        }
        rules.push(private(false, format!("the private address {address}: udp")).on("udp", ""));
        rules.push(private(false, format!("the private address {address}: icmp")).on("icmp4", ""));
        let what =
            format!("the private address {address}, tcp port {named}, named in the node's config");
        rules.push(private(true, what).on("tcp", &named));
    }
    if !internet {
        return rules;
    }
    if open.is_empty() {
        rules.push(PolicyRule::new(Purpose::Internet, true, vec![], "internet"));
    } else {
        // Every address but the opened ones. An empty destination would match them too, and with them every IP
        // protocol no reject can name.
        let internet = destination::cut(vec![(0, 0)], open.keys().copied())
            .into_iter()
            .map(|(ip, length)| format!("{}/{length}", Ipv4Addr::from(ip)))
            .collect();
        rules.push(PolicyRule::new(
            Purpose::Internet,
            true,
            internet,
            "internet",
        ));
    }
    rules
}

/// Whether the caps are ones a tenant may hold: at least one instance and at most a block's worth, neither kind above
/// the count, a CPU, and both sizes readable.
pub fn caps_ok(caps: &TenantCaps, size_ok: impl Fn(&str) -> bool) -> bool {
    (1..=BLOCK_SIZE).contains(&caps.instances)
        && caps.containers <= caps.instances
        && caps.virtual_machines <= caps.instances
        && caps.cpu != 0
        && size_ok(&caps.memory)
        && size_ok(&caps.disk)
}

fn size_text_ok(value: &str) -> bool {
    [
        "B", "kB", "MB", "GB", "TB", "PB", "EB", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB",
    ]
    .iter()
    .any(|unit| {
        value.strip_suffix(unit).is_some_and(|number| {
            let mut bytes = number.bytes();
            bytes
                .next()
                .is_some_and(|first| matches!(first, b'1'..=b'9'))
                && bytes.all(|b| b.is_ascii_digit())
        })
    })
}

pub struct Tenant;

impl Plugin for Tenant {
    const ID: &'static str = "arca.tenant";
    type Config = TenantConfig;

    fn manifest() -> Manifest {
        Manifest {
            id: PluginId(Self::ID.into()),
            version: "0.1.0".into(),
            provides: vec![],
            effects: vec![
                (IncusKind::Project, EffectClass::B),
                (IncusKind::Profile, EffectClass::A),
            ],
            // A tenant's project is named by its id, so the manifest names the two tenant prefixes. The provider admits
            // only the project of a tenant whose entry exists.
            projects: vec![
                format!("{TENANT_PROJECT_PREFIX}*"),
                format!("{SCRATCH_TENANT_PROJECT_PREFIX}*"),
            ],
            observes: true,
        }
    }

    fn apply(ctx: &mut Ctx<'_>, cfg: &TenantConfig) -> Result<(), PluginError> {
        if !tenant_id_ok(&cfg.id)
            || ctx.entry().0 != tenant_entry(&cfg.id)
            || (cfg.project != tenant_project(&cfg.id, false)
                && cfg.project != tenant_project(&cfg.id, true))
            || cfg.bridge != BRIDGE
        {
            return Err(PluginError::Config(
                "a tenant's entry, project and bridge follow from its id".into(),
            ));
        }
        if !caps_ok(&cfg.caps, size_text_ok) || cfg.pool.is_empty() {
            return Err(PluginError::Config("invalid tenant caps or pool".into()));
        }
        // The block holds an address for every instance the caps allow. The subnet's top block has one fewer: its
        // last address is the broadcast address.
        if !parse_block(&cfg.block, &cfg.cidr)
            .is_some_and(|block| block.addresses().len() >= cfg.caps.instances as usize)
        {
            return Err(PluginError::Config(
                "a tenant's block is a /29 or a /28 of the service subnet, above the gateway's, that holds its instances".into(),
            ));
        }
        let current = observed(ctx, format!("/1.0/projects/{0}?project={0}", cfg.project))?;
        match current {
            None => {
                let mut config = serde_json::Map::new();
                config.insert("restricted.networks.access".into(), json!(cfg.bridge));
                for (key, value) in RESTRICTIONS {
                    config.insert(key.into(), json!(value));
                }
                for (key, value) in cfg.caps.limits() {
                    config.insert(key.into(), json!(value));
                }
                if cfg.snapshots {
                    config.insert(SNAPSHOTS_KEY.into(), json!("allow"));
                }
                create(
                    ctx,
                    IncusKind::Project,
                    &cfg.project,
                    &cfg.project,
                    json!({
                        "name": cfg.project,
                        "description": "Arca tenant; managed by Arca",
                        "config": Value::Object(config)
                    }),
                )?;
            }
            Some(current) => {
                // The caps and snapshot allowance share a journaled write of the project's config under its ETag
                // (Rules 43 and 62).
                let mut changes = BTreeMap::new();
                for (key, value) in cfg.caps.limits() {
                    if current["config"][key].as_str() != Some(value.as_str()) {
                        changes.insert(key.to_string(), Some(value));
                    }
                }
                if cfg.snapshots && current["config"][SNAPSHOTS_KEY].as_str() != Some("allow") {
                    changes.insert(SNAPSHOTS_KEY.into(), Some("allow".into()));
                }
                if !changes.is_empty() {
                    ctx.effect(EffectOp::IncusPatchConfig {
                        object: project_ref(&cfg.project),
                        config: changes,
                    })?;
                }
            }
        }
        if observed(
            ctx,
            format!("/1.0/profiles/{PROFILE}?project={}", cfg.project),
        )?
        .is_none()
        {
            create(
                ctx,
                IncusKind::Profile,
                &cfg.project,
                PROFILE,
                json!({"name": PROFILE,
                    "description": format!("Arca service (project {}); managed by Arca", cfg.project),
                    "config": {"limits.memory": PROFILE_MEMORY, "limits.cpu": PROFILE_CPU.to_string(),
                        "limits.cpu.priority":"5", "limits.processes":"4096", "security.privileged":"false",
                        "security.nesting":"false", "security.idmap.isolated":"true", "security.guestapi":"false"},
                    "devices": {"root":{"type":"disk", "path":"/", "pool":cfg.pool, "size":CONTAINER_ROOT_SIZE}}}),
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_tenant_json_round_trips_without_a_label() {
        let legacy = json!({
            "id": "abcdefgh",
            "project": tenant_project("abcdefgh", false),
            "bridge": BRIDGE,
            "cidr": "192.0.2.0/24",
            "block": "192.0.2.8/29",
            "pool": "pool1",
            "caps": { "instances": 4, "containers": 4, "virtualMachines": 0, "cpu": 4,
                      "memory": "8GiB", "disk": "64GiB" },
            "created": 0
        });
        let config: TenantConfig = serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!(config.label, None);
        assert_eq!(serde_json::to_value(config).unwrap(), legacy);
    }

    /// The rules as they were built before a service could have a destination, kept word for word: what the rules of a
    /// service with none must still be, and what a destination's rules are measured against.
    fn egress_rules_before(
        gateway: Ipv4Addr,
        hosts: &Value,
        tenant_block: Option<Block>,
    ) -> Vec<Value> {
        let own = u32::from(gateway) & 0xffffff00;
        let mut rejected = Vec::new();
        for (base, prefix) in [
            (0x0a000000u32, 8u32),
            (0xac100000, 12),
            (0xc0a80000, 16),
            (0x64400000, 10),
            (0xa9fe0000, 16),
            (0x7f000000, 8),
        ] {
            if own & (u32::MAX << (32 - prefix)) == base {
                let mut blocks = Vec::new();
                for length in prefix + 1..=24 {
                    let size = 1u32 << (32 - length);
                    blocks.push(((own & (u32::MAX << (32 - length))) ^ size, length));
                }
                blocks.sort_unstable();
                rejected.extend(
                    blocks
                        .into_iter()
                        .map(|(ip, length)| format!("{}/{length}", Ipv4Addr::from(ip))),
                );
            } else {
                rejected.push(format!("{}/{prefix}", Ipv4Addr::from(base)));
            }
        }
        let mut host4 = std::collections::BTreeSet::from([gateway]);
        host4.extend(
            hosts
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|host| host.as_str()?.split('/').next()?.parse::<Ipv4Addr>().ok()),
        );
        let destinations = host4
            .iter()
            .map(|ip| format!("{ip}/32"))
            .collect::<Vec<_>>()
            .join(",");
        let mut tenant = Vec::new();
        if let Some(block) = tenant_block {
            // Inside the service subnet a tenant's service reaches its own block only. Incus weighs a reject above an
            // allow, so the gateway stays rejected as it is for every service, and its DHCP and DNS answer through the
            // rules Incus keeps for a bridge's own address; the allows state that those two are meant to pass.
            tenant.push(rule(json!({"action":"reject",
                "destination":block.outside().join(","),
                "description":"the service subnet outside this tenant's block"})));
            for (protocol, port, what) in [
                ("udp", "67", "DHCP"),
                ("udp", "53", "DNS"),
                ("tcp", "53", "DNS"),
            ] {
                tenant.push(rule(
                    json!({"action":"allow", "destination":format!("{gateway}/32"),
                    "protocol":protocol, "destination_port":port,
                    "description":format!("{what} on the bridge gateway")}),
                ));
            }
        }
        let mut rules = tenant;
        rules.extend(vec![
            rule(
                json!({"action":"reject", "destination":rejected.join(","), "description":"RFC1918 outside the service subnet, CGNAT (tailnet), link-local, loopback"}),
            ),
            rule(
                json!({"action":"reject", "destination":"::/0", "description":"all IPv6 (IPv4-only bridge), host addresses included"}),
            ),
            rule(
                json!({"action":"reject", "destination":"224.0.0.0/4,255.255.255.255/32,0.0.0.0/8,240.0.0.0/4", "description":"multicast, broadcast, this-network, reserved (as desktops)"}),
            ),
            rule(
                json!({"action":"reject", "destination":destinations, "description":"host addresses, the bridge gateway among them"}),
            ),
            rule(json!({"action":"allow", "description":"internet"})),
        ]);
        rules
    }

    struct CompiledRule {
        allow: bool,
        any_destination: bool,
        cidrs: Vec<(u32, u32)>,
        protocol: String,
        ports: Vec<(u16, u16)>,
    }

    struct CompiledRules(Vec<CompiledRule>);

    impl CompiledRules {
        fn compile(rules: &[Value]) -> Self {
            assert!(
                rules
                    .iter()
                    .all(|rule| rule["action"] == "reject" || rule["action"] == "allow")
            );
            let compiled = rules
                .iter()
                .map(|rule| {
                    let allow = rule["action"] == "allow";
                    let destination = rule["destination"].as_str().unwrap();
                    let any_destination = destination.is_empty();
                    let cidrs = if any_destination {
                        Vec::new()
                    } else {
                        destination
                            .split(',')
                            .filter_map(|range| {
                                let (base, prefix) = range.split_once('/').expect("a CIDR");
                                let base = base.parse::<Ipv4Addr>().ok()?;
                                Some((u32::from(base), prefix.parse().unwrap()))
                            })
                            .collect()
                    };
                    let wanted = rule["protocol"].as_str().unwrap();
                    let port_spec = rule["destination_port"].as_str().unwrap();
                    assert!(port_spec.is_empty() || matches!(wanted, "tcp" | "udp"));
                    assert!(matches!(wanted, "" | "tcp" | "udp" | "icmp4"));
                    let ports = if port_spec.is_empty() {
                        Vec::new()
                    } else {
                        port_spec
                            .split(',')
                            .map(|range| {
                                let (first, last) = range.split_once('-').unwrap_or((range, range));
                                (first.parse::<u16>().unwrap(), last.parse::<u16>().unwrap())
                            })
                            .collect()
                    };
                    CompiledRule {
                        allow,
                        any_destination,
                        cidrs,
                        protocol: wanted.to_string(),
                        ports,
                    }
                })
                .collect();
            Self(compiled)
        }

        fn allows(&self, to: Ipv4Addr, protocol: &str, port: u16) -> bool {
            let to = u32::from(to);
            let matches = |rule: &CompiledRule| {
                let inside = rule.any_destination
                    || rule
                        .cidrs
                        .iter()
                        .any(|&(base, prefix)| destination::holds(base, prefix, to));
                inside
                    && (rule.protocol.is_empty() || rule.protocol == protocol)
                    && (rule.ports.is_empty()
                        || rule
                            .ports
                            .iter()
                            .any(|&(first, last)| (first..=last).contains(&port)))
            };
            let rejected = self.0.iter().filter(|r| !r.allow).any(matches);
            !rejected && self.0.iter().filter(|r| r.allow).any(matches)
        }
    }

    /// What Incus does with a packet under `rules`, as its documentation states it: the order of the rules does not
    /// count, a reject is weighed before an allow, and a packet no rule matches is rejected. `protocol` is `tcp`, `udp`,
    /// `icmp4` or any other name for an IP protocol no rule can name.
    fn allowed(rules: &[Value], to: Ipv4Addr, protocol: &str, port: u16) -> bool {
        CompiledRules::compile(rules).allows(to, protocol, port)
    }

    /// Every address where a decision could change: both ends of every range any rule of either set names, the address
    /// before and after each, and a spread of others.
    fn edges(sets: &[&[Value]], more: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
        let mut out = std::collections::BTreeSet::new();
        for range in sets
            .iter()
            .flat_map(|rules| rules.iter())
            .flat_map(|rule| rule["destination"].as_str().unwrap().split(','))
        {
            let Some((base, prefix)) = range.split_once('/') else {
                continue;
            };
            let Ok(base) = base.parse::<Ipv4Addr>() else {
                continue;
            };
            let first = u32::from(base);
            let last = first
                | !u32::MAX
                    .checked_shl(32 - prefix.parse::<u32>().unwrap())
                    .unwrap_or(0);
            for ip in [first, last] {
                out.extend([ip.wrapping_sub(1), ip, ip.wrapping_add(1)]);
            }
        }
        out.extend(more.iter().map(|ip| u32::from(*ip)));
        // And one address in every /8 there is, whatever the rules name.
        out.extend((0..256u32).map(|n| (n << 24) | 0x0005_0607));
        out.into_iter().map(Ipv4Addr::from).collect()
    }

    fn to(address: [u8; 4], port: u16) -> Destination {
        Destination {
            address: Ipv4Addr::from(address),
            port,
        }
    }

    /// A function whose definition names the internet, decided as Incus decides: a packet passes exactly when a
    /// service's rules would pass it and it is not for the service /24, or when it is tcp to a link on its port. So
    /// every private range, CGNAT and the tailnet, link-local (metadata among it), loopback and the node's own
    /// addresses are as closed as for a service, whatever builds the rules; and without the internet nothing is
    /// added to a function's rules but that one allow.
    #[test]
    fn a_function_on_the_internet_reaches_what_a_service_does_less_its_subnet() {
        let hosts = json!(["10.20.30.1/24", "100.99.1.2/32", "172.20.7.5/24"]);
        for gateway in [
            [10, 90, 0, 1],
            [192, 168, 44, 1],
            [100, 70, 3, 1],
            [198, 51, 100, 1],
        ] {
            let gateway = Ipv4Addr::from(gateway);
            let own = u32::from(gateway) & 0xffff_ff00;
            let links = [
                Destination {
                    address: Ipv4Addr::from(own | 10),
                    port: 4222,
                },
                Destination {
                    address: Ipv4Addr::from(own | 12),
                    port: 5432,
                },
            ];
            for destinations in [vec![], vec![to([10, 20, 30, 40], 443)]] {
                let service = egress_rules(gateway, &hosts, None, &destinations);
                let open = function_egress_rules(gateway, &hosts, &destinations, &links, true);
                let closed = function_egress_rules(gateway, &hosts, &destinations, &links, false);
                assert_eq!(closed, open[..open.len() - 1], "{gateway}: one rule more");
                let more = [
                    Ipv4Addr::new(169, 254, 169, 254),
                    Ipv4Addr::new(100, 100, 100, 100),
                    Ipv4Addr::new(10, 20, 30, 1),
                    Ipv4Addr::new(100, 99, 1, 2),
                    Ipv4Addr::new(172, 20, 7, 5),
                    Ipv4Addr::new(140, 82, 112, 6),
                    gateway,
                    Ipv4Addr::from(own | 10),
                    Ipv4Addr::from(own | 12),
                    Ipv4Addr::from(own | 250),
                ];
                for ip in edges(&[&service, &open], &more) {
                    let in_subnet = destination::holds(own, 24, u32::from(ip));
                    for (protocol, ports) in [
                        ("tcp", &[1u16, 22, 443, 4222, 5432, 65535][..]),
                        ("udp", &[53, 443][..]),
                        ("icmp4", &[0][..]),
                        ("gre", &[0][..]),
                    ] {
                        for &port in ports {
                            let link = protocol == "tcp"
                                && links.iter().any(|l| l.address == ip && l.port == port);
                            let wanted =
                                (allowed(&service, ip, protocol, port) && !in_subnet) || link;
                            assert_eq!(
                                allowed(&open, ip, protocol, port),
                                wanted,
                                "{gateway} {destinations:?}: {protocol} {ip}:{port}"
                            );
                            assert_eq!(
                                allowed(&closed, ip, protocol, port),
                                link || (protocol == "tcp"
                                    && destinations
                                        .iter()
                                        .any(|d| d.address == ip && d.port == port)),
                                "{gateway} {destinations:?}: closed {protocol} {ip}:{port}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_service_with_no_destination_has_the_rules_it_always_had() {
        let hosts = json!([
            "10.20.30.1/24",
            "100.99.1.2/32",
            "172.20.7.5/24",
            "fd00::1/64"
        ]);
        for gateway in [
            [10, 90, 0, 1],
            [172, 20, 5, 1],
            [192, 168, 44, 1],
            [100, 70, 3, 1],
            [198, 51, 100, 1],
        ] {
            let gateway = Ipv4Addr::from(gateway);
            let block = blocks(
                &format!("{}/24", Ipv4Addr::from(u32::from(gateway) & 0xffff_ff00)),
                29,
            )
            .unwrap()[3];
            for tenant in [None, Some(block)] {
                assert_eq!(
                    egress_rules(gateway, &hosts, tenant, &[]),
                    egress_rules_before(gateway, &hosts, tenant),
                    "{gateway} {tenant:?}"
                );
            }
            // A tenant's rules take no destination at all.
            assert_eq!(
                egress_rules(
                    gateway,
                    &hosts,
                    Some(block),
                    &[to([10, 4, 0, 9], 443), to([100, 100, 1, 1], 443)]
                ),
                egress_rules_before(gateway, &hosts, Some(block)),
            );
        }
    }

    #[test]
    fn a_destination_opens_one_address_on_one_tcp_port_and_nothing_else() {
        let hosts = json!(["10.20.30.1/24", "100.99.1.2/32", "172.20.7.5/24"]);
        // The two a first user needs: an address on another bridge of the node, and one on the tailnet. The gateway is
        // tried in the same private range as the first, in another, and outside every one.
        let bridge = to([10, 20, 30, 40], 443);
        let tailnet = to([100, 101, 102, 103], 443);
        let rule_matches_ip = |rule: &Value, ip: Ipv4Addr| {
            let destination = rule["destination"].as_str().unwrap();
            destination.is_empty()
                || destination.split(',').any(|range| {
                    let (base, prefix) = range.split_once('/').expect("a CIDR");
                    let Ok(base) = base.parse::<Ipv4Addr>() else {
                        return false;
                    };
                    destination::holds(u32::from(base), prefix.parse().unwrap(), u32::from(ip))
                })
        };
        for gateway in [
            [10, 90, 0, 1],
            [192, 168, 44, 1],
            [100, 70, 3, 1],
            [198, 51, 100, 1],
        ] {
            let gateway = Ipv4Addr::from(gateway);
            for wanted in [
                vec![bridge],
                vec![tailnet],
                vec![bridge, tailnet],
                vec![bridge, to([10, 20, 30, 40], 8443), to([172, 16, 0, 1], 22)],
            ] {
                let before = egress_rules_before(gateway, &hosts, None);
                let after = egress_rules(gateway, &hosts, None, &wanted);
                let before_compiled = CompiledRules::compile(&before);
                let after_compiled = CompiledRules::compile(&after);
                let named =
                    |ip: Ipv4Addr, port: u16| wanted.contains(&Destination { address: ip, port });
                let more: Vec<Ipv4Addr> = wanted.iter().map(|d| d.address).collect();
                for ip in edges(&[&before, &after], &more) {
                    let is_destination = wanted.iter().any(|d| d.address == ip);
                    let ports: Vec<u16> = if is_destination {
                        // Structural proof across all 65,535 TCP ports: every `allow` rule matching `ip` must be
                        // strictly TCP and list only exact single named destination ports (no wildcard protocol, no
                        // wildcard port, no port range), and every rule port boundary is also probed end-to-end below.
                        let mut probe = std::collections::BTreeSet::from([
                            1u16, 2, 22, 53, 80, 443, 8080, 8443, 65534, 65535,
                        ]);
                        for d in wanted.iter().filter(|d| d.address == ip) {
                            probe.insert(d.port.saturating_sub(1).max(1));
                            probe.insert(d.port);
                            probe.insert(d.port.saturating_add(1).max(1));
                        }
                        let mut allowed_ports = std::collections::BTreeSet::new();
                        for rule in after.iter().filter(|rule| rule_matches_ip(rule, ip)) {
                            let proto = rule["protocol"].as_str().unwrap();
                            let port_spec = rule["destination_port"].as_str().unwrap();
                            if !port_spec.is_empty() {
                                for range in port_spec.split(',') {
                                    let (first, last) =
                                        range.split_once('-').unwrap_or((range, range));
                                    for edge in [
                                        first.parse::<u16>().unwrap(),
                                        last.parse::<u16>().unwrap(),
                                    ] {
                                        probe.insert(edge.saturating_sub(1).max(1));
                                        probe.insert(edge.max(1));
                                        probe.insert(edge.saturating_add(1).max(1));
                                    }
                                }
                            }
                            if rule["action"] == "allow" && (proto.is_empty() || proto == "tcp") {
                                assert_eq!(
                                    proto, "tcp",
                                    "{gateway}: allow rule for destination {ip} must be tcp only"
                                );
                                assert!(
                                    !port_spec.is_empty(),
                                    "{gateway}: allow rule for destination {ip} must not allow all ports"
                                );
                                for range in port_spec.split(',') {
                                    assert!(
                                        !range.contains('-'),
                                        "{gateway}: allow rule for destination {ip} must not use a port range ({range})"
                                    );
                                    let p: u16 = range.parse().expect("single port");
                                    assert!(
                                        named(ip, p),
                                        "{gateway}: allow rule for destination {ip} opens unrequested port {p}"
                                    );
                                    allowed_ports.insert(p);
                                }
                            }
                        }
                        let expected_ports: std::collections::BTreeSet<u16> = wanted
                            .iter()
                            .filter(|d| d.address == ip)
                            .map(|d| d.port)
                            .collect();
                        assert_eq!(
                            allowed_ports, expected_ports,
                            "{gateway}: destination {ip} allowed TCP ports"
                        );
                        probe.into_iter().collect()
                    } else {
                        vec![1, 22, 80, 442, 443, 444, 8443, 65535]
                    };
                    for port in ports {
                        let was = before_compiled.allows(ip, "tcp", port);
                        let now = after_compiled.allows(ip, "tcp", port);
                        if named(ip, port) {
                            assert!(!was && now, "{gateway}: tcp {ip}:{port} is the destination");
                        } else {
                            assert_eq!(was, now, "{gateway}: tcp {ip}:{port}");
                            assert!(
                                !(is_destination && now),
                                "{gateway}: tcp {ip}:{port} is open"
                            );
                        }
                    }
                    for port in [1, 53, 123, 443, 65535] {
                        assert_eq!(
                            before_compiled.allows(ip, "udp", port),
                            after_compiled.allows(ip, "udp", port),
                            "{gateway}: udp {ip}:{port}"
                        );
                    }
                    assert_eq!(
                        before_compiled.allows(ip, "icmp4", 0),
                        after_compiled.allows(ip, "icmp4", 0),
                        "{gateway}: icmp {ip}"
                    );
                    // Every other IP protocol, which no rule can name: decided as before everywhere, so closed
                    // for a destination's address too. Nothing but tcp on the named port is newly open.
                    for protocol in ["gre", "ipip", "esp", "sctp"] {
                        assert_eq!(
                            before_compiled.allows(ip, protocol, 0),
                            after_compiled.allows(ip, protocol, 0),
                            "{gateway}: {protocol} {ip}"
                        );
                        assert!(
                            !(is_destination && after_compiled.allows(ip, protocol, 0)),
                            "{gateway}: {protocol} {ip} is open"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn an_address_of_the_host_or_one_that_is_no_destination_is_never_opened() {
        let hosts = json!(["10.20.30.1/24", "100.99.1.2/32"]);
        let gateway = Ipv4Addr::new(10, 90, 0, 1);
        let before = egress_rules_before(gateway, &hosts, None);
        // The node's own address on the other bridge, its tailnet address, the bridge gateway, an address of the
        // service subnet, loopback, the metadata address, a public address and a port of 0: a record that named any of
        // them changes no rule.
        for closed in [
            to([10, 20, 30, 1], 443),
            to([100, 99, 1, 2], 443),
            to([10, 90, 0, 1], 443),
            to([10, 90, 0, 7], 443),
            to([127, 0, 0, 1], 443),
            to([169, 254, 169, 254], 80),
            to([8, 8, 8, 8], 443),
            to([10, 20, 30, 40], 0),
        ] {
            assert_eq!(
                egress_rules(gateway, &hosts, None, &[closed]),
                before,
                "{closed:?}"
            );
        }
        // The network and broadcast addresses of the node's networks are the node's own too, when Incus tells the
        // netmask: a packet to one is answered by the host itself.
        let with_masks = json!(["10.20.30.1/24", "100.99.1.2/32"]);
        assert_eq!(
            egress_rules(gateway, &with_masks, None, &[]),
            egress_rules_before(gateway, &with_masks, None)
        );
        for closed in [to([10, 20, 30, 0], 443), to([10, 20, 30, 255], 443)] {
            assert_eq!(
                egress_rules(gateway, &with_masks, None, &[closed]),
                before,
                "{closed:?}"
            );
        }
        // Beside a real one it is still left out.
        let rules = egress_rules(
            gateway,
            &hosts,
            None,
            &[to([10, 20, 30, 1], 443), to([10, 20, 30, 40], 443)],
        );
        assert!(!allowed(&rules, Ipv4Addr::new(10, 20, 30, 1), "tcp", 443));
        assert!(allowed(&rules, Ipv4Addr::new(10, 20, 30, 40), "tcp", 443));
    }

    #[test]
    fn a_destination_at_the_end_of_a_range_or_beside_another_opens_only_itself() {
        let hosts = json!(["10.20.30.1/24", "100.99.1.2/32"]);
        let gateway = Ipv4Addr::new(10, 90, 0, 1);
        let before = egress_rules_before(gateway, &hosts, None);
        let cases: Vec<Vec<Destination>> = vec![
            // Both ends of each range, and the addresses beside the service /24.
            vec![to([10, 0, 0, 0], 443)],
            vec![to([10, 255, 255, 255], 443)],
            vec![to([172, 16, 0, 0], 443)],
            vec![to([172, 31, 255, 255], 443)],
            vec![to([192, 168, 0, 0], 443)],
            vec![to([192, 168, 255, 255], 443)],
            vec![to([100, 64, 0, 0], 443)],
            vec![to([100, 127, 255, 255], 443)],
            vec![to([10, 89, 255, 255], 443)],
            vec![to([10, 90, 1, 0], 443)],
            // Two neighbours, with the same port and with another; four in four ranges.
            vec![to([10, 20, 30, 40], 443), to([10, 20, 30, 41], 443)],
            vec![to([10, 20, 30, 41], 22), to([10, 20, 30, 40], 443)],
            vec![
                to([10, 0, 0, 0], 443),
                to([172, 31, 255, 255], 443),
                to([192, 168, 0, 0], 8443),
                to([100, 127, 255, 255], 22),
            ],
        ];
        for wanted in cases {
            let after = egress_rules(gateway, &hosts, None, &wanted);
            let more: Vec<Ipv4Addr> = wanted.iter().map(|d| d.address).collect();
            for ip in edges(&[&before, &after], &more) {
                for port in [1, 21, 22, 23, 442, 443, 444, 8442, 8443, 8444, 65535] {
                    let named = wanted.contains(&Destination { address: ip, port });
                    assert_eq!(
                        allowed(&after, ip, "tcp", port),
                        named || allowed(&before, ip, "tcp", port),
                        "{wanted:?}: tcp {ip}:{port}"
                    );
                    assert!(!(named && allowed(&before, ip, "tcp", port)));
                }
                for protocol in ["udp", "icmp4", "gre", "sctp"] {
                    assert_eq!(
                        allowed(&after, ip, protocol, 443),
                        allowed(&before, ip, protocol, 443),
                        "{wanted:?}: {protocol} {ip}"
                    );
                }
            }
            // Every named one is open, so none was dropped on the way.
            for one in &wanted {
                assert!(allowed(&after, one.address, "tcp", one.port), "{one:?}");
            }
        }
    }

    #[test]
    fn the_rules_of_a_destination_are_written_as_incus_reads_them() {
        let rules = egress_rules(
            Ipv4Addr::new(10, 90, 0, 1),
            &json!([]),
            None,
            &[to([10, 20, 30, 40], 443)],
        );
        let of = |index: usize| {
            let rule = &rules[index];
            [
                rule["action"].as_str().unwrap(),
                rule["destination"].as_str().unwrap(),
                rule["protocol"].as_str().unwrap(),
                rule["destination_port"].as_str().unwrap(),
            ]
            .map(str::to_owned)
        };
        assert_eq!(rules.len(), 9);
        assert_eq!(
            of(4),
            ["reject", "10.20.30.40/32", "tcp", "1-442,444-65535"]
        );
        assert_eq!(of(5), ["reject", "10.20.30.40/32", "udp", ""]);
        assert_eq!(of(6), ["reject", "10.20.30.40/32", "icmp4", ""]);
        assert_eq!(of(7), ["allow", "10.20.30.40/32", "tcp", "443"]);
        // The last allow names every address but the opened one: 32 ranges, one of each length, none of which holds
        // it. So what is not tcp on port 443 to that address matches no rule, and meets the NIC's default reject.
        let internet = of(8);
        assert_eq!(internet[0], "allow");
        assert_eq!(internet[2..], ["".to_owned(), "".to_owned()]);
        let ranges: Vec<&str> = internet[1].split(',').collect();
        assert_eq!(ranges.len(), 32);
        assert!(ranges.contains(&"128.0.0.0/1") && ranges.contains(&"10.20.30.41/32"));
        let opened = u32::from(Ipv4Addr::new(10, 20, 30, 40));
        assert!(!ranges.iter().any(|range| {
            let (base, prefix) = range.split_once('/').unwrap();
            destination::holds(
                u32::from(base.parse::<Ipv4Addr>().unwrap()),
                prefix.parse().unwrap(),
                opened,
            )
        }));
        // 10.0.0.0/8 without the service /24 and without the one address: no range of the reject holds it.
        let reject = rules[0]["destination"].as_str().unwrap();
        assert!(
            !reject
                .split(',')
                .any(|range| range == "10.0.0.0/8" || range == "10.20.30.40/32")
        );
        assert!(reject.split(',').any(|range| range == "10.20.30.41/32"));
        assert!(reject.split(',').any(|range| range == "100.64.0.0/10"));
    }

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, last)
    }

    #[test]
    fn blocks_run_from_the_top_of_the_subnet_down_and_never_hold_the_gateway() {
        let small = blocks("192.0.2.0/24", 29).unwrap();
        assert_eq!(small.len(), 30);
        assert_eq!(small[0].base, ip(248));
        assert_eq!(small[29].base, ip(16));
        let large = blocks("192.0.2.0/24", 28).unwrap();
        assert_eq!(large.len(), 15);
        assert_eq!(large[0].base, ip(240));
        assert_eq!(large[14].base, ip(16));
        assert_eq!(
            parse_block("192.0.2.224/28", "192.0.2.0/24"),
            Some(Block {
                base: ip(224),
                prefix: 28
            })
        );
        assert_eq!(
            parse_block("192.0.2.232/29", "192.0.2.0/24"),
            Some(Block {
                base: ip(232),
                prefix: 29
            })
        );
        for bad in [
            "192.0.2.0/28",
            "192.0.2.8/29",
            "192.0.2.225/28",
            "192.0.2.228/29",
            "192.0.2.224/27",
            "192.0.2.224/30",
            "192.0.3.224/28",
            "192.0.2.224",
        ] {
            assert_eq!(parse_block(bad, "192.0.2.0/24"), None, "{bad}");
        }
        assert!(blocks("192.0.2.0/25", 29).is_err());
        assert!(blocks("192.0.2.0/24", 27).is_err());
    }

    #[test]
    fn a_block_is_a_slash_29_unless_the_tenant_may_hold_more_than_eight_instances() {
        let caps = |instances| TenantCaps {
            instances,
            containers: instances,
            virtual_machines: 0,
            cpu: 4,
            memory: "8GiB".into(),
            disk: "64GiB".into(),
        };
        assert_eq!(block_prefix(&caps(1)), 29);
        assert_eq!(block_prefix(&caps(8)), 29);
        assert_eq!(block_prefix(&caps(9)), 28);
        assert_eq!(block_prefix(&caps(16)), 28);
    }

    #[test]
    fn a_block_holds_its_addresses_and_the_top_one_leaves_out_the_broadcast_address() {
        let block = Block {
            base: ip(224),
            prefix: 28,
        };
        assert_eq!(block.addresses().len(), 16);
        assert!(block.holds(ip(239)) && !block.holds(ip(240)) && !block.holds(ip(223)));
        let small = Block {
            base: ip(232),
            prefix: 29,
        };
        assert_eq!(small.addresses(), (232..=239).map(ip).collect::<Vec<_>>());
        assert!(small.overlaps(block) && block.overlaps(small));
        assert!(!small.overlaps(Block {
            base: ip(224),
            prefix: 29
        }));
        let top = Block {
            base: ip(248),
            prefix: 29,
        };
        assert_eq!(top.addresses().len(), 7);
        assert!(!top.addresses().contains(&ip(255)));
        assert_eq!(small.text(), "192.0.2.232/29");
    }

    #[test]
    fn the_ranges_outside_a_block_cover_the_subnet_and_nothing_of_the_block() {
        for block in [
            Block {
                base: ip(224),
                prefix: 28,
            },
            Block {
                base: ip(232),
                prefix: 29,
            },
            Block {
                base: ip(16),
                prefix: 29,
            },
        ] {
            let ranges = block.outside();
            assert_eq!(ranges.len() as u32, block.prefix - 24);
            // Every address of the /24 is in exactly one range, or in the block.
            for last in 0u32..=255 {
                let address = u32::from(ip(0)) | last;
                let covered = ranges
                    .iter()
                    .filter(|range| {
                        let (base, length) = range.split_once('/').unwrap();
                        let length: u32 = length.parse().unwrap();
                        let mask = u32::MAX << (32 - length);
                        address & mask == u32::from(base.parse::<Ipv4Addr>().unwrap())
                    })
                    .count();
                assert_eq!(
                    covered,
                    usize::from(!block.holds(Ipv4Addr::from(address))),
                    "{last}"
                );
            }
        }
        assert_eq!(
            Block {
                base: ip(224),
                prefix: 28
            }
            .outside(),
            [
                "192.0.2.0/25",
                "192.0.2.128/26",
                "192.0.2.192/27",
                "192.0.2.240/28"
            ]
        );
    }

    /// A provider nothing may reach: the block is checked before the first read.
    struct Unreached;

    impl arca_kernel::plugin::Provider for Unreached {
        fn observe(
            &self,
            _: &arca_kernel::desired::EntryId,
            _: &[String],
            _: &arca_kernel::plugin::Observe,
        ) -> Result<Value, arca_kernel::plugin::EffectRefusal> {
            Err(arca_kernel::plugin::EffectRefusal::Provider(
                "reached the provider".into(),
            ))
        }
        fn plan(
            &self,
            _: &arca_kernel::desired::EntryId,
            _: &EffectOp,
        ) -> Result<arca_kernel::plugin::Planned, arca_kernel::plugin::EffectRefusal> {
            unreachable!("no write is planned")
        }
        fn effect(
            &mut self,
            _: &arca_kernel::desired::EntryId,
            _: &EffectOp,
            _: &arca_kernel::plugin::Planned,
        ) -> Result<
            (
                arca_kernel::ownership::ObjectRef,
                arca_kernel::journal::Inverse,
            ),
            arca_kernel::plugin::EffectRefusal,
        > {
            unreachable!("no write is made")
        }
    }

    /// What `Tenant::apply` answers for a tenant of `instances` at `block`: `Config` when the record is refused,
    /// and the provider's refusal when the record passed every check and the first read was made.
    fn applied(instances: u32, block: &str) -> PluginError {
        let cfg = TenantConfig {
            id: "aaaaaaaa".into(),
            label: None,
            project: "arcak-t-aaaaaaaa".into(),
            bridge: BRIDGE.into(),
            cidr: "192.0.2.0/24".into(),
            block: block.into(),
            pool: "pool1".into(),
            caps: TenantCaps {
                instances,
                containers: instances,
                virtual_machines: 0,
                cpu: 4,
                memory: "8GiB".into(),
                disk: "64GiB".into(),
            },
            created: 0,
            snapshots: false,
        };
        let manifest = Tenant::manifest();
        let mut provider = Unreached;
        let mut journal =
            arca_kernel::journal::Journal::open(arca_kernel::journal::MemJournal::default())
                .expect("journal");
        Tenant::apply(
            &mut Ctx::new(
                arca_kernel::desired::EntryId("tenant-aaaaaaaa".into()),
                &manifest,
                &mut provider,
                &mut journal,
                0,
            ),
            &cfg,
        )
        .expect_err("the unreachable provider ends every apply")
    }

    #[test]
    fn apply_refuses_a_block_with_fewer_addresses_than_the_tenant_may_hold() {
        let refused = |error: PluginError| matches!(error, PluginError::Config(_));
        // The subnet's top /29 has 7 addresses: 8 instances do not fit, 7 do, and 8 fit one block lower.
        assert!(refused(applied(8, "192.0.2.248/29")));
        assert!(!refused(applied(7, "192.0.2.248/29")));
        assert!(!refused(applied(8, "192.0.2.240/29")));
        // The top /28 has 15: 16 instances do not fit, 15 do, and 16 fit one block lower.
        assert!(refused(applied(16, "192.0.2.240/28")));
        assert!(!refused(applied(15, "192.0.2.240/28")));
        assert!(!refused(applied(16, "192.0.2.224/28")));
        // A /29 never holds more than 8, wherever it is.
        assert!(refused(applied(9, "192.0.2.232/29")));
    }

    #[test]
    fn caps_are_bounded_by_a_block_and_by_their_own_count() {
        let caps = |instances, containers, virtual_machines| TenantCaps {
            instances,
            containers,
            virtual_machines,
            cpu: 4,
            memory: "8GiB".into(),
            disk: "64GiB".into(),
        };
        assert!(caps_ok(&caps(16, 16, 2), size_text_ok));
        assert!(!caps_ok(&caps(17, 4, 0), size_text_ok));
        assert!(!caps_ok(&caps(0, 0, 0), size_text_ok));
        assert!(!caps_ok(&caps(4, 5, 0), size_text_ok));
        assert!(!caps_ok(&caps(4, 4, 5), size_text_ok));
        let mut bad = caps(4, 4, 1);
        bad.memory = "8".into();
        assert!(!caps_ok(&bad, size_text_ok));
        let mut bad = caps(4, 4, 1);
        bad.cpu = 0;
        assert!(!caps_ok(&bad, size_text_ok));
    }

    #[test]
    fn a_functions_rules_are_a_services_without_the_way_out_and_with_one_allow_for_each_link() {
        let gateway = Ipv4Addr::new(10, 90, 0, 1);
        let hosts = json!(["10.90.0.1/24", "172.16.7.5/24"]);
        let link = |address: [u8; 4], port: u16| Destination {
            address: Ipv4Addr::from(address),
            port,
        };
        let allows = |rules: &[Value]| -> Vec<(String, String, String)> {
            rules
                .iter()
                .filter(|rule| rule["action"] == "allow")
                .map(|rule| {
                    (
                        rule["destination"].as_str().unwrap_or_default().to_string(),
                        rule["protocol"].as_str().unwrap_or_default().to_string(),
                        rule["destination_port"]
                            .as_str()
                            .unwrap_or_default()
                            .to_string(),
                    )
                })
                .collect()
        };
        // With no link and no destination nothing is allowed at all: every packet meets the NIC's default, reject.
        let service = egress_rules(gateway, &hosts, None, &[]);
        let bare = function_egress_rules(gateway, &hosts, &[], &[], false);
        assert_eq!(service.last().expect("a rule")["description"], "internet");
        assert_eq!(
            bare,
            service[..service.len() - 1],
            "a service's rules less its last"
        );
        assert!(allows(&bare).is_empty());
        // Each linked service is one allow: tcp, its address, its port. Two ports of one address share a rule.
        let linked = function_egress_rules(
            gateway,
            &hosts,
            &[],
            &[
                link([10, 90, 0, 12], 5432),
                link([10, 90, 0, 10], 4222),
                link([10, 90, 0, 10], 8222),
            ],
            false,
        );
        assert_eq!(
            allows(&linked),
            [
                (
                    "10.90.0.10/32".to_string(),
                    "tcp".to_string(),
                    "4222,8222".to_string()
                ),
                (
                    "10.90.0.12/32".to_string(),
                    "tcp".to_string(),
                    "5432".to_string()
                ),
            ]
        );
        // A link a record should never hold opens nothing: the gateway, another of the node's addresses, an address
        // outside the service subnet, a public one, and port 0.
        let odd = function_egress_rules(
            gateway,
            &hosts,
            &[],
            &[
                link([10, 90, 0, 1], 53),
                link([172, 16, 7, 5], 22),
                link([10, 91, 0, 10], 4222),
                link([203, 0, 113, 9], 443),
                link([10, 90, 0, 10], 0),
            ],
            false,
        );
        assert_eq!(odd, bare);
        // A private destination is opened as a service's is, and still no rule lets everything else out.
        let destination = [link([10, 4, 0, 9], 443)];
        let with = function_egress_rules(
            gateway,
            &hosts,
            &destination,
            &[link([10, 90, 0, 10], 4222)],
            false,
        );
        assert_eq!(
            allows(&with),
            [
                (
                    "10.4.0.9/32".to_string(),
                    "tcp".to_string(),
                    "443".to_string()
                ),
                (
                    "10.90.0.10/32".to_string(),
                    "tcp".to_string(),
                    "4222".to_string()
                ),
            ]
        );
        // A definition that names the internet ends with one allow: every address outside the service /24, and
        // outside a private destination's own address. The rejects before it are a service's, unchanged.
        let open = function_egress_rules(
            gateway,
            &hosts,
            &destination,
            &[link([10, 90, 0, 10], 4222)],
            true,
        );
        assert_eq!(&open[..open.len() - 1], &with[..]);
        let last = open.last().expect("a rule");
        assert_eq!(last["action"], "allow");
        assert_eq!(last["protocol"], "", "every protocol: {last}");
        let ranges: Vec<&str> = last["destination"]
            .as_str()
            .expect("a destination")
            .split(',')
            .collect();
        let inside = |ip: [u8; 4]| {
            let ip = u32::from(Ipv4Addr::from(ip));
            ranges.iter().any(|range| {
                let (base, length) = range.split_once('/').expect("a range");
                let base = u32::from(base.parse::<Ipv4Addr>().expect("an address"));
                let length: u32 = length.parse().expect("a length");
                destination::holds(base, length, ip)
            })
        };
        assert!(inside([203, 0, 113, 9]) && inside([140, 82, 112, 6]));
        assert!(!inside([10, 90, 0, 10]) && !inside([10, 90, 0, 200]) && !inside([10, 4, 0, 9]));
        assert!(with.iter().all(|rule| rule["description"] != "internet"));
        let service = egress_rules(gateway, &hosts, None, &destination);
        assert_eq!(with[..with.len() - 1], service[..service.len() - 1]);
    }

    #[test]
    fn a_job_machine_reaches_nothing_of_its_subnet_and_the_internet_past_the_rejects() {
        // The job machines' own bridge, and the node's service subnet routed through the host.
        let hosts = json!([
            "192.0.2.1/24",
            "198.51.100.1/24",
            "100.99.1.2/32",
            "fd00::1/64"
        ]);
        let gateway = Ipv4Addr::new(192, 0, 2, 1);
        let closed = ["192.0.2.0/24".to_string(), "198.51.100.0/24".to_string()];
        let rules = job_egress_rules(gateway, &closed, &hosts);
        // The same order and shape as a tenant service's rules: the first rule rejects the closed subnets instead of
        // the subnet outside a block, then the gateway's DHCP and DNS, then the same rejects and the internet.
        let block = blocks("192.0.2.0/24", 29).unwrap()[0];
        let tenant = egress_rules(gateway, &hosts, Some(block), &[]);
        let shape = |rules: &[Value]| {
            rules
                .iter()
                .map(|rule| {
                    (
                        rule["action"].clone(),
                        rule["protocol"].clone(),
                        rule["destination_port"].clone(),
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(shape(&rules), shape(&tenant));
        assert_eq!(rules[1..4], tenant[1..4], "DHCP and DNS on the gateway");
        assert_eq!(
            rules[5..],
            tenant[5..],
            "IPv6, reserved, the host and the internet"
        );
        assert_eq!(
            rules[0],
            rule(
                json!({"action":"reject", "destination":"192.0.2.0/24,198.51.100.0/24",
                "description":"the job machines' whole subnet and the node's service subnet: a job machine has no block of its own"})
            )
        );
        assert_eq!(rules.last().unwrap()["description"], "internet");
        // As Incus weighs them: no address of either subnet, the gateways and every neighbour among them, on any
        // protocol.
        for subnet in [[192, 0, 2], [198, 51, 100]] {
            for last in 0..=255u8 {
                let to = Ipv4Addr::new(subnet[0], subnet[1], subnet[2], last);
                for (protocol, port) in [
                    ("tcp", 443),
                    ("tcp", 8443),
                    ("udp", 53),
                    ("tcp", 53),
                    ("udp", 67),
                    ("icmp4", 0),
                    ("gre", 0),
                ] {
                    assert!(
                        !allowed(&rules, to, protocol, port),
                        "{to} {protocol} {port}"
                    );
                }
            }
        }
        // Nothing private, the tailnet, link-local, loopback, multicast, broadcast or the host's own addresses.
        for to in [
            [10, 0, 0, 5],
            [172, 16, 3, 4],
            [192, 168, 1, 1],
            [100, 64, 0, 1],
            [100, 99, 1, 2],
            [169, 254, 1, 1],
            [127, 0, 0, 1],
            [224, 0, 0, 1],
            [255, 255, 255, 255],
            [0, 1, 2, 3],
            [240, 0, 0, 1],
        ] {
            let to = Ipv4Addr::from(to);
            assert!(!allowed(&rules, to, "tcp", 443), "{to}");
            assert!(!allowed(&rules, to, "udp", 53), "{to}");
        }
        // And the rest of the world.
        for to in [[203, 0, 113, 9], [8, 8, 4, 4]] {
            let to = Ipv4Addr::from(to);
            assert!(allowed(&rules, to, "tcp", 443), "{to}");
            assert!(allowed(&rules, to, "udp", 53), "{to}");
        }
        assert!(
            rules
                .iter()
                .any(|rule| rule["action"] == "reject" && rule["destination"] == "::/0")
        );
    }

    #[test]
    fn a_job_machines_rules_assume_no_slash_24() {
        // A private bridge smaller than a /24: the other half of its /24 is no part of the bridge, and stays rejected
        // with every private range, whole.
        let hosts = json!(["10.20.30.129/25"]);
        let gateway = Ipv4Addr::new(10, 20, 30, 129);
        let rules = job_egress_rules(gateway, &["10.20.30.128/25".to_string()], &hosts);
        assert_eq!(rules[0]["destination"], "10.20.30.128/25");
        for last in [1u8, 5, 64, 127, 128, 200, 255] {
            let to = Ipv4Addr::new(10, 20, 30, last);
            assert!(!allowed(&rules, to, "tcp", 443), "{to}");
        }
        for to in [[10, 20, 31, 1], [10, 0, 0, 1], [10, 255, 255, 254]] {
            assert!(!allowed(&rules, Ipv4Addr::from(to), "tcp", 443), "{to:?}");
        }
        let private = rules
            .iter()
            .find(|rule| {
                rule["description"]
                    .as_str()
                    .unwrap_or("")
                    .starts_with("RFC1918")
            })
            .expect("the private ranges");
        assert_eq!(
            private["destination"],
            "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,169.254.0.0/16,127.0.0.0/8"
        );
        assert!(allowed(&rules, Ipv4Addr::new(203, 0, 113, 9), "tcp", 443));
    }
}
