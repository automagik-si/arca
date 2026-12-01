//! A workspace's network policy file, version 2: what the kernel writes for the root helper, and the bounds the helper
//! holds it to. The file is data, never firewall text: addresses and ports, typed, which the helper's fixed templates
//! print. The kernel renders it from each workspace's tenant policy ([`TenantPolicy::workspace_rules`]) before it
//! commits a desired document; a render error refuses that commit in words.
//!
//! A link grant becomes an `incoming` item, the front a `front` (none while held), the internet a flag. Everything
//! else a workspace's egress does is the same for every workspace, so the helper's template carries it ([`egress`])
//! and the render only checks that the tenant policy still says it, in its order: DNS on the gateway, the service
//! subnet outside the record's block exactly, and the private, special and IPv6 rejects equal to the [`FLOOR`] without
//! the service subnet, per family. The host's own addresses are skipped: a packet to one is a local delivery, and the
//! helper admits only DNS to the gateway from a workspace, so the file does not change when they do.
use crate::check_cidr;
use crate::destination;
use crate::tenant::{Block, PolicyRule, Purpose, TenantPolicy, parse_block};
use arca_kernel::ownership::tenant_id_ok;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

pub const VERSION: u32 = 2;
/// The largest file the helper reads.
pub const MAX_BYTES: usize = 64 * 1024;
/// A node's slots are 1 to 254.
pub const MAX_WORKSPACES: usize = 254;
/// The most link grants the file carries, its workspaces' together.
pub const MAX_GRANTS: usize = 64;
pub const MAX_FRONT_PORTS: usize = 8;
/// What no workspace reaches, whatever its policy: this network, the private ranges, the tailnet's CGNAT range,
/// loopback, link-local, multicast and reserved. The helper makes each an `unreachable` route in every workspace's
/// namespace and drops it in egress; the service subnet inside one of them is reached through more specific routes.
pub const FLOOR: [&str; 9] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

/// The file: `{v, seq, workspaces}`, the workspaces in the order of their ids.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceNet {
    pub v: u32,
    /// The desired document's seq the file was rendered from.
    pub seq: u64,
    pub workspaces: Vec<Workspace>,
}

/// One workspace: its tenant, block and address as the kernel's record has them, and what may reach it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Workspace {
    pub svc: String,
    pub tenant: String,
    pub block: String,
    pub addr: Ipv4Addr,
    pub internet: bool,
    pub incoming: Vec<Grant>,
    pub front: Option<Front>,
}

/// A linked service at `addr` may open tcp `port`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub addr: Ipv4Addr,
    pub port: u16,
}

/// The node's front may open these tcp ports.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Front {
    pub addr: Ipv4Addr,
    pub ports: Vec<u16>,
}

/// What the node's root-owned receipt says of its service subnet.
#[derive(Clone, Debug)]
pub struct Site {
    /// The service /24.
    pub cidr: String,
    pub front: Ipv4Addr,
    /// The host's public IPv4 addresses.
    pub public: Vec<Ipv4Addr>,
}

/// One workspace as the kernel's records give it.
pub struct Source<'a> {
    pub svc: &'a str,
    pub tenant: &'a str,
    pub block: Block,
    pub addr: Ipv4Addr,
    pub policy: &'a TenantPolicy,
    pub front_held: bool,
}

/// The file's bytes for document `seq`, one line of JSON and its newline: the same for the same records, whatever the
/// host's own addresses are.
pub fn render(seq: u64, site: &Site, sources: &[Source<'_>]) -> Result<Vec<u8>, String> {
    let mut workspaces = sources
        .iter()
        .map(|source| entry(site, source).map_err(|why| format!("workspace {}: {why}", source.svc)))
        .collect::<Result<Vec<_>, _>>()?;
    workspaces.sort_by(|a, b| a.svc.cmp(&b.svc));
    let file = WorkspaceNet {
        v: VERSION,
        seq,
        workspaces,
    };
    check(&file, site)?;
    let mut bytes = serde_json::to_vec(&file).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    if bytes.len() > MAX_BYTES {
        return Err(format!(
            "the workspace policy is {} bytes; the helper reads at most {MAX_BYTES}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// The egress a workspace's template keeps, the order the render checks the tenant policy against.
const EGRESS: [Purpose; 7] = [
    Purpose::OutsideBlock,
    Purpose::Dns,
    Purpose::Dns,
    Purpose::PrivateRanges,
    Purpose::Ipv6,
    Purpose::Special,
    Purpose::Host,
];

fn entry(site: &Site, source: &Source<'_>) -> Result<Workspace, String> {
    let gateway = check_cidr(&site.cidr, &[]).map_err(String::from)?;
    let subnet = format!("{}/24", Ipv4Addr::from(u32::from(gateway) & 0xffff_ff00));
    let list = source.policy.workspace_rules();
    let (fixed, rest) = list.egress.split_at(EGRESS.len().min(list.egress.len()));
    if fixed.iter().map(|rule| rule.purpose).ne(EGRESS) {
        return Err("its tenant policy's egress is not in the order a workspace keeps".into());
    }
    let reject = |rule: &PolicyRule| {
        !rule.allow && rule.source.is_empty() && rule.protocol.is_empty() && rule.ports.is_empty()
    };
    let dns = |rule: &PolicyRule, protocol| {
        rule.allow
            && rule.source.is_empty()
            && rule.destination == [format!("{gateway}/32")]
            && rule.protocol == protocol
            && rule.ports == ["53"]
    };
    let names = |rules: &[&PolicyRule], extra: &[&str]| {
        spans(
            rules
                .iter()
                .flat_map(|rule| rule.destination.iter().map(String::as_str))
                .chain(extra.iter().copied()),
        )
    };
    // Whether no rule names an address of `cidr`: with the union above, a rule list names exactly the rest.
    let apart = |rules: &[&PolicyRule], cidr: &str| match (names(rules, &[]), spans([cidr])) {
        (Some(named), Some(range)) => named
            .iter()
            .all(|(first, last)| *last < range[0].0 || *first > range[0].1),
        _ => false,
    };
    let [outside, udp, tcp, private, ipv6, special, _host] = fixed else {
        unreachable!("the purposes matched");
    };
    let block = source.block.text();
    if !reject(outside)
        || names(&[outside], &[&block]) != spans([subnet.as_str()])
        || !apart(&[outside], &block)
    {
        return Err("its tenant policy's block is not its record's".into());
    }
    if !dns(udp, "udp") || !dns(tcp, "tcp") {
        return Err("its tenant policy's DNS is not the gateway's".into());
    }
    let floor = spans(FLOOR.iter().copied().chain([subnet.as_str()]));
    if !reject(private)
        || !reject(special)
        || names(&[private, special], &[&subnet]) != floor
        || !apart(&[private, special], &subnet)
    {
        return Err("its tenant policy's IPv4 rejects are not the floor".into());
    }
    if !reject(ipv6) || ipv6.destination != ["::/0"] {
        return Err("its tenant policy's IPv6 reject is not all of IPv6".into());
    }
    let internet = match rest {
        [] => false,
        [rule]
            if rule.purpose == Purpose::Internet
                && rule.allow
                && rule.source.is_empty()
                && rule.destination.is_empty()
                && rule.protocol.is_empty()
                && rule.ports.is_empty() =>
        {
            true
        }
        _ => return Err("its tenant policy's egress has a rule a workspace cannot carry".into()),
    };
    let mut incoming = Vec::new();
    let mut front = None;
    let foreign = || Err("its tenant policy's ingress has a rule a workspace cannot carry".into());
    for rule in &list.ingress {
        // One tcp rule from one address to single ports: a range or every port is not a grant.
        let from = rule
            .source
            .strip_suffix("/32")
            .and_then(|ip| ip.parse::<Ipv4Addr>().ok());
        let ports = rule
            .ports
            .iter()
            .map(|port| port.parse::<u16>().ok())
            .collect::<Option<Vec<_>>>()
            .filter(|ports| !ports.is_empty());
        let (Some(addr), Some(ports)) = (from, ports) else {
            return foreign();
        };
        if !rule.allow || rule.protocol != "tcp" || !rule.destination.is_empty() {
            return foreign();
        }
        match rule.purpose {
            Purpose::Link => incoming.extend(ports.into_iter().map(|port| Grant { addr, port })),
            Purpose::Front if front.is_none() => front = Some(Front { addr, ports }),
            _ => return foreign(),
        }
    }
    Ok(Workspace {
        svc: source.svc.into(),
        tenant: source.tenant.into(),
        block,
        addr: source.addr,
        internet,
        incoming,
        front: front.filter(|_| !source.front_held),
    })
}

/// Each range as `(first, last)`, joined where they touch or overlap: one form for one set of addresses, however its
/// ranges are cut. None when a range is not `a.b.c.d/n`.
fn spans<'a>(cidrs: impl IntoIterator<Item = &'a str>) -> Option<Vec<(u64, u64)>> {
    let mut spans = cidrs
        .into_iter()
        .map(|cidr| {
            let (ip, length) = cidr.split_once('/')?;
            let ip = u64::from(u32::from(ip.parse::<Ipv4Addr>().ok()?));
            let length = length.parse::<u32>().ok().filter(|length| *length <= 32)?;
            let size = 1u64 << (32 - length);
            let first = ip & !(size - 1);
            Some((first, first + size - 1))
        })
        .collect::<Option<Vec<_>>>()?;
    spans.sort_unstable();
    let mut joined: Vec<(u64, u64)> = Vec::new();
    for (first, last) in spans {
        match joined.last_mut() {
            Some(span) if first <= span.1 + 1 => span.1 = span.1.max(last),
            _ => joined.push((first, last)),
        }
    }
    Some(joined)
}

/// The file the helper reads: at most [`MAX_BYTES`], every field known and typed, and within [`check`]'s bounds. A
/// refusal is "no policy": the helper applies nothing of the file, and every table keeps the digest it has.
pub fn parse(bytes: &[u8], site: &Site) -> Result<WorkspaceNet, String> {
    if bytes.len() > MAX_BYTES {
        return Err(format!(
            "the workspace policy is {} bytes; the helper reads at most {MAX_BYTES}",
            bytes.len()
        ));
    }
    let file = serde_json::from_slice::<WorkspaceNet>(bytes).map_err(|error| {
        format!("the workspace policy is not a version {VERSION} file: {error}")
    })?;
    check(&file, site)?;
    Ok(file)
}

/// The bounds that need no slot record: ids, a tenant block of the service subnet, an address of that block that is
/// not the /24's first or last, the gateway or the front, links from the same block on ports 1 to 65535, the
/// receipt's front, an address of the /24 that is not its first, its last or the gateway, with 1 to
/// [`MAX_FRONT_PORTS`] ports, and bounded counts. An entry with no slot is held to them too.
/// What one entry says of another (a workspace or an address named twice) is [`plan`]'s, slot by slot: a stopped or
/// unclaimed entry never fails the file.
pub fn check(file: &WorkspaceNet, site: &Site) -> Result<(), String> {
    let gateway = check_cidr(&site.cidr, &[]).map_err(String::from)?;
    if file.v != VERSION {
        return Err(format!(
            "the workspace policy is version {}, not {VERSION}",
            file.v
        ));
    }
    if file.workspaces.len() > MAX_WORKSPACES {
        return Err(format!(
            "the workspace policy names {} workspaces; a node holds at most {MAX_WORKSPACES}",
            file.workspaces.len()
        ));
    }
    let grants = file
        .workspaces
        .iter()
        .map(|ws| ws.incoming.len())
        .sum::<usize>();
    if grants > MAX_GRANTS {
        return Err(format!(
            "the workspace policy names {grants} links; a file holds at most {MAX_GRANTS}"
        ));
    }
    let edge = |ip: Ipv4Addr| matches!(u32::from(ip) & 0xff, 0 | 0xff);
    for ws in &file.workspaces {
        let refuse = |why: &str| Err(format!("workspace {:?}: {why}", ws.svc));
        let svc_ok = ws.svc.len() == 32
            && ws
                .svc
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if !svc_ok {
            return refuse("not a workspace id");
        }
        if !tenant_id_ok(&ws.tenant) {
            return refuse("its tenant is not a tenant id");
        }
        let Some(block) = parse_block(&ws.block, &site.cidr) else {
            return refuse("its block is not a tenant block of the service subnet");
        };
        if !block.holds(ws.addr) || edge(ws.addr) || ws.addr == gateway || ws.addr == site.front {
            return refuse("its address is not one its block gives a workspace");
        }
        let mut grants = BTreeSet::new();
        for grant in &ws.incoming {
            if !block.holds(grant.addr) || edge(grant.addr) || grant.addr == ws.addr {
                return refuse("a link comes from outside its block or from itself");
            }
            if grant.port == 0 || !grants.insert((grant.addr, grant.port)) {
                return refuse("a link names port 0 or is named twice");
            }
        }
        if let Some(front) = &ws.front {
            let ports = front.ports.iter().collect::<BTreeSet<_>>();
            let subnet = |ip: Ipv4Addr| u32::from(ip) >> 8 == u32::from(gateway) >> 8;
            if front.addr != site.front
                || !subnet(front.addr)
                || edge(front.addr)
                || front.addr == gateway
            {
                return refuse(
                    "its front is not the node's, or not an address of the service subnet",
                );
            }
            if !(1..=MAX_FRONT_PORTS).contains(&front.ports.len())
                || ports.len() != front.ports.len()
                || ports.contains(&0)
            {
                return refuse("its front names no port, port 0, a port twice or too many ports");
            }
        }
    }
    Ok(())
}

/// One rule of a workspace's egress chain, in order: accept or drop what goes to `to` (every address when empty), on
/// `protocol` and `port` when named.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EgressRule {
    pub accept: bool,
    pub to: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// A checked entry's egress, the order the tenant policy holds it in: DNS on the gateway, its own block but the
/// /24's last address, then drops of the floor, the rest of the /24 and the host's public addresses, the internet when
/// the entry has it, and a drop of everything else.
pub fn egress(ws: &Workspace, site: &Site) -> Result<Vec<EgressRule>, String> {
    let gateway = check_cidr(&site.cidr, &[]).map_err(String::from)?;
    let subnet = u32::from(gateway) & 0xffff_ff00;
    let block = parse_block(&ws.block, &site.cidr)
        .ok_or_else(|| format!("workspace {}: its block is not a tenant block", ws.svc))?;
    let rule = |accept, to: Vec<String>| EgressRule {
        accept,
        to,
        protocol: None,
        port: None,
    };
    let dns = |protocol| EgressRule {
        protocol: Some(protocol),
        port: Some(53),
        ..rule(true, vec![format!("{gateway}/32")])
    };
    let own = destination::cut(
        vec![(u32::from(block.base), block.prefix)],
        [Ipv4Addr::from(subnet | 0xff)],
    )
    .into_iter()
    .map(|(ip, length)| format!("{}/{length}", Ipv4Addr::from(ip)))
    .collect();
    let mut rules = vec![
        dns("udp"),
        dns("tcp"),
        rule(true, own),
        rule(false, FLOOR.map(String::from).to_vec()),
        rule(false, vec![format!("{}/24", Ipv4Addr::from(subnet))]),
    ];
    if !site.public.is_empty() {
        let public = site.public.iter().map(|ip| format!("{ip}/32")).collect();
        rules.push(rule(false, public));
    }
    if ws.internet {
        rules.push(rule(true, Vec::new()));
    }
    rules.push(rule(false, Vec::new()));
    Ok(rules)
}

/// A slot as root's ledger records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    pub slot: u8,
    pub svc: String,
    pub tenant: String,
    pub block: String,
    pub addr: Ipv4Addr,
}

/// What the helper does with one slot of a parsed file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Build the slot's tables from the file's workspace at this index.
    Apply(usize),
    /// Take this slot alone down the ladder, for this reason; every other slot keeps its tables.
    Ladder(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Each ledger slot, in the ledger's order.
    pub slots: Vec<(u8, Outcome)>,
    /// The workspaces of the file that hold no slot (stopped, or not claimed yet): nothing is made for them.
    pub skipped: Vec<String>,
}

/// Each slot of a parsed file against root's ledger. A slot whose workspace the file leaves out or names twice, or
/// names with another tenant, block or address, ladders alone, and so do slots that share a workspace or an address; a
/// workspace with no slot is skipped, whatever address it proposes. None of them refuses the file.
pub fn plan(file: &WorkspaceNet, ledger: &[Slot]) -> Plan {
    let slots = ledger
        .iter()
        .map(|slot| {
            let index = file.workspaces.iter().position(|ws| ws.svc == slot.svc);
            let outcome = match index.map(|index| (index, &file.workspaces[index])) {
                _ if ledger.iter().filter(|other| other.svc == slot.svc).count() > 1 => {
                    Outcome::Ladder("its workspace holds another slot too".into())
                }
                _ if ledger
                    .iter()
                    .filter(|other| other.addr == slot.addr)
                    .count()
                    > 1 =>
                {
                    Outcome::Ladder("its address is another slot's too".into())
                }
                _ if file
                    .workspaces
                    .iter()
                    .filter(|ws| ws.svc == slot.svc)
                    .count()
                    > 1 =>
                {
                    Outcome::Ladder("the policy names its workspace twice".into())
                }
                None => Outcome::Ladder("its workspace is not in the policy".into()),
                Some((_, ws)) if ws.tenant != slot.tenant => {
                    Outcome::Ladder("the policy names another tenant than its claim".into())
                }
                Some((_, ws)) if ws.block != slot.block => {
                    Outcome::Ladder("the policy names another block than its tenant's".into())
                }
                Some((_, ws)) if ws.addr != slot.addr => {
                    Outcome::Ladder("the policy names another address than its slot's".into())
                }
                Some((index, _)) => Outcome::Apply(index),
            };
            (slot.slot, outcome)
        })
        .collect();
    let skipped = file
        .workspaces
        .iter()
        .filter(|ws| ledger.iter().all(|slot| slot.svc != ws.svc))
        .map(|ws| ws.svc.clone())
        .collect();
    Plan { slots, skipped }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tenant::egress_policy;
    use serde_json::{Value, json};

    const A: &str = "0123456789abcdef0123456789abcdef";
    const B: &str = "fedcba9876543210fedcba9876543210";

    fn site() -> Site {
        Site {
            cidr: "192.0.2.0/24".into(),
            front: Ipv4Addr::new(192, 0, 2, 10),
            public: vec![
                Ipv4Addr::new(198, 51, 100, 7),
                Ipv4Addr::new(203, 0, 113, 9),
            ],
        }
    }

    /// The node's own addresses as Incus reports them: an uplink, a tailnet address, the service bridge, an IPv6 one.
    fn hosts() -> Value {
        json!([
            "198.51.100.7/24",
            "203.0.113.9/32",
            "192.0.2.1/24",
            "2001:db8::1/64"
        ])
    }

    fn block(text: &str, cidr: &str) -> Block {
        parse_block(text, cidr).unwrap()
    }

    /// A tenant service's policy as the kernel builds it: the gateway's management port (which a workspace drops),
    /// each link, the front to `front` ports, and the tenant egress of its block.
    fn policy(
        site: &Site,
        block: Block,
        links: &[(&str, u16)],
        front: &str,
        hosts: &Value,
    ) -> TenantPolicy {
        let gateway = check_cidr(&site.cidr, &[]).unwrap();
        let from = |purpose, address: &str, ports: &str| {
            PolicyRule::new(purpose, true, vec![], "a grant")
                .from_address(address)
                .on("tcp", ports)
        };
        let mut ingress = vec![from(Purpose::Management, &gateway.to_string(), "8443")];
        for (address, port) in links {
            ingress.push(from(Purpose::Link, address, &port.to_string()));
        }
        if !front.is_empty() {
            ingress.push(from(Purpose::Front, &site.front.to_string(), front));
        }
        TenantPolicy {
            ingress,
            egress: egress_policy(gateway, hosts, Some(block), &[]),
        }
    }

    fn two(hosts: &Value) -> [(TenantPolicy, &'static str, Block, Ipv4Addr); 2] {
        let cidr = "192.0.2.0/24";
        let a = block("192.0.2.240/28", cidr);
        let b = block("192.0.2.224/28", cidr);
        [
            (
                policy(&site(), b, &[], "3082", hosts),
                "bbbbbbbb",
                b,
                Ipv4Addr::new(192, 0, 2, 225),
            ),
            (
                policy(&site(), a, &[("192.0.2.243", 8080)], "3082", hosts),
                "aaaaaaaa",
                a,
                Ipv4Addr::new(192, 0, 2, 241),
            ),
        ]
    }

    fn sources<'a>(
        two: &'a [(TenantPolicy, &'static str, Block, Ipv4Addr); 2],
        held: &str,
    ) -> Vec<Source<'a>> {
        two.iter()
            .zip([B, A])
            .map(|((policy, tenant, block, addr), svc)| Source {
                svc,
                tenant,
                block: *block,
                addr: *addr,
                policy,
                front_held: svc == held,
            })
            .collect()
    }

    fn golden() -> Vec<u8> {
        include_bytes!("../tests/golden/workspace-net-v2.json").to_vec()
    }

    #[test]
    fn the_policy_file_refuses_what_root_would_and_reads_the_golden() {
        let site = site();
        let file = parse(&golden(), &site).expect("the golden file reads");
        assert_eq!((file.v, file.seq, file.workspaces.len()), (2, 42, 2));
        let text: Value = serde_json::from_slice(&golden()).unwrap();
        let change = |what: &str, edit: &dyn Fn(&mut Value)| {
            let mut file = text.clone();
            edit(&mut file);
            (what.to_string(), serde_json::to_vec(&file).unwrap())
        };
        let mut cases = vec![
            change("version 3", &|f| f["v"] = json!(3)),
            change("unknown field", &|f| f["x"] = json!(1)),
            change("unknown entry field", &|f| {
                f["workspaces"][0]["slot"] = json!(1)
            }),
            change("addr off the /24", &|f| {
                f["workspaces"][0]["addr"] = json!("198.51.100.5")
            }),
            change("addr .255", &|f| {
                f["workspaces"][0]["addr"] = json!("192.0.2.255")
            }),
            change("lowest /28", &|f| {
                f["workspaces"][0]["block"] = json!("192.0.2.0/28");
                f["workspaces"][0]["addr"] = json!("192.0.2.5");
            }),
            change("a /27", &|f| {
                f["workspaces"][1]["block"] = json!("192.0.2.224/27")
            }),
            change("svc not an id", &|f| {
                f["workspaces"][0]["svc"] = json!("ws")
            }),
            change("tenant not an id", &|f| {
                f["workspaces"][0]["tenant"] = json!("AAAAAAAA")
            }),
            change("9 front ports", &|f| {
                f["workspaces"][0]["front"]["ports"] = json!([1, 2, 3, 4, 5, 6, 7, 8, 9])
            }),
            change("no front port", &|f| {
                f["workspaces"][0]["front"]["ports"] = json!([])
            }),
            change("front port twice", &|f| {
                f["workspaces"][0]["front"]["ports"] = json!([3082, 3082])
            }),
            change("front port 0", &|f| {
                f["workspaces"][0]["front"]["ports"] = json!([0])
            }),
            change("front not the receipt's", &|f| {
                f["workspaces"][0]["front"]["addr"] = json!("192.0.2.11")
            }),
            change("port 0", &|f| {
                f["workspaces"][0]["incoming"][0]["port"] = json!(0)
            }),
            change("port 65536", &|f| {
                f["workspaces"][0]["incoming"][0]["port"] = json!(65536)
            }),
            change("grant twice", &|f| {
                let grant = f["workspaces"][0]["incoming"][0].clone();
                f["workspaces"][0]["incoming"] = json!([grant.clone(), grant]);
            }),
            change("65 grants", &|f| {
                f["workspaces"][0]["incoming"] = json!(
                    (1..=65)
                        .map(|port| json!({"addr": "192.0.2.243", "port": port}))
                        .collect::<Vec<_>>()
                );
            }),
        ];
        for from in [
            "192.0.2.1",
            "198.51.100.7",
            "100.64.0.1",
            "192.0.2.226",
            "192.0.2.241",
            "192.0.2.255",
        ] {
            let what = format!("link from {from}");
            cases.push(change(&what, &|f| {
                f["workspaces"][0]["incoming"][0]["addr"] = json!(from)
            }));
        }
        let mut big = golden();
        big.resize(MAX_BYTES + 1024, b' ');
        cases.push(("65 KiB".into(), big));
        for (what, bytes) in cases {
            assert!(parse(&bytes, &site).is_err(), "{what} is read");
        }
    }

    #[test]
    fn two_workspaces_render_the_golden_file_and_egress_order() {
        let site = site();
        let two = two(&hosts());
        let bytes = render(42, &site, &sources(&two, "")).expect("the two render");
        assert_eq!(
            String::from_utf8(bytes.clone()).unwrap(),
            String::from_utf8(golden()).unwrap()
        );
        let file = parse(&bytes, &site).unwrap();
        let egress = file
            .workspaces
            .iter()
            .map(|ws| {
                (
                    ws.svc.clone(),
                    serde_json::to_value(egress(ws, &site).unwrap()).unwrap(),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        let golden: Value =
            serde_json::from_str(include_str!("../tests/golden/workspace-net-v2-egress.json"))
                .unwrap();
        assert_eq!(Value::Object(egress), golden);
    }

    #[test]
    fn two_host_address_lists_render_the_same_bytes() {
        let other = json!([
            "198.51.100.8/24",
            "192.0.2.1/24",
            "203.0.113.30/32",
            "2001:db8::2/64"
        ]);
        let (one, two_) = (two(&hosts()), two(&other));
        assert_ne!(one[0].0.egress, two_[0].0.egress, "the host rules differ");
        let first = render(42, &site(), &sources(&one, "")).unwrap();
        assert_eq!(first, render(42, &site(), &sources(&two_, "")).unwrap());
        assert_eq!(first, golden());
    }

    #[test]
    fn a_held_front_is_a_new_seq_without_its_front() {
        let site = site();
        let two = two(&hosts());
        let open = parse(&render(42, &site, &sources(&two, "")).unwrap(), &site).unwrap();
        let held = parse(&render(43, &site, &sources(&two, A)).unwrap(), &site).unwrap();
        assert_eq!(held.seq, 43);
        assert_eq!(held.workspaces[0].front, None);
        let mut expected = open.workspaces.clone();
        expected[0].front = None;
        assert_eq!(held.workspaces, expected);
    }

    /// The floor holds per family whether the service subnet lies in a private range (which the tenant policy cuts it
    /// out of) or not; a policy whose IPv4 or IPv6 rejects say anything else does not render.
    #[test]
    fn the_tenant_rejects_must_equal_the_floor_per_family() {
        let inside = Site {
            cidr: "10.20.30.0/24".into(),
            front: Ipv4Addr::new(10, 20, 30, 10),
            public: vec![],
        };
        let b = block("10.20.30.224/28", &inside.cidr);
        let policy_ = policy(&inside, b, &[], "3082", &hosts());
        let one = |policy: &TenantPolicy, site: &Site, block| {
            let source = Source {
                svc: A,
                tenant: "aaaaaaaa",
                block,
                addr: Ipv4Addr::from(u32::from(block.base) + 1),
                policy,
                front_held: false,
            };
            render(7, site, &[source])
        };
        assert!(
            one(&policy_, &inside, b).is_ok(),
            "{:?}",
            one(&policy_, &inside, b)
        );
        let both = two(&hosts());
        let outside = &both[1];
        assert!(one(&outside.0, &site(), outside.2).is_ok());
        type Edit = fn(&mut PolicyRule);
        let edits: [(Purpose, Edit); 5] = [
            (Purpose::PrivateRanges, |rule| {
                rule.destination.retain(|range| range != "100.64.0.0/10")
            }),
            (Purpose::PrivateRanges, |rule| {
                rule.destination.push("198.18.0.0/15".into())
            }),
            (Purpose::Special, |rule| {
                rule.destination.retain(|range| range != "240.0.0.0/4")
            }),
            (Purpose::Ipv6, |rule| {
                rule.destination = vec!["2000::/3".into()]
            }),
            (Purpose::OutsideBlock, |rule| {
                rule.destination.pop();
            }),
        ];
        for (purpose, edit) in edits {
            for (policy, site, block) in [(&policy_, &inside, b), (&outside.0, &site(), outside.2)]
            {
                let mut policy = policy.clone();
                policy
                    .egress
                    .iter_mut()
                    .filter(|rule| rule.purpose == purpose)
                    .for_each(edit);
                let refused = one(&policy, site, block).expect_err("a changed floor renders");
                assert!(refused.contains(A), "{refused}");
            }
        }
    }

    /// A tenant policy a workspace's template cannot hold is a render error in words, and the kernel commits nothing.
    #[test]
    fn a_policy_a_workspace_cannot_carry_is_a_render_error() {
        let both = two(&hosts());
        let base = &both[1];
        let render_with = |edit: &dyn Fn(&mut TenantPolicy)| {
            let mut policy = base.0.clone();
            edit(&mut policy);
            let source = Source {
                svc: A,
                tenant: base.1,
                block: base.2,
                addr: base.3,
                policy: &policy,
                front_held: false,
            };
            render(42, &site(), &[source])
        };
        assert!(render_with(&|_| {}).is_ok());
        type Edit<'a> = &'a dyn Fn(&mut TenantPolicy);
        let cases: [(&str, Edit); 7] = [
            ("egress out of order", &|p| p.egress.swap(2, 4)),
            ("an extra egress allow", &|p| {
                let rule =
                    PolicyRule::new(Purpose::Link, true, vec!["192.0.2.226/32".into()], "out");
                p.egress.insert(8, rule.on("tcp", "80"));
            }),
            ("DNS elsewhere", &|p| {
                p.egress[2].destination = vec!["192.0.2.2/32".into()]
            }),
            ("internet cut", &|p| {
                p.egress.last_mut().unwrap().destination = vec!["0.0.0.0/1".into()]
            }),
            ("a link on a range", &|p| {
                p.ingress[1].ports = vec!["1-5".into()]
            }),
            ("a link on udp", &|p| p.ingress[1].protocol = "udp"),
            ("a front off the receipt's", &|p| {
                p.ingress[2].source = "192.0.2.11/32".into()
            }),
        ];
        for (what, edit) in cases {
            let refused = render_with(edit).expect_err(what);
            assert!(refused.contains(A), "{what}: {refused}");
        }
    }

    /// One stopped or not yet claimed workspace never fails the file, and one slot's mismatch ladders that slot alone.
    #[test]
    fn an_unclaimed_entry_is_skipped_and_a_slot_the_file_leaves_out_ladders_alone() {
        let site = site();
        let c = "c0ffee00c0ffee00c0ffee00c0ffee00";
        let d = "d00d0000d00d0000d00d0000d00d0000";
        let mut file: Value = serde_json::from_slice(&golden()).unwrap();
        let mut more = |svc: &str, tenant: &str, block: &str, addr: &str| {
            let ws = json!({"svc": svc, "tenant": tenant, "block": block, "addr": addr, "internet": true,
                "incoming": [], "front": null});
            file["workspaces"].as_array_mut().unwrap().push(ws);
        };
        more(c, "aaaaaaaa", "192.0.2.240/28", "192.0.2.244");
        more(d, "bbbbbbbb", "192.0.2.224/28", "192.0.2.226");
        let file = parse(&serde_json::to_vec(&file).unwrap(), &site).expect("four workspaces");
        let slot = |slot, svc: &str, tenant: &str, block: &str, last| Slot {
            slot,
            svc: svc.into(),
            tenant: tenant.into(),
            block: block.into(),
            addr: Ipv4Addr::new(192, 0, 2, last),
        };
        let ledger = [
            slot(1, A, "aaaaaaaa", "192.0.2.240/28", 241),
            slot(2, c, "aaaaaaaa", "192.0.2.240/28", 246),
            slot(
                3,
                "eeee0000eeee0000eeee0000eeee0000",
                "aaaaaaaa",
                "192.0.2.240/28",
                245,
            ),
            slot(5, B, "cccccccc", "192.0.2.224/28", 225),
        ];
        let got = plan(&file, &ledger);
        assert_eq!(got.skipped, [d.to_string()]);
        let ladder = |why: &'static str| move |outcome: &Outcome| matches!(outcome, Outcome::Ladder(said) if said.contains(why));
        assert_eq!(got.slots.len(), 4);
        assert_eq!(got.slots[0], (1, Outcome::Apply(0)));
        assert!(
            got.slots[1].0 == 2 && ladder("address")(&got.slots[1].1),
            "{:?}",
            got.slots[1]
        );
        assert!(
            got.slots[2].0 == 3 && ladder("not in the policy")(&got.slots[2].1),
            "{:?}",
            got.slots[2]
        );
        assert!(
            got.slots[3].0 == 5 && ladder("tenant")(&got.slots[3].1),
            "{:?}",
            got.slots[3]
        );
        let twice = plan(
            &file,
            &[
                ledger[0].clone(),
                slot(4, A, "aaaaaaaa", "192.0.2.240/28", 241),
            ],
        );
        assert!(
            twice
                .slots
                .iter()
                .all(|(_, outcome)| ladder("another slot")(outcome)),
            "{twice:?}"
        );
    }

    /// The record's block and its tenant policy's are one block: a policy of a block nested in the record's or holding
    /// it, or one rejecting an address of the block, says otherwise of addresses the file's own-block accept opens.
    #[test]
    fn the_record_and_its_tenant_policy_agree_on_the_whole_block() {
        let public = site();
        let inside = Site {
            cidr: "10.20.30.0/24".into(),
            front: Ipv4Addr::new(10, 20, 30, 10),
            public: vec![],
        };
        type Edit = fn(&mut TenantPolicy);
        fn each(policy: &mut TenantPolicy, purpose: Purpose, edit: impl Fn(&mut Vec<String>)) {
            for rule in policy
                .egress
                .iter_mut()
                .filter(|rule| rule.purpose == purpose)
            {
                edit(&mut rule.destination);
            }
        }
        let one = |site: &Site, record: &str, theirs: &str, edit: Edit| {
            let record = block(record, &site.cidr);
            let mut policy = policy(site, block(theirs, &site.cidr), &[], "3082", &hosts());
            edit(&mut policy);
            let source = Source {
                svc: A,
                tenant: "aaaaaaaa",
                block: record,
                addr: Ipv4Addr::from(u32::from(record.base) + 1),
                policy: &policy,
                front_held: false,
            };
            render(42, site, &[source])
        };
        let none: Edit = |_| {};
        let mut wrong = Vec::new();
        for (site, b) in [
            (&public, "192.0.2.240/28"),
            (&public, "192.0.2.240/29"),
            (&inside, "10.20.30.224/28"),
        ] {
            if let Err(why) = one(site, b, b, none) {
                wrong.push(format!("{b} with its own policy is refused: {why}"));
            }
        }
        let (b28, b29) = ("192.0.2.240/28", "192.0.2.240/29");
        let cases: [(&str, &Site, &str, &str, Edit); 7] = [
            ("a /28 record, a /29 policy", &public, b28, b29, none),
            (
                "a /28 record, its upper /29's policy",
                &public,
                b28,
                "192.0.2.248/29",
                none,
            ),
            ("a /29 record, a /28 policy", &public, b29, b28, none),
            ("a reject inside the block", &public, b28, b28, |p| {
                each(p, Purpose::OutsideBlock, |to| {
                    to.push("192.0.2.244/32".into())
                })
            }),
            (
                "a reject outside the block missing",
                &public,
                b28,
                b28,
                |p| {
                    each(p, Purpose::OutsideBlock, |to| {
                        to.pop();
                    })
                },
            ),
            (
                "a private reject inside the subnet",
                &public,
                b28,
                b28,
                |p| {
                    each(p, Purpose::PrivateRanges, |to| {
                        to.push("192.0.2.244/32".into())
                    })
                },
            ),
            (
                "the subnet left in 10/8",
                &inside,
                "10.20.30.224/28",
                "10.20.30.224/28",
                |p| {
                    each(p, Purpose::PrivateRanges, |to| {
                        to.retain(|range| !range.starts_with("10."));
                        to.push("10.0.0.0/8".into());
                    })
                },
            ),
        ];
        for (what, site, record, theirs, edit) in cases {
            if one(site, record, theirs, edit).is_ok() {
                wrong.push(format!("{what} renders"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// What one entry says of another (a workspace or an address named twice) never fails the file: a stopped or not
    /// yet claimed workspace proposing a running one's address is skipped and the running one applies; two slots on one
    /// address, or a slot whose workspace the file names twice, ladder alone.
    #[test]
    fn a_stale_entry_on_a_claimed_address_is_skipped_and_the_claim_applies() {
        let site = site();
        let d = "d00d0000d00d0000d00d0000d00d0000";
        let golden: Value = serde_json::from_slice(&golden()).unwrap();
        let with = |svc: &str| {
            let mut file = golden.clone();
            let mut entry = file["workspaces"][0].clone();
            entry["svc"] = json!(svc);
            file["workspaces"].as_array_mut().unwrap().push(entry);
            parse(&serde_json::to_vec(&file).unwrap(), &site)
        };
        let slot = |slot, svc: &str| Slot {
            slot,
            svc: svc.into(),
            tenant: "aaaaaaaa".into(),
            block: "192.0.2.240/28".into(),
            addr: Ipv4Addr::new(192, 0, 2, 241),
        };
        let stale = with(d).expect("a stale entry on a claimed address is read");
        let got = plan(&stale, &[slot(1, A)]);
        assert_eq!(got.slots, [(1, Outcome::Apply(0))]);
        assert_eq!(got.skipped, [B, d]);
        let both = plan(&stale, &[slot(1, A), slot(2, d)]);
        assert!(
            both.slots.iter().all(
                |(_, outcome)| matches!(outcome, Outcome::Ladder(why) if why.contains("address"))
            ),
            "{both:?}"
        );
        let twice = with(A).expect("a workspace named twice is read");
        let got = plan(&twice, &[slot(1, A)]);
        assert!(
            matches!(&got.slots[..], [(1, Outcome::Ladder(why))] if why.contains("twice")),
            "{got:?}"
        );
    }

    /// The file carries at most 64 link grants, its workspaces' together.
    #[test]
    fn the_grant_budget_is_the_files() {
        let site = site();
        let golden: Value = serde_json::from_slice(&golden()).unwrap();
        let with = |a: u16, b: u16| {
            let grants = |from: &str, count: u16| {
                json!(
                    (1..=count)
                        .map(|port| json!({"addr": from, "port": port}))
                        .collect::<Vec<_>>()
                )
            };
            let mut file = golden.clone();
            file["workspaces"][0]["incoming"] = grants("192.0.2.243", a);
            file["workspaces"][1]["incoming"] = grants("192.0.2.226", b);
            parse(&serde_json::to_vec(&file).unwrap(), &site)
        };
        for (a, b) in [(32, 32), (64, 0), (0, 64)] {
            assert!(with(a, b).is_ok(), "{a} + {b} grants: {:?}", with(a, b));
        }
        for (a, b) in [(32, 33), (33, 32), (1, 64)] {
            assert!(with(a, b).is_err(), "{a} + {b} grants are read");
        }
    }

    /// The front is an address of the service subnet that is not its first, its last or the gateway, even when the
    /// receipt and the tenant policy name the same one.
    #[test]
    fn a_front_off_the_subnet_its_edges_or_the_gateway_is_refused() {
        let mut wrong = Vec::new();
        for last in [0, 255, 1] {
            let fronts = [
                Ipv4Addr::new(192, 0, 2, last),
                Ipv4Addr::new(198, 51, 100, 10),
            ];
            for front in fronts {
                let site = Site { front, ..site() };
                let b = block("192.0.2.240/28", &site.cidr);
                let policy = policy(&site, b, &[], "3082", &hosts());
                let source = Source {
                    svc: A,
                    tenant: "aaaaaaaa",
                    block: b,
                    addr: Ipv4Addr::new(192, 0, 2, 241),
                    policy: &policy,
                    front_held: false,
                };
                if render(42, &site, &[source]).is_ok() {
                    wrong.push(format!("a front at {front} renders"));
                }
                let mut file: Value = serde_json::from_slice(&golden()).unwrap();
                for ws in file["workspaces"].as_array_mut().unwrap() {
                    ws["front"]["addr"] = json!(front);
                }
                if parse(&serde_json::to_vec(&file).unwrap(), &site).is_ok() {
                    wrong.push(format!("a front at {front} is read"));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
