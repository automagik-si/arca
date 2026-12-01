//! A workspace's network policy file, version 2: what the kernel writes for the root helper, and the bounds the helper
//! holds it to. The file is data, never firewall text: typed addresses and ports, which the helper's fixed templates
//! print. The kernel renders it from each workspace's tenant policy ([`TenantPolicy::workspace_rules`]) before it
//! commits a desired document; a render error refuses that commit in words.
//!
//! A link grant becomes an `incoming` item, the front a `front` (none while held), the internet a flag. The rest of a
//! workspace's egress is the same for every workspace, so the helper's template carries it ([`egress`]), and the
//! render only checks that the tenant policy's egress is, rule for rule, the one the tenant's own builder
//! ([`egress_policy`]) gives its block and the host's addresses, and that each host address it rejects is one the
//! template drops. A policy that says anything else does not render. The host's addresses are not in the file: the
//! helper drops the receipt's public ones, so the file stays the same when they change with the receipt.
use crate::check_cidr;
use crate::destination;
use crate::tenant::{Block, Purpose, TenantPolicy, egress_policy, parse_block};
use arca_kernel::ownership::tenant_id_ok;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

pub const VERSION: u32 = 2;
/// The largest file the helper reads.
pub const MAX_BYTES: usize = 64 * 1024;
/// A node's slots are 1 to 254.
pub const MAX_WORKSPACES: usize = 254;
/// The most link grants a file carries, its workspaces' together.
pub const MAX_GRANTS: usize = 64;
pub const MAX_FRONT_PORTS: usize = 8;
/// What no workspace reaches, whatever its policy: this network, the private ranges, the tailnet's CGNAT range,
/// loopback, link-local, multicast and reserved. The service subnet inside one of them is reached by its own rules.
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
    /// The seq of the desired document the file was rendered from.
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

/// The file's bytes for document `seq`, one line of JSON and its newline, exactly as the helper reads them. `hosts` are
/// the node's own addresses as Incus reports them, the list each tenant policy's egress was built from.
pub fn render(
    seq: u64,
    site: &Site,
    hosts: &Value,
    sources: &[Source<'_>],
) -> Result<Vec<u8>, String> {
    let mut workspaces = sources
        .iter()
        .map(|source| {
            entry(site, hosts, source).map_err(|why| format!("workspace {}: {why}", source.svc))
        })
        .collect::<Result<Vec<_>, _>>()?;
    workspaces.sort_by(|a, b| a.svc.cmp(&b.svc));
    let file = WorkspaceNet {
        v: VERSION,
        seq,
        workspaces,
    };
    let mut bytes = serde_json::to_vec(&file).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    parse(&bytes, site)?;
    Ok(bytes)
}

fn entry(site: &Site, hosts: &Value, source: &Source<'_>) -> Result<Workspace, String> {
    let gateway = check_cidr(&site.cidr, &[]).map_err(String::from)?;
    // The record's block is one of the subnet's tenant blocks before any arithmetic on it runs.
    if parse_block(&source.block.text(), &site.cidr) != Some(source.block) {
        return Err("its record's block is not a tenant block of the service subnet".into());
    }
    let block = source.block;
    // The egress is the one the tenant's own builder gives its block and the host's addresses, rule for rule, so the
    // template's meaning is the builder's, never a second reading of it. That builder ends with the allow of every
    // address no reject closes, which is also what lets the workspace reach its own block.
    let built = TenantPolicy {
        ingress: Vec::new(),
        egress: egress_policy(gateway, hosts, Some(block), &[]),
    }
    .workspace_rules();
    let rules = source.policy.workspace_rules();
    if rules.egress != built.egress {
        return Err(
            "its tenant policy's egress is not the one its block and the host's addresses give"
                .into(),
        );
    }
    let mut incoming = Vec::new();
    let mut front = None;
    for rule in &rules.ingress {
        // tcp from one address to the workspace on single ports: a range, every port or every source is no grant.
        let from = rule
            .source
            .strip_suffix("/32")
            .and_then(|ip| ip.parse().ok());
        let ports = rule
            .ports
            .iter()
            .map(|port| port.parse::<u16>().ok())
            .collect::<Option<Vec<_>>>()
            .filter(|ports| !ports.is_empty());
        let carried = rule.allow && rule.protocol == "tcp" && rule.destination.is_empty();
        match (rule.purpose, from, ports) {
            (Purpose::Link, Some(addr), Some(ports)) if carried => {
                incoming.extend(ports.into_iter().map(|port| Grant { addr, port }))
            }
            (Purpose::Front, Some(addr), Some(ports)) if carried && front.is_none() => {
                front = Some(Front { addr, ports })
            }
            _ => {
                return Err(
                    "its tenant policy's ingress has a rule a workspace cannot carry".into(),
                );
            }
        }
    }
    let ws = Workspace {
        svc: source.svc.into(),
        tenant: source.tenant.into(),
        block: block.text(),
        addr: source.addr,
        internet: true,
        incoming,
        front: front.filter(|_| !source.front_held),
    };
    // Each host address the builder rejects is one the template drops before its allow of the internet: in the
    // floor, the service subnet or the receipt's public addresses.
    let template = egress(&ws, site)?;
    for rule in built
        .egress
        .iter()
        .filter(|rule| rule.purpose == Purpose::Host)
    {
        for cidr in &rule.destination {
            let ip = cidr.strip_suffix("/32").and_then(|ip| ip.parse().ok());
            let first = ip.and_then(|ip| {
                template.iter().find(|step| {
                    step.protocol.is_none()
                        && (step.to.is_empty() || step.to.iter().any(|to| covers(to, ip)))
                })
            });
            if !first.is_some_and(|step| !step.accept) {
                return Err(format!(
                    "the host address {cidr} is one the receipt's addresses leave open"
                ));
            }
        }
    }
    Ok(ws)
}

/// Whether the range `cidr` (`a.b.c.d/n`) holds `ip`.
fn covers(cidr: &str, ip: Ipv4Addr) -> bool {
    let Some((base, length)) = cidr.split_once('/') else {
        return false;
    };
    match (base.parse::<Ipv4Addr>(), length.parse::<u32>()) {
        (Ok(base), Ok(length)) if length <= 32 => {
            let mask = u32::MAX.checked_shl(32 - length).unwrap_or(0);
            u32::from(base) & mask == u32::from(ip) & mask
        }
        _ => false,
    }
}

/// The file the helper reads: at most [`MAX_BYTES`], a JSON object of named fields at every level, every field known
/// and typed, and within [`check`]'s bounds. A refusal is "no policy": the helper applies nothing of the file, and
/// every slot keeps the tables it has.
pub fn parse(bytes: &[u8], site: &Site) -> Result<WorkspaceNet, String> {
    if bytes.len() > MAX_BYTES {
        return Err(format!(
            "the workspace policy is {} bytes; the helper reads at most {MAX_BYTES}",
            bytes.len()
        ));
    }
    let refuse =
        |why: String| format!("the workspace policy is not a version {VERSION} file: {why}");
    let file =
        serde_json::from_slice::<WorkspaceNet>(bytes).map_err(|error| refuse(error.to_string()))?;
    // A derived reader also takes a struct as a positional array; the file names every field.
    let value =
        serde_json::from_slice::<Value>(bytes).map_err(|error| refuse(error.to_string()))?;
    let named = value.is_object()
        && value["workspaces"].as_array().is_some_and(|all| {
            all.iter().all(|ws| {
                ws.is_object()
                    && ws["incoming"]
                        .as_array()
                        .is_some_and(|grants| grants.iter().all(Value::is_object))
                    && ws
                        .get("front")
                        .is_some_and(|front| front.is_null() || front.is_object())
            })
        });
    if !named {
        return Err(refuse("an object or one of its fields is not named".into()));
    }
    check(&file, site)?;
    Ok(file)
}

/// The bounds that need no slot record: a front of the receipt that is an address of the service subnet but not its
/// first, its last or the gateway; for each workspace, ids, a tenant block of the service subnet written as root
/// writes it, an address of that block that is not the subnet's first or last or the gateway, links from the same
/// block on ports 1 to 65535, and a front at such an address of the subnet with 1 to [`MAX_FRONT_PORTS`] ports; and
/// bounded counts. Every entry is held to them, with a slot or not. What one entry says of another (a workspace or an
/// address named twice) or of the receipt's front is [`plan`]'s, slot by slot: a stopped, unclaimed or stale entry
/// never fails the file, a front recreated at another address since its record was written included.
pub fn check(file: &WorkspaceNet, site: &Site) -> Result<(), String> {
    let gateway = check_cidr(&site.cidr, &[]).map_err(String::from)?;
    let edge = |ip: Ipv4Addr| matches!(u32::from(ip) & 0xff, 0 | 0xff);
    let subnet = |ip: Ipv4Addr| u32::from(ip) >> 8 == u32::from(gateway) >> 8;
    if !subnet(site.front) || edge(site.front) || site.front == gateway {
        return Err("the node's front is not an address of the service subnet".into());
    }
    if file.v != VERSION {
        return Err(format!(
            "the workspace policy is version {}, not {VERSION}",
            file.v
        ));
    }
    if file.workspaces.len() > MAX_WORKSPACES {
        return Err(format!(
            "the workspace policy names more than {MAX_WORKSPACES} workspaces"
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
    for ws in &file.workspaces {
        let refuse = |why: &str| Err(format!("workspace {:?}: {why}", ws.svc));
        let hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
        if ws.svc.len() != 32 || !ws.svc.bytes().all(hex) {
            return refuse("not a workspace id");
        }
        if !tenant_id_ok(&ws.tenant) {
            return refuse("its tenant is not a tenant id");
        }
        let Some(block) =
            parse_block(&ws.block, &site.cidr).filter(|block| block.text() == ws.block)
        else {
            return refuse("its block is not a tenant block of the service subnet");
        };
        if !block.holds(ws.addr) || edge(ws.addr) || ws.addr == gateway {
            return refuse("its address is not one its block gives a workspace");
        }
        let mut seen = BTreeSet::new();
        for grant in &ws.incoming {
            if !block.holds(grant.addr) || edge(grant.addr) || grant.addr == ws.addr {
                return refuse("a link comes from outside its block or from itself");
            }
            if grant.port == 0 || !seen.insert((grant.addr, grant.port)) {
                return refuse("a link names port 0 or is named twice");
            }
        }
        if let Some(front) = &ws.front {
            let ports = front.ports.iter().collect::<BTreeSet<_>>();
            if !subnet(front.addr) || edge(front.addr) || front.addr == gateway {
                return refuse("its front is not an address of the service subnet");
            }
            if !(1..=MAX_FRONT_PORTS).contains(&ports.len())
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

/// A checked entry's egress, in the order its tenant policy holds it: DNS on the gateway, its own block but the
/// subnet's last address, drops of the floor, the rest of the subnet and the host's public addresses, the internet
/// when the entry has it, and a drop of everything else.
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
        rules.push(rule(
            false,
            site.public.iter().map(|ip| format!("{ip}/32")).collect(),
        ));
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

/// What the helper does with one slot of a read file.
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
    /// The file's workspaces that hold no slot (stopped, or not claimed yet), in the file's order: nothing is made for
    /// them, whatever they propose.
    pub skipped: Vec<String>,
}

/// Each slot of a read file against root's ledger and the receipt's front. A slot whose workspace the file leaves out or
/// names twice, or names with another tenant, block or address than the ledger's, on the node's front or with another
/// front than the node's, ladders alone, and so do slots that share a workspace or an address; a workspace with no slot
/// is skipped. None of them refuses the file.
pub fn plan(file: &WorkspaceNet, site: &Site, ledger: &[Slot]) -> Plan {
    let shared = |hit: &dyn Fn(&Slot) -> bool| ledger.iter().filter(|slot| hit(slot)).count() > 1;
    let slots = ledger
        .iter()
        .map(|slot| {
            let named = file
                .workspaces
                .iter()
                .enumerate()
                .filter(|(_, ws)| ws.svc == slot.svc);
            let ladder = |why: &str| Outcome::Ladder(why.into());
            let outcome = if shared(&|other| other.svc == slot.svc) {
                ladder("its workspace holds another slot too")
            } else if shared(&|other| other.addr == slot.addr) {
                ladder("its address is another slot's too")
            } else {
                match named.collect::<Vec<_>>()[..] {
                    [] => ladder("its workspace is not in the policy"),
                    [(_, ws)] if ws.tenant != slot.tenant => {
                        ladder("the policy names another tenant than its claim")
                    }
                    [(_, ws)] if ws.block != slot.block => {
                        ladder("the policy names another block than its tenant's")
                    }
                    [(_, ws)] if ws.addr != slot.addr => {
                        ladder("the policy names another address than its slot's")
                    }
                    [(_, ws)] if ws.addr == site.front => ladder("its address is the node's front"),
                    [(_, ws)]
                        if ws
                            .front
                            .as_ref()
                            .is_some_and(|front| front.addr != site.front) =>
                    {
                        ladder("its front is not the node's")
                    }
                    [(index, _)] => Outcome::Apply(index),
                    _ => ladder("the policy names its workspace twice"),
                }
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
    use crate::tenant::PolicyRule;
    use serde_json::json;

    const A: &str = "0123456789abcdef0123456789abcdef";
    const B: &str = "fedcba9876543210fedcba9876543210";
    const GOLDEN: &[u8] = include_bytes!("../tests/golden/workspace-net-v2.json");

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

    /// A node whose service subnet lies in a private range of the floor: its sixth range's first /24.
    fn private_site() -> Site {
        let base = FLOOR[5]
            .split('/')
            .next()
            .unwrap()
            .parse::<Ipv4Addr>()
            .unwrap();
        Site {
            cidr: format!("{base}/24"),
            front: Ipv4Addr::from(u32::from(base) + 10),
            public: vec![],
        }
    }

    /// The node's own addresses as Incus reports them: an uplink, a tailnet one, the service bridge, an IPv6 one.
    fn hosts() -> Value {
        json!([
            "198.51.100.7/24",
            "203.0.113.9/32",
            "192.0.2.1/24",
            "2001:db8::1/64"
        ])
    }

    /// `site`'s own addresses as Incus reports them: the receipt's public ones and the service bridge's.
    fn hosts_of(site: &Site) -> Value {
        let mut all = site
            .public
            .iter()
            .map(|ip| format!("{ip}/32"))
            .collect::<Vec<_>>();
        all.push(format!("{}/24", check_cidr(&site.cidr, &[]).unwrap()));
        json!(all)
    }

    /// The block of `site`'s /24 at `last` with prefix `prefix`.
    fn block(site: &Site, last: u32, prefix: u32) -> Block {
        let base = u32::from(check_cidr(&site.cidr, &[]).unwrap()) & 0xffff_ff00;
        parse_block(
            &format!("{}/{prefix}", Ipv4Addr::from(base | last)),
            &site.cidr,
        )
        .unwrap()
    }

    /// A tenant service's policy as the kernel builds it: the gateway's management port (which a workspace drops),
    /// each link, the front to `front` ports, and the tenant egress of `block`.
    fn policy(site: &Site, block: Block, links: &[(&str, u16)], front: &str) -> TenantPolicy {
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
            egress: egress_policy(gateway, &hosts_of(site), Some(block), &[]),
        }
    }

    /// The golden file's two workspaces, B's first.
    fn two(hosts: &Value) -> [(TenantPolicy, &'static str, Block, Ipv4Addr); 2] {
        let site = site();
        let (a, b) = (block(&site, 240, 28), block(&site, 224, 28));
        let mut both = [
            (
                policy(&site, b, &[], "3082"),
                "bbbbbbbb",
                b,
                Ipv4Addr::new(192, 0, 2, 225),
            ),
            (
                policy(&site, a, &[("192.0.2.243", 8080)], "3082"),
                "aaaaaaaa",
                a,
                Ipv4Addr::new(192, 0, 2, 241),
            ),
        ];
        let gateway = check_cidr(&site.cidr, &[]).unwrap();
        for (policy, _, block, _) in &mut both {
            policy.egress = egress_policy(gateway, hosts, Some(*block), &[]);
        }
        both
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

    fn golden() -> Value {
        serde_json::from_slice(GOLDEN).unwrap()
    }

    #[test]
    fn the_reader_refuses_what_root_would_and_reads_the_golden() {
        let site = site();
        let mut wrong = Vec::new();
        match parse(GOLDEN, &site) {
            Ok(file) if (file.v, file.seq, file.workspaces.len()) == (2, 42, 2) => {}
            other => wrong.push(format!("the golden file reads as {other:?}")),
        }
        let edited = |edit: &dyn Fn(&mut Value)| {
            let mut file = golden();
            edit(&mut file);
            serde_json::to_vec(&file).unwrap()
        };
        let grants = |a: u16, b: u16| {
            edited(&|f| {
                let from = |addr: &str, count: u16| {
                    json!(
                        (1..=count)
                            .map(|port| json!({"addr": addr, "port": port}))
                            .collect::<Vec<_>>()
                    )
                };
                f["workspaces"][0]["incoming"] = from("192.0.2.243", a);
                f["workspaces"][1]["incoming"] = from("192.0.2.226", b);
            })
        };
        for (what, bytes) in [
            ("32 + 32 links", grants(32, 32)),
            ("64 + 0 links", grants(64, 0)),
            ("0 + 64 links", grants(0, 64)),
            (
                "both fronts held",
                edited(&|f| {
                    f["workspaces"][0]["front"] = Value::Null;
                    f["workspaces"][1]["front"] = Value::Null;
                }),
            ),
        ] {
            if let Err(why) = parse(&bytes, &site) {
                wrong.push(format!("{what} is refused: {why}"));
            }
        }
        let ws = |edit: fn(&mut Value)| edited(&|f| edit(&mut f["workspaces"][0]));
        let mut big = GOLDEN.to_vec();
        big.resize(MAX_BYTES + 1, b' ');
        let mut cases: Vec<(String, Vec<u8>)> = [
            ("version 3", edited(&|f| f["v"] = json!(3))),
            ("an unknown field", edited(&|f| f["x"] = json!(1))),
            ("an unknown workspace field", ws(|w| w["slot"] = json!(1))),
            (
                "an unknown link field",
                ws(|w| w["incoming"][0]["x"] = json!(1)),
            ),
            (
                "the file as an array",
                edited(&|f| *f = json!([2, 42, f["workspaces"].clone()])),
            ),
            (
                "a workspace as an array",
                ws(|w| {
                    let fields = [
                        "svc", "tenant", "block", "addr", "internet", "incoming", "front",
                    ];
                    *w = fields.map(|field| w[field].clone()).into();
                }),
            ),
            (
                "a link as an array",
                ws(|w| w["incoming"][0] = json!(["192.0.2.243", 8080])),
            ),
            (
                "a front as an array",
                ws(|w| w["front"] = json!(["192.0.2.10", [3082]])),
            ),
            (
                "the front left out",
                ws(|w| {
                    w.as_object_mut().unwrap().remove("front");
                }),
            ),
            ("svc not an id", ws(|w| w["svc"] = json!("ws"))),
            (
                "svc in capitals",
                ws(|w| w["svc"] = json!(A.to_uppercase())),
            ),
            ("tenant not an id", ws(|w| w["tenant"] = json!("AAAAAAAA"))),
            (
                "the lowest /28",
                ws(|w| {
                    w["block"] = json!("192.0.2.0/28");
                    w["addr"] = json!("192.0.2.5");
                }),
            ),
            ("a /27", ws(|w| w["block"] = json!("192.0.2.224/27"))),
            (
                "a block written otherwise",
                ws(|w| w["block"] = json!("192.0.2.240/028")),
            ),
            (
                "addr off the /24",
                ws(|w| w["addr"] = json!("198.51.100.5")),
            ),
            ("addr .255", ws(|w| w["addr"] = json!("192.0.2.255"))),
            (
                "addr off its block",
                ws(|w| w["addr"] = json!("192.0.2.226")),
            ),
            ("port 0", ws(|w| w["incoming"][0]["port"] = json!(0))),
            (
                "port 65536",
                ws(|w| w["incoming"][0]["port"] = json!(65536)),
            ),
            (
                "a link twice",
                ws(|w| {
                    let link = w["incoming"][0].clone();
                    w["incoming"] = json!([link.clone(), link]);
                }),
            ),
            ("32 + 33 links", grants(32, 33)),
            ("33 + 32 links", grants(33, 32)),
            ("1 + 64 links", grants(1, 64)),
            (
                "9 front ports",
                ws(|w| w["front"]["ports"] = json!([1, 2, 3, 4, 5, 6, 7, 8, 9])),
            ),
            ("no front port", ws(|w| w["front"]["ports"] = json!([]))),
            (
                "a front port twice",
                ws(|w| w["front"]["ports"] = json!([3082, 3082])),
            ),
            ("front port 0", ws(|w| w["front"]["ports"] = json!([0]))),
            (
                "a front off the subnet",
                ws(|w| w["front"]["addr"] = json!("198.51.100.10")),
            ),
            ("65 KiB", big),
        ]
        .into_iter()
        .map(|(what, bytes)| (what.to_string(), bytes))
        .collect();
        for from in [
            "192.0.2.1",
            "198.51.100.7",
            "192.0.2.226",
            "192.0.2.241",
            "192.0.2.255",
        ] {
            let bytes = edited(&|f| f["workspaces"][0]["incoming"][0]["addr"] = json!(from));
            cases.push((format!("a link from {from}"), bytes));
        }
        for (what, bytes) in cases {
            if parse(&bytes, &site).is_ok() {
                wrong.push(format!("{what} is read"));
            }
        }
        // A front the receipt and every entry agree on is still an address of the service subnet, not its first, its
        // last or the gateway.
        for front in ["192.0.2.0", "192.0.2.255", "192.0.2.1", "198.51.100.10"] {
            let site = Site {
                front: front.parse().unwrap(),
                ..site.clone()
            };
            let bytes = edited(&|f| {
                f["workspaces"][0]["front"]["addr"] = json!(front);
                f["workspaces"][1]["front"]["addr"] = json!(front);
            });
            if parse(&bytes, &site).is_ok() {
                wrong.push(format!("a front at {front} is read"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// Two workspaces render the golden file byte for byte, its final newline too, and each entry's egress is the
    /// golden order: DNS on the gateway, its own block but the subnet's last address, the floor, the rest of the
    /// subnet and the host's public addresses dropped, the internet, and a drop of everything else.
    #[test]
    fn two_workspaces_render_the_golden_bytes_and_their_egress_order() {
        let site = site();
        let mut wrong = Vec::new();
        let rendered = render(42, &site, &hosts(), &sources(&two(&hosts()), ""));
        if rendered.as_deref() != Ok(GOLDEN) {
            wrong.push(format!(
                "the render is not the golden file: {:?}",
                rendered.map(String::from_utf8)
            ));
        }
        let file = parse(GOLDEN, &site).unwrap();
        let order = file
            .workspaces
            .iter()
            .map(|ws| {
                (
                    ws.svc.clone(),
                    egress(ws, &site).map_or_else(|why| json!(why), |rules| json!(rules)),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        let golden: Value =
            serde_json::from_str(include_str!("../tests/golden/workspace-net-v2-egress.json"))
                .unwrap();
        if Value::Object(order.clone()) != golden {
            wrong.push(format!("the egress is not the golden order: {order:#?}"));
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The host's own addresses are not in the file. Host addresses the template closes anyway, inside the floor or the
    /// service subnet, or new public ones the receipt names too, render the same bytes. A public address the receipt
    /// does not name is one the tenant policy rejects and the template would let out: that policy does not render.
    #[test]
    fn two_host_address_lists_render_the_same_bytes() {
        let site = site();
        let moved = Site {
            public: vec![
                Ipv4Addr::new(198, 51, 100, 8),
                Ipv4Addr::new(203, 0, 113, 30),
            ],
            ..site.clone()
        };
        let mut inside = hosts();
        inside.as_array_mut().unwrap().extend([
            json!(format!("{}/32", Ipv4Addr::from(span(FLOOR[2]).0 + 7))),
            json!("192.0.2.2/24"),
        ]);
        let other = json!([
            "198.51.100.8/24",
            "192.0.2.1/24",
            "203.0.113.30/32",
            "2001:db8::2/64"
        ]);
        let first = render(42, &site, &hosts(), &sources(&two(&hosts()), ""));
        let mut wrong = Vec::new();
        for (what, site, hosts) in [
            ("host addresses in the floor and the subnet", &site, &inside),
            ("new public addresses the receipt names", &moved, &other),
        ] {
            let pair = two(hosts);
            assert_ne!(pair[0].0.egress, two(&json!([]))[0].0.egress);
            let again = render(42, site, hosts, &sources(&pair, ""));
            if !(first.is_ok() && again == first) {
                wrong.push(format!("{what}: {again:?}"));
            }
        }
        match render(42, &site, &other, &sources(&two(&other), "")) {
            Err(why) if why.contains(B) => {}
            other => wrong.push(format!(
                "a public address the receipt does not name: {other:?}"
            )),
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// Holding a workspace's front is a new seq whose entry has no front; every other field stays.
    #[test]
    fn a_held_front_is_a_new_seq_without_its_front() {
        let (site, two) = (site(), two(&hosts()));
        let read = |seq, held| {
            render(seq, &site, &hosts(), &sources(&two, held))
                .and_then(|bytes| parse(&bytes, &site))
        };
        let (open, held) = (read(42, ""), read(43, A));
        let expected = open.clone().map(|mut file| {
            file.seq = 43;
            file.workspaces[0].front = None;
            file
        });
        assert!(open.is_ok() && held == expected, "{held:?}\n{expected:?}");
    }

    /// The tenant policy renders only when it says what the file and its template say, on the whole block and in its
    /// own meaning of each field: an empty destination is every address, so a reject naming none denies everything and
    /// never renders as the internet, and an allow naming none is the internet. Anything else is a render error that
    /// names the workspace.
    #[test]
    fn a_tenant_policy_renders_only_when_it_means_what_the_file_says() {
        let (public, private) = (site(), private_site());
        type Edit = fn(&mut TenantPolicy);
        fn each(policy: &mut TenantPolicy, purpose: Purpose, edit: impl Fn(&mut PolicyRule)) {
            policy
                .egress
                .iter_mut()
                .filter(|rule| rule.purpose == purpose)
                .for_each(edit);
        }
        fn link(from: &str, protocol: &'static str, ports: &str) -> PolicyRule {
            PolicyRule::new(Purpose::Link, true, vec![], "a grant")
                .from_address(from)
                .on(protocol, ports)
        }
        let one = |site: &Site, record: Block, theirs: Block, edit: Edit| {
            let mut policy = policy(site, theirs, &[], "3082");
            edit(&mut policy);
            let source = Source {
                svc: A,
                tenant: "aaaaaaaa",
                block: record,
                addr: Ipv4Addr::from(u32::from(record.base) + 1),
                policy: &policy,
                front_held: false,
            };
            render(42, site, &hosts_of(site), &[source]).and_then(|bytes| parse(&bytes, site))
        };
        let mut wrong = Vec::new();
        let none: Edit = |_| {};
        let (b28, b29) = (block(&public, 240, 28), block(&public, 240, 29));
        let no_internet: Edit = |p| {
            p.egress.pop();
        };
        for (what, site, b, edit, internet) in [
            ("a /28", &public, b28, none, true),
            ("a /29", &public, b29, none, true),
            ("the top /29", &public, block(&public, 248, 29), none, true),
            (
                "a /28 of a private subnet",
                &private,
                block(&private, 224, 28),
                none,
                true,
            ),
        ] {
            match one(site, b, b, edit) {
                Ok(file) if file.workspaces[0].internet == internet => {}
                other => wrong.push(format!("{what}: {other:?}")),
            }
        }
        let cases: Vec<(&str, &Site, Block, Block, Edit)> = vec![
            ("a /28 record, a /29 policy", &public, b28, b29, none),
            ("no internet rule", &public, b28, b28, no_internet),
            (
                "a /28 record, its upper /29's policy",
                &public,
                b28,
                block(&public, 248, 29),
                none,
            ),
            ("a /29 record, a /28 policy", &public, b29, b28, none),
            (
                "a record of another block",
                &public,
                b28,
                block(&public, 224, 28),
                none,
            ),
            ("a block reject inside the block", &public, b28, b28, |p| {
                each(p, Purpose::OutsideBlock, |r| {
                    r.destination.push("192.0.2.244/32".into())
                })
            }),
            ("a block reject missing a range", &public, b28, b28, |p| {
                each(p, Purpose::OutsideBlock, |r| {
                    r.destination.pop();
                })
            }),
            ("a block reject of every address", &public, b28, b28, |p| {
                each(p, Purpose::OutsideBlock, |r| r.destination.clear())
            }),
            ("a block reject on tcp only", &public, b28, b28, |p| {
                each(p, Purpose::OutsideBlock, |r| r.protocol = "tcp")
            }),
            ("a block allow", &public, b28, b28, |p| {
                each(p, Purpose::OutsideBlock, |r| r.allow = true)
            }),
            ("DNS elsewhere", &public, b28, b28, |p| {
                each(p, Purpose::Dns, |r| {
                    r.destination = vec!["192.0.2.2/32".into()]
                })
            }),
            ("DNS to every address", &public, b28, b28, |p| {
                each(p, Purpose::Dns, |r| r.destination.clear())
            }),
            ("DNS on another port", &public, b28, b28, |p| {
                each(p, Purpose::Dns, |r| r.ports = vec!["5353".into()])
            }),
            ("a floor range not rejected", &public, b28, b28, |p| {
                each(p, Purpose::PrivateRanges, |r| {
                    r.destination.retain(|range| range != FLOOR[2])
                })
            }),
            ("a reject beyond the floor", &public, b28, b28, |p| {
                each(p, Purpose::PrivateRanges, |r| {
                    r.destination.push("203.0.113.0/24".into())
                })
            }),
            (
                "a private reject inside the subnet",
                &public,
                b28,
                b28,
                |p| {
                    each(p, Purpose::PrivateRanges, |r| {
                        r.destination.push("192.0.2.244/32".into())
                    })
                },
            ),
            (
                "a private reject of every address",
                &public,
                b28,
                b28,
                |p| each(p, Purpose::PrivateRanges, |r| r.destination.clear()),
            ),
            (
                "a special reject of every address",
                &public,
                b28,
                b28,
                |p| each(p, Purpose::Special, |r| r.destination.clear()),
            ),
            (
                "the floor in one reject, every address in the other",
                &public,
                b28,
                b28,
                |p| {
                    each(p, Purpose::PrivateRanges, |r| {
                        r.destination = FLOOR.map(String::from).to_vec()
                    });
                    each(p, Purpose::Special, |r| r.destination.clear());
                },
            ),
            ("a special range not rejected", &public, b28, b28, |p| {
                each(p, Purpose::Special, |r| {
                    r.destination.retain(|range| range != FLOOR[8])
                })
            }),
            ("a private reject on udp only", &public, b28, b28, |p| {
                each(p, Purpose::PrivateRanges, |r| r.protocol = "udp")
            }),
            (
                "the subnet left in its private range",
                &private,
                block(&private, 224, 28),
                block(&private, 224, 28),
                |p| {
                    each(p, Purpose::PrivateRanges, |r| {
                        r.destination
                            .retain(|range| !range.starts_with(&FLOOR[5][..4]));
                        r.destination.push(FLOOR[5].into());
                    })
                },
            ),
            ("an IPv6 reject of part of IPv6", &public, b28, b28, |p| {
                each(p, Purpose::Ipv6, |r| {
                    r.destination = vec!["2001:db8::/32".into()]
                })
            }),
            ("an IPv6 reject of every address", &public, b28, b28, |p| {
                each(p, Purpose::Ipv6, |r| r.destination.clear())
            }),
            ("a host allow", &public, b28, b28, |p| {
                each(p, Purpose::Host, |r| r.allow = true)
            }),
            ("a host reject of every address", &public, b28, b28, |p| {
                each(p, Purpose::Host, |r| r.destination.clear())
            }),
            ("a host reject of a range", &public, b28, b28, |p| {
                each(p, Purpose::Host, |r| {
                    r.destination.push("198.51.100.0/24".into())
                })
            }),
            ("a host reject inside the block", &public, b28, b28, |p| {
                each(p, Purpose::Host, |r| {
                    r.destination.push("192.0.2.244/32".into())
                })
            }),
            ("the internet cut", &public, b28, b28, |p| {
                each(p, Purpose::Internet, |r| {
                    r.destination = vec!["0.0.0.0/1".into()]
                })
            }),
            (
                "the internet a reject of every address",
                &public,
                b28,
                b28,
                |p| each(p, Purpose::Internet, |r| r.allow = false),
            ),
            ("the internet on tcp only", &public, b28, b28, |p| {
                each(p, Purpose::Internet, |r| r.protocol = "tcp")
            }),
            (
                "a reject of every address after the internet",
                &public,
                b28,
                b28,
                |p| {
                    p.egress
                        .push(PolicyRule::new(Purpose::Internet, false, vec![], "nothing"))
                },
            ),
            ("an egress link", &public, b28, b28, |p| {
                let rule =
                    PolicyRule::new(Purpose::Link, true, vec!["192.0.2.226/32".into()], "out");
                p.egress.push(rule.on("tcp", "80"))
            }),
            ("egress out of order", &public, b28, b28, |p| {
                p.egress.swap(4, 6)
            }),
            ("a link on a port range", &public, b28, b28, |p| {
                p.ingress.push(link("192.0.2.243", "tcp", "1-5"))
            }),
            ("a link on udp", &public, b28, b28, |p| {
                p.ingress.push(link("192.0.2.243", "udp", "80"))
            }),
            ("a link on every port", &public, b28, b28, |p| {
                p.ingress.push(link("192.0.2.243", "tcp", ""))
            }),
            ("a link from every source", &public, b28, b28, |p| {
                p.ingress
                    .push(PolicyRule::new(Purpose::Link, true, vec![], "a grant").on("tcp", "80"))
            }),
            ("a link reject", &public, b28, b28, |p| {
                let mut rule = link("192.0.2.243", "tcp", "80");
                rule.allow = false;
                p.ingress.push(rule)
            }),
            ("a link from outside its block", &public, b28, b28, |p| {
                p.ingress.push(link("192.0.2.226", "tcp", "80"))
            }),
            ("a front off the subnet", &public, b28, b28, |p| {
                p.ingress.last_mut().unwrap().source = "198.51.100.11/32".into()
            }),
            ("a second front", &public, b28, b28, |p| {
                let mut rule = p.ingress.last().unwrap().clone();
                rule.ports = vec!["443".into()];
                p.ingress.push(rule)
            }),
        ];
        for (what, site, record, theirs, edit) in cases {
            match one(site, record, theirs, edit) {
                Err(why) if why.contains(A) => {}
                other => wrong.push(format!("{what}: {other:?}")),
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A stopped, unclaimed or stale entry never fails the file: it is skipped whatever it proposes, and each ledger
    /// slot the file leaves out, names twice or names with another tenant, block or address ladders alone.
    #[test]
    fn each_slot_is_planned_alone_and_an_entry_without_one_is_skipped() {
        let site = site();
        let (c, d, e, g) = (
            "c0ffee00c0ffee00c0ffee00c0ffee00",
            "d00d0000d00d0000d00d0000d00d0000",
            "eeee0000eeee0000eeee0000eeee0000",
            "0000ffff0000ffff0000ffff0000ffff",
        );
        let a = golden()["workspaces"][0].clone();
        let with = |more: &[(&str, &str)]| {
            let mut file = golden();
            for (svc, addr) in more {
                let mut ws = a.clone();
                ws["svc"] = json!(svc);
                ws["addr"] = json!(format!("192.0.2.{addr}"));
                file["workspaces"].as_array_mut().unwrap().push(ws);
            }
            parse(&serde_json::to_vec(&file).unwrap(), &site)
        };
        let slot = |slot, svc: &str, tenant: &str, block: &str, last| Slot {
            slot,
            svc: svc.into(),
            tenant: tenant.into(),
            block: format!("192.0.2.{block}"),
            addr: Ipv4Addr::new(192, 0, 2, last),
        };
        let (sa, sb) = (
            slot(1, A, "aaaaaaaa", "240/28", 241),
            slot(5, B, "bbbbbbbb", "224/28", 225),
        );
        let ladder = |why: &str| Outcome::Ladder(why.into());
        let mut wrong = Vec::new();
        // d is stopped and proposes A's address twice over; c's slot is at another address; e's slot has no entry; B's
        // claim names another tenant, g's another block.
        let stale = [(c, "244"), (d, "241"), (d, "241"), (g, "245")];
        let ledger = [
            sa.clone(),
            slot(2, c, "aaaaaaaa", "240/28", 246),
            slot(3, e, "aaaaaaaa", "240/28", 247),
            slot(5, B, "cccccccc", "224/28", 225),
            slot(6, g, "aaaaaaaa", "208/28", 245),
        ];
        let expected = Plan {
            slots: vec![
                (1, Outcome::Apply(0)),
                (
                    2,
                    ladder("the policy names another address than its slot's"),
                ),
                (3, ladder("its workspace is not in the policy")),
                (5, ladder("the policy names another tenant than its claim")),
                (
                    6,
                    ladder("the policy names another block than its tenant's"),
                ),
            ],
            skipped: vec![d.into(), d.into()],
        };
        // A named twice ladders, B applies; two slots on one address both ladder, B applies; two slots of one workspace
        // at two addresses both ladder, B applies.
        let twice = Plan {
            slots: vec![
                (1, ladder("the policy names its workspace twice")),
                (5, Outcome::Apply(1)),
            ],
            skipped: vec![],
        };
        let shared = Plan {
            slots: vec![
                (1, ladder("its address is another slot's too")),
                (2, ladder("its address is another slot's too")),
                (5, Outcome::Apply(1)),
            ],
            skipped: vec![],
        };
        let claimed_twice = Plan {
            slots: vec![
                (1, ladder("its workspace holds another slot too")),
                (2, ladder("its workspace holds another slot too")),
                (5, Outcome::Apply(1)),
            ],
            skipped: vec![],
        };
        for (what, file, ledger, expected) in [
            ("stale entries", with(&stale), ledger.to_vec(), expected),
            (
                "a workspace twice",
                with(&[(A, "242")]),
                vec![sa.clone(), sb.clone()],
                twice,
            ),
            (
                "two slots on one address",
                with(&[(c, "241")]),
                vec![
                    sa.clone(),
                    slot(2, c, "aaaaaaaa", "240/28", 241),
                    sb.clone(),
                ],
                shared,
            ),
            (
                "two slots of one workspace",
                with(&[]),
                vec![sa, slot(2, A, "aaaaaaaa", "240/28", 242), sb],
                claimed_twice,
            ),
        ] {
            match file {
                Ok(file) if plan(&file, &site, &ledger) == expected => {}
                Ok(file) => wrong.push(format!("{what}: {:#?}", plan(&file, &site, &ledger))),
                Err(why) => wrong.push(format!("{what} fails the file: {why}")),
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A front recreated at another address leaves a stopped workspace's record on the previous one. That entry never
    /// fails the file: the live workspace applies and the stopped one is skipped. A slot whose entry names another
    /// front than the node's, or sits on the node's front, ladders alone.
    #[test]
    fn a_stopped_workspace_on_the_previous_front_never_keeps_a_live_one_from_its_plan() {
        let site = site();
        let previous = Site {
            front: Ipv4Addr::new(192, 0, 2, 11),
            ..site.clone()
        };
        let (a, b) = (block(&site, 240, 28), block(&site, 224, 28));
        let live = policy(&site, a, &[("192.0.2.243", 8080)], "3082");
        let stopped = policy(&previous, b, &[], "3082");
        let source = |svc, tenant, block: Block, last, policy| Source {
            svc,
            tenant,
            block,
            addr: Ipv4Addr::new(192, 0, 2, last),
            policy,
            front_held: false,
        };
        let both = [
            source(A, "aaaaaaaa", a, 241, &live),
            source(B, "bbbbbbbb", b, 225, &stopped),
        ];
        let slot = |slot, svc: &str, tenant: &str, block: Block, last| Slot {
            slot,
            svc: svc.into(),
            tenant: tenant.into(),
            block: block.text(),
            addr: Ipv4Addr::new(192, 0, 2, last),
        };
        let (sa, sb) = (
            slot(1, A, "aaaaaaaa", a, 241),
            slot(5, B, "bbbbbbbb", b, 225),
        );
        let ladder = |why: &str| Outcome::Ladder(why.into());
        let front = ladder("its front is not the node's");
        let read = |site: &Site, edit: &dyn Fn(&mut Value)| {
            let mut file = golden();
            edit(&mut file);
            parse(&serde_json::to_vec(&file).unwrap(), site)
        };
        let on_front = Site {
            front: Ipv4Addr::new(192, 0, 2, 241),
            ..site.clone()
        };
        let mut wrong = Vec::new();
        let rendered = render(42, &site, &hosts(), &both).and_then(|bytes| parse(&bytes, &site));
        for (what, file, site, ledger, expected) in [
            (
                "the live slot alone",
                rendered.clone(),
                &site,
                vec![sa.clone()],
                Plan {
                    slots: vec![(1, Outcome::Apply(0))],
                    skipped: vec![B.into()],
                },
            ),
            (
                "the stopped slot claimed",
                rendered,
                &site,
                vec![sa.clone(), sb.clone()],
                Plan {
                    slots: vec![(1, Outcome::Apply(0)), (5, front.clone())],
                    skipped: vec![],
                },
            ),
            (
                "a front not the receipt's",
                read(&site, &|f| {
                    f["workspaces"][0]["front"]["addr"] = json!("192.0.2.11")
                }),
                &site,
                vec![sa.clone(), sb.clone()],
                Plan {
                    slots: vec![(1, front.clone()), (5, Outcome::Apply(1))],
                    skipped: vec![],
                },
            ),
            (
                "a workspace on the front's address",
                read(&on_front, &|f| {
                    f["workspaces"][0]["front"] = Value::Null;
                    f["workspaces"][1]["front"] = Value::Null;
                }),
                &on_front,
                vec![sa, sb],
                Plan {
                    slots: vec![
                        (1, ladder("its address is the node's front")),
                        (5, Outcome::Apply(1)),
                    ],
                    skipped: vec![],
                },
            ),
        ] {
            match file {
                Ok(file) if plan(&file, site, &ledger) == expected => {}
                Ok(file) => wrong.push(format!("{what}: {:#?}", plan(&file, site, &ledger))),
                Err(why) => wrong.push(format!("{what} fails the file: {why}")),
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A record's block is one of the subnet's tenant blocks before any arithmetic on it runs: a prefix out of range,
    /// or a base off its boundary or off the subnet, is a render error that names the workspace, never a panic.
    #[test]
    fn a_record_block_out_of_range_is_refused_before_any_arithmetic() {
        let site = site();
        let policy = policy(&site, block(&site, 240, 28), &[], "3082");
        let mut records = [0, 1, 8, 24, 27, 30, 31, 32, 33, 64, u32::MAX]
            .map(|prefix| (Ipv4Addr::new(192, 0, 2, 240), prefix))
            .to_vec();
        records.extend([
            (Ipv4Addr::new(192, 0, 2, 241), 28),
            (Ipv4Addr::new(198, 51, 100, 240), 28),
        ]);
        let mut wrong = Vec::new();
        for (base, prefix) in records {
            let rendered = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let source = Source {
                    svc: A,
                    tenant: "aaaaaaaa",
                    block: Block { base, prefix },
                    addr: Ipv4Addr::new(192, 0, 2, 241),
                    policy: &policy,
                    front_held: false,
                };
                render(42, &site, &hosts_of(&site), &[source])
            }));
            match rendered {
                Ok(Err(why)) if why.contains(A) => {}
                Ok(other) => wrong.push(format!("{base}/{prefix}: {other:?}")),
                Err(_) => wrong.push(format!("{base}/{prefix}: the render panicked")),
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// Whether `cidr` (`a.b.c.d/n`) holds `ip`; never for an IPv6 range.
    fn inside(cidr: &str, ip: Ipv4Addr) -> bool {
        cidr.split_once('/')
            .and_then(|(base, length)| {
                let length = length.parse::<u32>().ok().filter(|length| *length <= 32)?;
                let base = u32::from(base.parse::<Ipv4Addr>().ok()?);
                Some(destination::holds(base, length, u32::from(ip)))
            })
            .unwrap_or(false)
    }

    /// The first and last address of `cidr`.
    fn span(cidr: &str) -> (u32, u32) {
        let (base, length) = cidr.split_once('/').unwrap();
        let base = u32::from(base.parse::<Ipv4Addr>().unwrap());
        (base, base | (u32::MAX >> length.parse::<u32>().unwrap()))
    }

    /// A packet, out of the workspace to `to` or into it from `from`.
    #[derive(Clone, Copy, Debug)]
    enum Probe {
        Out(Ipv4Addr),
        In(Ipv4Addr),
    }

    /// What the tenant policy's rules decide for a packet, as Incus weighs them: a reject before an allow whatever
    /// their order, and a packet no rule matches rejected. The gateway's DNS passes by the rules Incus keeps for the
    /// bridge's own address, which the policy's DNS allows state.
    fn by_policy(
        policy: &TenantPolicy,
        gateway: Ipv4Addr,
        probe: Probe,
        protocol: &str,
        port: u16,
    ) -> bool {
        let rules = policy.workspace_rules();
        let (rules, from, to) = match probe {
            Probe::Out(to) => (rules.egress, None, Some(to)),
            Probe::In(from) => (rules.ingress, Some(from), None),
        };
        let matches = |rule: &&PolicyRule| {
            (rule.source.is_empty() || from.is_some_and(|from| inside(&rule.source, from)))
                && (rule.destination.is_empty()
                    || to.is_some_and(|to| rule.destination.iter().any(|cidr| inside(cidr, to))))
                && (rule.protocol.is_empty() || rule.protocol == protocol)
                && (rule.ports.is_empty()
                    || rule.ports.iter().any(|range| {
                        let (first, last) = range.split_once('-').unwrap_or((range, range));
                        matches!((first.parse::<u16>(), last.parse::<u16>()),
                            (Ok(first), Ok(last)) if (first..=last).contains(&port))
                    }))
        };
        if to == Some(gateway) {
            return rules
                .iter()
                .filter(matches)
                .any(|rule| rule.allow && rule.purpose == Purpose::Dns);
        }
        let hit = |allow: bool| rules.iter().filter(matches).any(|rule| rule.allow == allow);
        !hit(false) && hit(true)
    }

    /// What the file's entry and the template decide for the same packet: out, the first egress rule that matches;
    /// in, tcp from a granted address to its port or from the front to one of its ports.
    fn by_file(ws: &Workspace, site: &Site, probe: Probe, protocol: &str, port: u16) -> bool {
        match probe {
            Probe::Out(to) => egress(ws, site)
                .unwrap()
                .into_iter()
                .find(|rule| {
                    (rule.to.is_empty() || rule.to.iter().any(|cidr| inside(cidr, to)))
                        && rule.protocol.is_none_or(|wanted| wanted == protocol)
                        && rule.port.is_none_or(|wanted| wanted == port)
                })
                .is_some_and(|rule| rule.accept),
            Probe::In(from) => {
                protocol == "tcp"
                    && (ws.incoming.contains(&Grant { addr: from, port })
                        || ws
                            .front
                            .as_ref()
                            .is_some_and(|front| front.addr == from && front.ports.contains(&port)))
            }
        }
    }

    /// The file says what the tenant policy says, packet for packet: for each policy, from the one the kernel builds to
    /// ones cut or emptied, every packet out to each address of the block, the host's addresses, a neighbour, the
    /// gateway, the front, the floor's edges and the internet, and in from each grant, the front, a neighbour, the
    /// gateway and the internet, is decided by the rendered entry and its template as by the policy, or the policy does
    /// not render. The one address the template closes beyond the policy is the subnet's last, which no instance holds.
    #[test]
    fn the_rendered_rules_decide_every_packet_as_the_tenant_policy_does() {
        let (public, private) = (site(), private_site());
        let cgnat = |n: u32| Ipv4Addr::from(span(FLOOR[2]).0 + n);
        let gateway_of = |site: &Site| check_cidr(&site.cidr, &[]).unwrap();
        let ip = |site: &Site, last: u32| {
            Ipv4Addr::from(u32::from(gateway_of(site)) & 0xffff_ff00 | last)
        };
        let with_hosts = |hosts: &[String]| json!(hosts);
        type Edit = fn(&mut TenantPolicy);
        let none: Edit = |_| {};
        struct Case {
            what: &'static str,
            site: Site,
            block: Block,
            links: Vec<(String, u16)>,
            front: &'static str,
            hosts: Value,
            edit: Edit,
            renders: bool,
        }
        let base = |what, site: &Site, block| Case {
            what,
            site: site.clone(),
            block,
            links: vec![],
            front: "3082",
            hosts: hosts(),
            edit: none,
            renders: true,
        };
        let b28 = block(&public, 240, 28);
        let cases = [
            base("the default", &public, b28),
            Case {
                links: vec![
                    ("192.0.2.243".into(), 8080),
                    ("192.0.2.243".into(), 9090),
                    ("192.0.2.244".into(), 5432),
                ],
                front: "3082,443",
                ..base("several grants", &public, b28)
            },
            Case {
                links: vec![("192.0.2.250".into(), 22)],
                ..base("the top /29", &public, block(&public, 248, 29))
            },
            Case {
                front: "",
                hosts: with_hosts(&[
                    "192.0.2.1/24".into(),
                    format!("{}/32", cgnat(7)),
                    "198.51.100.7/24".into(),
                    "203.0.113.9/32".into(),
                ]),
                ..base(
                    "host addresses inside the floor and the subnet",
                    &public,
                    block(&public, 224, 28),
                )
            },
            Case {
                links: vec![(ip(&private, 230).to_string(), 8080)],
                hosts: with_hosts(&[
                    format!("{}/24", gateway_of(&private)),
                    format!("{}/32", cgnat(9)),
                ]),
                ..base("a private subnet", &private, block(&private, 224, 28))
            },
            Case {
                hosts: with_hosts(&["198.51.100.8/24".into(), "192.0.2.1/24".into()]),
                renders: false,
                ..base("a host address the receipt does not name", &public, b28)
            },
            Case {
                links: vec![("192.0.2.243".into(), 8080)],
                edit: |p| {
                    p.egress.pop();
                },
                renders: false,
                ..base("no last allow", &public, b28)
            },
            Case {
                edit: |p| {
                    p.egress
                        .iter_mut()
                        .filter(|r| !r.allow)
                        .for_each(|r| r.destination.clear())
                },
                renders: false,
                ..base("empty destinations", &public, b28)
            },
            Case {
                edit: |p| {
                    p.egress = vec![PolicyRule::new(Purpose::Internet, false, vec![], "nothing")]
                },
                renders: false,
                ..base("a deny-all", &public, b28)
            },
        ];
        let mut probes_out = Vec::new();
        for cidr in FLOOR {
            let (first, last) = span(cidr);
            probes_out.extend([
                first.wrapping_sub(1),
                first,
                first + 7,
                last,
                last.wrapping_add(1),
            ]);
        }
        probes_out.extend(
            [
                "198.51.100.7",
                "198.51.100.8",
                "203.0.113.9",
                "198.51.100.200",
                "203.0.113.200",
            ]
            .map(|ip| u32::from(ip.parse::<Ipv4Addr>().unwrap())),
        );
        probes_out.extend([u32::from(cgnat(7)), u32::from(cgnat(9))]);
        let mut wrong = Vec::new();
        for case in cases {
            let Case {
                what,
                block: b,
                front,
                edit,
                renders,
                ..
            } = case;
            let site = &case.site;
            let gateway = gateway_of(site);
            let links = case
                .links
                .iter()
                .map(|(a, p)| (a.as_str(), *p))
                .collect::<Vec<_>>();
            let mut policy = policy(site, b, &links, front);
            policy.egress = egress_policy(gateway, &case.hosts, Some(b), &[]);
            edit(&mut policy);
            let addr = Ipv4Addr::from(u32::from(b.base) + 1);
            let source = Source {
                svc: A,
                tenant: "aaaaaaaa",
                block: b,
                addr,
                policy: &policy,
                front_held: false,
            };
            let file = match render(42, site, &case.hosts, &[source])
                .and_then(|bytes| parse(&bytes, site))
            {
                Ok(file) => file,
                Err(why) if !renders && why.contains(A) => continue,
                Err(why) => {
                    wrong.push(format!("{what}: {why}"));
                    continue;
                }
            };
            let ws = &file.workspaces[0];
            let last = Ipv4Addr::from(u32::from(gateway) | 0xff);
            let mut out = (0..b.size())
                .map(|n| u32::from(b.base) + n)
                .collect::<Vec<_>>();
            out.extend(probes_out.iter().copied());
            out.extend([1, 5, 10, 226, 239, 255].map(|n| u32::from(ip(site, n))));
            let mut packets = Vec::new();
            for to in out.into_iter().map(Ipv4Addr::from) {
                packets.push(Probe::Out(to));
            }
            for from in [
                ip(site, 243),
                ip(site, 244),
                ip(site, 250),
                ip(site, 230),
                ip(site, 226),
            ]
            .into_iter()
            .chain([site.front, gateway, Ipv4Addr::from(u32::from(b.base) + 5)])
            .chain(["198.51.100.200".parse().unwrap()])
            {
                packets.push(Probe::In(from));
            }
            for probe in packets {
                for (protocol, port) in [
                    ("tcp", 53),
                    ("udp", 53),
                    ("udp", 67),
                    ("tcp", 22),
                    ("tcp", 80),
                    ("tcp", 443),
                    ("tcp", 3082),
                    ("tcp", 5432),
                    ("tcp", 8080),
                    ("tcp", 8443),
                    ("tcp", 9090),
                    ("udp", 8080),
                    ("icmp4", 0),
                ] {
                    let policy_says = by_policy(&policy, gateway, probe, protocol, port)
                        && !matches!(probe, Probe::Out(to) if to == last);
                    if by_file(ws, site, probe, protocol, port) != policy_says {
                        wrong.push(format!(
                            "{what}: {probe:?} {protocol}/{port}: the policy says {policy_says}"
                        ));
                    }
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "{} packets decided apart: {wrong:#?}",
            wrong.len()
        );
    }
}
