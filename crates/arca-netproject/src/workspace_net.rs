//! A workspace's network policy file, version 2: what the kernel writes for the root helper, and the bounds the helper
//! holds it to. The file is data, never firewall text: typed addresses and ports that the helper's fixed templates print.
//!
//! A workspace's egress is its tenant's: the rules the tenant builder ([`egress_policy`]) gives its block from the
//! node's service subnet and the host's addresses, in that builder's order, and the two additions [`egress`] lists. The
//! file carries what differs from one workspace to another: its tenant, block and address, whether its policy keeps the
//! builder's last allow (`internet`), its link grants and the front.
//!
//! One workspace's fault never costs another its plan. The reader refuses a whole file only for what is the file's own:
//! not a version 2 object, or over its byte, workspace or link budget. Every other fault is its entry's: the renderer
//! leaves that workspace out and names it, and [`plan`] ladders the slot that entry names and no other.
use crate::check_cidr;
use crate::tenant::{Block, PolicyRule, Purpose, TenantPolicy, egress_policy, parse_block};
use arca_kernel::ownership::tenant_id_ok;
use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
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

/// One workspace: its tenant, block and address as the kernel's record has them, and what may reach it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Workspace {
    pub svc: String,
    pub tenant: String,
    pub block: String,
    pub addr: Ipv4Addr,
    /// The tenant policy keeps the builder's last allow: everything no reject before it closes.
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

/// A read file: its seq and each of its entries, in the file's order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceNet {
    pub seq: u64,
    pub entries: Vec<Entry>,
}

/// One entry of a read file: the workspace it names, when it names one, and the workspace or why it is not one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub svc: Option<String>,
    pub read: Result<Workspace, String>,
}

/// What the node's root-owned receipt says of its service subnet: the /24 and the node's front.
#[derive(Clone, Debug)]
pub struct Site {
    pub cidr: String,
    pub front: Ipv4Addr,
}

/// One workspace as the kernel's records give it: the block is the tenant record's text.
#[derive(Clone, Copy)]
pub struct Source<'a> {
    pub svc: &'a str,
    pub tenant: &'a str,
    pub block: &'a str,
    pub addr: Ipv4Addr,
    pub policy: &'a TenantPolicy,
    pub front_held: bool,
}

/// A rendered file and the workspaces it leaves out, each with why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rendered {
    pub bytes: Vec<u8>,
    pub refused: Vec<(String, String)>,
}

#[derive(Serialize)]
struct Written<'a> {
    v: u32,
    seq: u64,
    workspaces: &'a [Workspace],
}

/// The file's bytes for document `seq`, one line of JSON and its newline, exactly as the helper reads them. `hosts` are
/// the node's own addresses as Incus reports them, the list each tenant policy was built from. A workspace whose policy
/// the file cannot carry is left out and named; only the file's own budgets refuse the whole render.
pub fn render(
    seq: u64,
    site: &Site,
    hosts: &Value,
    sources: &[Source<'_>],
) -> Result<Rendered, String> {
    let mut workspaces = Vec::new();
    let mut refused = Vec::new();
    for source in sources {
        match entry(site, hosts, source) {
            Ok(ws) => workspaces.push(ws),
            Err(why) => refused.push((source.svc.to_string(), why)),
        }
    }
    workspaces.sort_by(|a, b| a.svc.cmp(&b.svc));
    let written = Written {
        v: VERSION,
        seq,
        workspaces: &workspaces,
    };
    let mut bytes = serde_json::to_vec(&written).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    parse(&bytes)?;
    Ok(Rendered { bytes, refused })
}

/// The tenant builder's egress for a workspace in `block`: its rules without the ones only an Incus NIC has.
fn tenant_egress(gateway: Ipv4Addr, hosts: &Value, block: Block) -> Vec<PolicyRule> {
    TenantPolicy {
        ingress: Vec::new(),
        egress: egress_policy(gateway, hosts, Some(block), &[]),
    }
    .workspace_rules()
    .egress
}

/// `text` as a tenant block of the site's subnet, written as root writes it. The prefix is checked before any
/// arithmetic on it runs.
fn block_of(text: &str, site: &Site) -> Option<Block> {
    parse_block(text, &site.cidr).filter(|block| block.text() == text)
}

fn entry(site: &Site, hosts: &Value, source: &Source<'_>) -> Result<Workspace, String> {
    let gateway = check_cidr(&site.cidr, &[]).map_err(String::from)?;
    let block = block_of(source.block, site)
        .ok_or("its record's block is not a tenant block of the service subnet")?;
    // The file carries the builder's egress for the block, with or without its last allow, and nothing else.
    let rules = source.policy.workspace_rules();
    let built = tenant_egress(gateway, hosts, block);
    let internet = rules.egress == built;
    let closed = built
        .iter()
        .filter(|rule| rule.purpose != Purpose::Internet);
    if !internet && !rules.egress.iter().eq(closed) {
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
    let mut ws = Workspace {
        svc: source.svc.into(),
        tenant: source.tenant.into(),
        block: block.text(),
        addr: source.addr,
        internet,
        incoming,
        front,
    };
    check(&ws, site)?;
    // A held front is held to the front's bounds like any other, then left out: the file opens nothing for it.
    if source.front_held {
        ws.front = None;
    }
    Ok(ws)
}

/// The file the helper reads. Refused whole only for the file's own faults: over [`MAX_BYTES`], not a JSON object with
/// exactly `v`, `seq` and `workspaces`, another version, or over the workspace or link budget. Each entry is read on its
/// own, from its own bytes: a key named twice, a field unknown or of the wrong type, a positional object, or a number or
/// nesting the decoder cannot hold makes that entry an error, and the others stand.
pub fn parse(bytes: &[u8]) -> Result<WorkspaceNet, String> {
    if bytes.len() > MAX_BYTES {
        return Err(format!(
            "the workspace policy is {} bytes; the helper reads at most {MAX_BYTES}",
            bytes.len()
        ));
    }
    let refuse =
        |why: String| format!("the workspace policy is not a version {VERSION} file: {why}");
    // The file's own shape only: the decoder steps over each entry without converting a number or counting its depth,
    // so nothing inside an entry can refuse the file. A derived reader also takes a struct as a positional array.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct File {
        v: u32,
        seq: u64,
        workspaces: Vec<IgnoredAny>,
    }
    if bytes.trim_ascii_start().first() != Some(&b'{') {
        return Err(refuse("it is not an object".into()));
    }
    let file = serde_json::from_slice::<File>(bytes).map_err(|error| refuse(error.to_string()))?;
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
    let key = |text: &[u8]| serde_json::from_slice::<String>(text).ok();
    let list = members(bytes)
        .chunks_exact(2)
        .find(|pair| key(pair[0]).as_deref() == Some("workspaces"))
        .map_or(&b"[]"[..], |pair| pair[1]);
    let mut grants = 0;
    let mut entries = Vec::new();
    for raw in members(list) {
        // The id and the links as written, whether the entry reads or not. Every link list counts, each time it is
        // named, so no entry's fault and no list named twice hides links from the budget.
        let mut svc = None;
        if raw.starts_with(b"{") {
            for pair in members(raw).chunks_exact(2) {
                match key(pair[0]).as_deref() {
                    Some("svc") => svc = key(pair[1]),
                    Some("incoming") if pair[1].starts_with(b"[") => {
                        grants += members(pair[1]).len()
                    }
                    _ => {}
                }
            }
        }
        let read = serde_json::from_slice::<Strict>(raw)
            .map_err(|error| error.to_string())
            .and_then(|Strict { value, twice }| {
                // A derived reader also takes a struct as a positional array; the file names every field.
                let named = value.is_object()
                    && value["incoming"]
                        .as_array()
                        .is_some_and(|grants| grants.iter().all(Value::is_object))
                    && value
                        .get("front")
                        .is_some_and(|front| front.is_null() || front.is_object());
                match twice {
                    Some(key) => Err(format!("its key {key:?} is named twice")),
                    None if !named => Err("an object or one of its fields is not named".into()),
                    None => Workspace::deserialize(value).map_err(|error| error.to_string()),
                }
            });
        entries.push(Entry { svc, read });
    }
    if grants > MAX_GRANTS {
        return Err(format!(
            "the workspace policy names {grants} links; a file holds at most {MAX_GRANTS}"
        ));
    }
    Ok(WorkspaceNet {
        seq: file.seq,
        entries,
    })
}

/// The members of a JSON object or array the decoder has read whole, as the spans of its bytes: an array's items, or an
/// object's keys and values in turn. Its text is split at its own commas and colons and each part trimmed; strings are
/// stepped over, so a bracket, comma or colon in one is text. It converts nothing and keeps no stack, over at most
/// [`MAX_BYTES`].
fn members(json: &[u8]) -> Vec<&[u8]> {
    let (mut depth, mut text, mut escaped, mut start) = (0usize, false, false, 0);
    let mut all = Vec::new();
    for (at, &byte) in json.iter().enumerate() {
        if text {
            match byte {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => text = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => text = true,
            b'[' | b'{' => {
                depth += 1;
                if depth == 1 {
                    start = at + 1;
                }
            }
            b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    all.push(&json[start..at]);
                    break;
                }
            }
            b',' | b':' if depth == 1 => {
                all.push(&json[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    all.into_iter()
        .map(<[u8]>::trim_ascii)
        .filter(|part| !part.is_empty())
        .collect()
}

/// A JSON value as read, and the first object key it names twice at any depth, if one is.
struct Strict {
    value: Value,
    twice: Option<String>,
}

impl Strict {
    fn leaf(value: impl Into<Value>) -> Self {
        Strict {
            value: value.into(),
            twice: None,
        }
    }
}

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Read;
        impl<'de> Visitor<'de> for Read {
            type Value = Strict;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Strict, E> {
                Ok(Strict::leaf(v))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Strict, E> {
                Ok(Strict::leaf(v))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Strict, E> {
                Ok(Strict::leaf(v))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Strict, E> {
                Ok(Strict::leaf(v))
            }
            fn visit_str<E>(self, v: &str) -> Result<Strict, E> {
                Ok(Strict::leaf(v))
            }
            fn visit_unit<E>(self) -> Result<Strict, E> {
                Ok(Strict::leaf(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
                let (mut all, mut twice) = (Vec::new(), None);
                while let Some(item) = seq.next_element::<Strict>()? {
                    twice = twice.or(item.twice);
                    all.push(item.value);
                }
                Ok(Strict {
                    value: Value::Array(all),
                    twice,
                })
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
                let (mut all, mut twice) = (serde_json::Map::new(), None);
                while let Some(key) = map.next_key::<String>()? {
                    let item = map.next_value::<Strict>()?;
                    twice = twice.or(item.twice);
                    if all.insert(key.clone(), item.value).is_some() {
                        twice = twice.or(Some(key));
                    }
                }
                Ok(Strict {
                    value: Value::Object(all),
                    twice,
                })
            }
        }
        deserializer.deserialize_any(Read)
    }
}

/// The bounds of one entry against the receipt: a workspace id and a tenant id; a tenant block of the service subnet
/// written as root writes it; an address of that block that is not the subnet's first or last, the gateway or the
/// node's front; links from other addresses of the same block on ports 1 to 65535, each once; and a front at the
/// node's front with 1 to [`MAX_FRONT_PORTS`] distinct ports, none 0. A receipt whose front is not an address of its
/// subnet (or is its first, last or gateway) fails every entry.
pub fn check(ws: &Workspace, site: &Site) -> Result<(), String> {
    let gateway = check_cidr(&site.cidr, &[]).map_err(String::from)?;
    let usable = |ip: Ipv4Addr| {
        u32::from(ip) >> 8 == u32::from(gateway) >> 8
            && !matches!(u32::from(ip) & 0xff, 0 | 0xff)
            && ip != gateway
    };
    if !usable(site.front) {
        return Err("the node's front is not an address of its service subnet".into());
    }
    let hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    if ws.svc.len() != 32 || !ws.svc.bytes().all(hex) {
        return Err("not a workspace id".into());
    }
    if !tenant_id_ok(&ws.tenant) {
        return Err("its tenant is not a tenant id".into());
    }
    let block =
        block_of(&ws.block, site).ok_or("its block is not a tenant block of the service subnet")?;
    let inside = |ip: Ipv4Addr| block.holds(ip) && usable(ip) && ip != site.front;
    if !inside(ws.addr) {
        return Err("its address is not one its block gives a workspace".into());
    }
    let mut seen = BTreeSet::new();
    for grant in &ws.incoming {
        if !inside(grant.addr) || grant.addr == ws.addr {
            return Err("a link comes from outside its block or from itself".into());
        }
        if grant.port == 0 || !seen.insert((grant.addr, grant.port)) {
            return Err("a link names port 0 or is named twice".into());
        }
    }
    if let Some(front) = &ws.front {
        if front.addr != site.front {
            return Err("its front is not the node's".into());
        }
        let ports = front.ports.iter().collect::<BTreeSet<_>>();
        if !(1..=MAX_FRONT_PORTS).contains(&ports.len())
            || ports.len() != front.ports.len()
            || ports.contains(&0)
        {
            return Err("its front names no port, port 0, a port twice or too many ports".into());
        }
    }
    Ok(())
}

/// One rule of a workspace's egress chain, first match wins: accept or drop what goes to `to` (every address when
/// empty), on `protocol` and `port` when named.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EgressRule {
    pub accept: bool,
    pub to: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// A workspace's egress chain: its tenant policy, and the two additions below, nothing else.
///
/// The tenant policy is the builder's egress for the workspace's block, from the subnet's gateway and the host's
/// addresses (`hosts`, the list the kernel built the policy from), without its last allow when the entry has no
/// internet. An Incus ACL weighs every reject above every allow, and its NIC rejects what no rule names; in a first-match
/// chain that is the policy's rejects in its order, then its allows in its order, then a drop of everything.
///
/// The additions:
/// 1. The policy's two DNS allows on the gateway stand first, ahead of its rejects: a workspace's egress begins with DNS
///    on the gateway. In the policy the gateway is inside its reject of the subnet outside the block and its reject of
///    the host's addresses, which outweigh those allows; a NIC's DNS passes through the rules Incus keeps for its
///    bridge's own address, and a routed workspace has no such rules.
/// 2. The subnet's last address is dropped before the policy's allows: a workspace's own block stops short of it, and
///    the helper routes it nowhere. A NIC on the bridge sends there as a broadcast the bridge handles, so its policy
///    names no reject of it; a workspace is routed, and its namespace has no broadcast.
pub fn egress(ws: &Workspace, site: &Site, hosts: &Value) -> Result<Vec<EgressRule>, String> {
    let gateway = check_cidr(&site.cidr, &[]).map_err(String::from)?;
    let block = block_of(&ws.block, site)
        .ok_or_else(|| format!("workspace {}: its block is not a tenant block", ws.svc))?;
    let tenant = tenant_egress(gateway, hosts, block)
        .into_iter()
        .filter(|rule| ws.internet || rule.purpose != Purpose::Internet);
    let (dns, rest): (Vec<_>, Vec<_>) = tenant.partition(|rule| rule.purpose == Purpose::Dns);
    let (allows, rejects): (Vec<_>, Vec<_>) = rest.into_iter().partition(|rule| rule.allow);
    let last = Ipv4Addr::from(u32::from(gateway) | 0xff);
    let broadcast = PolicyRule::new(Purpose::Special, false, vec![format!("{last}/32")], "");
    let mut rules = dns
        .iter()
        .chain(&rejects)
        .chain([&broadcast])
        .chain(&allows)
        .map(step)
        .collect::<Result<Vec<_>, _>>()?;
    rules.push(EgressRule {
        accept: false,
        to: Vec::new(),
        protocol: None,
        port: None,
    });
    Ok(rules)
}

/// A policy rule as one step of the chain, with every field it has.
fn step(rule: &PolicyRule) -> Result<EgressRule, String> {
    let port = match &rule.ports[..] {
        [] => None,
        [port] => Some(port.parse::<u16>().map_err(|_| "an egress port range")?),
        _ => return Err("an egress rule names several ports".into()),
    };
    if !rule.source.is_empty() {
        return Err("an egress rule names a source".into());
    }
    Ok(EgressRule {
        accept: rule.allow,
        to: rule.destination.clone(),
        protocol: (!rule.protocol.is_empty()).then_some(rule.protocol),
        port,
    })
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
    /// Build the slot's tables from the file's entry at this index.
    Apply(usize),
    /// Take this slot alone down the ladder, for this reason; every other slot keeps its tables.
    Ladder(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Each ledger slot, in the ledger's order.
    pub slots: Vec<(u8, Outcome)>,
    /// The indexes of the file's entries that name no slot (stopped, not claimed yet, or no workspace at all), in the
    /// file's order: nothing is made for them, whatever they say.
    pub skipped: Vec<usize>,
}

/// Each slot of a read file against root's ledger and the receipt. A slot ladders alone when the file leaves its
/// workspace out or names it twice, when its entry is unreadable or out of [`check`]'s bounds, or names another tenant,
/// block or address than the ledger's, and when it shares its workspace or address with another slot. An entry that
/// names no slot is skipped. None of them touches another slot's outcome.
pub fn plan(file: &WorkspaceNet, site: &Site, ledger: &[Slot]) -> Plan {
    let shared = |hit: &dyn Fn(&Slot) -> bool| ledger.iter().filter(|slot| hit(slot)).count() > 1;
    let slots = ledger
        .iter()
        .map(|slot| {
            let named = file
                .entries
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.svc.as_deref() == Some(slot.svc.as_str()))
                .collect::<Vec<_>>();
            let fault = if shared(&|other| other.svc == slot.svc) {
                Err("its workspace holds another slot too".to_string())
            } else if shared(&|other| other.addr == slot.addr) {
                Err("its address is another slot's too".into())
            } else {
                match named[..] {
                    [] => Err("its workspace is not in the policy".into()),
                    [(index, entry)] => entry.read.clone().and_then(|ws| {
                        check(&ws, site)?;
                        if ws.tenant != slot.tenant {
                            Err("the policy names another tenant than its claim".into())
                        } else if ws.block != slot.block {
                            Err("the policy names another block than its tenant's".into())
                        } else if ws.addr != slot.addr {
                            Err("the policy names another address than its slot's".into())
                        } else {
                            Ok(index)
                        }
                    }),
                    _ => Err("the policy names its workspace twice".into()),
                }
            };
            (
                slot.slot,
                fault.map_or_else(Outcome::Ladder, Outcome::Apply),
            )
        })
        .collect();
    let skipped = file
        .entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| {
            ledger
                .iter()
                .all(|slot| entry.svc.as_deref() != Some(&slot.svc))
        })
        .map(|(index, _)| index)
        .collect();
    Plan { slots, skipped }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const A: &str = "0123456789abcdef0123456789abcdef";
    const B: &str = "fedcba9876543210fedcba9876543210";
    const C: &str = "00112233445566778899aabbccddeeff";
    const GOLDEN: &[u8] = include_bytes!("../tests/golden/workspace-net-v2.json");
    /// The receipt's public addresses.
    const RECEIPT: [Ipv4Addr; 2] = [
        Ipv4Addr::new(198, 51, 100, 7),
        Ipv4Addr::new(203, 0, 113, 9),
    ];
    /// A public address the node gains after the receipt was written.
    const NEW: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 8);

    fn site_at(base: Ipv4Addr) -> Site {
        Site {
            cidr: format!("{base}/24"),
            front: Ipv4Addr::from(u32::from(base) | 10),
        }
    }

    fn site() -> Site {
        site_at(Ipv4Addr::new(192, 0, 2, 0))
    }

    /// A node whose service subnet is the first /24 of a private range: the policy cuts it out of that range's reject.
    fn private_site() -> Site {
        site_at(Ipv4Addr::new(172, 16, 0, 0))
    }

    /// A node whose service subnet is inside one of the policy's special ranges, which it never cuts.
    fn special_site() -> Site {
        site_at(Ipv4Addr::new(240, 0, 1, 0))
    }

    /// The address of `site`'s subnet whose last byte is `last`.
    fn at(site: &Site, last: u8) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(gateway(site)) & 0xffff_ff00 | u32::from(last))
    }

    fn gateway(site: &Site) -> Ipv4Addr {
        check_cidr(&site.cidr, &[]).unwrap()
    }

    /// The node's own addresses as Incus reports them: `public`, the service bridge's, an IPv6 one.
    fn hosts(site: &Site, public: &[Ipv4Addr]) -> Value {
        let mut all = public
            .iter()
            .map(|ip| format!("{ip}/32"))
            .collect::<Vec<_>>();
        all.push(format!("{}/24", gateway(site)));
        all.push("2001:db8::1/64".into());
        json!(all)
    }

    /// A tenant service's policy as the kernel builds it: the gateway's management port (which a workspace drops), each
    /// link, the front to `front` ports when there are some, and the tenant egress of `block` with `hosts`.
    fn policy(
        site: &Site,
        hosts: &Value,
        block: &str,
        links: &[(Ipv4Addr, u16)],
        front: &[u16],
    ) -> TenantPolicy {
        let gateway = gateway(site);
        let from = |purpose, address: Ipv4Addr, ports: String| {
            PolicyRule::new(purpose, true, vec![], "a grant")
                .from_address(address)
                .on("tcp", &ports)
        };
        let mut ingress = vec![from(Purpose::Management, gateway, "8443".into())];
        for (address, port) in links {
            ingress.push(from(Purpose::Link, *address, port.to_string()));
        }
        if !front.is_empty() {
            let ports = front.iter().map(u16::to_string).collect::<Vec<_>>();
            ingress.push(from(Purpose::Front, site.front, ports.join(",")));
        }
        TenantPolicy {
            ingress,
            egress: egress_policy(gateway, hosts, parse_block(block, &site.cidr), &[]),
        }
    }

    /// The two workspaces of the golden file: A in 192.0.2.240/28 with a link, B in 192.0.2.224/28, both with the front.
    fn golden_policies(site: &Site, hosts: &Value) -> [TenantPolicy; 2] {
        [
            policy(
                site,
                hosts,
                "192.0.2.240/28",
                &[(at(site, 243), 8080)],
                &[3082],
            ),
            policy(site, hosts, "192.0.2.224/28", &[], &[3082]),
        ]
    }

    fn golden_sources(policies: &[TenantPolicy; 2], front_held: bool) -> Vec<Source<'_>> {
        vec![
            Source {
                svc: B,
                tenant: "bbbbbbbb",
                block: "192.0.2.224/28",
                addr: Ipv4Addr::new(192, 0, 2, 225),
                policy: &policies[1],
                front_held,
            },
            Source {
                svc: A,
                tenant: "aaaaaaaa",
                block: "192.0.2.240/28",
                addr: Ipv4Addr::new(192, 0, 2, 241),
                policy: &policies[0],
                front_held,
            },
        ]
    }

    /// The golden file as a value, changed by `change`, as bytes.
    fn golden_with(change: impl FnOnce(&mut Value)) -> Vec<u8> {
        let mut file = serde_json::from_slice::<Value>(GOLDEN).unwrap();
        change(&mut file);
        let mut bytes = serde_json::to_vec(&file).unwrap();
        bytes.push(b'\n');
        bytes
    }

    /// The golden file with `from` replaced by `to` in its text.
    fn golden_text(from: &str, to: &str) -> Vec<u8> {
        let text = std::str::from_utf8(GOLDEN).unwrap();
        assert!(text.contains(from), "{from}");
        text.replacen(from, to, 1).into_bytes()
    }

    fn grants(count: u8) -> Value {
        json!(
            (0..count)
                .map(|n| json!({"addr": "192.0.2.243", "port": 1000 + u16::from(n)}))
                .collect::<Vec<_>>()
        )
    }

    fn golden_a() -> Workspace {
        Workspace {
            svc: A.into(),
            tenant: "aaaaaaaa".into(),
            block: "192.0.2.240/28".into(),
            addr: Ipv4Addr::new(192, 0, 2, 241),
            internet: true,
            incoming: vec![Grant {
                addr: Ipv4Addr::new(192, 0, 2, 243),
                port: 8080,
            }],
            front: Some(Front {
                addr: Ipv4Addr::new(192, 0, 2, 10),
                ports: vec![3082],
            }),
        }
    }

    /// The reader refuses a whole file only for what is the file's own; every other fault stays in its entry, and the
    /// other entry reads as it did.
    #[test]
    fn the_reader_refuses_a_whole_file_only_for_its_own_faults() {
        let mut wrong = Vec::new();
        let whole_entries = |bytes: &[u8]| {
            parse(bytes).is_ok_and(|file| {
                file.entries
                    .iter()
                    .all(|entry| entry.read.as_ref().ok().map(|ws| &ws.svc) == entry.svc.as_ref())
            })
        };
        if !parse(GOLDEN).is_ok_and(|file| file.seq == 42 && file.entries.len() == 2)
            || !whole_entries(GOLDEN)
        {
            wrong.push(format!("the golden: {:?}", parse(GOLDEN)));
        }
        let exactly = golden_with(|file| {
            let base = serde_json::to_vec(file).unwrap().len() + 1 - B.len();
            file["workspaces"][1]["svc"] = json!("x".repeat(MAX_BYTES - base));
        });
        let read = [
            ("exactly the byte budget", exactly.clone()),
            (
                "64 links, 32 and 32",
                golden_with(|file| {
                    file["workspaces"][0]["incoming"] = grants(32);
                    file["workspaces"][1]["incoming"] = grants(32);
                }),
            ),
            (
                "254 workspaces",
                golden_with(|file| file["workspaces"] = json!(vec![json!({}); 254])),
            ),
        ];
        for (case, bytes) in read {
            if parse(&bytes).is_err() {
                wrong.push(format!("refused: {case}: {:?}", parse(&bytes)));
            }
        }
        let mut over = exactly;
        over.insert(1, b' ');
        let refused = [
            ("an array", b"[2,42,[]]\n".to_vec()),
            ("not JSON", b"{\"v\":2,".to_vec()),
            ("version 3", golden_with(|file| file["v"] = json!(3))),
            (
                "the version as text",
                golden_with(|file| file["v"] = json!("2")),
            ),
            (
                "an unknown field",
                golden_with(|file| file["extra"] = json!(1)),
            ),
            (
                "no seq",
                golden_with(|file| _ = file.as_object_mut().unwrap().remove("seq")),
            ),
            (
                "seq named twice",
                golden_text("\"seq\":42,", "\"seq\":42,\"seq\":43,"),
            ),
            (
                "the workspaces not a list",
                golden_with(|file| file["workspaces"] = json!({})),
            ),
            ("one byte over the budget", over),
            (
                "255 workspaces",
                golden_with(|file| file["workspaces"] = json!(vec![json!({}); 255])),
            ),
            (
                "65 links, 32 and 33",
                golden_with(|file| {
                    file["workspaces"][0]["incoming"] = grants(32);
                    file["workspaces"][1]["incoming"] = grants(33);
                }),
            ),
            (
                "65 links, 64 of them in an unreadable entry",
                golden_with(|file| {
                    file["workspaces"][1]["incoming"] = grants(64);
                    file["workspaces"][1]["addr"] = json!(7);
                }),
            ),
        ];
        for (case, bytes) in refused {
            if parse(&bytes).is_ok() {
                wrong.push(format!("read: {case}"));
            }
        }
        // B's own faults: B's entry is an error, A's reads as the golden's.
        let b = r#""svc":"fedcba9876543210fedcba9876543210","tenant":"bbbbbbbb","block":"192.0.2.224/28","addr":"192.0.2.225","internet":true,"incoming":[]"#;
        let entry_faults: Vec<(&str, Vec<u8>, Option<&str>)> = vec![
            (
                "an unknown field",
                golden_with(|file| file["workspaces"][1]["extra"] = json!(1)),
                Some(B),
            ),
            (
                "a key named twice",
                golden_text(b, &format!(r#"{b},"addr":"192.0.2.226""#)),
                Some(B),
            ),
            (
                "a key named twice in a link",
                golden_text(
                    b,
                    &b.replace(
                        r#""incoming":[]"#,
                        r#""incoming":[{"addr":"192.0.2.226","port":1,"port":2}]"#,
                    ),
                ),
                Some(B),
            ),
            (
                "a positional workspace",
                golden_with(|file| {
                    file["workspaces"][1] = json!([
                        B,
                        "bbbbbbbb",
                        "192.0.2.224/28",
                        "192.0.2.225",
                        true,
                        [],
                        null
                    ])
                }),
                None,
            ),
            (
                "a positional link",
                golden_with(|file| {
                    file["workspaces"][1]["incoming"] = json!([["192.0.2.226", 80]])
                }),
                Some(B),
            ),
            (
                "a positional front",
                golden_with(|file| file["workspaces"][1]["front"] = json!(["192.0.2.10", [3082]])),
                Some(B),
            ),
            (
                "no front",
                golden_with(|file| {
                    _ = file["workspaces"][1]
                        .as_object_mut()
                        .unwrap()
                        .remove("front")
                }),
                Some(B),
            ),
            (
                "an address that is no address",
                golden_with(|file| file["workspaces"][1]["addr"] = json!("192.0.2.300")),
                Some(B),
            ),
            (
                "port 65536",
                golden_with(|file| {
                    file["workspaces"][1]["incoming"] =
                        json!([{"addr": "192.0.2.226", "port": 65536}])
                }),
                Some(B),
            ),
            (
                "internet as text",
                golden_with(|file| file["workspaces"][1]["internet"] = json!("true")),
                Some(B),
            ),
            (
                "an id that is a number",
                golden_with(|file| file["workspaces"][1]["svc"] = json!(7)),
                None,
            ),
        ];
        for (case, bytes, svc) in entry_faults {
            match parse(&bytes) {
                Ok(file)
                    if file.entries.len() == 2
                        && file.entries[0].read == Ok(golden_a())
                        && file.entries[1].read.is_err()
                        && file.entries[1].svc.as_deref() == svc => {}
                other => wrong.push(format!("{case}: {other:?}")),
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    const GOLDEN_EGRESS: &str = include_str!("../tests/golden/workspace-net-v2-egress.json");

    /// Two workspaces render the golden file byte for byte and, with the host's addresses, the golden egress order, also
    /// byte for byte: each workspace's chain under its id, one line of JSON and its newline, as the file itself is
    /// written. Other host addresses give other tenant policies and the same file; a held front is a new seq without the
    /// front.
    #[test]
    fn two_workspaces_render_the_golden_file_and_egress_order() {
        let site = site();
        let hosts = hosts(&site, &RECEIPT);
        let policies = golden_policies(&site, &hosts);
        let rendered = render(42, &site, &hosts, &golden_sources(&policies, false));
        assert_eq!(
            rendered,
            Ok(Rendered {
                bytes: GOLDEN.to_vec(),
                refused: Vec::new(),
            })
        );
        let egress_all = parse(GOLDEN).and_then(|file| {
            file.entries
                .into_iter()
                .map(|entry| {
                    let ws = entry.read?;
                    Ok((ws.svc.clone(), json!(egress(&ws, &site, &hosts)?)))
                })
                .collect::<Result<serde_json::Map<_, _>, String>>()
        });
        assert_eq!(
            egress_all
                .map(|all| format!("{}\n", Value::Object(all)))
                .as_deref(),
            Ok(GOLDEN_EGRESS)
        );
        for public in [&RECEIPT[..1], &[RECEIPT[0], RECEIPT[1], NEW], &[]] {
            let other = self::hosts(&site, public);
            let theirs = golden_policies(&site, &other);
            // The control: each alternate's policies differ from the ones the golden was rendered from.
            assert!(
                theirs
                    .iter()
                    .zip(&policies)
                    .all(|(theirs, ours)| theirs != ours)
            );
            let rendered = render(42, &site, &other, &golden_sources(&theirs, false));
            assert_eq!(rendered.map(|rendered| rendered.bytes), Ok(GOLDEN.to_vec()));
        }
        let held = render(43, &site, &hosts, &golden_sources(&policies, true))
            .and_then(|rendered| parse(&rendered.bytes));
        let unheld = parse(GOLDEN).map(|mut file| {
            file.seq = 43;
            for entry in &mut file.entries {
                if let Ok(ws) = &mut entry.read {
                    ws.front = None;
                }
            }
            file
        });
        assert!(held.is_ok());
        assert_eq!(held, unheld);
    }

    /// A policy rule as the chain step it means, read independently of [`step`].
    fn as_step(rule: &PolicyRule) -> EgressRule {
        EgressRule {
            accept: rule.allow,
            to: rule.destination.clone(),
            protocol: (!rule.protocol.is_empty()).then_some(rule.protocol),
            port: rule.ports.first().map(|port| port.parse().unwrap()),
        }
    }

    fn drop_to(to: Vec<String>) -> EgressRule {
        EgressRule {
            accept: false,
            to,
            protocol: None,
            port: None,
        }
    }

    /// The blocks a test workspace takes, each with its address: a /28, and the subnet's top /29, which holds its last
    /// address.
    fn blocks(site: &Site) -> [(String, Ipv4Addr); 2] {
        [
            (format!("{}/28", at(site, 240)), at(site, 241)),
            (format!("{}/29", at(site, 248)), at(site, 249)),
        ]
    }

    /// The host address lists a node goes through: as the receipt has them, one gone, one new, one inside the
    /// workspace's block (`own`), and one inside a neighbour's.
    fn host_inputs(site: &Site, own: Ipv4Addr) -> Vec<(&'static str, Value)> {
        let [first, second] = RECEIPT;
        vec![
            ("as the receipt has them", hosts(site, &RECEIPT)),
            ("one left the node", hosts(site, &[first])),
            ("a new one", hosts(site, &[first, second, NEW])),
            ("one inside its block", hosts(site, &[first, second, own])),
            (
                "one inside a neighbour's block",
                hosts(site, &[first, second, at(site, 226)]),
            ),
        ]
    }

    /// A workspace's egress chain is its tenant builder's rules, each once, in the builder's order, and the two
    /// additions [`egress`] names, where it names them: the DNS allows first, the subnet's last address dropped before
    /// the first other allow. Nothing else is added, moved or left out.
    #[test]
    fn a_workspaces_egress_is_its_tenant_policy_and_the_named_additions_only() {
        let mut wrong = Vec::new();
        for site in [site(), private_site(), special_site()] {
            for (block, addr) in blocks(&site) {
                for (input, hosts) in host_inputs(&site, Ipv4Addr::from(u32::from(addr) + 1)) {
                    for internet in [true, false] {
                        let tenant = TenantPolicy {
                            ingress: Vec::new(),
                            egress: egress_policy(
                                gateway(&site),
                                &hosts,
                                parse_block(&block, &site.cidr),
                                &[],
                            ),
                        }
                        .workspace_rules()
                        .egress
                        .into_iter()
                        .filter(|rule| internet || rule.purpose != Purpose::Internet)
                        .collect::<Vec<_>>();
                        let dns = |rule: &&PolicyRule| rule.purpose == Purpose::Dns;
                        // The builder's own order already holds every reject before every allow but the DNS ones.
                        let others = tenant.iter().filter(|rule| !dns(rule));
                        if others
                            .skip_while(|rule| !rule.allow)
                            .any(|rule| !rule.allow)
                        {
                            wrong
                                .push(format!("{}: the builder allows before a reject", site.cidr));
                        }
                        let mut want = tenant.iter().filter(dns).map(as_step).collect::<Vec<_>>();
                        want.extend(
                            tenant
                                .iter()
                                .filter(|rule| !dns(rule) && !rule.allow)
                                .map(as_step),
                        );
                        want.push(drop_to(vec![format!("{}/32", at(&site, 255))]));
                        want.extend(
                            tenant
                                .iter()
                                .filter(|rule| !dns(rule) && rule.allow)
                                .map(as_step),
                        );
                        want.push(drop_to(Vec::new()));
                        let ws = Workspace {
                            svc: A.into(),
                            tenant: "aaaaaaaa".into(),
                            block: block.clone(),
                            addr,
                            internet,
                            incoming: Vec::new(),
                            front: None,
                        };
                        let got = egress(&ws, &site, &hosts);
                        if got.as_ref() != Ok(&want) {
                            wrong
                                .push(format!("{} {block} {input} {internet}: {got:?}", site.cidr));
                        }
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// One packet a workspace sends.
    #[derive(Debug)]
    struct Probe {
        to: Ipv4Addr,
        protocol: &'static str,
        port: Option<u16>,
    }

    /// Whether the range `cidr` (`a.b.c.d/n`) holds `ip`. An IPv6 range holds none.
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

    /// What an Incus NIC with these egress rules does with the probe: any matching reject outweighs every allow, and
    /// what nothing matches meets the NIC's default, reject. An empty field matches anything.
    fn incus(rules: &[PolicyRule], probe: &Probe) -> bool {
        let hit = |rule: &PolicyRule| {
            (rule.protocol.is_empty() || rule.protocol == probe.protocol)
                && (rule.ports.is_empty()
                    || probe.port.is_some_and(|port| {
                        rule.ports.iter().any(|named| named.parse() == Ok(port))
                    }))
                && (rule.destination.is_empty()
                    || rule.destination.iter().any(|to| covers(to, probe.to)))
        };
        !rules.iter().any(|rule| !rule.allow && hit(rule))
            && rules.iter().any(|rule| rule.allow && hit(rule))
    }

    /// What a first-match chain of these steps does with the probe.
    fn first_match(rules: &[EgressRule], probe: &Probe) -> bool {
        rules
            .iter()
            .find(|rule| {
                rule.protocol
                    .is_none_or(|protocol| protocol == probe.protocol)
                    && rule.port.is_none_or(|port| probe.port == Some(port))
                    && (rule.to.is_empty() || rule.to.iter().any(|to| covers(to, probe.to)))
            })
            .is_some_and(|rule| rule.accept)
    }

    /// The verdict an addition gives the probe, where one applies: DNS on the gateway passes, and the subnet's last
    /// address is dropped.
    fn addition(site: &Site, probe: &Probe) -> Option<bool> {
        if probe.to == gateway(site)
            && probe.port == Some(53)
            && matches!(probe.protocol, "udp" | "tcp")
        {
            Some(true)
        } else {
            (probe.to == at(site, 255)).then_some(false)
        }
    }

    /// Every packet the test sends: each address of the workspace's block, neighbours, the gateway and the subnet's
    /// edges, the front, the receipt's addresses and a new public one, every host address, the special and private
    /// ranges, and the internet; each on DNS, https and icmp.
    fn probes(site: &Site, block: Block, hosts: &Value) -> Vec<Probe> {
        let mut to = block.addresses();
        to.push(Ipv4Addr::from(u32::from(block.base) + block.size() - 1));
        to.extend([17, 200, 225, 1, 0, 255].map(|last| at(site, last)));
        to.push(site.front);
        to.extend(RECEIPT);
        to.push(NEW);
        to.extend(
            hosts
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|host| host.as_str()?.split('/').next()?.parse::<Ipv4Addr>().ok()),
        );
        to.extend([
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(239, 255, 255, 250),
            Ipv4Addr::BROADCAST,
            Ipv4Addr::new(0, 0, 0, 1),
            Ipv4Addr::new(240, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(172, 16, 5, 1),
            Ipv4Addr::new(192, 168, 0, 1),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(169, 254, 0, 1),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(198, 51, 100, 200),
            Ipv4Addr::new(203, 0, 113, 200),
        ]);
        to.into_iter()
            .flat_map(|to| {
                [
                    ("udp", Some(53)),
                    ("tcp", Some(53)),
                    ("tcp", Some(443)),
                    ("icmp4", None),
                ]
                .map(|(protocol, port)| Probe { to, protocol, port })
            })
            .collect()
    }

    /// The tenant policies the test renders, each with whether the file can carry it: the builder's, the builder's without
    /// its last allow, one with several links; and ones that say something else, which no file carries.
    fn policies(
        site: &Site,
        hosts: &Value,
        block: Block,
    ) -> Vec<(&'static str, TenantPolicy, bool)> {
        let text = block.text();
        let base =
            |links: &[(Ipv4Addr, u16)], front: &[u16]| policy(site, hosts, &text, links, front);
        let near = |offset: u32| Ipv4Addr::from(u32::from(block.base) + offset);
        let changed = |change: &dyn Fn(&mut Vec<PolicyRule>)| {
            let mut policy = base(&[], &[3082]);
            change(&mut policy.egress);
            policy
        };
        let of = |purpose| move |rule: &PolicyRule| rule.purpose == purpose;
        vec![
            ("the builder's", base(&[], &[3082]), true),
            (
                "the builder's without its last allow",
                changed(&|egress| egress.retain(|rule| rule.purpose != Purpose::Internet)),
                true,
            ),
            (
                "several links and front ports",
                base(
                    &[(near(3), 8080), (near(4), 8080), (near(4), 9000)],
                    &[3082, 8443],
                ),
                true,
            ),
            (
                "an empty destination on the private-range reject: every address",
                changed(&|egress| {
                    egress
                        .iter_mut()
                        .filter(|rule| of(Purpose::PrivateRanges)(rule))
                        .for_each(|rule| rule.destination.clear())
                }),
                false,
            ),
            (
                "deny-all: every reject's destination emptied",
                changed(&|egress| {
                    egress
                        .iter_mut()
                        .filter(|rule| !rule.allow)
                        .for_each(|rule| rule.destination.clear())
                }),
                false,
            ),
            (
                "the special ranges moved into the private-range reject",
                changed(&|egress| {
                    let special = egress
                        .iter()
                        .find(|rule| of(Purpose::Special)(rule))
                        .unwrap()
                        .destination
                        .clone();
                    for rule in egress.iter_mut() {
                        if of(Purpose::PrivateRanges)(rule) {
                            rule.destination.extend(special.clone());
                        } else if of(Purpose::Special)(rule) {
                            rule.destination.clear();
                        }
                    }
                }),
                false,
            ),
            (
                "the host reject left out",
                changed(&|egress| egress.retain(|rule| rule.purpose != Purpose::Host)),
                false,
            ),
            (
                "a reject inside its block",
                changed(&|egress| {
                    egress.insert(
                        0,
                        PolicyRule::new(
                            Purpose::OutsideBlock,
                            false,
                            vec![format!("{}/32", near(3))],
                            "",
                        ),
                    )
                }),
                false,
            ),
            (
                "the last allow narrowed to one range",
                changed(&|egress| {
                    egress
                        .iter_mut()
                        .filter(|rule| of(Purpose::Internet)(rule))
                        .for_each(|rule| rule.destination = vec!["198.51.100.0/24".into()])
                }),
                false,
            ),
        ]
    }

    /// Over every node, block, host address list and tenant policy, every packet meets the verdict the tenant policy
    /// gives it on an Incus NIC, but where an addition names another; a policy no file carries is left out of the file
    /// and named.
    #[test]
    fn every_probe_meets_its_tenant_policys_verdict_but_where_an_addition_says_otherwise() {
        let mut wrong = Vec::new();
        for site in [site(), private_site(), special_site()] {
            for (text, addr) in blocks(&site) {
                let block = parse_block(&text, &site.cidr).unwrap();
                for (input, hosts) in host_inputs(&site, Ipv4Addr::from(u32::from(addr) + 1)) {
                    for (case, policy, carried) in policies(&site, &hosts, block) {
                        let source = Source {
                            svc: A,
                            tenant: "aaaaaaaa",
                            block: &text,
                            addr,
                            policy: &policy,
                            front_held: false,
                        };
                        let what = format!("{} {text} {input}, {case}", site.cidr);
                        let rendered = render(7, &site, &hosts, &[source]);
                        let rules = match (carried, rendered) {
                            (true, Ok(rendered)) if rendered.refused.is_empty() => {
                                parse(&rendered.bytes)
                                    .and_then(|file| file.entries[0].read.clone())
                                    .and_then(|ws| egress(&ws, &site, &hosts))
                            }
                            (false, Ok(rendered))
                                if rendered.refused.len() == 1
                                    && rendered.bytes
                                        == b"{\"v\":2,\"seq\":7,\"workspaces\":[]}\n" =>
                            {
                                continue;
                            }
                            (_, other) => Err(format!("rendered {other:?}")),
                        };
                        let rules = match rules {
                            Ok(rules) => rules,
                            Err(why) => {
                                wrong.push(format!("{what}: {why}"));
                                continue;
                            }
                        };
                        let tenant = policy.workspace_rules().egress;
                        for probe in probes(&site, block, &hosts) {
                            let want =
                                addition(&site, &probe).unwrap_or_else(|| incus(&tenant, &probe));
                            if first_match(&rules, &probe) != want {
                                wrong.push(format!("{what}: {probe:?} should be {want}"));
                            }
                        }
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
    }

    /// One planning case: its name, the file's bytes, the receipt, the ledger, each slot's outcome and the skipped
    /// entries.
    type PlanCase<'a> = (
        &'a str,
        Vec<u8>,
        Site,
        Vec<Slot>,
        Vec<(u8, Outcome)>,
        Vec<usize>,
    );

    fn slot(slot: u8, svc: &str, tenant: &str, block: &str, last: u8) -> Slot {
        Slot {
            slot,
            svc: svc.into(),
            tenant: tenant.into(),
            block: block.into(),
            addr: Ipv4Addr::new(192, 0, 2, last),
        }
    }

    /// A fault costs only the slot it names. Rendering, a workspace whose record or policy the file cannot carry is
    /// left out and named, and the file is the one the healthy workspace gives alone. Reading and planning, slot 1 (A)
    /// applies A's entry whatever B's entry, slot or claim says; B's slot ladders for its own reason, or B is skipped
    /// when it holds no slot. Only a receipt whose front is not an address of its subnet stops both.
    #[test]
    fn a_fault_costs_only_the_slot_it_names() {
        let mut wrong = Vec::new();
        let site = site();
        let hosts = hosts(&site, &RECEIPT);
        let policies = golden_policies(&site, &hosts);
        let sources = golden_sources(&policies, false);
        let (b, a) = (sources[0], sources[1]);
        let alone = render(42, &site, &hosts, &[a]).map(|rendered| rendered.bytes);
        let stale = policy(&site, &hosts, "192.0.2.224/28", &[], &[3082]);
        let empty = {
            let mut empty = stale.clone();
            empty
                .egress
                .iter_mut()
                .filter(|rule| rule.purpose == Purpose::PrivateRanges)
                .for_each(|rule| rule.destination.clear());
            empty
        };
        let left = policy(
            &site,
            &self::hosts(&site, &RECEIPT[..1]),
            "192.0.2.224/28",
            &[],
            &[3082],
        );
        let ranged = {
            let mut ranged = stale.clone();
            ranged.ingress.push(
                PolicyRule::new(Purpose::Link, true, vec![], "")
                    .from_address("192.0.2.226")
                    .on("tcp", "8000-8010"),
            );
            ranged
        };
        let old_front = {
            let mut old = stale.clone();
            for rule in &mut old.ingress {
                if rule.purpose == Purpose::Front {
                    rule.source = "192.0.2.11/32".into();
                }
            }
            old
        };
        let faults: Vec<(&str, Source<'_>)> = vec![
            (
                "its block's prefix out of range",
                Source {
                    block: "192.0.2.224/99",
                    ..b
                },
            ),
            (
                "its block's prefix 0",
                Source {
                    block: "192.0.2.224/0",
                    ..b
                },
            ),
            (
                "its block spelled /028",
                Source {
                    block: "192.0.2.224/028",
                    ..b
                },
            ),
            (
                "a block of another subnet",
                Source {
                    block: "198.51.100.224/28",
                    ..b
                },
            ),
            (
                "an empty private-range destination",
                Source {
                    policy: &empty,
                    ..b
                },
            ),
            (
                "a policy built while a host address was gone",
                Source { policy: &left, ..b },
            ),
            (
                "a link on a port range",
                Source {
                    policy: &ranged,
                    ..b
                },
            ),
            (
                "its front at the receipt's previous address",
                Source {
                    policy: &old_front,
                    ..b
                },
            ),
            (
                "an address outside its block",
                Source {
                    addr: Ipv4Addr::new(192, 0, 2, 200),
                    ..b
                },
            ),
            (
                "its address the node's front",
                Source {
                    addr: site.front,
                    ..b
                },
            ),
            ("no workspace id", Source { svc: "B", ..b }),
        ];
        for (case, faulty) in faults {
            let svc = faulty.svc.to_string();
            match render(42, &site, &hosts, &[a, faulty]) {
                Ok(rendered)
                    if Ok(&rendered.bytes) == alone.as_ref()
                        && rendered.refused.len() == 1
                        && rendered.refused[0].0 == svc => {}
                other => wrong.push(format!("render, {case}: {other:?}")),
            }
        }
        // A host address inside B's block is a host reject of both policies, never a refusal.
        let inside = self::hosts(
            &site,
            &[RECEIPT[0], RECEIPT[1], Ipv4Addr::new(192, 0, 2, 226)],
        );
        let theirs = golden_policies(&site, &inside);
        if render(42, &site, &inside, &golden_sources(&theirs, false))
            .map(|rendered| rendered.bytes)
            != Ok(GOLDEN.to_vec())
        {
            wrong.push("render, a host address inside B's block".into());
        }

        let ledger = || {
            vec![
                slot(1, A, "aaaaaaaa", "192.0.2.240/28", 241),
                slot(2, B, "bbbbbbbb", "192.0.2.224/28", 225),
            ]
        };
        let ladder = |why: &str| Outcome::Ladder(why.into());
        let any = Outcome::Ladder("*".into());
        let b_with =
            |change: &dyn Fn(&mut Value)| golden_with(|file| change(&mut file["workspaces"][1]));
        let mut cases: Vec<PlanCase<'_>> = vec![(
            "both healthy",
            GOLDEN.to_vec(),
            site.clone(),
            ledger(),
            vec![(1, Outcome::Apply(0)), (2, Outcome::Apply(1))],
            vec![],
        )];
        let mut slot2 = |case, bytes, outcome| {
            cases.push((
                case,
                bytes,
                site.clone(),
                ledger(),
                vec![(1, Outcome::Apply(0)), (2, outcome)],
                vec![],
            ))
        };
        let not_its = "its address is not one its block gives a workspace";
        let link = "a link comes from outside its block or from itself";
        let port = "a link names port 0 or is named twice";
        let front = "its front is not the node's";
        let ports = "its front names no port, port 0, a port twice or too many ports";
        let block = "its block is not a tenant block of the service subnet";
        slot2(
            "an address outside its block",
            b_with(&|b| b["addr"] = json!("192.0.2.200")),
            ladder(not_its),
        );
        slot2(
            "its address the node's front",
            b_with(&|b| b["addr"] = json!("192.0.2.10")),
            ladder(not_its),
        );
        slot2(
            "a link from outside its block",
            b_with(&|b| b["incoming"] = json!([{"addr": "192.0.2.200", "port": 80}])),
            ladder(link),
        );
        slot2(
            "a link from itself",
            b_with(&|b| b["incoming"] = json!([{"addr": "192.0.2.225", "port": 80}])),
            ladder(link),
        );
        slot2(
            "a link from the subnet's gateway",
            b_with(&|b| b["incoming"] = json!([{"addr": "192.0.2.1", "port": 80}])),
            ladder(link),
        );
        slot2(
            "a link on port 0",
            b_with(&|b| b["incoming"] = json!([{"addr": "192.0.2.226", "port": 0}])),
            ladder(port),
        );
        slot2(
            "a link named twice",
            b_with(&|b| {
                b["incoming"] = json!([{"addr": "192.0.2.226", "port": 80}, {"addr": "192.0.2.226", "port": 80}])
            }),
            ladder(port),
        );
        slot2(
            "its front at the receipt's previous address",
            b_with(&|b| b["front"]["addr"] = json!("192.0.2.11")),
            ladder(front),
        );
        slot2(
            "its front the subnet's first address",
            b_with(&|b| b["front"]["addr"] = json!("192.0.2.0")),
            ladder(front),
        );
        slot2(
            "its front the subnet's last address",
            b_with(&|b| b["front"]["addr"] = json!("192.0.2.255")),
            ladder(front),
        );
        slot2(
            "its front the gateway",
            b_with(&|b| b["front"]["addr"] = json!("192.0.2.1")),
            ladder(front),
        );
        slot2(
            "its front off the subnet",
            b_with(&|b| b["front"]["addr"] = json!("198.51.100.10")),
            ladder(front),
        );
        slot2(
            "no front port",
            b_with(&|b| b["front"]["ports"] = json!([])),
            ladder(ports),
        );
        slot2(
            "front port 0",
            b_with(&|b| b["front"]["ports"] = json!([0])),
            ladder(ports),
        );
        slot2(
            "a front port twice",
            b_with(&|b| b["front"]["ports"] = json!([3082, 3082])),
            ladder(ports),
        );
        slot2(
            "nine front ports",
            b_with(&|b| b["front"]["ports"] = json!([1, 2, 3, 4, 5, 6, 7, 8, 9])),
            ladder(ports),
        );
        slot2(
            "its block's prefix out of range",
            b_with(&|b| b["block"] = json!("192.0.2.224/99")),
            ladder(block),
        );
        slot2(
            "its block spelled /+28",
            b_with(&|b| b["block"] = json!("192.0.2.224/+28")),
            ladder(block),
        );
        slot2(
            "its tenant no tenant id",
            b_with(&|b| b["tenant"] = json!("B!")),
            ladder("its tenant is not a tenant id"),
        );
        slot2(
            "another tenant than its claim",
            b_with(&|b| b["tenant"] = json!("cccccccc")),
            ladder("the policy names another tenant than its claim"),
        );
        slot2(
            "another block than its tenant's",
            b_with(&|b| {
                b["block"] = json!("192.0.2.208/28");
                b["addr"] = json!("192.0.2.209")
            }),
            ladder("the policy names another block than its tenant's"),
        );
        slot2(
            "another address than its slot's",
            b_with(&|b| b["addr"] = json!("192.0.2.226")),
            ladder("the policy names another address than its slot's"),
        );
        slot2(
            "the slot's address of A's workspace",
            b_with(&|b| b["addr"] = json!("192.0.2.241")),
            ladder(not_its),
        );
        slot2(
            "an unknown field",
            b_with(&|b| b["extra"] = json!(1)),
            any.clone(),
        );
        slot2(
            "a positional link",
            b_with(&|b| b["incoming"] = json!([["192.0.2.226", 80]])),
            ladder("an object or one of its fields is not named"),
        );
        slot2(
            "a key named twice",
            golden_text(
                r#""addr":"192.0.2.225","#,
                r#""addr":"192.0.2.225","addr":"192.0.2.226","#,
            ),
            ladder("its key \"addr\" is named twice"),
        );
        slot2(
            "its workspace named twice",
            golden_with(|file| {
                let b = file["workspaces"][1].clone();
                file["workspaces"].as_array_mut().unwrap().push(b);
            }),
            ladder("the policy names its workspace twice"),
        );
        slot2(
            "its workspace left out",
            golden_with(|file| _ = file["workspaces"].as_array_mut().unwrap().pop()),
            ladder("its workspace is not in the policy"),
        );
        cases.push((
            "an entry with no workspace id",
            b_with(&|b| b["svc"] = json!(7)),
            site.clone(),
            ledger(),
            vec![
                (1, Outcome::Apply(0)),
                (2, ladder("its workspace is not in the policy")),
            ],
            vec![1],
        ));
        // B holds no slot: stopped or not claimed yet. Whatever its entry says, it is skipped.
        for (case, bytes) in [
            ("healthy", GOLDEN.to_vec()),
            (
                "on A's address",
                b_with(&|b| b["addr"] = json!("192.0.2.241")),
            ),
            (
                "in A's block",
                b_with(&|b| {
                    b["block"] = json!("192.0.2.240/28");
                    b["addr"] = json!("192.0.2.242")
                }),
            ),
            (
                "its front at the receipt's previous address",
                b_with(&|b| b["front"]["addr"] = json!("192.0.2.11")),
            ),
            ("unreadable", b_with(&|b| b["addr"] = json!(7))),
            (
                "named twice",
                golden_with(|file| {
                    let b = file["workspaces"][1].clone();
                    file["workspaces"].as_array_mut().unwrap().push(b);
                }),
            ),
        ] {
            let skipped = if case == "named twice" {
                vec![1, 2]
            } else {
                vec![1]
            };
            cases.push((
                case,
                bytes,
                site.clone(),
                ledger()[..1].to_vec(),
                vec![(1, Outcome::Apply(0))],
                skipped,
            ));
        }
        // Slots that clash: each ladders, A's applies.
        let mut clash = |case, extra: Slot, outcome: Outcome| {
            let mut slots = ledger();
            let number = extra.slot;
            slots.push(extra);
            cases.push((
                case,
                GOLDEN.to_vec(),
                site.clone(),
                slots,
                vec![
                    (1, Outcome::Apply(0)),
                    (2, outcome.clone()),
                    (number, outcome),
                ],
                vec![],
            ));
        };
        clash(
            "two slots of one workspace",
            slot(3, B, "bbbbbbbb", "192.0.2.224/28", 226),
            ladder("its workspace holds another slot too"),
        );
        clash(
            "two slots on one address",
            slot(3, C, "bbbbbbbb", "192.0.2.224/28", 225),
            ladder("its address is another slot's too"),
        );
        let gone = "the node's front is not an address of its service subnet";
        cases.push((
            "a receipt whose front is the gateway",
            GOLDEN.to_vec(),
            Site {
                front: Ipv4Addr::new(192, 0, 2, 1),
                ..site.clone()
            },
            ledger(),
            vec![(1, ladder(gone)), (2, ladder(gone))],
            vec![],
        ));
        for (case, bytes, receipt, slots, want, skipped) in cases {
            let Ok(file) = parse(&bytes) else {
                wrong.push(format!("plan, {case}: the file is refused whole"));
                continue;
            };
            let got = plan(&file, &receipt, &slots);
            let matches = got.slots.len() == want.len()
                && got
                    .slots
                    .iter()
                    .zip(&want)
                    .all(|((slot, got), (number, want))| {
                        slot == number
                            && (got == want || (*want == any && matches!(got, Outcome::Ladder(_))))
                    })
                && got.skipped == skipped;
            let applied = got.slots.first().is_some_and(|(_, outcome)| match outcome {
                Outcome::Apply(index) => file.entries[*index].read == Ok(golden_a()),
                Outcome::Ladder(_) => case.starts_with("a receipt"),
            });
            if !matches || !applied {
                wrong.push(format!("plan, {case}: {got:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// An entry the decoder cannot convert, a number past its range or nesting past its depth, is that entry's fault:
    /// unclaimed, it is skipped and both slots keep the plan the file gives without it; in B's entry, B's slot ladders
    /// and A's keeps its plan.
    #[test]
    fn an_entry_the_decoder_cannot_convert_costs_only_its_own_slot() {
        let site = site();
        let ledger = [
            slot(1, A, "aaaaaaaa", "192.0.2.240/28", 241),
            slot(2, B, "bbbbbbbb", "192.0.2.224/28", 225),
        ];
        let healthy = plan(&parse(GOLDEN).unwrap(), &site, &ledger);
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        let mut wrong = Vec::new();
        for (case, value) in [
            ("a number past its range", "1e400"),
            ("nesting past its depth", &deep),
        ] {
            let unclaimed =
                golden_text("}]}", &format!(r#"}},{{"svc":"{C}","extra":{value}}}]}}"#));
            match parse(&unclaimed) {
                Ok(file)
                    if file.entries.len() == 3
                        && file.entries[2].svc.as_deref() == Some(C)
                        && file.entries[2].read.is_err()
                        && plan(&file, &site, &ledger)
                            == Plan {
                                slots: healthy.slots.clone(),
                                skipped: vec![2],
                            } => {}
                other => wrong.push(format!("unclaimed, {case}: {other:?}")),
            }
            let in_b = golden_text(
                r#""tenant":"bbbbbbbb","#,
                &format!(r#""tenant":"bbbbbbbb","extra":{value},"#),
            );
            match parse(&in_b).map(|file| plan(&file, &site, &ledger)) {
                Ok(Plan { slots, skipped })
                    if slots[0] == healthy.slots[0]
                        && matches!(slots[1], (2, Outcome::Ladder(_)))
                        && skipped.is_empty() => {}
                other => wrong.push(format!("in B's entry, {case}: {other:?}")),
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The link budget counts every link list an entry writes, as written: a list named twice counts twice, though a
    /// reader keeps only the last. A with 32 links and B with 32 then none is a file of 64 links; B with 33 then none
    /// is 65, and the file is refused.
    #[test]
    fn the_link_budget_counts_every_link_list_as_written() {
        let text = String::from_utf8(golden_with(|file| {
            file["workspaces"][0]["incoming"] = grants(32)
        }))
        .unwrap();
        let twice = |count| {
            let to = format!(r#""incoming":{},"incoming":[]"#, grants(count));
            text.replacen(r#""incoming":[]"#, &to, 1)
        };
        let (at, over) = (twice(32), twice(33));
        assert!(at != text && parse(at.as_bytes()).is_ok(), "{at}");
        assert!(
            parse(over.as_bytes()).is_err(),
            "{:?}",
            parse(over.as_bytes())
        );
    }

    /// A held front is held to the front's bounds before the file leaves it out: a workspace whose front is not the
    /// node's, or names more ports than a front holds, is left out and named, held or not, and A's bytes stand.
    #[test]
    fn a_held_front_is_checked_before_it_is_left_out() {
        let site = site();
        let hosts = hosts(&site, &RECEIPT);
        let policies = golden_policies(&site, &hosts);
        let [b, a] = golden_sources(&policies, true)[..] else {
            unreachable!()
        };
        let alone = render(43, &site, &hosts, &[a]).map(|rendered| rendered.bytes);
        let mut old = policy(&site, &hosts, "192.0.2.224/28", &[], &[3082]);
        for rule in &mut old.ingress {
            if rule.purpose == Purpose::Front {
                rule.source = "192.0.2.11/32".into();
            }
        }
        let nine = policy(
            &site,
            &hosts,
            "192.0.2.224/28",
            &[],
            &[1, 2, 3, 4, 5, 6, 7, 8, 9],
        );
        let mut wrong = Vec::new();
        for (case, policy) in [
            ("at the receipt's previous front", &old),
            ("nine ports", &nine),
        ] {
            match render(43, &site, &hosts, &[a, Source { policy, ..b }]) {
                Ok(rendered)
                    if Ok(&rendered.bytes) == alone.as_ref()
                        && rendered.refused.len() == 1
                        && rendered.refused[0].0 == B => {}
                other => wrong.push(format!("{case}: {other:?}")),
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
