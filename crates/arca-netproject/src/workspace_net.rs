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
use serde::de::{Deserializer, MapAccess, SeqAccess, Visitor};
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

/// The file's bytes for document `seq`, one line of JSON and its newline, exactly as the helper reads them. `hosts` are
/// the node's own addresses as Incus reports them, the list each tenant policy was built from. A workspace whose policy
/// the file cannot carry is left out and named; only the file's own budgets refuse the whole render.
pub fn render(
    seq: u64,
    site: &Site,
    hosts: &Value,
    sources: &[Source<'_>],
) -> Result<Rendered, String> {
    let _ = (seq, site, hosts, sources);
    Err("not rendered yet".into())
}

/// The file the helper reads. Refused whole only for the file's own faults: over [`MAX_BYTES`], not a JSON object with
/// exactly `v`, `seq` and `workspaces`, another version, or over the workspace or link budget. Each entry is read on its
/// own: a key named twice, a field unknown or of the wrong type, or a positional object makes that entry an error, and
/// the others stand.
pub fn parse(bytes: &[u8]) -> Result<WorkspaceNet, String> {
    let _ = bytes;
    Err("not read yet".into())
}

/// The bounds of one entry against the receipt: a workspace id and a tenant id; a tenant block of the service subnet
/// written as root writes it; an address of that block that is not the subnet's first or last, the gateway or the
/// node's front; links from other addresses of the same block on ports 1 to 65535, each once; and a front at the
/// node's front with 1 to [`MAX_FRONT_PORTS`] distinct ports, none 0. A receipt whose front is not an address of its
/// subnet (or is its first, last or gateway) fails every entry.
pub fn check(ws: &Workspace, site: &Site) -> Result<(), String> {
    let _ = (ws, site);
    Err("not checked yet".into())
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
    let _ = (ws, site, hosts);
    Err("not built yet".into())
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
    let _ = (file, site, ledger);
    Plan {
        slots: Vec::new(),
        skipped: Vec::new(),
    }
}
