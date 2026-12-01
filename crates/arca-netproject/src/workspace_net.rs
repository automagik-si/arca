//! A workspace's network policy file, version 2: what the kernel writes for the root helper, and the bounds the helper
//! holds it to. The file is data, never firewall text: typed addresses and ports, which the helper's fixed templates
//! print. The kernel renders it from each workspace's tenant policy ([`TenantPolicy::workspace_rules`]) before it
//! commits a desired document; a render error refuses that commit in words.
//!
//! A link grant becomes an `incoming` item, the front a `front` (none while held), the internet a flag. The rest of a
//! workspace's egress is the same for every workspace, so the helper's template carries it ([`egress`]), and the
//! render only checks that the tenant policy says exactly that, rule by rule and in each field's own meaning (an empty
//! source, destination, protocol or port list is any): DNS on the gateway; rejects of the service subnet outside the
//! record's block, of the [`FLOOR`] without the service subnet, of all IPv6 and of single host addresses; then the
//! internet, or nothing. A policy that says anything else does not render. The host's addresses are not in the file:
//! the helper drops the receipt's public ones, so the file stays the same when they change.
use crate::check_cidr;
use crate::destination;
use crate::tenant::{Block, PolicyRule, Purpose, TenantPolicy, parse_block};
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
/// writes it, an address of that block that is not the subnet's first or last, the gateway or the front, links from
/// the same block on ports 1 to 65535, and the receipt's front with 1 to [`MAX_FRONT_PORTS`] ports; and bounded
/// counts. Every entry is held to them, with a slot or not. What one entry says of another (a workspace or an address
/// named twice) is [`plan`]'s, slot by slot: a stopped, unclaimed or stale entry never fails the file.
pub fn check(file: &WorkspaceNet, site: &Site) -> Result<(), String> {
    let gateway = check_cidr(&site.cidr, &[]).map_err(String::from)?;
    let edge = |ip: Ipv4Addr| matches!(u32::from(ip) & 0xff, 0 | 0xff);
    if u32::from(site.front) >> 8 != u32::from(gateway) >> 8
        || edge(site.front)
        || site.front == gateway
    {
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
        if !block.holds(ws.addr) || edge(ws.addr) || ws.addr == gateway || ws.addr == site.front {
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
            if front.addr != site.front {
                return refuse("its front is not the node's");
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const A: &str = "0123456789abcdef0123456789abcdef";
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
                "a front not the receipt's",
                ws(|w| w["front"]["addr"] = json!("192.0.2.11")),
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
        // last or the gateway; and a workspace's own address is never the front.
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
        let on_front = Site {
            front: Ipv4Addr::new(192, 0, 2, 241),
            ..site.clone()
        };
        let held = edited(&|f| {
            f["workspaces"][0]["front"] = Value::Null;
            f["workspaces"][1]["front"] = Value::Null;
        });
        if parse(&held, &on_front).is_ok() {
            wrong.push("a workspace on the front's address is read".into());
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
