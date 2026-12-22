//! Advisory placement. All inputs, including liveness and path, are supplied by the caller.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use sha2::{Digest, Sha256};

use super::{
    heartbeat::{Cap, CapacityState, GpuMode, Vendor, Warm},
    view::{Liveness, Observed},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Distance {
    Local = 0,
    Fabric = 1,
    Relay = 2,
}

#[derive(Debug, Clone, Copy)]
pub struct Node<'a> {
    pub observed: Observed<'a>,
    pub distance: Distance,
}

#[derive(Debug, Clone, Copy)]
pub struct GpuRequest {
    pub vendor: Vendor,
    pub vram_mib: u64,
    pub first_party: bool,
}

#[derive(Debug, Clone, Copy)]
pub enum Storage {
    Rbd,
    Drbd,
    Local,
}

impl Storage {
    fn cap(self) -> Cap {
        match self {
            Self::Rbd => Cap::Rbd,
            Self::Drbd => Cap::Drbd,
            Self::Local => Cap::Local,
        }
    }
}

#[derive(Debug, Default)]
pub struct Request {
    pub key: String,
    pub class: String,
    pub affinity_key: Option<String>,
    pub caps: BTreeSet<Cap>,
    pub required_tags: BTreeMap<String, String>,
    pub soft_tags: BTreeMap<String, String>,
    pub pool: String,
    pub cpu_milli: u64,
    pub mib: u64,
    pub instances: u64,
    pub reserve_mib: u64,
    pub disk_mib: u64,
    pub gpu: Option<GpuRequest>,
    pub single_writer: Option<Storage>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Terms {
    pub w: i32,
    pub a: i32,
    pub h: i32,
    pub p: i32,
    pub d: i32,
    pub t: i32,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RankedNode {
    pub node_id: String,
    pub score: i32,
    pub terms: Terms,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Filter {
    Unavailable,
    Requirements,
    PoolUnknown,
    PoolRoom,
    HostRoom,
    Gpu,
    Storage,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Explanation {
    pub ranked: Vec<RankedNode>,
    pub excluded: BTreeMap<String, Filter>,
}

fn filter(request: &Request, node: &Node<'_>) -> Option<Filter> {
    let hb = node.observed.heartbeat;
    if node.observed.liveness != Liveness::Fresh || hb.state != CapacityState::Admitting {
        return Some(Filter::Unavailable);
    }
    if !hb.caps.is_superset(&request.caps)
        || request
            .required_tags
            .iter()
            .any(|(k, v)| hb.tags.get(k) != Some(v))
    {
        return Some(Filter::Requirements);
    }
    let pool = node.observed.pools().find(|pool| pool.pool == request.pool);
    if pool.is_none()
        && hb
            .pool_count
            .is_some_and(|total| total as usize > node.observed.pools().count())
    {
        return Some(Filter::PoolUnknown);
    }
    if !pool.is_some_and(|pool| {
        pool.free_cpu_milli >= request.cpu_milli
            && pool.free_mem_mib >= request.mib
            && pool.free_instances >= request.instances.max(1)
    }) {
        return Some(Filter::PoolRoom);
    }
    if hb
        .mem
        .free_mib
        .checked_sub(request.reserve_mib)
        .is_none_or(|room| room < request.mib)
        || hb.engine.slots_free == 0
        || hb.engine.jail_free_mib < request.disk_mib
    {
        return Some(Filter::HostRoom);
    }
    if let Some(gpu) = request.gpu
        && !node.observed.gpus().any(|card| {
            card.vendor == gpu.vendor
                && card.vram_free_mib >= gpu.vram_mib
                && (card.mode != GpuMode::Oci || gpu.first_party)
        })
    {
        return Some(Filter::Gpu);
    }
    if request
        .single_writer
        .is_some_and(|volume| !hb.caps.contains(&volume.cap()))
    {
        return Some(Filter::Storage);
    }
    None
}

fn hash(key: &str, id: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    hasher.update(id.as_bytes());
    hasher.finalize().into()
}

fn percent(free: u64, total: u64) -> i32 {
    (u128::from(free) * 100)
        .checked_div(u128::from(total))
        .unwrap_or(0)
        .min(100) as i32
}

pub fn rank(request: &Request, view: &[Node<'_>]) -> Vec<RankedNode> {
    explain(request, view).ranked
}

pub fn explain(request: &Request, view: &[Node<'_>]) -> Explanation {
    let mut excluded = BTreeMap::new();
    let mut eligible = Vec::new();
    for node in view {
        if let Some(reason) = filter(request, node) {
            excluded.insert(node.observed.heartbeat.node_id.clone(), reason);
        } else {
            eligible.push(node);
        }
    }
    let owner = request.affinity_key.as_ref().and_then(|key| {
        eligible
            .iter()
            .map(|node| node.observed.heartbeat.node_id.as_str())
            .max_by_key(|id| (hash(key, id), *id))
    });
    let mut ranked: Vec<_> = eligible
        .into_iter()
        .map(|node| {
            let hb = node.observed.heartbeat;
            let warm = node
                .observed
                .classes
                .iter()
                .find(|class| class.key == request.class)
                .map(|class| class.warm);
            let terms = Terms {
                w: match warm {
                    Some(Warm::Ready) => 2,
                    Some(Warm::Building) => 1,
                    _ => 0,
                },
                a: i32::from(owner == Some(hb.node_id.as_str())),
                h: percent(hb.cpu.free_milli, u64::from(hb.cpu.logical) * 1000)
                    .min(percent(hb.mem.free_mib, hb.mem.total_mib)),
                // The wire carries hundredths of a percent; the score counts whole percent.
                p: i32::from((hb.mem.psi_some10 / 100).min(100)),
                d: node.distance as i32,
                t: request
                    .soft_tags
                    .iter()
                    .filter(|(k, v)| hb.tags.get(*k) == Some(*v))
                    .take(2)
                    .count() as i32,
            };
            let Terms { w, a, h, p, d, t } = terms;
            let score = 400 * w + 250 * a + 2 * h - 2 * p - 100 * d + 50 * t;
            let row = RankedNode {
                node_id: hb.node_id.clone(),
                score,
                terms,
            };
            (hash(&request.key, &hb.node_id), row)
        })
        .collect();
    ranked.sort_by(|(a_hash, a), (b_hash, b)| {
        b.score
            .cmp(&a.score)
            .then_with(|| a_hash.cmp(b_hash))
            .then_with(|| a.node_id.cmp(&b.node_id))
    });
    Explanation {
        ranked: ranked.into_iter().map(|(_, node)| node).collect(),
        excluded,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;
    use std::time::Duration;

    #[test]
    fn affinity_passes_to_the_rendezvous_owner_among_eligible_nodes() {
        let key = SecretKey::from_bytes(&[7; 32]);
        let heartbeats = ["a", "b", "c"].map(|id| {
            let mut hb = super::super::tests::heartbeat(&key);
            hb.node_id = id.repeat(64);
            hb
        });
        let mut view = heartbeats.each_ref().map(|heartbeat| Node {
            observed: Observed {
                heartbeat,
                liveness: Liveness::Fresh,
                age: Duration::ZERO,
                classes: &[],
                overflow: None,
            },
            distance: Distance::Local,
        });
        let request = Request {
            affinity_key: Some("session".into()),
            pool: "pool".into(),
            ..Request::default()
        };
        assert_eq!(rank(&request, &view)[0].node_id, heartbeats[2].node_id);
        view[2].observed.liveness = Liveness::Suspect;
        let explanation = explain(&request, &view);
        assert_eq!(
            explanation.excluded[&heartbeats[2].node_id],
            Filter::Unavailable
        );
        let affinity: Vec<_> = explanation
            .ranked
            .iter()
            .map(|row| (row.node_id.as_str(), row.terms.a))
            .collect();
        assert_eq!(
            affinity,
            [
                (heartbeats[0].node_id.as_str(), 1),
                (heartbeats[1].node_id.as_str(), 0)
            ]
        );
    }

    #[test]
    fn pressure_counts_in_whole_percent() {
        let key = SecretKey::from_bytes(&[7; 32]);
        let mut hb = super::super::tests::heartbeat(&key);
        let request = Request {
            pool: "pool".into(),
            ..Request::default()
        };
        for (wire, percent) in [
            (0, 0),
            (99, 0),
            (100, 1),
            (2_500, 25),
            (10_000, 100),
            (u16::MAX, 100),
        ] {
            hb.mem.psi_some10 = wire;
            let view = [Node {
                observed: Observed {
                    heartbeat: &hb,
                    liveness: Liveness::Fresh,
                    age: Duration::ZERO,
                    classes: &[],
                    overflow: None,
                },
                distance: Distance::Local,
            }];
            assert_eq!(rank(&request, &view)[0].terms.p, percent, "wire {wire}");
        }
    }

    #[test]
    fn a_node_at_one_percent_beats_one_at_thirty() {
        let key = SecretKey::from_bytes(&[7; 32]);
        let heartbeats = [("a", 100), ("b", 3_000)].map(|(id, pressure)| {
            let mut hb = super::super::tests::heartbeat(&key);
            hb.node_id = id.repeat(64);
            hb.mem.psi_some10 = pressure;
            hb
        });
        let view = heartbeats.each_ref().map(|heartbeat| Node {
            observed: Observed {
                heartbeat,
                liveness: Liveness::Fresh,
                age: Duration::ZERO,
                classes: &[],
                overflow: None,
            },
            distance: Distance::Local,
        });
        let request = Request {
            pool: "pool".into(),
            ..Request::default()
        };
        let ranked = rank(&request, &view);
        assert_eq!(ranked[0].node_id, heartbeats[0].node_id);
        assert!(ranked[0].score > ranked[1].score);
    }
}
