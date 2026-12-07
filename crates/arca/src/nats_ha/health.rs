//! Evaluate a single round of observations from the NATS HTTP monitoring endpoints.
#![forbid(unsafe_code)]

use super::{NatsClusterError, NatsClusterTopology, NatsNodeRole, valid_id, valid_label};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

/// The three HTTP JSON bodies collected from one server in the same monitoring round.
/// Omit unreachable servers from the input. A partial or internally inconsistent snapshot is an error.
pub struct NatsMonitoringSnapshot<'a> {
    pub varz: &'a str,
    pub jsz: &'a str,
    pub routez: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatsClusterHealth {
    pub healthy: bool,
    pub quorum_size: usize,
    pub voting_members_online: usize,
    pub storage_members_online: usize,
    pub meta_leader: Option<String>,
    pub quorum_ok: bool,
    pub degraded_reasons: Vec<NatsDegradedReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum NatsDegradedReason {
    NoMetaLeader,
    SplitBrainMetaLeader,
    QuorumLost,
    MissingClusterRoute { from: String, to: String },
    StorageUnderReplicated,
    JetStreamDisabled { server_name: String },
    ClusterNameMismatch { server_name: String },
    UnknownMember { server_name: String },
}

#[derive(Deserialize)]
struct Varz<'a> {
    server_id: &'a str,
    server_name: &'a str,
    #[serde(borrow)]
    cluster: ClusterName<'a>,
}

#[derive(Deserialize)]
struct ClusterName<'a> {
    #[serde(default)]
    name: &'a str,
}

#[derive(Deserialize)]
struct Jsz<'a> {
    server_id: &'a str,
    #[serde(default)]
    disabled: bool,
    #[serde(borrow)]
    meta_cluster: Option<MetaCluster<'a>>,
}

#[derive(Deserialize)]
struct MetaCluster<'a> {
    #[serde(default)]
    name: &'a str,
    #[serde(default)]
    leader: &'a str,
    #[serde(borrow, default)]
    replicas: Vec<MetaReplica<'a>>,
}

#[derive(Deserialize)]
struct MetaReplica<'a> {
    name: &'a str,
}

#[derive(Deserialize)]
struct Routez<'a> {
    server_id: &'a str,
    server_name: &'a str,
    num_routes: usize,
    #[serde(borrow)]
    routes: Vec<Route<'a>>,
}

#[derive(Deserialize)]
struct Route<'a> {
    rid: u64,
    remote_id: &'a str,
    remote_name: &'a str,
}

fn parse<'a, T: Deserialize<'a>>(
    body: &'a str,
    endpoint: &'static str,
) -> Result<T, NatsClusterError> {
    serde_json::from_str(body).map_err(|_| NatsClusterError::MalformedSnapshot { endpoint })
}

struct Observation<'a> {
    name: &'a str,
    wrong_cluster: bool,
    disabled: bool,
    leader: Option<&'a str>,
    replicas: BTreeSet<&'a str>,
    routes: BTreeSet<&'a str>,
}

/// Enforce a one-to-one mapping even across route tables for peers whose own snapshot is absent.
/// NATS route pooling can show multiple connections with the same peer identity and distinct RIDs.
#[derive(Default)]
struct ServerIdentities<'a> {
    names: BTreeMap<&'a str, &'a str>,
    ids: BTreeMap<&'a str, &'a str>,
}

impl<'a> ServerIdentities<'a> {
    fn record(&mut self, name: &'a str, id: &'a str) -> Result<(), NatsClusterError> {
        if !valid_label(name, 63)
            || !valid_id(id)
            || self.names.insert(name, id).is_some_and(|prior| prior != id)
            || self.ids.insert(id, name).is_some_and(|prior| prior != name)
        {
            return Err(NatsClusterError::InconsistentServerIdentity);
        }
        Ok(())
    }
}

impl<'a> Observation<'a> {
    fn read(
        snapshot: &NatsMonitoringSnapshot<'a>,
        cluster: &str,
        identities: &mut ServerIdentities<'a>,
    ) -> Result<Self, NatsClusterError> {
        use NatsClusterError::*;

        let varz: Varz<'_> = parse(snapshot.varz, "/varz")?;
        let jsz: Jsz<'_> = parse(snapshot.jsz, "/jsz")?;
        let routez: Routez<'_> = parse(snapshot.routez, "/routez")?;
        if varz.server_id != jsz.server_id
            || varz.server_id != routez.server_id
            || varz.server_name != routez.server_name
        {
            return Err(InconsistentServerIdentity);
        }
        identities.record(varz.server_name, varz.server_id)?;
        if routez.num_routes != routez.routes.len() {
            return Err(MalformedSnapshot {
                endpoint: "/routez",
            });
        }

        let mut observation = Self {
            name: varz.server_name,
            wrong_cluster: varz.cluster.name != cluster,
            disabled: jsz.disabled,
            leader: None,
            replicas: BTreeSet::new(),
            routes: BTreeSet::new(),
        };
        let mut route_ids = BTreeSet::new();
        for route in routez.routes {
            if route.remote_name == observation.name || !route_ids.insert(route.rid) {
                return Err(DuplicateRoute);
            }
            identities.record(route.remote_name, route.remote_id)?;
            observation.routes.insert(route.remote_name);
        }
        if let Some(meta) = jsz.meta_cluster {
            observation.wrong_cluster |= !meta.name.is_empty() && meta.name != cluster;
            if !meta.leader.is_empty() {
                if !valid_label(meta.leader, 63) {
                    return Err(MalformedSnapshot { endpoint: "/jsz" });
                }
                observation.leader = Some(meta.leader);
            }
            for replica in meta.replicas {
                if !valid_label(replica.name, 63) {
                    return Err(MalformedSnapshot { endpoint: "/jsz" });
                }
                if Some(replica.name) == observation.leader
                    || !observation.replicas.insert(replica.name)
                {
                    return Err(DuplicateMetaReplica);
                }
            }
        }
        Ok(observation)
    }
}

/// Check metadata quorum, leader agreement and directed full-mesh routes among observed voters.
/// Storage availability is measured against the topology's recommended stream replica count.
/// This check uses server-level snapshots. Stream replica currency requires per-stream monitoring.
pub fn evaluate_cluster_health(
    topology: &NatsClusterTopology,
    snapshots: &[NatsMonitoringSnapshot<'_>],
) -> Result<NatsClusterHealth, NatsClusterError> {
    use NatsDegradedReason::*;

    let members: BTreeMap<_, _> = topology
        .members
        .iter()
        .map(|member| (member.server_name.as_str(), member.role))
        .collect();
    let quorum_size = members.len() / 2 + 1;
    let mut identities = ServerIdentities::default();
    let mut observed = BTreeSet::new();
    let mut online = BTreeMap::new();
    let mut reasons = BTreeSet::new();
    let mut unknown = false;
    for snapshot in snapshots {
        let observation = Observation::read(snapshot, &topology.cluster_name, &mut identities)?;
        if !observed.insert(observation.name) {
            return Err(NatsClusterError::DuplicateServerSnapshot);
        }
        for name in std::iter::once(observation.name)
            .chain(observation.leader)
            .chain(observation.routes.iter().copied())
            .chain(observation.replicas.iter().copied())
        {
            if !members.contains_key(name) {
                unknown = true;
                reasons.insert(UnknownMember {
                    server_name: name.into(),
                });
            }
        }
        if observation.wrong_cluster {
            reasons.insert(ClusterNameMismatch {
                server_name: observation.name.into(),
            });
        }
        if observation.disabled {
            reasons.insert(JetStreamDisabled {
                server_name: observation.name.into(),
            });
        }
        if !observation.wrong_cluster
            && !observation.disabled
            && members.contains_key(observation.name)
        {
            online.insert(observation.name, observation);
        }
    }

    let leaders: BTreeSet<_> = online
        .values()
        .filter_map(|observation| observation.leader)
        .collect();
    let meta_leader = match leaders.len() {
        1 if online
            .values()
            .all(|observation| observation.leader.is_some()) =>
        {
            leaders
                .first()
                .copied()
                .filter(|leader| online.contains_key(leader))
        }
        _ => None,
    };
    if leaders.len() > 1 {
        reasons.insert(SplitBrainMetaLeader);
    } else if meta_leader.is_none() {
        reasons.insert(NoMetaLeader);
    }

    let mut full_mesh = true;
    for (&from, observation) in &online {
        for &to in online.keys().filter(|&&to| to != from) {
            if !observation.routes.contains(to) {
                full_mesh = false;
                reasons.insert(MissingClusterRoute {
                    from: from.into(),
                    to: to.into(),
                });
            }
        }
    }
    let voting_members_online = online.len();
    let storage_members_online = online
        .keys()
        .filter(|name| members[*name] == NatsNodeRole::Storage)
        .count();
    let quorum_ok =
        voting_members_online >= quorum_size && meta_leader.is_some() && full_mesh && !unknown;
    if !quorum_ok {
        reasons.insert(QuorumLost);
    }
    if storage_members_online < topology.recommended_stream_replicas() {
        reasons.insert(StorageUnderReplicated);
    }

    Ok(NatsClusterHealth {
        healthy: reasons.is_empty(),
        quorum_size,
        voting_members_online,
        storage_members_online,
        meta_leader: meta_leader.map(str::to_owned),
        quorum_ok,
        degraded_reasons: reasons.into_iter().collect(),
    })
}
