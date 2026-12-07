//! Garage member configuration and read-only evaluation of cluster observations.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::Deserialize;

use crate::nats_ha::HostPort;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GarageNodeSpec {
    pub node_id: String,
    pub host_id: String,
    pub zone: String,
    pub rpc_addr: HostPort,
    pub s3_addr: HostPort,
    pub admin_addr: HostPort,
    pub capacity_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GarageClusterError {
    InvalidClusterId,
    InvalidReplicationFactor,
    InvalidS3Region,
    InvalidNodeCount,
    InvalidNodeId,
    InvalidHostId,
    InvalidZone,
    InvalidCapacity,
    TooFewZones,
    DuplicateNodeId,
    DuplicateHostId,
    DuplicateEndpoint,
    UnknownHost,
    InvalidRpcSecret,
    InvalidAdminToken,
    MalformedSnapshot { endpoint: &'static str },
    DuplicateNodeRow,
    UnknownNode,
}

impl fmt::Display for GarageClusterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid Garage configuration or observation ({self:?})")
    }
}

impl std::error::Error for GarageClusterError {}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && !value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
}

fn valid_node_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn validate_rpc_secret(secret: &str) -> Result<(), GarageClusterError> {
    if secret.len() == 64 && secret.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(GarageClusterError::InvalidRpcSecret)
    }
}

pub fn validate_admin_token(token: &str) -> Result<(), GarageClusterError> {
    if !token.is_empty()
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        Ok(())
    } else {
        Err(GarageClusterError::InvalidAdminToken)
    }
}

/// Members are kept in host ID order so peer lists are reproducible.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GarageClusterTopology {
    cluster_id: String,
    replication_factor: u8,
    s3_region: String,
    nodes: Vec<GarageNodeSpec>,
}

impl GarageClusterTopology {
    pub const DEFAULT_REPLICATION_FACTOR: u8 = 2;

    pub fn new(
        cluster_id: impl Into<String>,
        replication_factor: u8,
        s3_region: impl Into<String>,
        mut nodes: Vec<GarageNodeSpec>,
    ) -> Result<Self, GarageClusterError> {
        use GarageClusterError::*;

        let (cluster_id, s3_region) = (cluster_id.into(), s3_region.into());
        if !valid_id(&cluster_id) {
            return Err(InvalidClusterId);
        }
        if !(1..=3).contains(&replication_factor) {
            return Err(InvalidReplicationFactor);
        }
        if s3_region.is_empty()
            || !s3_region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(InvalidS3Region);
        }
        if !(usize::from(replication_factor)..=17).contains(&nodes.len()) {
            return Err(InvalidNodeCount);
        }

        let mut node_ids = BTreeSet::new();
        let mut host_ids = BTreeSet::new();
        let mut zones = BTreeSet::new();
        let mut endpoints = BTreeSet::new();
        for node in &nodes {
            if !valid_node_id(&node.node_id) {
                return Err(InvalidNodeId);
            }
            if !valid_id(&node.host_id) {
                return Err(InvalidHostId);
            }
            if !valid_id(&node.zone) {
                return Err(InvalidZone);
            }
            if node.capacity_bytes == 0 {
                return Err(InvalidCapacity);
            }
            if !node_ids.insert(&node.node_id) {
                return Err(DuplicateNodeId);
            }
            if !host_ids.insert(&node.host_id) {
                return Err(DuplicateHostId);
            }
            if [&node.rpc_addr, &node.s3_addr, &node.admin_addr]
                .into_iter()
                .any(|address| !endpoints.insert(address))
            {
                return Err(DuplicateEndpoint);
            }
            zones.insert(&node.zone);
        }
        if zones.len() < usize::from(replication_factor) {
            return Err(TooFewZones);
        }

        nodes.sort_unstable_by(|a, b| a.host_id.cmp(&b.host_id));
        Ok(Self {
            cluster_id,
            replication_factor,
            s3_region,
            nodes,
        })
    }

    pub fn cluster_id(&self) -> &str {
        &self.cluster_id
    }

    pub fn replication_factor(&self) -> u8 {
        self.replication_factor
    }

    pub fn nodes(&self) -> &[GarageNodeSpec] {
        &self.nodes
    }

    pub fn member_env(&self, host_id: &str) -> Result<GarageMemberEnv, GarageClusterError> {
        let member = self
            .nodes
            .iter()
            .find(|node| node.host_id == host_id)
            .ok_or(GarageClusterError::UnknownHost)?;
        let bootstrap_peers = self
            .nodes
            .iter()
            .filter(|node| node.host_id != host_id)
            .map(|node| format!("{}@{}", node.node_id, node.rpc_addr))
            .collect::<Vec<_>>()
            .join(",");
        Ok(GarageMemberEnv {
            rpc_public_addr: member.rpc_addr.clone(),
            bootstrap_peers,
            replication_factor: self.replication_factor.to_string(),
            s3_region: self.s3_region.clone(),
        })
    }

    pub fn s3_endpoints(&self, preferred_host_id: Option<&str>) -> Vec<String> {
        let mut nodes: Vec<_> = self.nodes.iter().collect();
        nodes.sort_by_key(|node| Some(node.host_id.as_str()) != preferred_host_id);
        nodes
            .iter()
            .map(|node| format!("http://{}", node.s3_addr))
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GarageMemberEnv {
    pub rpc_public_addr: HostPort,
    pub bootstrap_peers: String,
    replication_factor: String,
    pub s3_region: String,
}

impl GarageMemberEnv {
    pub fn as_env(&self) -> [(&'static str, &str); 4] {
        [
            ("GARAGE_RPC_PUBLIC_ADDR", self.rpc_public_addr.as_str()),
            ("GARAGE_BOOTSTRAP_PEERS", &self.bootstrap_peers),
            ("GARAGE_REPLICATION_FACTOR", &self.replication_factor),
            ("GARAGE_S3_API_S3_REGION", &self.s3_region),
        ]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GarageDegradedReason {
    ReplicationMismatch,
    MissingMembers,
    MemberOffline,
    LayoutMismatch,
    ObservationMismatch,
    NotHealthy,
    PartitionQuorumLost,
    PartitionsDegraded,
    TooFewStorageNodes,
    TooFewOnlineZones,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GarageClusterHealth {
    pub healthy: bool,
    pub quorum_ok: bool,
    pub connected_nodes: usize,
    pub storage_nodes_ok: usize,
    pub zones_online: BTreeSet<String>,
    pub degraded_reasons: Vec<GarageDegradedReason>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    replication_factor: Option<u8>,
    nodes: Option<Vec<Node>>,
    known_nodes: Option<Vec<Node>>,
    layout: Option<LegacyLayout>,
}

impl Status {
    fn nodes(self) -> Result<Vec<Node>, GarageClusterError> {
        match (self.nodes, self.known_nodes, self.layout) {
            (Some(nodes), None, None) => Ok(nodes),
            (None, Some(known_nodes), Some(layout)) => layout.join(known_nodes),
            _ => Err(GarageClusterError::MalformedSnapshot { endpoint: "status" }),
        }
    }
}

#[derive(Deserialize)]
struct LegacyLayout {
    roles: Vec<LegacyRole>,
}

#[derive(Deserialize)]
struct LegacyRole {
    id: String,
    #[serde(flatten)]
    role: Role,
}

impl LegacyLayout {
    fn join(self, known: Vec<Node>) -> Result<Vec<Node>, GarageClusterError> {
        let mut roles = BTreeMap::new();
        for entry in self.roles {
            if roles.insert(entry.id, entry.role).is_some() {
                return Err(GarageClusterError::DuplicateNodeRow);
            }
        }
        let mut nodes = known;
        for node in &mut nodes {
            node.role = roles.remove(&node.id);
        }
        // A layout member can be offline and absent from the daemon's list of known nodes.
        nodes.extend(roles.into_iter().map(|(id, role)| Node {
            id,
            is_up: false,
            role: Some(role),
        }));
        Ok(nodes)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Node {
    id: String,
    is_up: bool,
    role: Option<Role>,
}

#[derive(Deserialize)]
struct Role {
    zone: String,
    capacity: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Health {
    replication_factor: Option<u8>,
    status: String,
    known_nodes: usize,
    connected_nodes: usize,
    storage_nodes: usize,
    #[serde(alias = "storageNodesUp")]
    storage_nodes_ok: usize,
    partitions: usize,
    partitions_quorum: usize,
    partitions_all_ok: usize,
}

/// Evaluate status and health from the same Garage member. On v2.6.0 use
/// `/v2/GetClusterStatus` and `/v2/GetClusterHealth`. Supply the observed
/// replication factor from that member's running configuration because the API omits it.
/// Legacy `/v1/status` and `/v1/health` snapshots are also accepted.
pub fn evaluate_garage_health(
    topology: &GarageClusterTopology,
    observed_replication_factor: u8,
    status: &str,
    health: &str,
) -> Result<GarageClusterHealth, GarageClusterError> {
    use GarageClusterError::*;
    use GarageDegradedReason::*;

    let status: Status =
        serde_json::from_str(status).map_err(|_| MalformedSnapshot { endpoint: "status" })?;
    let status_factor = status.replication_factor;
    let nodes = status.nodes()?;
    let health: Health =
        serde_json::from_str(health).map_err(|_| MalformedSnapshot { endpoint: "health" })?;
    let mut seen = BTreeSet::new();
    let mut zones_online = BTreeSet::new();
    let (mut connected, mut storage, mut storage_up) = (0, 0, 0);
    let mut layout_matches = true;
    for row in &nodes {
        if !valid_node_id(&row.id)
            || row
                .role
                .as_ref()
                .is_some_and(|role| !valid_id(&role.zone) || role.capacity == Some(0))
        {
            return Err(MalformedSnapshot { endpoint: "status" });
        }
        if !seen.insert(&row.id) {
            return Err(DuplicateNodeRow);
        }
        let node = topology
            .nodes
            .iter()
            .find(|node| node.node_id == row.id)
            .ok_or(UnknownNode)?;
        connected += usize::from(row.is_up);
        let assigned = row.role.as_ref().filter(|role| role.capacity.is_some());
        layout_matches &= assigned.is_some_and(|role| {
            role.zone == node.zone && role.capacity == Some(node.capacity_bytes)
        });
        if let Some(role) = assigned {
            storage += 1;
            if row.is_up {
                storage_up += 1;
                zones_online.insert(role.zone.clone());
            }
        }
    }

    let replication = usize::from(topology.replication_factor);
    let replication_matches = [
        Some(observed_replication_factor),
        status_factor,
        health.replication_factor,
    ]
    .into_iter()
    .flatten()
    .all(|factor| factor == topology.replication_factor);
    let observations_match = health.known_nodes <= seen.len()
        && health.connected_nodes <= health.known_nodes
        && health.connected_nodes == connected
        && health.storage_nodes == storage
        && health.storage_nodes_ok == storage_up
        && health.partitions_all_ok <= health.partitions_quorum
        && health.partitions_quorum <= health.partitions;
    let partition_quorum = health.partitions > 0 && health.partitions_quorum == health.partitions;
    // In Garage's consistent mode, a partition needs a majority of its replicas for a write.
    let write_quorum = replication / 2 + 1;
    let enough_storage = storage_up >= write_quorum && health.storage_nodes_ok >= write_quorum;
    let enough_zones = zones_online.len() >= write_quorum;
    let degraded_reasons = [
        (!replication_matches, ReplicationMismatch),
        (seen.len() != topology.nodes.len(), MissingMembers),
        (connected != topology.nodes.len(), MemberOffline),
        (!layout_matches, LayoutMismatch),
        (!observations_match, ObservationMismatch),
        (health.status != "healthy", NotHealthy),
        (!partition_quorum, PartitionQuorumLost),
        (
            health.partitions == 0 || health.partitions_all_ok != health.partitions,
            PartitionsDegraded,
        ),
        (!enough_storage, TooFewStorageNodes),
        (!enough_zones, TooFewOnlineZones),
    ]
    .into_iter()
    .filter_map(|(degraded, reason)| degraded.then_some(reason))
    .collect::<Vec<_>>();

    Ok(GarageClusterHealth {
        healthy: degraded_reasons.is_empty(),
        quorum_ok: matches!(health.status.as_str(), "healthy" | "degraded")
            && partition_quorum
            && observations_match
            && replication_matches
            && layout_matches
            && enough_storage
            && enough_zones,
        connected_nodes: health.connected_nodes,
        storage_nodes_ok: health.storage_nodes_ok,
        zones_online,
        degraded_reasons,
    })
}

#[cfg(test)]
mod tests;
