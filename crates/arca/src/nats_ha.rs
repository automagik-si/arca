//! JetStream cluster configuration, monitoring, and active-active cell placement.
//! Callers supply topology and observations. This module performs no network or host operations.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

mod health;
mod placement;

pub use health::{
    NatsClusterHealth, NatsDegradedReason, NatsMonitoringSnapshot, evaluate_cluster_health,
};
pub use placement::{
    CellNode, CellNodeRole, CellPlacement, ClusterCellTopology, FailoverAssignment, FailoverPlan,
    PlacementError, SurvivorUtilization, TenantLoad, TenantPlacement,
};

const MAX_ROUTES: usize = 16;

/// A canonical, routable host or IP address with a nonzero port.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct HostPort(String);

impl HostPort {
    pub fn new(endpoint: &str) -> Result<Self, NatsClusterError> {
        endpoint.parse()
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HostPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for HostPort {
    type Err = NatsClusterError;

    fn from_str(endpoint: &str) -> Result<Self, Self::Err> {
        let invalid = NatsClusterError::InvalidEndpoint;
        let (host, port) = endpoint.rsplit_once(':').ok_or(invalid)?;
        if port.starts_with('0') || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid);
        }
        let port = port.parse::<u16>().map_err(|_| invalid)?;
        let host = if let Some(ip) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            let ip = ip.parse::<Ipv6Addr>().map_err(|_| invalid)?;
            match ip.to_ipv4_mapped() {
                Some(ip) => routable_ipv4(ip)?,
                None if ip.is_unspecified() || ip.is_loopback() => return Err(invalid),
                None => format!("[{ip}]"),
            }
        } else if host
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
        {
            routable_ipv4(host.parse().map_err(|_| invalid)?)?
        } else {
            let host = host.to_ascii_lowercase();
            let valid_dns = host.len() <= 253
                && host
                    .split('.')
                    .all(|label| valid_label(label, 63) && !label.ends_with('-'));
            if !valid_dns || host == "localhost" || host.ends_with(".localhost") {
                return Err(invalid);
            }
            host
        };
        Ok(Self(format!("{host}:{port}")))
    }
}

fn routable_ipv4(ip: Ipv4Addr) -> Result<String, NatsClusterError> {
    if ip.is_unspecified() || ip.is_loopback() {
        return Err(NatsClusterError::InvalidEndpoint);
    }
    Ok(ip.to_string())
}

fn valid_label(value: &str, max: usize) -> bool {
    fn alphanumeric(byte: u8) -> bool {
        byte.is_ascii_lowercase() || byte.is_ascii_digit()
    }
    !value.is_empty()
        && value.len() <= max
        && alphanumeric(value.as_bytes()[0])
        && value.bytes().all(|byte| alphanumeric(byte) || byte == b'-')
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && !value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
}

/// Storage serves client traffic and hosts streams. Both roles vote in the metadata group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatsNodeRole {
    Storage,
    Witness,
}

impl NatsNodeRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Storage => "storage",
            Self::Witness => "witness",
        }
    }
}

/// Desired configuration for one member. Names and addresses are unique within the topology.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatsMemberSpec {
    pub server_name: String,
    pub node_id: String,
    pub cell: String,
    pub role: NatsNodeRole,
    pub cluster_addr: HostPort,
    pub client_addr: HostPort,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatsClusterError {
    InvalidClusterId,
    InvalidClusterName,
    InvalidJetStreamDomain,
    InvalidServerName,
    InvalidNodeId,
    InvalidCell,
    InvalidEndpoint,
    InvalidVotingMemberCount,
    TooManyPeerRoutes,
    TooFewStorageMembers,
    DuplicateServerName,
    DuplicateNodeId,
    DuplicateClusterAddress,
    DuplicateClientAddress,
    UnknownServerName,
    MalformedSnapshot { endpoint: &'static str },
    InconsistentServerIdentity,
    DuplicateServerSnapshot,
    DuplicateRoute,
    DuplicateMetaReplica,
}

impl fmt::Display for NatsClusterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedSnapshot { endpoint } => write!(f, "malformed NATS {endpoint} snapshot"),
            other => write!(
                f,
                "invalid NATS cluster configuration or observation ({other:?})"
            ),
        }
    }
}

impl std::error::Error for NatsClusterError {}

/// The topology is ordered by server name so routes and client seeds are reproducible.
#[derive(Debug, Clone)]
pub struct NatsClusterTopology {
    cluster_id: String,
    cluster_name: String,
    jetstream_domain: String,
    members: Vec<NatsMemberSpec>,
    storage_count: usize,
}

impl NatsClusterTopology {
    pub fn new(
        cluster_id: impl Into<String>,
        cluster_name: impl Into<String>,
        jetstream_domain: impl Into<String>,
        mut members: Vec<NatsMemberSpec>,
    ) -> Result<Self, NatsClusterError> {
        use NatsClusterError::*;

        let (cluster_id, cluster_name, jetstream_domain) = (
            cluster_id.into(),
            cluster_name.into(),
            jetstream_domain.into(),
        );
        if !valid_id(&cluster_id) {
            return Err(InvalidClusterId);
        }
        if !valid_label(&cluster_name, 63) {
            return Err(InvalidClusterName);
        }
        if !valid_label(&jetstream_domain, 63) {
            return Err(InvalidJetStreamDomain);
        }
        if members.len() < 3 || members.len().is_multiple_of(2) {
            return Err(InvalidVotingMemberCount);
        }
        if members.len() > MAX_ROUTES + 1 {
            return Err(TooManyPeerRoutes);
        }
        let (mut names, mut ids, mut routes, mut clients) = (
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
        );
        for member in &members {
            if !valid_label(&member.server_name, 63) {
                return Err(InvalidServerName);
            }
            if !valid_id(&member.node_id) {
                return Err(InvalidNodeId);
            }
            if !member.cell.is_empty() && !valid_label(&member.cell, 32) {
                return Err(InvalidCell);
            }
            if !names.insert(&member.server_name) {
                return Err(DuplicateServerName);
            }
            if !ids.insert(&member.node_id) {
                return Err(DuplicateNodeId);
            }
            if !routes.insert(&member.cluster_addr) {
                return Err(DuplicateClusterAddress);
            }
            if !clients.insert(&member.client_addr) {
                return Err(DuplicateClientAddress);
            }
        }
        if !routes.is_disjoint(&clients) {
            return Err(DuplicateClusterAddress);
        }
        let storage_count = members
            .iter()
            .filter(|member| member.role == NatsNodeRole::Storage)
            .count();
        if storage_count < 2 {
            return Err(TooFewStorageMembers);
        }
        members.sort_unstable_by(|a, b| a.server_name.cmp(&b.server_name));
        Ok(Self {
            cluster_id,
            cluster_name,
            jetstream_domain,
            members,
            storage_count,
        })
    }

    pub fn cluster_id(&self) -> &str {
        &self.cluster_id
    }

    pub fn members(&self) -> &[NatsMemberSpec] {
        &self.members
    }

    pub fn member_env(&self, server_name: &str) -> Result<NatsMemberEnv, NatsClusterError> {
        let member = self
            .members
            .iter()
            .find(|member| member.server_name == server_name)
            .ok_or(NatsClusterError::UnknownServerName)?;
        let routes = self
            .members
            .iter()
            .filter(|peer| peer.server_name != member.server_name)
            .map(|peer| peer.cluster_addr.as_str())
            .collect::<Vec<_>>()
            .join(",");
        Ok(NatsMemberEnv {
            cluster_name: self.cluster_name.clone(),
            server_name: member.server_name.clone(),
            jetstream_domain: self.jetstream_domain.clone(),
            role: member.role,
            cell: member.cell.clone(),
            advertise: member.cluster_addr.clone(),
            routes,
        })
    }

    fn client_addresses(&self, preferred_node_id: Option<&str>) -> impl Iterator<Item = &str> {
        let storage = self
            .members
            .iter()
            .filter(|member| member.role == NatsNodeRole::Storage);
        let preferred =
            move |member: &&NatsMemberSpec| Some(member.node_id.as_str()) == preferred_node_id;
        storage
            .clone()
            .filter(preferred)
            .chain(storage.filter(move |member| !preferred(member)))
            .map(|member| member.client_addr.as_str())
    }

    /// Individual URLs for client APIs that accept a list of servers.
    pub fn client_urls(&self, preferred_node_id: Option<&str>) -> Vec<String> {
        self.client_addresses(preferred_node_id)
            .map(|addr| format!("nats://{addr}"))
            .collect()
    }

    /// A comma-separated seed URL for clients using Arca's multi-peer NATS_URL convention.
    pub fn client_seed_url(&self, preferred_node_id: Option<&str>) -> String {
        let addresses = self
            .client_addresses(preferred_node_id)
            .collect::<Vec<_>>()
            .join(",");
        format!("nats://{addresses}")
    }

    pub fn recommended_stream_replicas(&self) -> usize {
        self.storage_count.min(3)
    }

    pub const fn storage_placement_tag() -> &'static str {
        "role:storage"
    }
}

/// Environment for the shipped template. The caller supplies the shared route password separately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatsMemberEnv {
    pub cluster_name: String,
    pub server_name: String,
    pub jetstream_domain: String,
    pub role: NatsNodeRole,
    pub cell: String,
    pub advertise: HostPort,
    pub routes: String,
}

impl NatsMemberEnv {
    pub fn as_env(&self) -> [(&'static str, &str); 7] {
        [
            ("NATS_CLUSTER_NAME", &self.cluster_name),
            ("NATS_SERVER_NAME", &self.server_name),
            ("NATS_JETSTREAM_DOMAIN", &self.jetstream_domain),
            ("NATS_NODE_ROLE", self.role.as_str()),
            ("NATS_CELL", &self.cell),
            ("NATS_CLUSTER_ADVERTISE", self.advertise.as_str()),
            ("NATS_CLUSTER_ROUTES", &self.routes),
        ]
    }
}

#[cfg(test)]
mod tests;
