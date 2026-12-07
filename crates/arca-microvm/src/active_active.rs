//! Plan hot Firecracker replicas for one tenant from a shared read-only root image.
//! The plan represents scratch by size alone. It never attaches a primary data volume.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveActiveError {
    InvalidScratch,
    SharedWritableDiskForbidden,
    InvalidBackingUrl { field: &'static str },
    MissingS3Endpoint,
    InvalidPool,
    InvalidReplicaCount,
    InvalidNode,
    DuplicateNodeId,
    DuplicateReplicaAddress,
    InsufficientHealthyReplicas { required: usize, available: usize },
}

impl fmt::Display for ActiveActiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid active-active plan ({self:?})")
    }
}

impl std::error::Error for ActiveActiveError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatelessScratchSpec {
    pub scratch_size_mib: u32,
    pub ephemeral_only: bool,
}

impl StatelessScratchSpec {
    pub fn validate(self) -> Result<(), ActiveActiveError> {
        if self.ephemeral_only && (1..=65_536).contains(&self.scratch_size_mib) {
            Ok(())
        } else {
            Err(ActiveActiveError::InvalidScratch)
        }
    }
}

/// The durable workspace tier has a single primary. Stateless replicas only have fresh scratch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkspaceStorageMode {
    DurablePrimary,
    StatelessActiveActive(StatelessScratchSpec),
}

impl WorkspaceStorageMode {
    /// Every external writable primary is refused, including device aliases and paths backed by RBD or DRBD.
    pub fn validate_primary_disk(self, device: Option<&Path>) -> Result<(), ActiveActiveError> {
        match self {
            Self::DurablePrimary => Ok(()),
            Self::StatelessActiveActive(_) if device.is_some() => {
                Err(ActiveActiveError::SharedWritableDiskForbidden)
            }
            Self::StatelessActiveActive(scratch) => scratch.validate(),
        }
    }
}

#[derive(Clone)]
pub struct ActiveActiveBacking {
    pub database_url: String,
    pub database_read_urls: BTreeMap<String, String>,
    pub nats_url: String,
    pub s3_endpoints: BTreeMap<String, String>,
}

impl ActiveActiveBacking {
    pub fn validate(&self) -> Result<(), ActiveActiveError> {
        let postgres = ["postgres", "postgresql"];
        let web = ["http", "https"];
        check_url("DATABASE_URL", &self.database_url, &postgres)?;
        for url in self.database_read_urls.values() {
            check_url("DATABASE_READ_URL", url, &postgres)?;
        }
        check_url("NATS_URL", &self.nats_url, &["nats"])?;
        for url in self.s3_endpoints.values() {
            check_url("S3_ENDPOINT", url, &web)?;
        }
        Ok(())
    }

    /// Build the guest environment for a member of the named pool.
    pub fn replica_env(
        &self,
        node_id: &str,
        pool_id: &str,
    ) -> Result<BTreeMap<String, String>, ActiveActiveError> {
        self.validate()?;
        self.env_for(node_id, pool_id)
    }

    fn env_for(
        &self,
        node_id: &str,
        pool_id: &str,
    ) -> Result<BTreeMap<String, String>, ActiveActiveError> {
        let s3 = self
            .s3_endpoints
            .get(node_id)
            .ok_or(ActiveActiveError::MissingS3Endpoint)?;
        let read = self
            .database_read_urls
            .get(node_id)
            .unwrap_or(&self.database_url);
        Ok([
            ("DATABASE_URL", self.database_url.as_str()),
            ("DATABASE_READ_URL", read),
            ("NATS_URL", &self.nats_url),
            ("S3_ENDPOINT", s3),
            ("ARCA_ACTIVE_ACTIVE_NODE", node_id),
            ("ARCA_ACTIVE_ACTIVE_POOL", pool_id),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect())
    }
}

fn check_url(field: &'static str, url: &str, schemes: &[&str]) -> Result<(), ActiveActiveError> {
    if url
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\\')
    {
        return Err(ActiveActiveError::InvalidBackingUrl { field });
    }
    let valid = if field == "NATS_URL" {
        // Arca accepts one scheme for the whole seed list or one scheme per seed.
        url.starts_with("nats://")
            && url.split(',').all(|seed| {
                let authority = seed.strip_prefix("nats://").unwrap_or(seed);
                !authority.contains("://") && valid_authority(authority)
            })
    } else {
        url.split_once("://").is_some_and(|(scheme, rest)| {
            schemes.contains(&scheme)
                && valid_authority(rest.split(['/', '?', '#']).next().unwrap_or(""))
        })
    };
    if valid {
        Ok(())
    } else {
        Err(ActiveActiveError::InvalidBackingUrl { field })
    }
}

fn valid_authority(authority: &str) -> bool {
    let host_port = match authority.split_once('@') {
        Some((login, host)) if !login.is_empty() => host,
        Some(_) => return false,
        None => authority,
    };
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let Some((ip, port)) = bracketed.split_once(']') else {
            return false;
        };
        return ip.parse::<std::net::Ipv6Addr>().is_ok()
            && (port.is_empty() || port.strip_prefix(':').is_some_and(valid_port));
    }
    let host = match host_port.split_once(':') {
        Some((host, port)) if valid_port(port) => host,
        Some(_) => return false,
        None => host_port,
    };
    !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn valid_port(port: &str) -> bool {
    !port.starts_with('0')
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|port| port > 0)
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveActiveNode {
    pub node_id: String,
    pub replica_addr: SocketAddr,
    /// The host is eligible to receive a replica at placement time.
    pub healthy: bool,
}

/// The only root image type in a stateless plan. A consumer mounts this as a read-only Firecracker drive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadOnlyRootfs(String);

impl ReadOnlyRootfs {
    pub fn new(path: impl Into<String>) -> Result<Self, ActiveActiveError> {
        let path = path.into();
        if valid_path(&path) {
            Ok(Self(path))
        } else {
            Err(ActiveActiveError::InvalidPool)
        }
    }

    pub fn path(&self) -> &str {
        &self.0
    }
}

fn valid_path(path: &str) -> bool {
    !path.trim().is_empty() && !path.chars().any(char::is_control)
}

#[derive(Clone)]
pub struct ActiveActivePoolSpec {
    pub tenant_id: String,
    pub service_id: String,
    pub rootfs: ReadOnlyRootfs,
    pub kernel: String,
    pub vcpu: u32,
    pub mem_mib: u64,
    pub scratch: StatelessScratchSpec,
    pub desired_replicas: usize,
    pub min_healthy_replicas: usize,
    pub backing: ActiveActiveBacking,
    pub nodes: Vec<ActiveActiveNode>,
}

impl ActiveActivePoolSpec {
    pub fn validate(&self) -> Result<(), ActiveActiveError> {
        use ActiveActiveError::*;

        if !valid_id(&self.tenant_id)
            || !valid_id(&self.service_id)
            || !valid_path(&self.kernel)
            || self.vcpu == 0
            || self.mem_mib == 0
        {
            return Err(InvalidPool);
        }
        self.scratch.validate()?;
        if !(2..=self.nodes.len()).contains(&self.desired_replicas)
            || !(1..=self.desired_replicas).contains(&self.min_healthy_replicas)
        {
            return Err(InvalidReplicaCount);
        }
        self.backing.validate()?;
        let mut node_ids = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        for node in &self.nodes {
            let address = node.replica_addr;
            // Fold mapped IPv6 so two plans cannot name the same listener.
            let ip = address.ip().to_canonical();
            if !valid_id(&node.node_id)
                || address.port() == 0
                || ip.is_unspecified()
                || ip.is_multicast()
                || matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
            {
                return Err(InvalidNode);
            }
            if !node_ids.insert(&node.node_id) {
                return Err(DuplicateNodeId);
            }
            let key = match address {
                SocketAddr::V6(ipv6) if ip.is_ipv6() => (ip, address.port(), ipv6.scope_id()),
                _ => (ip, address.port(), 0),
            };
            if !addresses.insert(key) {
                return Err(DuplicateReplicaAddress);
            }
            if !self.backing.s3_endpoints.contains_key(&node.node_id) {
                return Err(MissingS3Endpoint);
            }
        }
        Ok(())
    }

    pub fn plan_replicas(&self) -> Result<Vec<StatelessReplicaPlan>, ActiveActiveError> {
        self.validate()?;
        let pool_id = format!("{}/{}", self.tenant_id, self.service_id);
        let mut placement: Vec<_> = self.nodes.iter().filter(|node| node.healthy).collect();
        require_count(self.min_healthy_replicas, placement.len())?;
        placement.sort_unstable_by(|a, b| a.node_id.cmp(&b.node_id));
        placement
            .into_iter()
            .take(self.desired_replicas)
            .map(|node| {
                Ok(StatelessReplicaPlan {
                    replica_id: format!("aa-{}-{}", self.service_id, node.node_id),
                    node_id: node.node_id.clone(),
                    replica_addr: node.replica_addr,
                    rootfs: self.rootfs.clone(),
                    kernel: self.kernel.clone(),
                    vcpu: self.vcpu,
                    mem_mib: self.mem_mib,
                    scratch_size_mib: self.scratch.scratch_size_mib,
                    environment: self.backing.env_for(&node.node_id, &pool_id)?,
                })
            })
            .collect()
    }

    pub fn pool_state(&self) -> Result<ActiveActivePoolState, ActiveActiveError> {
        Ok(ActiveActivePoolState {
            replicas: self.plan_replicas()?,
            desired_replicas: self.desired_replicas,
            min_healthy_replicas: self.min_healthy_replicas,
        })
    }

    /// Re-plans placement using the current health in `self.nodes`.
    /// Callers routing a fixed set of placed replicas must use
    /// [`ActiveActivePoolState::caddy_upstreams_for_node`].
    pub fn caddy_upstreams_for_node(
        &self,
        local_node_id: &str,
        live_nodes: &BTreeSet<String>,
    ) -> Result<CaddyUpstreamPlan, ActiveActiveError> {
        self.pool_state()?
            .caddy_upstreams_for_node(local_node_id, live_nodes)
    }
}

/// No writable device path can be carried in a stateless replica plan.
/// The executor allocates scratch locally for this replica and discards it at teardown.
#[derive(Clone)]
pub struct StatelessReplicaPlan {
    pub replica_id: String,
    pub node_id: String,
    pub replica_addr: SocketAddr,
    pub rootfs: ReadOnlyRootfs,
    pub kernel: String,
    pub vcpu: u32,
    pub mem_mib: u64,
    pub scratch_size_mib: u32,
    pub environment: BTreeMap<String, String>,
}

/// The placed replica set is kept fixed during failover. A healthy spare only becomes routable after placement.
#[derive(Clone)]
pub struct ActiveActivePoolState {
    replicas: Vec<StatelessReplicaPlan>,
    desired_replicas: usize,
    min_healthy_replicas: usize,
}

impl ActiveActivePoolState {
    pub fn replicas(&self) -> &[StatelessReplicaPlan] {
        &self.replicas
    }

    pub fn caddy_upstreams_for_node(
        &self,
        local_node_id: &str,
        live_nodes: &BTreeSet<String>,
    ) -> Result<CaddyUpstreamPlan, ActiveActiveError> {
        let mut live: Vec<_> = self
            .replicas
            .iter()
            .filter(|replica| live_nodes.contains(&replica.node_id))
            .collect();
        require_count(self.min_healthy_replicas, live.len())?;
        live.sort_by_key(|replica| replica.node_id != local_node_id);
        Ok(CaddyUpstreamPlan {
            degraded: live.len() < self.desired_replicas,
            upstreams: live.iter().map(|replica| replica.replica_addr).collect(),
            lb_try_duration_ms: 3000,
            lb_try_interval_ms: 100,
            dial_timeout_ms: 1_000,
            response_header_timeout_ms: 3_000,
        })
    }
}

fn require_count(required: usize, available: usize) -> Result<(), ActiveActiveError> {
    if available < required {
        Err(ActiveActiveError::InsufficientHealthyReplicas {
            required,
            available,
        })
    } else {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaddyUpstreamPlan {
    pub upstreams: Vec<SocketAddr>,
    pub lb_try_duration_ms: u64,
    pub lb_try_interval_ms: u64,
    pub dial_timeout_ms: u64,
    pub response_header_timeout_ms: u64,
    pub degraded: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nats_seed_urls_allow_one_scheme_per_seed_and_reject_doubled_schemes() {
        for url in [
            "nats://node-a:4222,node-b:4222",
            "nats://node-a:4222,nats://node-b:4222",
        ] {
            assert_eq!(check_url("NATS_URL", url, &["nats"]), Ok(()), "{url}");
        }
        for url in [
            "nats://nats://node-a:4222",
            "nats://node-a:4222,nats://nats://node-b:4222",
            "nats://node-a:0080",
        ] {
            assert_eq!(
                check_url("NATS_URL", url, &["nats"]),
                Err(ActiveActiveError::InvalidBackingUrl { field: "NATS_URL" }),
                "{url}"
            );
        }
        assert!(!valid_port("0080"));
        assert!(valid_port("80"));
    }
}
