//! Deterministic tenant placement and single-host failover planning for active-active cells.
#![forbid(unsafe_code)]

use super::valid_id;
use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::fmt;

const BASIS_POINTS: u16 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellNodeRole {
    Compute,
    Witness,
}

/// The capacity snapshot for one host. A witness may have zero capacity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellNode {
    pub node_id: String,
    pub cell: String,
    pub role: CellNodeRole,
    pub cpu_capacity_millis: u64,
    pub memory_capacity_bytes: u64,
    pub cpu_used_millis: u64,
    pub memory_used_bytes: u64,
    pub healthy: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlacementError {
    InvalidClusterId,
    InvalidNodeId,
    InvalidCell,
    DuplicateNodeId,
    DuplicateCell,
    TooFewComputeNodes,
    InvalidWitnessCount,
    ZeroComputeCapacity,
    UsageExceedsCapacity,
    InvalidTenantId,
    DuplicateTenantId,
    UnknownComputeNode,
    NoHealthyCompute,
    OverCapacity,
    SurvivorOverCapacity { node_id: String, tenant_id: String },
}

impl fmt::Display for PlacementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SurvivorOverCapacity { node_id, tenant_id } => {
                write!(
                    f,
                    "survivors lack capacity for tenant {tenant_id} (least loaded survivor {node_id})"
                )
            }
            other => write!(f, "cannot plan cell placement ({other:?})"),
        }
    }
}

impl std::error::Error for PlacementError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantPlacement {
    pub cluster_id: String,
    pub tenant_id: String,
    pub cell: String,
    pub primary_node: String,
    pub failover_nodes: Vec<String>,
    /// The configured tiebreaker. A caller must confirm its availability before using it.
    pub tiebreaker_node: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantLoad {
    pub tenant_id: String,
    pub cpu_millis: u64,
    pub memory_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailoverAssignment {
    pub tenant_id: String,
    pub node_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurvivorUtilization {
    pub node_id: String,
    pub cpu_utilization_bps: u16,
    pub memory_utilization_bps: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailoverPlan {
    pub cluster_id: String,
    pub failed_node_id: String,
    pub assignments: Vec<FailoverAssignment>,
    pub survivors: Vec<SurvivorUtilization>,
}

/// A validated capacity snapshot and deterministic scheduler for one cluster.
#[derive(Debug, Clone)]
pub struct ClusterCellTopology {
    cluster_id: String,
    compute: Vec<CellNode>,
    witness: Option<CellNode>,
}

/// The scheduler operates directly on its validated cell topology.
pub type CellPlacement = ClusterCellTopology;

#[derive(Clone, Copy)]
struct Resources {
    cpu: u128,
    memory: u128,
}

impl Resources {
    fn new(cpu: u64, memory: u64) -> Self {
        Self {
            cpu: cpu.into(),
            memory: memory.into(),
        }
    }

    fn plus(self, load: &TenantLoad) -> Self {
        Self {
            cpu: self.cpu + u128::from(load.cpu_millis),
            memory: self.memory + u128::from(load.memory_bytes),
        }
    }

    fn fits(self, capacity: Self, limit_bps: u16) -> bool {
        let limit = u128::from(limit_bps);
        let scale = u128::from(BASIS_POINTS);
        self.cpu * scale <= capacity.cpu * limit && self.memory * scale <= capacity.memory * limit
    }

    fn utilization(self, capacity: Self) -> (u128, u128) {
        let scale = u128::from(BASIS_POINTS);
        (
            self.cpu * scale / capacity.cpu,
            self.memory * scale / capacity.memory,
        )
    }

    fn pressure(self, capacity: Self) -> (u128, u128) {
        let (cpu, memory) = self.utilization(capacity);
        (cpu.max(memory), cpu + memory)
    }
}

impl CellNode {
    fn capacity(&self) -> Resources {
        Resources::new(self.cpu_capacity_millis, self.memory_capacity_bytes)
    }

    fn used(&self) -> Resources {
        Resources::new(self.cpu_used_millis, self.memory_used_bytes)
    }
}

impl ClusterCellTopology {
    pub fn new(
        cluster_id: impl Into<String>,
        nodes: Vec<CellNode>,
    ) -> Result<Self, PlacementError> {
        use PlacementError::*;

        let cluster_id = cluster_id.into();
        if !valid_id(&cluster_id) {
            return Err(InvalidClusterId);
        }
        let mut ids = BTreeSet::new();
        let mut cells = BTreeSet::new();
        for node in &nodes {
            if !valid_id(&node.node_id) {
                return Err(InvalidNodeId);
            }
            if !ids.insert(&node.node_id) {
                return Err(DuplicateNodeId);
            }
            if node.cpu_used_millis > node.cpu_capacity_millis
                || node.memory_used_bytes > node.memory_capacity_bytes
            {
                return Err(UsageExceedsCapacity);
            }
            if node.role == CellNodeRole::Compute {
                if !valid_id(&node.cell) {
                    return Err(InvalidCell);
                }
                if !cells.insert(&node.cell) {
                    return Err(DuplicateCell);
                }
                if node.cpu_capacity_millis == 0 || node.memory_capacity_bytes == 0 {
                    return Err(ZeroComputeCapacity);
                }
            }
        }
        let (mut compute, mut witnesses): (Vec<_>, Vec<_>) = nodes
            .into_iter()
            .partition(|node| node.role == CellNodeRole::Compute);
        if compute.len() < 2 {
            return Err(TooFewComputeNodes);
        }
        if witnesses.len() > usize::from(compute.len() == 2) {
            return Err(InvalidWitnessCount);
        }
        compute.sort_unstable_by(|a, b| a.cell.cmp(&b.cell));
        Ok(Self {
            cluster_id,
            compute,
            witness: witnesses.pop(),
        })
    }

    pub fn steady_state_cap_bps(&self) -> u16 {
        if self.compute.len() == 2 { 6000 } else { 6500 }
    }

    /// Hash against all configured cells so health changes only move tenants whose home is unavailable.
    /// The capacity snapshot must include any allocations the caller has already accepted.
    pub fn assign_tenant(
        &self,
        tenant_id: &str,
        cpu_millis: u64,
        memory_bytes: u64,
    ) -> Result<TenantPlacement, PlacementError> {
        if !valid_id(tenant_id) {
            return Err(PlacementError::InvalidTenantId);
        }
        if !self.compute.iter().any(|node| node.healthy) {
            return Err(PlacementError::NoHealthyCompute);
        }
        let mut hash = Sha256::new();
        hash.update(b"arca-cell-v1\0");
        hash.update(self.cluster_id.as_bytes());
        hash.update(b"\0");
        hash.update(tenant_id.as_bytes());
        let digest = hash.finalize();
        let home = digest.iter().fold(0u128, |index, byte| {
            (index * 256 + u128::from(*byte)) % self.compute.len() as u128
        }) as usize;

        let demand = TenantLoad {
            tenant_id: tenant_id.into(),
            cpu_millis,
            memory_bytes,
        };
        let primary = self
            .compute
            .iter()
            .enumerate()
            .cycle()
            .skip(home)
            .take(self.compute.len())
            .find(|(_, node)| {
                node.healthy
                    && node
                        .used()
                        .plus(&demand)
                        .fits(node.capacity(), self.steady_state_cap_bps())
            })
            .ok_or(PlacementError::OverCapacity)?;
        let peers = self
            .compute
            .iter()
            .cycle()
            .skip(primary.0 + 1)
            .take(self.compute.len() - 1);
        let failover_nodes: Vec<String> = peers
            .clone()
            .filter(|node| node.healthy)
            .map(|node| node.node_id.clone())
            .collect();
        let tiebreaker = self.witness.as_ref().or_else(|| {
            if self.compute.len() < 3 {
                return None;
            }
            let first_failover = failover_nodes.first();
            peers
                .filter(|node| Some(&node.node_id) != first_failover)
                .min_by_key(|node| !node.healthy)
        });
        Ok(TenantPlacement {
            cluster_id: self.cluster_id.clone(),
            tenant_id: demand.tenant_id,
            cell: primary.1.cell.clone(),
            primary_node: primary.1.node_id.clone(),
            failover_nodes,
            tiebreaker_node: tiebreaker.map(|node| node.node_id.clone()),
        })
    }

    /// Place larger tenants first and minimize the projected peak CPU or memory utilization for
    /// each assignment. The simulation uses the hard capacity limit and leaves the snapshot intact.
    pub fn plan_failover(
        &self,
        failed_node_id: &str,
        tenants_on_failed_node: &[TenantLoad],
    ) -> Result<FailoverPlan, PlacementError> {
        use PlacementError::*;

        if !self
            .compute
            .iter()
            .any(|node| node.node_id == failed_node_id)
        {
            return Err(UnknownComputeNode);
        }
        let mut seen = BTreeSet::new();
        for tenant in tenants_on_failed_node {
            if !valid_id(&tenant.tenant_id) {
                return Err(InvalidTenantId);
            }
            if !seen.insert(&tenant.tenant_id) {
                return Err(DuplicateTenantId);
            }
        }
        let mut survivors: Vec<_> = self
            .compute
            .iter()
            .filter(|node| node.healthy && node.node_id != failed_node_id)
            .map(|node| (node, node.used()))
            .collect();
        if survivors.is_empty() {
            return Err(NoHealthyCompute);
        }
        let capacity = survivors
            .iter()
            .fold(Resources::new(0, 0), |max, (node, _)| {
                let capacity = node.capacity();
                Resources {
                    cpu: max.cpu.max(capacity.cpu),
                    memory: max.memory.max(capacity.memory),
                }
            });
        let mut tenants: Vec<_> = tenants_on_failed_node.iter().collect();
        tenants.sort_unstable_by_key(|tenant| {
            (
                Reverse(Resources::new(tenant.cpu_millis, tenant.memory_bytes).pressure(capacity)),
                &tenant.tenant_id,
            )
        });

        let mut assignments = Vec::with_capacity(tenants.len());
        for tenant in tenants {
            // Prefer any fitting survivor over all over-capacity candidates, then minimize projected utilization.
            let ((node, used), projected, fits) = survivors
                .iter_mut()
                .map(|survivor| {
                    let projected = survivor.1.plus(tenant);
                    let fits = projected.fits(survivor.0.capacity(), BASIS_POINTS);
                    (survivor, projected, fits)
                })
                .min_by_key(|((node, _), projected, fits)| {
                    (!fits, projected.pressure(node.capacity()))
                })
                .expect("at least one healthy survivor");
            if !fits {
                return Err(SurvivorOverCapacity {
                    node_id: node.node_id.clone(),
                    tenant_id: tenant.tenant_id.clone(),
                });
            }
            *used = projected;
            assignments.push(FailoverAssignment {
                tenant_id: tenant.tenant_id.clone(),
                node_id: node.node_id.clone(),
            });
        }
        Ok(FailoverPlan {
            cluster_id: self.cluster_id.clone(),
            failed_node_id: failed_node_id.into(),
            assignments,
            survivors: survivors
                .into_iter()
                .map(|(node, used)| {
                    let (cpu, memory) = used.utilization(node.capacity());
                    SurvivorUtilization {
                        node_id: node.node_id.clone(),
                        cpu_utilization_bps: cpu as u16,
                        memory_utilization_bps: memory as u16,
                    }
                })
                .collect(),
        })
    }
}
