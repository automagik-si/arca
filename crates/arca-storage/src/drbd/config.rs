use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

use serde::{Deserialize, Serialize};

use crate::{NodeId, StorageError, VolumeId};

const MAX_MINOR: u32 = (1 << 20) - 1;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NvmeThinPool {
    pub vg: String,
    pub thin_pool: String,
}

impl NvmeThinPool {
    pub(super) fn valid(&self) -> bool {
        valid_lvm_name(&self.vg, 63) && valid_lv_name(&self.thin_pool, 63)
    }

    pub(super) fn lvm_path(&self) -> String {
        format!("{}/{}", self.vg, self.thin_pool)
    }
}

#[derive(Clone, Debug)]
pub struct DrbdNodeSpec {
    pub node_id: NodeId,
    pub drbd_node_id: u32,
    pub hostname: String,
    pub stor_addr: IpAddr,
    pub mesh_addr: Option<IpAddr>,
    pub diskless_tiebreaker: bool,
}

#[derive(Clone, Debug)]
pub struct DrbdFenceHandlers {
    pub fence_peer: PathBuf,
    pub unfence_peer: PathBuf,
}

#[derive(Clone, Debug)]
pub struct DrbdLvmConfig {
    pub thin_pools: Vec<NvmeThinPool>,
    pub nodes: Vec<DrbdNodeSpec>,
    pub state_dir: PathBuf,
    pub res_dir: PathBuf,
    pub base_minor: u32,
    pub max_minor: u32,
    pub base_port: u16,
    pub max_port: u16,
    /// Optional DRBD kernel fencing helpers. By default Arca fences out of band.
    pub fence_handlers: Option<DrbdFenceHandlers>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrbdVolumeBinding {
    pub vg: String,
    pub thin_pool: String,
    pub lv: String,
    pub minor: u32,
    pub port: u16,
    #[serde(default)]
    pub initialized: bool,
    #[serde(default)]
    pub(crate) bootstrap_pending: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RegistryEntry {
    pub(super) binding: DrbdVolumeBinding,
    pub(super) ready: bool,
}

pub(super) type Registry = BTreeMap<VolumeId, RegistryEntry>;

/// Hot-added thin pools, in the order they were added.
pub(super) type PoolRegistry = Vec<NvmeThinPool>;

impl DrbdLvmConfig {
    pub(super) fn validate(&self, local: &NodeId) -> Result<usize, StorageError> {
        if self.fence_handlers.as_ref().is_some_and(|handlers| {
            !valid_handler_path(&handlers.fence_peer) || !valid_handler_path(&handlers.unfence_peer)
        }) {
            return Err(StorageError::InvalidInput("DRBD fencing handler path"));
        }
        if self.base_minor > self.max_minor
            || self.max_minor > MAX_MINOR
            || self.base_port == 0
            || self.base_port > self.max_port
        {
            return Err(StorageError::InvalidInput("DRBD allocation ranges"));
        }
        let mut vgs = BTreeSet::new();
        if self.thin_pools.is_empty()
            || self
                .thin_pools
                .iter()
                .any(|pool| !pool.valid() || !vgs.insert(&pool.vg))
        {
            return Err(StorageError::InvalidInput("per-NVMe LVM thin pools"));
        }
        if self.nodes.len() < 3
            || self
                .nodes
                .iter()
                .filter(|node| !node.diskless_tiebreaker)
                .count()
                < 2
        {
            return Err(StorageError::InvalidInput(
                "DRBD majority quorum needs at least three nodes, including two data nodes",
            ));
        }
        let mut ids = BTreeSet::new();
        let mut drbd_ids = BTreeSet::new();
        let mut hostnames = BTreeSet::new();
        let mut ips = BTreeSet::new();
        let storage_v4 = self.nodes[0].stor_addr.is_ipv4();
        let mesh_family = self
            .nodes
            .iter()
            .find_map(|node| node.mesh_addr.map(|ip| ip.is_ipv4()));
        for node in &self.nodes {
            if !valid_hostname(&node.hostname)
                || node.drbd_node_id > 31
                || !ids.insert(&node.node_id)
                || !drbd_ids.insert(node.drbd_node_id)
                || !hostnames.insert(node.hostname.to_ascii_lowercase())
                || node.stor_addr.is_ipv4() != storage_v4
                || !valid_unicast(node.stor_addr)
                || !ips.insert(node.stor_addr)
                || node.mesh_addr.is_some_and(|ip| {
                    !valid_unicast(ip) || Some(ip.is_ipv4()) != mesh_family || !ips.insert(ip)
                })
            {
                return Err(StorageError::InvalidInput(
                    "invalid or duplicate DRBD node topology",
                ));
            }
        }
        self.nodes
            .iter()
            .position(|node| &node.node_id == local)
            .ok_or(StorageError::InvalidInput(
                "local node missing from DRBD topology",
            ))
    }

    /// Configured pools first, then hot-added ones. A hot-added pool that the
    /// operator later also configured is listed once; one whose volume group is
    /// configured with another thin pool is refused.
    pub(super) fn effective_pools(
        &self,
        added: &[NvmeThinPool],
    ) -> Result<Vec<NvmeThinPool>, StorageError> {
        let mut pools = self.thin_pools.clone();
        let mut added_vgs = BTreeSet::new();
        for pool in added {
            if !pool.valid() || !added_vgs.insert(&pool.vg) {
                return Err(StorageError::Persistence(
                    "invalid or duplicate hot-added LVM thin pool",
                ));
            }
            match self.thin_pools.iter().find(|known| known.vg == pool.vg) {
                Some(known) if known == pool => {}
                Some(_) => {
                    return Err(StorageError::Persistence(
                        "hot-added LVM thin pool conflicts with a configured pool",
                    ));
                }
                None => pools.push(pool.clone()),
            }
        }
        Ok(pools)
    }

    pub(super) fn validate_registry(
        &self,
        pools: &[NvmeThinPool],
        registry: &Registry,
    ) -> Result<(), StorageError> {
        let mut minors = BTreeSet::new();
        let mut ports = BTreeSet::new();
        for (id, entry) in registry {
            let binding = &entry.binding;
            if binding.lv != lv_name(id)
                || !pools
                    .iter()
                    .any(|pool| pool.vg == binding.vg && pool.thin_pool == binding.thin_pool)
                || !(self.base_minor..=self.max_minor).contains(&binding.minor)
                || !(self.base_port..=self.max_port).contains(&binding.port)
                || !minors.insert(binding.minor)
                || !ports.insert(binding.port)
            {
                return Err(StorageError::Persistence(
                    "invalid or conflicting DRBD binding",
                ));
            }
        }
        Ok(())
    }

    /// Reserves a minor and a port, then asks `choose_pool` for the thin pool,
    /// so a full range is refused before any pool is measured.
    pub(super) fn allocate(
        &self,
        registry: &Registry,
        id: &VolumeId,
        choose_pool: impl FnOnce() -> Result<NvmeThinPool, StorageError>,
    ) -> Result<DrbdVolumeBinding, StorageError> {
        let lv = lv_name(id);
        if !valid_lv_name(&lv, 127) {
            return Err(StorageError::InvalidInput("LVM volume name"));
        }
        let minors: BTreeSet<_> = registry.values().map(|entry| entry.binding.minor).collect();
        let ports: BTreeSet<_> = registry.values().map(|entry| entry.binding.port).collect();
        let minor = (self.base_minor..=self.max_minor)
            .find(|minor| !minors.contains(minor))
            .ok_or(StorageError::AllocationExhausted)?;
        let port = (self.base_port..=self.max_port)
            .find(|port| !ports.contains(port))
            .ok_or(StorageError::AllocationExhausted)?;
        let pool = choose_pool()?;
        Ok(DrbdVolumeBinding {
            vg: pool.vg,
            thin_pool: pool.thin_pool,
            lv,
            minor,
            port,
            initialized: false,
            bootstrap_pending: false,
        })
    }

    pub(super) fn render(&self, resource: &str, binding: &DrbdVolumeBinding) -> String {
        let mut config = format!(
            "resource {resource} {{\n  protocol C;\n  options {{ quorum majority; on-no-quorum io-error; auto-promote no; }}\n"
        );
        if let Some(handlers) = &self.fence_handlers {
            config.push_str("  net { fencing resource-and-stonith; allow-two-primaries no; }\n");
            writeln!(
                config,
                "  handlers {{\n    fence-peer \"{}\";\n    unfence-peer \"{}\";\n  }}",
                handlers.fence_peer.display(),
                handlers.unfence_peer.display()
            )
            .unwrap();
        } else {
            // Arca's witness and PeerFenceHook fence out of band. Majority quorum
            // protects I/O without suspending it for an unconfigured DRBD helper.
            config.push_str("  net { fencing dont-care; allow-two-primaries no; }\n");
        }
        let mut nodes: Vec<_> = self.nodes.iter().collect();
        nodes.sort_unstable_by_key(|node| node.drbd_node_id);
        for node in &nodes {
            writeln!(config, "  on {} {{", node.hostname).unwrap();
            writeln!(config, "    device /dev/drbd{};", binding.minor).unwrap();
            if node.diskless_tiebreaker {
                config.push_str("    disk none;\n");
            } else {
                writeln!(
                    config,
                    "    disk /dev/{}/{};\n    meta-disk internal;",
                    binding.vg, binding.lv
                )
                .unwrap();
            }
            writeln!(config, "    node-id {};\n  }}", node.drbd_node_id).unwrap();
        }
        for (index, left) in nodes.iter().enumerate() {
            for right in &nodes[index + 1..] {
                config.push_str("  connection {\n");
                render_path(
                    &mut config,
                    left,
                    left.stor_addr,
                    right,
                    right.stor_addr,
                    binding.port,
                );
                if let (Some(left_ip), Some(right_ip)) = (left.mesh_addr, right.mesh_addr) {
                    render_path(&mut config, left, left_ip, right, right_ip, binding.port);
                }
                config.push_str("  }\n");
            }
        }
        config.push_str("}\n");
        config
    }
}

pub(super) fn resource_name(id: &VolumeId) -> String {
    // drbdadm treats the unqualified resource name "all" as a wildcard.
    format!("arca-{id}")
}

fn lv_name(id: &VolumeId) -> String {
    format!("ws-{id}")
}

fn valid_lvm_name(name: &str, max_len: usize) -> bool {
    (1..=max_len).contains(&name.len())
        && !name.starts_with('-')
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+_.-".contains(&b))
}

pub fn valid_lv_name(name: &str, max_len: usize) -> bool {
    const LVM_RESERVED_SUBSTRINGS: &[&str] = &[
        "_tmeta", "_tdata", "_rimage", "_mlog", "_cdata", "_cmeta", "_pmspare", "_vorigin",
        "_corig", "_iorig", "_mimage", "_rmeta", "_vdata", "_wcorig", "_cpool", "_cvol", "_imeta",
        "snapshot", "pvmove",
    ];
    valid_lvm_name(name, max_len)
        && !LVM_RESERVED_SUBSTRINGS
            .iter()
            .any(|part| name.contains(part))
}

fn valid_handler_path(path: &std::path::Path) -> bool {
    path.is_absolute()
        && path.to_str().is_some_and(|path| {
            // DRBD passes handler strings to a shell. Allow literal path bytes only.
            path.len() <= 256
                && !path[1..]
                    .split('/')
                    .any(|segment| matches!(segment, "" | "." | ".."))
                && path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/_.-+".contains(&b))
        })
}

fn valid_hostname(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            let label = label.as_bytes();
            label.len() <= 63
                && label.first().is_some_and(u8::is_ascii_alphanumeric)
                && label.last().is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        })
}

fn valid_unicast(ip: IpAddr) -> bool {
    ip == ip.to_canonical()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_loopback()
        && ip != IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
}

fn render_path(
    config: &mut String,
    left: &DrbdNodeSpec,
    left_ip: IpAddr,
    right: &DrbdNodeSpec,
    right_ip: IpAddr,
    port: u16,
) {
    config.push_str("    path {\n");
    for (node, addr) in [(left, left_ip), (right, right_ip)] {
        let family = if addr.is_ipv6() { "ipv6" } else { "ipv4" };
        writeln!(
            config,
            "      host {} address {} {};",
            node.hostname,
            family,
            SocketAddr::new(addr, port)
        )
        .unwrap();
    }
    config.push_str("    }\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn lvm_internal_cache_and_integrity_names_are_reserved() {
        for name in ["volume_cpool-a", "volume_cvol-a", "volume_imeta-a"] {
            assert!(!valid_lv_name(name, 63), "{name}");
        }
    }

    #[test]
    fn drbd_handler_paths_require_literal_nonempty_segments() {
        assert!(valid_handler_path(Path::new("/usr/bin/fence")));
        for path in [
            "/",
            "/./x",
            "/usr//bin/fence",
            "//usr/bin/fence",
            "/usr/./bin/fence",
            "/usr/../bin/fence",
            "/usr/bin/fence/",
        ] {
            assert!(!valid_handler_path(Path::new(path)), "{path}");
        }
    }
}
